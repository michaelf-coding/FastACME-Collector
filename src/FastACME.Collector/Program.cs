using System.Net;
using System.Security.Cryptography;
using System.Reflection;

namespace FastACME.Collector;

internal static class Program
{
    private const string Usage = """
        FastACME Collector
          init [--data PATH] [--port N]            Create keys, pick a UDP port if N is 0 or omitted
          status [--data PATH]                     Show configured port, TLS fingerprint and clients
          server-cert [--data PATH]                Print public dashboard/API certificate in PEM format
          key [--data PATH]                        Print a single-use client key valid for 15 minutes
          revoke ID [--data PATH]                  Remove a client key and its snapshot
          dashboard-key [--data PATH]              Set or rotate the password for username collector
          serve [--data PATH] [--listen IP] [--port N]
                [--web-listen IP] [--web-port N] [--remote-dashboard]
          api --readers PATH [--data PATH] [--listen IP] [--port N] (default 127.0.0.1:49743)
          --version

        UDP reporting defaults to all IPv4 interfaces. The HTTPS dashboard at
        https://127.0.0.1:9443 accepts only local requests unless
        --remote-dashboard is enabled. That flag requires a password
        from dashboard-key for every dashboard request, including local requests.
        """;

    public static async Task<int> Main(string[] args)
    {
        if (args.Length == 0 || args is ["--help"] or ["-h"] or ["help"])
        {
            Console.WriteLine(Usage);
            return 0;
        }
        if (args is ["--version"])
        {
            Console.WriteLine(Assembly.GetExecutingAssembly().GetName().Version!.ToString(3));
            return 0;
        }

        try
        {
            var options = Options.Parse(args);
            var store = new CollectorStore(options.Data);
            switch (options.Command)
            {
                case "init":
                    Console.WriteLine($"UDP port: {store.Initialize(options.Port)}");
                    break;
                case "status":
                    Console.Write(store.Status());
                    break;
                case "server-cert":
                    using (var certificate = store.LoadCertificate())
                        Console.WriteLine(certificate.ExportCertificatePem());
                    break;
                case "key":
                    Console.WriteLine(store.IssueKey());
                    break;
                case "dashboard-key":
                    Console.WriteLine(store.RotatePassword());
                    break;
                case "revoke":
                    store.Revoke(options.Id!);
                    Console.WriteLine("Client revoked.");
                    break;
                case "api":
                    using (var certificate = store.LoadCertificate())
                    using (var shutdown = new CancellationTokenSource())
                    {
                        void Stop(object? sender, ConsoleCancelEventArgs args)
                        {
                            args.Cancel = true;
                            shutdown.Cancel();
                        }
                        Console.CancelKeyPress += Stop;
                        try
                        {
                            await ReadApi.RunAsync(new IPEndPoint(options.Listen, options.Port), certificate,
                                options.Readers!, store.Rows, shutdown.Token);
                        }
                        catch (OperationCanceledException) when (shutdown.IsCancellationRequested)
                        {
                        }
                        finally
                        {
                            Console.CancelKeyPress -= Stop;
                        }
                    }
                    break;
                case "serve":
                    await ServeAsync(options, store);
                    break;
            }
            return 0;
        }
        catch (CollectorException e)
        {
            Console.Error.WriteLine(e.Message);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException
            or ArgumentException or InvalidOperationException or System.Text.Json.JsonException
            or System.Net.Sockets.SocketException or System.Security.SecurityException)
        {
            Console.Error.WriteLine($"Collector failed ({e.GetType().Name}). Check the data directory, permissions and listener settings.");
        }
        return 1;
    }

    private static async Task ServeAsync(Options options, CollectorStore store)
    {
        var (port, pkcs8) = store.Settings();
        if (options.RemoteDashboard && !store.HasPassword)
            throw new CollectorException("Run dashboard-key before enabling --remote-dashboard.");
        var endpoint = new IPEndPoint(options.Listen, options.Port == 0 ? port : options.Port);
        using var certificate = store.LoadCertificate();
        await using var app = CollectorServer.Create(options, store, certificate);
        await app.StartAsync();
        try
        {
            var listener = ReportListener.RunAsync(endpoint, pkcs8, store.GetKey, store.Accept,
                app.Lifetime.ApplicationStopping);
            if (!listener.IsCompleted)
            {
                Console.WriteLine($"Reporting on UDP {endpoint}");
                Console.WriteLine($"Dashboard at https://{new IPEndPoint(options.WebListen, options.WebPort)}");
            }
            await listener;
        }
        catch (OperationCanceledException) when (app.Lifetime.ApplicationStopping.IsCancellationRequested)
        {
        }
        finally
        {
            await app.StopAsync();
            CryptographicOperations.ZeroMemory(pkcs8);
        }
    }
}

internal sealed class CollectorException(string message) : Exception(message);

internal sealed record Options(string Command, string Data, string? Id, IPAddress Listen, int Port,
    IPAddress WebListen, int WebPort, bool RemoteDashboard, string? Readers = null)
{
    public static Options Parse(string[] args)
    {
        string? command = null, data = null, id = null, readers = null;
        IPAddress listen = IPAddress.Any, webListen = IPAddress.Loopback;
        int port = 0, webPort = 9443;
        var flags = new HashSet<string>();
        for (int i = 0; i < args.Length; ++i)
        {
            string arg = args[i];
            if (arg.StartsWith('-') && !flags.Add(arg))
                throw InvalidArguments();
            switch (arg)
            {
                case "--data" when ++i < args.Length:
                    data = args[i];
                    if (string.IsNullOrWhiteSpace(data) || data.StartsWith('-'))
                        throw InvalidArguments();
                    break;
                case "--readers" when ++i < args.Length:
                    if (string.IsNullOrWhiteSpace(args[i]) || args[i].StartsWith('-'))
                        throw InvalidArguments();
                    readers = LocalDirectory(args[i]);
                    break;
                case "--listen" when ++i < args.Length:
                    if (!IPAddress.TryParse(args[i], out var address))
                        throw InvalidArguments();
                    listen = address;
                    break;
                case "--port" when ++i < args.Length:
                    if (!int.TryParse(args[i], out port) || port is < 0 or > 65535)
                        throw InvalidArguments();
                    break;
                case "--web-listen" when ++i < args.Length:
                    if (!IPAddress.TryParse(args[i], out var webAddress))
                        throw InvalidArguments();
                    webListen = webAddress;
                    break;
                case "--web-port" when ++i < args.Length:
                    if (!int.TryParse(args[i], out webPort) || webPort is < 1 or > 65535)
                        throw InvalidArguments();
                    break;
                case "--remote-dashboard":
                    break;
                case "init" or "server-cert" or "api" or "status" or "key" or "dashboard-key" or "revoke" or "serve" when command is null:
                    command = arg;
                    break;
                case var _ when command == "revoke" && id is null && Protocol.Decode(arg, 16) != null:
                    id = arg;
                    break;
                default:
                    throw InvalidArguments();
            }
        }

        if (command is null || (command == "revoke" && id is null) ||
            ((command == "api") != (readers != null)) ||
            (command != "serve" && flags.Any(s => s is "--web-listen" or "--web-port" or "--remote-dashboard")) ||
            (command is not ("serve" or "api") && flags.Contains("--listen")) ||
            (command is not ("serve" or "api" or "init") && flags.Contains("--port")) ||
            (command != "init" && flags.Contains("--port") && port == 0))
            throw InvalidArguments();

        if (command == "api")
        {
            if (!flags.Contains("--listen")) listen = IPAddress.Loopback;
            if (!flags.Contains("--port")) port = 49743;
        }
        if (data is null)
        {
            var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData,
                Environment.SpecialFolderOption.DoNotVerify);
            if (string.IsNullOrEmpty(local))
                throw new CollectorException("No local application data directory. Provide --data PATH.");
            data = Path.Combine(local, "FastACME-Collector");
        }
        if (webListen.Equals(IPAddress.Any) || webListen.Equals(IPAddress.IPv6Any) ||
            (webListen.IsIPv4MappedToIPv6 && webListen.MapToIPv4().Equals(IPAddress.Any)))
            throw new CollectorException("Set --web-listen to a specific address.");
        if (!IPAddress.IsLoopback(webListen) && !flags.Contains("--remote-dashboard"))
            throw new CollectorException("Non-loopback --web-listen requires --remote-dashboard.");
        return new(command, LocalDirectory(data), id, listen, port, webListen, webPort,
            flags.Contains("--remote-dashboard"), readers);
    }

    private static string LocalDirectory(string input)
    {
        var path = Path.GetFullPath(input);
        if (OperatingSystem.IsWindows() && path.StartsWith(@"\\", StringComparison.Ordinal))
            throw new CollectorException("Use local paths for --data and --readers.");
        return path;
    }

    private static CollectorException InvalidArguments() => new("Invalid arguments. Use --help for usage.");
}
