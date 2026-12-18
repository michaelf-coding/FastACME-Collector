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
          manage-key [--data PATH]                 Create or show the key that signs host commands
          show ID [--data PATH]                    Show renewals, management state and commands of a client
          csr ID RENEWAL [--data PATH]             Print the signing request a host created for a renewal
          command ACTION ... [--data PATH]         Queue a signed command for a managed host:
                renew ID RENEWAL [--force] [--ttl HOURS]
                set-profile ID RENEWAL PROFILE [--ttl HOURS]
                request-csr ID RENEWAL [--ttl HOURS]
                install-certificate ID RENEWAL --cert FILE [--ttl HOURS]
                cancel ID SEQUENCE
                list
          serve [--data PATH] [--listen IP] [--port N]
                [--web-listen IP] [--web-port N] [--remote-dashboard]
          api --readers PATH [--data PATH] [--listen IP] [--port N] (default 127.0.0.1:49743)
          --version

        UDP reporting defaults to all IPv4 interfaces. The HTTPS dashboard at
        https://127.0.0.1:9443 accepts only local requests unless
        --remote-dashboard is enabled. That flag requires a password
        from dashboard-key for every dashboard request, including local requests.

        A host accepts commands only after its administrator enables management
        with the key from manage-key. Signing commands prompt for the management
        passphrase. A command expires after 48 hours unless --ttl sets another value.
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
                case "manage-key":
                    Console.WriteLine(store.HasManagementKey ? store.ManagementKey()
                        : store.CreateManagementKey(Passphrase.Read("New management passphrase", confirm: true)));
                    break;
                case "show":
                    Console.Write(store.Describe(options.Id!));
                    break;
                case "csr":
                    Console.WriteLine(store.PendingRequest(options.Id!, options.Arguments[0]));
                    break;
                case "command":
                    RunCommand(options, store);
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

    private static void RunCommand(Options options, CollectorStore store)
    {
        var arguments = options.Arguments;
        switch (options.Action)
        {
            case "list":
                Console.Write(store.OpenCommands());
                return;
            case "cancel":
                bool cancelled = store.CancelCommand(options.Id!, ulong.Parse(arguments[0]), out bool delivered);
                Console.WriteLine(!cancelled ? "The command already has a result."
                    : delivered ? "Command cancelled. It was already sent and the host may still run it."
                    : "Command cancelled.");
                return;
        }

        string action = options.Action switch
        {
            "renew" => "renew",
            "set-profile" => "setChallengeProfile",
            "request-csr" => "requestCsr",
            _ => "installCertificate"
        };
        string? chain = null;
        if (options.Certificate != null)
        {
            var file = new FileInfo(options.Certificate);
            if (!file.Exists || file.Length > 65_536)
                throw new CollectorException("Provide a PEM certificate file of at most 64 KiB.");
            chain = File.ReadAllText(file.FullName);
        }
        if (!store.HasManagementKey)
            throw new CollectorException("Run manage-key first.");
        var queued = store.QueueCommand(options.Id!, action, arguments[0], Passphrase.Read("Management passphrase"),
            options.Force, arguments.Length > 1 ? arguments[1] : null, chain, TimeSpan.FromHours(options.Hours));
        Console.WriteLine($"Queued command {queued.Sequence} for {options.Id}. It expires {queued.ExpiresAt:O}.");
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
            store.Log = EventLog.Write;
            var listener = ReportListener.RunAsync(endpoint, pkcs8, store.GetKey, store.Accept,
                app.Lifetime.ApplicationStopping, store.AcceptManaged, EventLog.Write);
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
    IPAddress WebListen, int WebPort, bool RemoteDashboard, string? Readers = null, string? Action = null,
    string[]? Values = null, bool Force = false, string? Certificate = null, int Hours = 48)
{
    private static readonly string[] Commands =
    [
        "init", "server-cert", "api", "status", "key", "dashboard-key", "revoke", "serve",
        "manage-key", "show", "csr", "command"
    ];

    // Number of values after the client ID for each command action. The list action takes no client ID.
    private static readonly Dictionary<string, int> Actions = new()
    {
        ["renew"] = 1, ["set-profile"] = 2, ["request-csr"] = 1, ["install-certificate"] = 1,
        ["cancel"] = 1, ["list"] = 0
    };

    // Positional values after the client ID.
    public string[] Arguments => Values ?? [];

    public static Options Parse(string[] args)
    {
        string? command = null, data = null, readers = null, certificate = null;
        IPAddress listen = IPAddress.Any, webListen = IPAddress.Loopback;
        int port = 0, webPort = 9443, hours = 48;
        var flags = new HashSet<string>();
        var values = new List<string>();
        for (int i = 0; i < args.Length; ++i)
        {
            string arg = args[i];
            // Client IDs and other positional values may begin with a hyphen.
            bool flag = arg is "--data" or "--readers" or "--listen" or "--port" or "--web-listen" or "--web-port"
                or "--remote-dashboard" or "--force" or "--cert" or "--ttl";
            if (flag && !flags.Add(arg))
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
                case "--cert" when ++i < args.Length:
                    if (string.IsNullOrWhiteSpace(args[i]) || args[i].StartsWith('-'))
                        throw InvalidArguments();
                    certificate = Path.GetFullPath(args[i]);
                    break;
                case "--ttl" when ++i < args.Length:
                    if (!int.TryParse(args[i], out hours) || hours is < 1 or > 720)
                        throw InvalidArguments();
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
                case "--remote-dashboard" or "--force":
                    break;
                case var _ when !flag && command is null && Commands.Contains(arg):
                    command = arg;
                    break;
                case var _ when !flag && command is "revoke" or "show" or "csr" or "command":
                    values.Add(arg);
                    break;
                default:
                    throw InvalidArguments();
            }
        }

        // Positional layout: [action] [client ID] [values].
        string? action = null, id = null;
        if (command == "command")
        {
            if (values.Count == 0 || !Actions.ContainsKey(values[0]))
                throw InvalidArguments();
            action = values[0];
            values.RemoveAt(0);
        }
        if (command is "revoke" or "show" or "csr" || (action != null && action != "list"))
        {
            if (values.Count == 0 || Protocol.Decode(values[0], 16) == null)
                throw InvalidArguments();
            id = values[0];
            values.RemoveAt(0);
        }
        int expected = command == "csr" ? 1 : action != null ? Actions[action] : 0;
        if (values.Count != expected || values.Any(value => !Protocol.IsValid(value, 128)) ||
            (action == "cancel" && (!ulong.TryParse(values[0], out ulong sequence) || sequence == 0)))
            throw InvalidArguments();

        if (command is null ||
            ((command == "api") != (readers != null)) ||
            (command != "serve" && flags.Any(s => s is "--web-listen" or "--web-port" or "--remote-dashboard")) ||
            (command is not ("serve" or "api") && flags.Contains("--listen")) ||
            (command is not ("serve" or "api" or "init") && flags.Contains("--port")) ||
            (command != "init" && flags.Contains("--port") && port == 0) ||
            (action != "renew" && flags.Contains("--force")) ||
            ((action == "install-certificate") != (certificate != null)) ||
            (action is null or "list" or "cancel" && flags.Contains("--ttl")))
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
            flags.Contains("--remote-dashboard"), readers, action, [.. values], flags.Contains("--force"),
            certificate, hours);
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

// Reads a passphrase without echo. Redirected input supplies one line per prompt, for automation.
internal static class Passphrase
{
    public static string Read(string prompt, bool confirm = false)
    {
        string first = ReadOnce(prompt);
        if (confirm && !Console.IsInputRedirected && ReadOnce("Repeat passphrase") != first)
            throw new CollectorException("The passphrases do not match.");
        return first;
    }

    private static string ReadOnce(string prompt)
    {
        if (Console.IsInputRedirected)
            return Console.In.ReadLine() ?? throw new CollectorException("No passphrase provided.");
        Console.Error.Write(prompt + ": ");
        var text = new System.Text.StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
                break;
            if (key.Key == ConsoleKey.Backspace)
            {
                if (text.Length > 0) text.Length--;
            }
            else if (!char.IsControl(key.KeyChar))
            {
                text.Append(key.KeyChar);
            }
        }
        Console.Error.WriteLine();
        return text.ToString();
    }
}
