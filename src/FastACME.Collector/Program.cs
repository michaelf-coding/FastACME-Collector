using System.Net;
using System.Security.Cryptography;
using FastACME.Updates;

namespace FastACME.Collector;

internal static class Program
{
    private static readonly string Usage = $$"""
        FastACME Collector
          init [--data PATH] [--port N] [--days N] [--name HOST]...
                                                   Create keys, pick a UDP port if N is 0 or omitted
          status [--data PATH]                     Show configured port, TLS certificate and clients
          migrate [--data PATH]                    Upgrade an existing data directory before starting services
          server-cert [--staged] [--data PATH]     Print public dashboard/API certificate chain in PEM format
          renew-cert [--days N] [--name HOST]... [--stage] [--data PATH]
                                                   Create a new self-signed TLS certificate (default 730 days)
          renew-cert --activate [--data PATH]      Switch to the staged certificate
          new-csr --name HOST [--name HOST]... [--data PATH]
                                                   Create a TLS key and print a signing request for it
          import-cert --cert FILE [--key FILE|-] [--stage] [--data PATH]
          import-cert --pfx FILE [--stage] [--data PATH]
                                                   Install a CA-issued TLS certificate after validation.
                                                   Without --key, the key from new-csr is used.
          setup [--check] [--data PATH]            Enable sign-in. First setup also enables host controls and
                                                   prints a single-use administrator link valid for 15 minutes.
                                                   With --check, inspect without changes and exit with code 3
                                                   if no administrator has completed setup.
          dashboard-auth local|password [--data PATH]
                                                   Select the dashboard access mode
          dashboard-actions on|off [--data PATH]   Enable or disable host controls in the dashboard
          dashboard-origin URL|--clear [--data PATH]
                                                   Set the dashboard address that passkeys belong to,
                                                   such as https://collector.example.net:9443
          dashboard-user ACTION ... [--data PATH]  Manage the people who can sign in to the dashboard:
                list
                add NAME [--role administrator|viewer] [--email ADDRESS]
                reset NAME                         Clear the sign-in and print a new setup password
                disable|enable|remove NAME
                sign-out NAME|--all
          update-check [--data PATH]               Check for new FastACME and Collector releases now
          update-check on|off [--data PATH]        Turn the daily check in serve on or off (default on)
        {{UpdateCommand.Usage}}
          key [--label TEXT] [--data PATH]         Print a single-use client key valid for 15 minutes
          label ID TEXT|--clear [--data PATH]      Set or clear the label shown with a client's rows
          revoke ID [--data PATH]                  Remove a client key and its snapshot
          rotate-reporting-key [--data PATH]       Create a new reporting key and keep accepting the old one
          rotate-reporting-key --retire [--force] [--data PATH]
                                                   Stop accepting the previous reporting key
          dashboard-key [--data PATH]              Create or reset the administrator collector and
                                                   print the setup password
          manage-key [--data PATH]                 Create or show the key that signs host commands
          show ID [--data PATH]                    Show renewals, management state and commands of a client
          csr ID RENEWAL [--data PATH]             Print the signing request a host created for a renewal
          command ACTION ... [--data PATH]         Queue a signed command for a managed host:
                renew ID RENEWAL [--force] [--ttl HOURS]
                set-profile ID RENEWAL PROFILE [--ttl HOURS]
                request-csr ID RENEWAL [--ttl HOURS]
                install-certificate ID RENEWAL --cert FILE [--ttl HOURS]
                update ID [--ttl HOURS]            Install the latest FastACME release on the host
                rollback ID [--ttl HOURS]          Restore the version that the last update replaced
                cancel ID SEQUENCE
                list
                Add --export FILE to write the unsigned command for sign-command instead of
                signing it here.
          sign-command --key FILE [--in FILE] [--out FILE]
                                                   Sign an exported command with a management key file,
                                                   or show the key without --in. Needs no data directory.
          import-signature --in FILE --signature FILE [--data PATH]
                                                   Queue an exported command with its signature
          serve [--data PATH] [--listen IP] [--port N]
                [--web-listen IP] [--web-port N] [--remote-dashboard] [--trusted-proxy IP]
                [--stale-after HOURS]
          api --readers PATH [--data PATH] [--listen IP] [--port N] (default 127.0.0.1:49743)
          service-access [--management on|off] [--data PATH]
                                                   Windows: let the installed service and administrators
                                                   use the data directory. With --management on, the service
                                                   can also use the management key for dashboard actions.
                                                   Exits with code 4 and changes nothing if other accounts
                                                   can change the folder of the installed program.
        {{Alerts.AlertCommand.Usage}}
          --version

        Without --data, the FASTACME_COLLECTOR_DATA environment variable selects the
        data directory. Without either, the data directory is FastACME-Collector in
        the account's local application data directory.

        UDP reporting defaults to all IPv4 interfaces. The HTTPS dashboard at
        https://127.0.0.1:9443 accepts only local requests in local mode.
        Password mode, set with dashboard-auth password or forced by
        --remote-dashboard, requires a sign-in for every request, including
        local requests. For local mode on a new collector, skip setup. To start
        with sign-in alone, run dashboard-key then dashboard-auth password.
        The first sign-in uses the link from setup or a setup password valid
        for 7 days and asks for a new password and a second step. With an
        existing administrator, setup enables password mode and preserves
        the host controls setting.

        In password mode, administrators always have access to settings for
        users, email alerts and Collector updates.
        Dashboard actions also allow pairing, labeling and revoking hosts and
        queuing or canceling renewals, FastACME updates and rollbacks on hosts.
        Run dashboard-actions off before switching to dashboard-auth local.
        Running processes load a renewed or imported certificate within a second.
        With --trusted-proxy, the client address comes from the X-Forwarded-For
        header of that proxy.
        Once a day serve downloads the signed release information of FastACME and
        FastACME Collector from github.com. It installs nothing. The update command
        and the dashboard install a new Collector release on request when the
        collector was installed from the Debian package or the Windows installer.
        The dashboard marks hosts that have not reported for 48 hours, or for
        the number of hours set with --stale-after.

        A host accepts commands only after its administrator enables management
        with the key from manage-key. Showing the key and signing commands prompt
        for the management passphrase. A command expires after 48 hours unless --ttl sets another value.

        The Windows service runs serve --windows-service and writes its log to the
        logs folder of the data directory. The installer registers the service.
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
            Console.WriteLine(UpdateState.InstalledCollector);
            return 0;
        }

        Options options;
        try
        {
            if (args[0] == "alerts")
            {
                await Alerts.AlertCommand.RunAsync(args[1..]);
                return 0;
            }
            if (args[0] == "update")
                return await UpdateCommand.RunAsync(args[1..]);
            options = Options.Parse(args);
            if (options.WindowsService && OperatingSystem.IsWindows())
                return WindowsService.Run(() => RunService(options));
        }
        catch (Exception e) when (Reported(e))
        {
            return 1;
        }
        return await Execute(options);
    }

    // A service has no console. Standard output and standard error go to the log folder of the data directory.
    private static async Task<int> RunService(Options options)
    {
        try
        {
            var logs = new StateFiles(options.Data!, StateFiles.Logs);
            logs.Create();
            var log = new ServiceLog(logs.FolderPath);
            Console.SetOut(log);
            Console.SetError(log);
            EventLog.Timestamps = false;
        }
        catch (Exception e) when (Reported(e))
        {
            return 1;
        }
        return await Execute(options);
    }

    private static async Task<int> Execute(Options options)
    {
        try
        {
            if (options.Command == "sign-command")
            {
                string keyPem = ReadFile(options.Key!);
                string? requestJson = options.Input == null ? null : ReadFile(options.Input);
                if (requestJson != null)
                    Console.Error.Write(CollectorStore.DescribeRequest(requestJson));
                string signed = CollectorStore.SignOffline(keyPem, Passphrase.Read("Management passphrase"), requestJson);
                if (options.Output == null)
                    Console.WriteLine(signed);
                else
                    WriteNew(options.Output, signed + Environment.NewLine);
                return 0;
            }

            var store = new CollectorStore(options.Data!);
            // A status probe must not upgrade, lock or clean the data directory.
            if (options.Check)
            {
                bool needed = store.CheckSetup();
                Console.WriteLine(needed ? "The dashboard has no administrator yet. Run setup." : "The dashboard has an administrator.");
                return needed ? SetupNeeded : 0;
            }
            // service-access upgrades after it has opened the folders to administrators.
            if (options.Command is not ("init" or "serve" or "api" or "service-access" or "migrate"))
                store.Upgrade(moveManagementKey: true);
            switch (options.Command)
            {
                case "init":
                    Console.WriteLine($"UDP port: {store.Initialize(options.Port, options.Days, options.Names)}");
                    break;
                case "status":
                    Console.Write(store.Status());
                    break;
                case "migrate":
                    store.Settings();
                    store.Upgrade(moveManagementKey: true);
                    Console.WriteLine("The data directory is up to date.");
                    break;
                case "server-cert":
                    Console.WriteLine(store.CertificateChainPem(options.Staged));
                    break;
                case "renew-cert":
                    Console.Write(options.Activate ? store.ActivateCertificate()
                        : store.RenewCertificate(options.Days, options.Names, options.Stage));
                    Console.WriteLine(options.Stage
                        ? "Staged. Distribute the output of server-cert --staged, then run renew-cert --activate."
                        : "Active. Verify the new fingerprint in browsers and update API readers.");
                    break;
                case "new-csr":
                    Console.WriteLine(store.CreateSigningRequest(options.Names ?? []));
                    break;
                case "import-cert":
                    Console.Write(store.ImportCertificate(
                        options.Certificate == null ? null : ReadFile(options.Certificate),
                        options.Key == "-" ? Console.In.ReadToEnd() : options.Key == null ? null : ReadFile(options.Key),
                        options.Pfx == null ? null : ReadBytes(options.Pfx),
                        options.Key == "-" ? null : () => Passphrase.Read("Private key passphrase"), options.Stage));
                    Console.WriteLine(options.Stage ? "Staged. Run renew-cert --activate to switch."
                        : "Active. Clients must trust the issuer of this certificate.");
                    break;
                case "setup":
                    return SetUp(store);
                case "dashboard-auth":
                    store.SetDashboardAuth(options.Arguments[0]);
                    Console.WriteLine(options.Arguments[0] == "password"
                        ? "Password mode. Everyone signs in to the dashboard with an account and a second step."
                        : "Local mode. Loopback clients need no password. A local reverse proxy makes remote " +
                          "users appear local, so keep password mode behind a proxy.");
                    break;
                case "dashboard-actions":
                    store.SetDashboardActions(options.Arguments[0] == "on");
                    Console.WriteLine(options.Arguments[0] == "on"
                        ? "Dashboard actions on. Administrators can pair, label and revoke hosts and queue or cancel " +
                          "renewals, FastACME updates and rollbacks on hosts. Queuing requires the management passphrase."
                        : "Dashboard actions off. Host controls are disabled. In password mode, administrators can " +
                          "still manage users, email alerts and Collector updates.");
                    break;
                case "update-check":
                    return await CheckUpdates(options, store);
                case "key":
                    Console.WriteLine(store.IssueKey(options.Label));
                    break;
                case "label":
                    store.SetLabel(options.Id!, options.Clear ? null : options.Arguments[0]);
                    Console.WriteLine(options.Clear ? "Label cleared." : "Label set.");
                    break;
                case "rotate-reporting-key":
                    Console.Write(options.Retire ? store.RetireReportingKey(options.Force) : store.RotateReportingKey());
                    if (!options.Retire)
                        Console.WriteLine("Both keys are accepted until rotate-reporting-key --retire. New pairing " +
                            "keys use the new key. See docs/deployment.md for moving existing hosts.");
                    break;
                case "dashboard-key":
                    string setup = store.Accounts.ResetFirst();
                    store.Accounts.Note(AccountStore.FirstAccount, "user-reset", CommandLine);
                    PrintSetup(AccountStore.FirstAccount, setup);
                    break;
                case "dashboard-user":
                    ManageUsers(options, store.Accounts);
                    break;
                case "dashboard-origin":
                    string? origin = store.SetDashboardOrigin(options.Clear ? null : options.Arguments[0]);
                    if (OperatingSystem.IsWindows())
                        store.PublishDashboardOrigin();
                    Console.WriteLine(origin == null ? "Address cleared. Passkeys work only on this host at https://localhost."
                        : $"Passkeys work at {origin}. Browsers must trust the certificate for this name.");
                    if (store.Accounts.List().Any(account => account.Passkeys.Length > 0))
                        Console.Error.WriteLine("Passkeys created for another host name no longer work. Users can sign in " +
                            "with their password and an authenticator app or recovery code, or be reset with dashboard-user reset.");
                    break;
                case "revoke":
                    store.Revoke(options.Id!);
                    Console.WriteLine("Client revoked.");
                    break;
                case "manage-key":
                    if (store.SignsOffline)
                        throw new CollectorException("The management private key is not on this host. " +
                            "Run sign-command --key FILE on the signing machine to show the key.");
                    Console.WriteLine(store.HasManagementKey ? store.ManagementKey(Passphrase.Read("Management passphrase"))
                        : store.CreateManagementKey(Passphrase.Read("New management passphrase", confirm: true)));
                    break;
                case "import-signature":
                    var imported = store.ImportSignature(ReadFile(options.Input!), ReadFile(options.Signature!));
                    Console.WriteLine($"Queued command {imported.Sequence}. It expires {imported.ExpiresAt:O}.");
                    break;
                case "show":
                    Console.Write(store.Describe(options.Id!));
                    break;
                case "csr":
                    var (summary, request) = store.PendingRequest(options.Id!, options.Arguments[0]);
                    Console.Error.Write(summary);
                    Console.WriteLine(request);
                    break;
                case "command":
                    RunCommand(options, store);
                    break;
                case "service-access":
                    if (!OperatingSystem.IsWindows())
                        throw new CollectorException("The service-access command requires Windows.");
                    if (PackageInstallation.Current is { } installation && ProgramFolder.Problem(installation) is { } problem)
                    {
                        Console.Error.WriteLine(problem);
                        return ProgramFolder.ExitCode;
                    }
                    bool? management = options.Management == null ? null : options.Management == "on";
                    store.GrantServiceAccess(management);
                    // A file that the upgrade moves keeps the access inherited from its previous
                    // folder, so access is applied again afterwards.
                    store.Upgrade(moveManagementKey: true);
                    store.GrantServiceAccess();
                    store.PublishDashboardOrigin();
                    Console.WriteLine("The collector service and administrators can use the data directory. " + management switch
                    {
                        true => "The service can use the management key.",
                        false => "The management folder is hidden from the service.",
                        null => "Access to the management folder is unchanged."
                    });
                    break;
                case "api":
                    foreach (var warning in store.ExposureWarnings(api: true))
                        EventLog.Write(warning);
                    using (var source = new CertificateSource(store, EventLog.Write))
                    using (var shutdown = CancellationTokenSource.CreateLinkedTokenSource(WindowsService.Stopping))
                    {
                        _ = WatchExpiry(source, shutdown.Token);
                        void Stop(object? sender, ConsoleCancelEventArgs args)
                        {
                            args.Cancel = true;
                            shutdown.Cancel();
                        }
                        Console.CancelKeyPress += Stop;
                        try
                        {
                            await ReadApi.RunAsync(new IPEndPoint(options.Listen, options.Port), source.Leaf,
                                options.Readers!, store.PublishedRows, shutdown.Token, source);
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
        catch (Exception e) when (Reported(e))
        {
            return 1;
        }
    }

    private static async Task<int> CheckUpdates(Options options, CollectorStore store)
    {
        if (options.Arguments is [var setting])
        {
            store.ChangeUpdates(state => state with { Enabled = setting == "on" });
            Console.WriteLine(setting == "on"
                ? "Update check on. A running collector checks within a few minutes if a check is due."
                : "Update check off.");
            return 0;
        }
        store.Settings();
        var checker = new UpdateChecker(store, TimeProvider.System, _ => { });
        var (state, problems) = await checker.CheckAsync(CancellationToken.None);
        Console.Write(store.DescribeUpdates(state, checker.Installed));
        foreach (var problem in problems)
            Console.Error.WriteLine(problem);
        return problems.Count == 0 ? 0 : 1;
    }

    // The address that a browser on this machine uses for a listener.
    private static IPAddress Reachable(IPAddress listener) =>
        listener.Equals(IPAddress.Any) ? IPAddress.Loopback : listener.Equals(IPAddress.IPv6Any) ? IPAddress.IPv6Loopback : listener;

    // The exit code of setup --check when no administrator exists. Installers read it.
    private const int SetupNeeded = 3;

    // The link or address is the only line on standard output, so an installer can open it.
    private static int SetUp(CollectorStore store)
    {
        var (address, user) = store.SetUpDashboard();
        Console.WriteLine(address);
        Console.Error.WriteLine(user == null
            ? "An administrator already exists. Sign in at this address."
            : $"Open this link within 15 minutes to create the administrator {user}. It works once.");
        if (!OperatingSystem.IsWindows() && SetupTunnel(new Uri(address)) is { } tunnel)
            Console.Error.WriteLine($"From another computer, forward the port first: {tunnel}");
        return 0;
    }

    internal static string? SetupTunnel(Uri address) => address.IsLoopback
        ? $"ssh -L {address.Port}:{address.Host}:{address.Port} USER@THIS-HOST" : null;

    // Writes the message for an expected failure. Returns false for an exception that is not handled here.
    private static bool Reported(Exception e)
    {
        if (e is CollectorException)
        {
            Console.Error.WriteLine(e.Message);
            return true;
        }
        if (e is not (IOException or UnauthorizedAccessException or CryptographicException
            or ArgumentException or InvalidOperationException or System.Text.Json.JsonException
            or System.Net.Sockets.SocketException or System.Security.SecurityException))
            return false;
        Console.Error.WriteLine($"Collector failed ({e.GetType().Name}). Check the data directory, permissions and listener settings.");
        if (e is UnauthorizedAccessException && OperatingSystem.IsWindows() && !Environment.IsPrivilegedProcess)
            Console.Error.WriteLine("The data directory of the Windows service requires an elevated prompt.");
        return true;
    }

    internal static Alerts.CollectorCertificateView CertificateSnapshot(CertificateSource source)
    {
        var leaf = source.Leaf;
        return new(leaf.GetCertHashString(HashAlgorithmName.SHA256), leaf.NotAfter.ToUniversalTime(), leaf.Lifetime());
    }

    // Warns once a day during the last 30 days, or the last quarter of the lifetime if that is less.
    private static async Task WatchExpiry(CertificateSource source, CancellationToken cancellationToken)
    {
        try
        {
            while (true)
            {
                var (_, expires, lifetime) = CertificateSnapshot(source);
                if (TimeSpan.FromDays(30).Within(expires, DateTimeOffset.UtcNow, lifetime))
                    EventLog.Write($"The TLS certificate expires on {expires:yyyy-MM-dd}. Run renew-cert or import-cert.");
                await Task.Delay(TimeSpan.FromHours(24), cancellationToken);
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private static string ReadFile(string path) => System.Text.Encoding.UTF8.GetString(ReadBytes(path));

    // Creates a new file. An existing file is never replaced.
    private static void WriteNew(string path, string text)
    {
        try
        {
            using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write);
            file.Write(System.Text.Encoding.UTF8.GetBytes(text));
        }
        catch (IOException) when (File.Exists(path))
        {
            throw new CollectorException($"The file already exists: {path}");
        }
    }

    private static byte[] ReadBytes(string path)
    {
        // Links are followed: ACME clients commonly publish certificates through symbolic links.
        try
        {
            using var file = new FileStream(path, new FileStreamOptions { Access = FileAccess.Read, Share = FileShare.Read });
            if (file.Length > 65_536)
                throw new CollectorException($"Provide a file of at most 64 KiB: {path}");
            byte[] content = new byte[file.Length];
            file.ReadExactly(content);
            return content;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new CollectorException($"Cannot read {path}.");
        }
    }

    // The place of a change that was not made in a browser.
    private const string CommandLine = "command line";

    private static void ManageUsers(Options options, AccountStore accounts)
    {
        string name = options.Arguments.FirstOrDefault() ?? "";
        switch (options.Action)
        {
            case "list":
                Console.Write(accounts.Describe());
                return;
            case "add":
                string password = accounts.Add(name, options.Role ?? Account.ViewerRole, options.Email);
                accounts.Note(name, "user-added", CommandLine);
                PrintSetup(name, password);
                return;
            case "reset":
                password = accounts.Reset(name);
                accounts.Note(name, "user-reset", CommandLine);
                PrintSetup(name, password);
                return;
            case "remove":
                accounts.Remove(name);
                Console.WriteLine($"User {name} removed.");
                return;
            case "sign-out":
                foreach (var user in options.All ? accounts.List().Select(account => account.Name) : [name])
                {
                    accounts.SignOut(user);
                    accounts.Note(user, "user-signed-out", CommandLine);
                }
                Console.WriteLine(options.All ? "All users signed out." : $"User {name} signed out.");
                return;
            default:
                bool disable = options.Action == "disable";
                accounts.SetDisabled(name, disable);
                accounts.Note(name, disable ? "user-disabled" : "user-enabled", CommandLine);
                Console.WriteLine($"User {name} {(disable ? "disabled and signed out" : "enabled")}.");
                return;
        }
    }

    // The password is the only line on standard output, so a script can read it.
    private static void PrintSetup(string name, string password)
    {
        Console.WriteLine(password);
        Console.Error.WriteLine($"Setup password for user {name}, valid for one sign-in within 7 days.");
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
                Console.WriteLine(!cancelled ? "The command is already closed."
                    : delivered ? "Command cancelled. It was already sent and the host may still run it."
                    : "Command cancelled.");
                return;
        }

        string action = options.Action switch
        {
            "renew" => "renew",
            "set-profile" => "setChallengeProfile",
            "request-csr" => "requestCsr",
            "update" or "rollback" => options.Action,
            _ => "installCertificate"
        };
        string renewal = arguments.Length > 0 ? arguments[0] : "";
        string? chain = options.Certificate == null ? null : ReadFile(options.Certificate);
        Version? update = null;
        if (action == "update")
        {
            var host = store.Host(options.Id!) ?? throw new CollectorException("Unknown client ID.");
            var state = store.Updates();
            update = store.UpdateTarget(host, state, store.Commands(host.Id), out string? blocked)
                ?? throw new CollectorException(blocked!);
            Console.Error.WriteLine($"FastACME {update} on host {host.Id}");
            Console.Error.WriteLine($"Warning: {UpdateWarnings.Hosts(state.FastAcme!.Rules!.RollbackSafe)}");
        }
        if (options.Export != null)
        {
            WriteNew(options.Export, store.ExportCommand(options.Id!, action, renewal, options.Force,
                arguments.Length > 1 ? arguments[1] : null, chain, TimeSpan.FromHours(options.Hours)) + Environment.NewLine);
            Console.WriteLine($"Wrote the unsigned command to {options.Export}. Sign it with sign-command, " +
                "then queue it with import-signature.");
            return;
        }
        if (!store.HasManagementKey)
            throw new CollectorException(store.SignsOffline
                ? "The management private key is not on this host. Use --export and sign-command."
                : "Run manage-key first.");
        string passphrase = Passphrase.Read("Management passphrase");
        var lifetime = TimeSpan.FromHours(options.Hours);
        QueuedCommand queued;
        if (update != null)
        {
            // As in the dashboard, only sign the release shown before the passphrase prompt.
            var result = store.QueueUpdates([options.Id!], update, passphrase, lifetime).Single();
            queued = result.Command ?? throw new CollectorException(result.Problem!);
        }
        else
            queued = store.QueueCommand(options.Id!, action, renewal, passphrase, options.Force,
                arguments.Length > 1 ? arguments[1] : null, chain, lifetime);
        Console.WriteLine($"Queued command {queued.Sequence}{(Protocol.ChangesProgram(action) ? $" ({action} to {queued.Detail})" : "")} " +
            $"for {options.Id}. It expires {queued.ExpiresAt:O}.");
    }

    private static async Task ServeAsync(Options options, CollectorStore store)
    {
        var (port, pkcs8) = store.Settings();
        store.Upgrade(moveManagementKey: false);
        CollectorServer.CheckListener(options, store);
        store.ReportingKeys();
        store.Log = EventLog.Write;
        store.PublishAll();
        foreach (var warning in store.ExposureWarnings(api: false))
            EventLog.Write(warning);
        var endpoint = options.ReportingEndpoint(() => port);
        using var source = new CertificateSource(store, EventLog.Write);
        var updates = new UpdateChecker(store, TimeProvider.System, EventLog.Write);
        var install = new UpdateRequests(store, PackageInstallation.Current, TimeProvider.System);
        await using var app = CollectorServer.Create(options with { Port = endpoint.Port }, store, source.Leaf, source, EventLog.Write,
            signIns: EventLog.SignIn, updates: updates, install: install);
        using var stop = WindowsService.Stopping.Register(app.Lifetime.StopApplication);
        await app.StartAsync();
        _ = WatchExpiry(source, app.Lifetime.ApplicationStopping);
        _ = store.RetryPublicationsAsync(app.Lifetime.ApplicationStopping);
        _ = updates.RunAsync(app.Lifetime.ApplicationStopping);
        var alerts = new Alerts.AlertService(store, new Alerts.AlertStore(options.Data!), new Alerts.SmtpTransport(),
            TimeProvider.System, TimeSpan.FromHours(options.StaleHours),
            () => CertificateSnapshot(source),
            EventLog.Write, updates.Current, updates.Installed);
        store.RequestRefused = alerts.RecordRefusal;
        var delivery = alerts.RunAsync(app.Lifetime.ApplicationStopping);
        try
        {
            var listener = ReportListener.RunAsync(endpoint, store, app.Lifetime.ApplicationStopping, EventLog.Write);
            if (!listener.IsCompleted)
            {
                Console.WriteLine($"Reporting on UDP {endpoint}");
                Console.WriteLine($"Dashboard at https://{new IPEndPoint(options.WebListen, options.WebPort)}");
                store.ReportRunning(updates.Installed, $"https://{new IPEndPoint(Reachable(options.WebListen), options.WebPort)}");
                WindowsService.Started();
            }
            await listener;
        }
        catch (OperationCanceledException) when (app.Lifetime.ApplicationStopping.IsCancellationRequested)
        {
        }
        finally
        {
            app.Lifetime.StopApplication();
            try
            {
                await Task.WhenAll(app.StopAsync(), delivery);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pkcs8);
            }
        }
    }
}

internal class CollectorException(string message) : Exception(message);

// A wrong management passphrase. The dashboard counts these to pause repeated attempts.
internal sealed class PassphraseException()
    : CollectorException("Incorrect management passphrase or not a management key file.");

internal sealed record Options(string Command, string? Data, string? Id, IPAddress Listen, int Port,
    IPAddress WebListen, int WebPort, bool RemoteDashboard, string? Readers = null, string? Action = null,
    string[]? Values = null, bool Force = false, string? Certificate = null, int Hours = 48,
    int Days = CollectorStore.DefaultDays, string[]? Names = null, bool Stage = false, bool Activate = false,
    string? Key = null, string? Pfx = null, bool Staged = false, string? Export = null, string? Input = null,
    string? Output = null, string? Signature = null, string? Label = null, bool Clear = false, bool Retire = false,
    int StaleHours = Dashboard.DefaultStaleHours, bool WindowsService = false, IPAddress? TrustedProxy = null,
    string? Role = null, string? Email = null, bool All = false, bool Check = false, string? Management = null)
{
    // Selects the data directory when --data is absent. Installers set it for the service data directory.
    public const string DataVariable = "FASTACME_COLLECTOR_DATA";

    private static readonly string[] Commands =
    [
        "init", "server-cert", "api", "status", "migrate", "key", "dashboard-key", "revoke", "serve",
        "manage-key", "show", "csr", "command", "renew-cert", "new-csr", "import-cert", "dashboard-auth",
        "sign-command", "import-signature", "label", "rotate-reporting-key", "dashboard-actions", "service-access",
        "dashboard-user", "dashboard-origin", "update-check", "setup"
    ];

    // Number of values after the client ID for each command action. The list action takes no client ID.
    private static readonly Dictionary<string, int> Actions = new()
    {
        ["renew"] = 1, ["set-profile"] = 2, ["request-csr"] = 1, ["install-certificate"] = 1,
        ["update"] = 0, ["rollback"] = 0, ["cancel"] = 1, ["list"] = 0
    };

    private static readonly string[] UserActions = ["list", "add", "reset", "disable", "enable", "remove", "sign-out"];

    // Positional values after the client ID.
    public string[] Arguments => Values ?? [];

    public IPEndPoint ReportingEndpoint(Func<int> configuredPort) => new(Listen, Port == 0 ? configuredPort() : Port);

    public static Options Parse(string[] args)
    {
        string? command = null, data = null, readers = null, certificate = null, key = null, pfx = null;
        string? export = null, input = null, output = null, signature = null, label = null;
        string? role = null, email = null, management = null;
        IPAddress? proxy = null;
        IPAddress listen = IPAddress.Any, webListen = IPAddress.Loopback;
        int port = 0, webPort = 9443, hours = 48, days = CollectorStore.DefaultDays, stale = Dashboard.DefaultStaleHours;
        var flags = new HashSet<string>();
        var values = new List<string>();
        var names = new List<string>();
        for (int i = 0; i < args.Length; ++i)
        {
            string arg = args[i];
            // Client IDs and other positional values may begin with a hyphen.
            bool flag = arg is "--data" or "--readers" or "--listen" or "--port" or "--web-listen" or "--web-port"
                or "--remote-dashboard" or "--force" or "--cert" or "--ttl" or "--days" or "--name" or "--stage"
                or "--activate" or "--key" or "--pfx" or "--staged" or "--export" or "--in" or "--out" or "--signature"
                or "--label" or "--clear" or "--retire" or "--stale-after" or "--windows-service"
                or "--trusted-proxy" or "--role" or "--email" or "--all" or "--check" or "--management";
            if (flag && !flags.Add(arg) && arg != "--name")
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
                case "--pfx" when ++i < args.Length:
                    if (string.IsNullOrWhiteSpace(args[i]) || args[i].StartsWith('-'))
                        throw InvalidArguments();
                    pfx = Path.GetFullPath(args[i]);
                    break;
                case "--key" when ++i < args.Length:
                    if (string.IsNullOrWhiteSpace(args[i]) || (args[i].StartsWith('-') && args[i] != "-"))
                        throw InvalidArguments();
                    key = args[i] == "-" ? "-" : Path.GetFullPath(args[i]);
                    break;
                case "--export" or "--in" or "--out" or "--signature" when ++i < args.Length:
                    if (string.IsNullOrWhiteSpace(args[i]) || args[i].StartsWith('-'))
                        throw InvalidArguments();
                    string file = Path.GetFullPath(args[i]);
                    switch (arg)
                    {
                        case "--export": export = file; break;
                        case "--in": input = file; break;
                        case "--out": output = file; break;
                        default: signature = file; break;
                    }
                    break;
                case "--label" when ++i < args.Length:
                    if (string.IsNullOrWhiteSpace(args[i]) || args[i].StartsWith('-'))
                        throw InvalidArguments();
                    label = args[i];
                    break;
                case "--role" when ++i < args.Length:
                    role = args[i];
                    if (role is not (Account.AdministratorRole or Account.ViewerRole))
                        throw InvalidArguments();
                    break;
                case "--email" when ++i < args.Length:
                    if (string.IsNullOrWhiteSpace(args[i]) || args[i].StartsWith('-'))
                        throw InvalidArguments();
                    email = args[i];
                    break;
                case "--management" when ++i < args.Length:
                    management = args[i];
                    if (management is not ("on" or "off"))
                        throw InvalidArguments();
                    break;
                case "--trusted-proxy" when ++i < args.Length:
                    if (!IPAddress.TryParse(args[i], out proxy))
                        throw InvalidArguments();
                    if (proxy.IsIPv4MappedToIPv6)
                        proxy = proxy.MapToIPv4();
                    break;
                case "--stale-after" when ++i < args.Length:
                    if (!int.TryParse(args[i], out stale) || stale is < 1 or > 8760)
                        throw InvalidArguments();
                    break;
                case "--name" when ++i < args.Length:
                    if (string.IsNullOrWhiteSpace(args[i]) || args[i].StartsWith('-'))
                        throw InvalidArguments();
                    names.Add(args[i]);
                    break;
                case "--days" when ++i < args.Length:
                    if (!int.TryParse(args[i], out days) || days is < 1 or > CollectorStore.MaxDays)
                        throw InvalidArguments();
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
                case "--remote-dashboard" or "--force" or "--stage" or "--activate" or "--staged" or "--clear" or "--retire"
                    or "--windows-service" or "--all" or "--check":
                    break;
                case var _ when !flag && command is null && Commands.Contains(arg):
                    command = arg;
                    break;
                case var _ when !flag && command is "revoke" or "show" or "csr" or "command" or "dashboard-auth" or "label"
                    or "dashboard-actions" or "dashboard-user" or "dashboard-origin"
                    or "update-check":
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
        if (command == "dashboard-user")
        {
            if (values.Count == 0 || !UserActions.Contains(values[0]))
                throw InvalidArguments();
            action = values[0];
            values.RemoveAt(0);
        }
        else if (command is "revoke" or "show" or "csr" or "label" || (action != null && action != "list"))
        {
            if (values.Count == 0 || Protocol.Decode(values[0], 16) == null)
                throw InvalidArguments();
            id = values[0];
            values.RemoveAt(0);
        }
        int expected = command is "csr" or "dashboard-auth" or "dashboard-actions" ? 1
            : command is "label" or "dashboard-origin" ? (flags.Contains("--clear") ? 0 : 1)
            : command == "dashboard-user" ? (action == "list" || flags.Contains("--all") ? 0 : 1)
            : command == "update-check" ? Math.Min(values.Count, 1)
            : action != null ? Actions[action] : 0;
        if (values.Count != expected || values.Any(value => !Protocol.IsValid(value, 128)) ||
            (command == "dashboard-auth" && values[0] is not ("local" or "password")) ||
            (command == "dashboard-actions" && values[0] is not ("on" or "off")) ||
            (command == "update-check" && values is not ([] or ["on"] or ["off"])) ||
            (action == "cancel" && (!ulong.TryParse(values[0], out ulong sequence) || sequence == 0)))
            throw InvalidArguments();

        if (command is null ||
            ((command == "api") != (readers != null)) ||
            (command != "serve" && flags.Any(s => s is "--web-listen" or "--web-port" or "--remote-dashboard"
                or "--trusted-proxy")) ||
            (command is not ("serve" or "api") && flags.Contains("--listen")) ||
            (command is not ("serve" or "api" or "init") && flags.Contains("--port")) ||
            (command != "init" && flags.Contains("--port") && port == 0) ||
            (action != "renew" && command != "rotate-reporting-key" && flags.Contains("--force")) ||
            (command == "rotate-reporting-key" && flags.Contains("--force") && !flags.Contains("--retire")) ||
            (command != "rotate-reporting-key" && flags.Contains("--retire")) ||
            (command != "key" && label != null) || (command is not ("label" or "dashboard-origin") && flags.Contains("--clear")) ||
            (command != "serve" && flags.Contains("--stale-after")) ||
            ((command != "dashboard-user" || action != "add") && (role != null || email != null)) ||
            ((command != "dashboard-user" || action != "sign-out") && flags.Contains("--all")) ||
            (command != "setup" && flags.Contains("--check")) || (command != "service-access" && management != null) ||
            (command is not ("serve" or "api") && flags.Contains("--windows-service")) ||
            ((action == "install-certificate") != (certificate != null) && command != "import-cert") ||
            (command == "import-cert" && (certificate != null) == (pfx != null)) ||
            (command != "import-cert" && pfx != null) || (key != null && pfx != null) ||
            (command is not ("import-cert" or "sign-command") && key != null) ||
            (command == "sign-command" && (key == null || key == "-")) ||
            (export != null && (command != "command" || action is "list" or "cancel")) ||
            (command == "import-signature" && (input == null || signature == null)) ||
            (command != "import-signature" && signature != null) ||
            (command is not ("sign-command" or "import-signature") && input != null) ||
            (command != "sign-command" && output != null) ||
            (command == "sign-command" && flags.Contains("--data")) ||
            (command is not ("init" or "renew-cert") && flags.Contains("--days")) ||
            (command is not ("init" or "renew-cert" or "new-csr") && names.Count > 0) ||
            (command is not ("renew-cert" or "import-cert") && flags.Contains("--stage")) ||
            (command != "server-cert" && flags.Contains("--staged")) ||
            (flags.Contains("--activate") && (command != "renew-cert" || flags.Contains("--days") ||
                names.Count > 0 || flags.Contains("--stage"))) ||
            ((command != "command" || action is "list" or "cancel") && flags.Contains("--ttl")))
            throw InvalidArguments();

        if (command == "api")
        {
            if (!flags.Contains("--listen")) listen = IPAddress.Loopback;
            if (!flags.Contains("--port")) port = 49743;
        }
        if (flags.Contains("--windows-service") && !OperatingSystem.IsWindows())
            throw new CollectorException("The --windows-service option requires Windows.");
        if (data is null && command != "sign-command")
            data = DefaultData();
        if (webListen.Equals(IPAddress.Any) || webListen.Equals(IPAddress.IPv6Any) ||
            (webListen.IsIPv4MappedToIPv6 && webListen.MapToIPv4().Equals(IPAddress.Any)))
            throw new CollectorException("Set --web-listen to a specific address.");
        return new(command, data == null ? null : LocalDirectory(data), id, listen, port, webListen, webPort,
            flags.Contains("--remote-dashboard"), readers, action, [.. values], flags.Contains("--force"),
            certificate, hours, days, names.Count == 0 ? null : [.. names], flags.Contains("--stage"),
            flags.Contains("--activate"), key, pfx, flags.Contains("--staged"), export, input, output, signature,
            label, flags.Contains("--clear"), flags.Contains("--retire"), stale, flags.Contains("--windows-service"), proxy,
            role, email, flags.Contains("--all"), flags.Contains("--check"), management);
    }

    public static string DefaultData()
    {
        if (Environment.GetEnvironmentVariable(DataVariable) is { Length: > 0 } configured)
            return configured;
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData,
            Environment.SpecialFolderOption.DoNotVerify);
        if (string.IsNullOrEmpty(local))
            throw new CollectorException("No local application data directory. Provide --data PATH.");
        return Path.Combine(local, "FastACME-Collector");
    }

    public static string LocalDirectory(string input)
    {
        var path = Path.GetFullPath(input);
        if (OperatingSystem.IsWindows() && path.StartsWith(@"\\", StringComparison.Ordinal))
            throw new CollectorException("Use local paths for --data and --readers.");
        return path;
    }

    public static CollectorException InvalidArguments() => new("Invalid arguments. Use --help for usage.");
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
