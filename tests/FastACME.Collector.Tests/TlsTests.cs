using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using FastACME.Collector;
using FastACME.Collector.Alerts;
using Microsoft.AspNetCore.Builder;

// Dashboard auth mode, TLS certificate renewal, import and reload.
internal static class TlsTests
{
    private const string ServerUsage = "1.3.6.1.5.5.7.3.1";
    private const string ClientUsage = "1.3.6.1.5.5.7.3.2";

    public static async Task Run(string directory)
    {
        Arguments(directory);
        Activation(Path.Combine(directory, "activation"));
        IdleMonitor(Path.Combine(directory, "idle"));
        await AuthMode(Path.Combine(directory, "auth"));
        await Renewal(Path.Combine(directory, "renewal"));
        await Import(Path.Combine(directory, "import"));
        await Cli(Path.Combine(directory, "cli"));
    }

    // On Windows, each certificate uses one named key that survives the process and is removed a
    // day after the certificate is replaced.
    public static void WindowsKeyFiles(string directory)
    {
        if (!OperatingSystem.IsWindows()) return;
        using var keys = new FixtureKeys();
        var clock = new TestClock();
        var store = new CollectorStore(directory, clock);
        store.Initialize(0);
        string name;
        using (var first = store.LoadCertificate())
        {
            name = WindowsKeys.Name(first);
            using var key = first.GetECDsaPrivateKey();
            Check(key is ECDsaCng { Key: { IsEphemeral: false } cng } && cng.KeyName == name, "named persisted key");
            using var held = store.LoadCertificate();
            using var another = store.LoadCertificate();
            using var last = store.LoadCertificate();
            Check(keys.Created == 1, "loading again creates no key file");
        }
        Check(CngKey.Exists(name), "key kept after the certificate is disposed");
        store.RenewCertificate(30, null, stage: false);
        using (var renewed = store.LoadCertificate())
            Check(CngKey.Exists(name) && CngKey.Exists(WindowsKeys.Name(renewed)), "replaced key kept for a day");
        clock.UtcNow = clock.UtcNow.AddDays(2);
        store.RenewCertificate(30, null, stage: false);
        Check(!CngKey.Exists(name), "replaced key removed after a day");
        using (var current = store.LoadCertificate())
        {
            Check(CngKey.Exists(WindowsKeys.Name(current)), "active key kept");
            string temporary = "";
            try
            {
                using var nested = new FixtureKeys();
                using var reused = store.LoadCertificate();
                var other = new CollectorStore(Path.Combine(directory, "other"));
                other.Initialize(0);
                using var created = other.LoadCertificate();
                temporary = WindowsKeys.Name(created);
                Check(nested.Created == 1 && CngKey.Exists(temporary), "nested fixture created its own key");
                throw new OperationCanceledException();
            }
            catch (OperationCanceledException) { } // Simulate cancellation while the key is active.
            Check(temporary.Length > 0 && !CngKey.Exists(temporary) && CngKey.Exists(WindowsKeys.Name(current)),
                "failed fixture removes only its own key");
        }
    }

    private static void Arguments(string directory)
    {
        var renew = Options.Parse(["renew-cert", "--days", "90", "--name", "a.example", "--name", "10.1.2.3", "--stage"]);
        Check(renew is { Days: 90, Stage: true, Activate: false } && renew.Names!.SequenceEqual(["a.example", "10.1.2.3"]),
            "renewal arguments");
        Check(Options.Parse(["renew-cert"]) is { Days: CollectorStore.DefaultDays, Names: null }, "renewal defaults");
        Check(Options.Parse(["renew-cert", "--activate"]).Activate, "activation argument");
        Check(Options.Parse(["init", "--days", "825", "--name", "a.example"]).Days == 825, "initial validity");
        Check(Options.Parse(["dashboard-auth", "password"]).Arguments.SequenceEqual(["password"]), "mode argument");
        var import = Options.Parse(["import-cert", "--cert", "chain.pem", "--key", "-", "--stage"]);
        Check(import is { Key: "-", Stage: true, Pfx: null } && Path.IsPathFullyQualified(import.Certificate!),
            "import arguments");
        Check(Path.IsPathFullyQualified(Options.Parse(["import-cert", "--pfx", "identity.pfx"]).Pfx!), "PFX argument");
        Check(Options.Parse(["server-cert", "--staged"]).Staged && !Options.Parse(["server-cert"]).Staged, "staged export argument");
        string[][] invalid =
        [
            ["renew-cert", "--days", "826"], ["renew-cert", "--days", "0"], ["init", "--days", "900"],
            ["renew-cert", "--activate", "--stage"], ["renew-cert", "--activate", "--days", "30"],
            ["renew-cert", "--activate", "--name", "a.example"], ["renew-cert", "--name"],
            ["status", "--days", "30"], ["key", "--name", "a.example"], ["status", "--stage"], ["serve", "--activate"], ["status", "--staged"],
            ["import-cert"], ["import-cert", "--cert", "a", "--pfx", "b"], ["import-cert", "--pfx", "a", "--key", "b"],
            ["import-cert", "--key", "b"], ["new-csr", "--cert", "a"], ["renew-cert", "--key", "a"],
            ["dashboard-auth"], ["dashboard-auth", "remote"], ["dashboard-auth", "local", "password"],
            ["dashboard-auth", "password", "--remote-dashboard"]
        ];
        foreach (var arguments in invalid)
            Reject(() => Options.Parse(arguments), "arguments " + string.Join(' ', arguments));
        Check(Options.Parse(["serve", "--web-listen", "10.0.0.1", "--data", directory]).WebListen.ToString() == "10.0.0.1",
            "listener address is checked against the stored mode at start");
    }

    private static async Task AuthMode(string directory)
    {
        var store = new CollectorStore(directory);
        store.Initialize(0);
        var local = Serve(directory);
        var exposed = Serve(directory, "10.0.0.1");
        Check(store.DashboardAuth() == "local" && !store.PasswordMode, "local mode by default");
        CollectorServer.CheckListener(local, store);
        Reject(() => CollectorServer.CheckListener(exposed, store), "local mode on a non-loopback listener");
        Reject(() => CollectorServer.CheckListener(Serve(directory, remote: true), store), "forced password mode without a password");
        Reject(() => store.SetDashboardAuth("password"), "password mode without a password");
        Check(store.DashboardAuth() == "local", "rejected mode change leaves the mode");

        string password = store.Accounts.ResetFirst();
        using var source = new CertificateSource(store);
        await using var app = CollectorServer.Create(local, store, source.Leaf, source);
        await app.StartAsync();
        using var client = Client(app);
        Check((await client.GetAsync("/")).IsSuccessStatusCode, "local mode needs no password");

        // Another instance stands for a CLI process. The running server follows within a second.
        new CollectorStore(directory).SetDashboardAuth("password");
        Check(store.DashboardAuth() == "password" && store.Status().Contains("Dashboard auth mode: password"), "mode stored");
        await Task.Delay(1100);
        using var user = new DashboardBrowser(app);
        Check((await user.Get("/")).Location == "/login", "password mode applies without restart");
        await user.SetUp("collector", password);
        Check((await user.Get("/")).Status == HttpStatusCode.OK, "signed in");
        CollectorServer.CheckListener(exposed, store);

        File.WriteAllText(Path.Combine(directory, "state", "settings.json"), "{");
        Check(new CollectorStore(directory).DashboardAuth() == "password", "unreadable mode fails closed");
        foreach (Action change in new Action[]
        {
            () => store.SetDashboardAuth("password"), () => store.SetDashboardAuth("local"), () => store.SetDashboardActions(true),
            () => store.SetDashboardOrigin("https://collector.example"), () => store.SetUpDashboard()
        })
            Reject(change, "change of unreadable settings");
        Check(File.ReadAllText(Path.Combine(directory, "state", "settings.json")) == "{", "unreadable settings are not replaced");
        File.WriteAllText(Path.Combine(directory, "state", "settings.json"), "{\"DashboardAuth\":\"other\"}");
        Check(new CollectorStore(directory).DashboardAuth() == "password", "unknown mode fails closed");

        store.SetDashboardAuth("local");
        Check((await client.GetAsync("/")).IsSuccessStatusCode && store.Status().Contains("Dashboard auth mode: local"),
            "local mode restored");
        await app.StopAsync();
    }

    private static void Activation(string directory)
    {
        var clock = new TestClock { UtcNow = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds()) };
        var now = clock.UtcNow;
        var store = new CollectorStore(directory, clock);
        store.Initialize(51877, days: 90);
        string active = Path.Combine(directory, "state", "dashboard.pfx");
        string staged = Path.Combine(directory, "state", "dashboard-next.pfx");
        byte[] original = File.ReadAllBytes(active);
        using var first = store.LoadCertificate();
        void Refuse(string name)
        {
            byte[] replacement = File.ReadAllBytes(staged);
            Reject(() => store.ActivateCertificate(), name);
            using var current = store.LoadCertificate();
            Check(Print(current) == Print(first) && File.ReadAllBytes(active).SequenceEqual(original) &&
                File.ReadAllBytes(staged).SequenceEqual(replacement), name + " preserves both identities");
        }

        store.RenewCertificate(30, null, stage: true);
        clock.UtcNow = now.AddDays(31);
        Refuse("staged certificate expired before activation");

        clock.UtcNow = now;
        using var issuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string issuerName = $"CN=Test CA {Guid.NewGuid():N}";
        using var issuer = Issue(issuerName, issuerKey, issuerName, issuerKey, now, authority: true, to: 30);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var leaf = Issue("CN=localhost", key, issuerName, issuerKey, now, false, ["localhost"], to: 90);
        store.ImportCertificate(leaf.ExportCertificatePem() + "\n" + issuer.ExportCertificatePem(),
            key.ExportPkcs8PrivateKeyPem(), null, null, stage: true);
        clock.UtcNow = now.AddDays(31);
        Refuse("staged issuer expired before activation");
        File.WriteAllBytes(staged, leaf.Export(X509ContentType.Pfx));
        Refuse("staged identity without a private key");
        File.WriteAllBytes(staged, [1, 2, 3]);
        Refuse("unreadable staged identity");

        store.RenewCertificate(1, null, stage: true);
        if (OperatingSystem.IsWindows())
        {
            // Allow reading and validation but block removing the staging file.
            using var held = File.OpenRead(staged);
            Refuse("locked staged identity");
        }
        else
        {
            var mode = File.GetUnixFileMode(staged);
            File.SetUnixFileMode(staged, mode | UnixFileMode.GroupRead);
            Refuse("non-private staged identity");
            File.SetUnixFileMode(staged, mode);
        }
        store.ActivateCertificate();
        using var oneDay = store.LoadCertificate();
        Check(oneDay.NotBefore.ToUniversalTime() <= clock.UtcNow.UtcDateTime &&
            oneDay.NotAfter.ToUniversalTime() == clock.UtcNow.AddDays(1).UtcDateTime,
            "one-day renewal is valid for a full day");
        store.RenewCertificate(CollectorStore.MaxDays, null, stage: false);
        using var longest = store.LoadCertificate();
        Check(longest.NotAfter.ToUniversalTime() == clock.UtcNow.AddDays(CollectorStore.MaxDays).UtcDateTime &&
            longest.NotAfter.ToUniversalTime() - longest.NotBefore.ToUniversalTime() <= TimeSpan.FromDays(CollectorStore.MaxDays),
            "maximum renewal stays within the certificate validity limit");
    }

    private sealed class ReloadClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => Now;
        public override long GetTimestamp() => Now.UtcTicks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
    }

    private static void IdleMonitor(string directory)
    {
        var clock = new ReloadClock();
        var store = new CollectorStore(directory, clock);
        store.Initialize(0, days: 90);
        using var source = new CertificateSource(store, clock: clock);
        var writer = new CollectorStore(directory, clock);
        var previous = FastACME.Collector.Program.CertificateSnapshot(source);
        var (events, state) = AlertMonitor.Evaluate(MonitorState.Empty, [], clock.Now, TimeSpan.FromDays(1), [], previous);
        foreach (int days in new[] { 6, 120 })
        {
            writer.RenewCertificate(days, [$"renewed-{days}.example"], stage: false);
            using var active = writer.LoadCertificate();
            Check(FastACME.Collector.Program.CertificateSnapshot(source) == previous,
                "monitor shares the one-second reload interval");
            clock.Now = clock.Now.AddMinutes(1);
            var current = FastACME.Collector.Program.CertificateSnapshot(source);
            Check(current.Thumbprint == Print(active) && current.ExpiresAt == active.NotAfter.ToUniversalTime(),
                $"idle monitor reads the new fingerprint and {days}-day expiry without connections");
            (events, state) = AlertMonitor.Evaluate(state, [], clock.Now, TimeSpan.FromDays(1), [], current);
            Check(state.CollectorCertificate == current.Thumbprint && events.Count == 0,
                $"no idle collector alert for a new {days}-day certificate");
            clock.Now = clock.Now.AddDays(5);
            current = FastACME.Collector.Program.CertificateSnapshot(source);
            (events, state) = AlertMonitor.Evaluate(state, [], clock.Now, TimeSpan.FromDays(1), [], current);
            Check(events.Any(e => e.Type == "collector-certificate") == (days == 6),
                $"idle collector alert follows the lifetime of the {days}-day certificate");
            previous = current;
        }
    }

    private static async Task Renewal(string directory)
    {
        var clock = new TestClock();
        var store = new CollectorStore(directory, clock);
        Reject(() => new CollectorStore(directory + "-invalid", clock).Initialize(0, CollectorStore.MaxDays + 1), "initial validity limit");
        Reject(() => new CollectorStore(directory + "-invalid", clock).Initialize(0, 30, ["not a name"]), "invalid initial name");
        store.Initialize(0, names: ["collector.example", "10.1.2.3"]);
        string pairing = store.IssueKey();
        string id = pairing.Split('.')[2];
        byte[] secret = store.GetKey(id)!;
        using var first = store.LoadCertificate();
        Check(first.NotAfter - first.NotBefore <= TimeSpan.FromDays(CollectorStore.MaxDays) &&
            Names(first).SequenceEqual(["localhost", "collector.example", "127.0.0.1", "::1", "10.1.2.3"]),
            "initial validity and names");

        var events = new List<string>();
        using var source = new CertificateSource(store, events.Add);
        await using var app = CollectorServer.Create(Serve(directory), store, source.Leaf, source);
        await app.StartAsync();
        int port = new Uri(app.Urls.Single()).Port;
        Check((await Served(port)).Leaf == Print(first), "initial certificate served");

        Reject(() => store.RenewCertificate(0, null, false), "minimum validity");
        Reject(() => store.RenewCertificate(CollectorStore.MaxDays + 1, null, false), "maximum validity");
        Reject(() => store.RenewCertificate(30, ["bad name"], false), "invalid name");
        Reject(() => store.RenewCertificate(30, Enumerable.Range(0, 40).Select(i => $"host{i}.example").ToArray(), false),
            "name count");
        using (var unchanged = store.LoadCertificate())
            Check(Print(unchanged) == Print(first), "rejected renewal leaves the certificate");

        string status = store.RenewCertificate(90, null, false);
        using var second = store.LoadCertificate();
        Check(Print(second) != Print(first) && status.Contains(Print(second)) &&
            Names(second).SequenceEqual(Names(first)) &&
            Math.Abs((second.NotAfter.ToUniversalTime() - clock.UtcNow.AddDays(90).UtcDateTime).TotalSeconds) < 1,
            "renewal keeps names and requested lifetime");
        Check(store.IssueKey().Split('.')[1] == pairing.Split('.')[1] && store.GetKey(id)!.SequenceEqual(secret),
            "renewal leaves pairings and the reporting key");
        await Task.Delay(1100);
        Check((await Served(port)).Leaf == Print(second), "renewed certificate served without restart");

        status = store.RenewCertificate(30, ["other.example"], stage: true);
        using (var active = store.LoadCertificate())
            Check(Print(active) == Print(second) && status.Contains("Staged certificate SHA256") &&
                status.Contains("other.example"), "staged certificate is not active");
        Check(store.CertificateChainPem(staged: true).Contains("BEGIN CERTIFICATE") &&
            store.CertificateChainPem(staged: true) != store.CertificateChainPem(), "staged certificate exported");
        await Task.Delay(1100);
        Check((await Served(port)).Leaf == Print(second), "staged certificate is not served");
        string staged = status.Split(Environment.NewLine).Single(line => line.StartsWith("Staged certificate SHA256"))[27..];
        store.ActivateCertificate();
        using var third = store.LoadCertificate();
        Check(Print(third) == staged && Names(third).SequenceEqual(["localhost", "other.example", "127.0.0.1", "::1"]) &&
            !store.Status().Contains("Staged"), "activation switches to the staged certificate");
        Reject(() => store.ActivateCertificate(), "activation without a staged certificate");
        Reject(() => store.CertificateChainPem(staged: true), "staged export without a staged certificate");
        await Task.Delay(1100);
        Check((await Served(port)).Leaf == Print(third), "activated certificate served without restart");

        // A damaged identity file must not take down a running listener.
        string path = Path.Combine(directory, "state", "dashboard.pfx");
        byte[] valid = File.ReadAllBytes(path);
        File.WriteAllBytes(path, [1, 2, 3]);
        await Task.Delay(1100);
        Check((await Served(port)).Leaf == Print(third), "previous certificate stays active when reload fails");
        await Task.Delay(1100);
        Check((await Served(port)).Leaf == Print(third) && events.Count(line => line.Contains("reload failed")) == 1 &&
            events.Count(line => line.Contains("reloaded")) == 2, "reload failure logged once");
        File.WriteAllBytes(path, valid);
        await Task.Delay(1100);
        Check((await Served(port)).Leaf == Print(third) && events.Count(line => line.Contains("reloaded")) == 3,
            "repaired identity file loads again");

        store.RenewCertificate(60, ["replacement.example"], stage: false);
        using var replacement = store.LoadCertificate();
        var stamp = store.CertificateStamp();
        using (File.Open(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            await Task.Delay(1100);
            Check((await Served(port)).Leaf == Print(third), "locked replacement leaves the previous certificate active");
            await Task.Delay(1100);
            Check((await Served(port)).Leaf == Print(third) && events.Count(line => line.Contains("reload failed")) == 2,
                "repeated read failure logged once");
        }
        await Task.Delay(1100);
        Check(store.CertificateStamp() == stamp && (await Served(port)).Leaf == Print(replacement),
            "unlocked replacement loaded without a file change");
        await app.StopAsync();
    }

    private static async Task Import(string directory)
    {
        var clock = new TestClock();
        var now = clock.UtcNow;
        var store = new CollectorStore(directory, clock);
        store.Initialize(0);
        using var original = store.LoadCertificate();

        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var firstKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var secondKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        // Isolate the generated chain from intermediates cached by earlier test runs.
        string run = Guid.NewGuid().ToString("N");
        string rootName = $"CN=Test root {run}";
        string firstName = $"CN=Test issuer 1 {run}";
        string secondName = $"CN=Test issuer 2 {run}";
        using var root = Issue(rootName, rootKey, rootName, rootKey, now, authority: true);
        using var first = Issue(firstName, firstKey, rootName, rootKey, now, authority: true);
        using var second = Issue(secondName, secondKey, firstName, firstKey, now, authority: true);
        string[] names = ["collector.example", "localhost"];
        X509Certificate2 Leaf(AsymmetricAlgorithm key, string[]? hosts = null, int from = -1, int to = 90,
            bool authority = false, string? usage = ServerUsage, HashAlgorithmName? hash = null) =>
            Issue("CN=collector.example", key, secondName, secondKey, now, authority, hosts ?? names, from, to, usage, hash);
        string Pem(params X509Certificate2[] chain) => string.Concat(chain.Select(c => c.ExportCertificatePem() + "\n"));
        string Import(string chain, AsymmetricAlgorithm? key, bool stage = false) =>
            store.ImportCertificate(chain, key?.ExportPkcs8PrivateKeyPem(), null, null, stage);
        void Refuse(string name, string chain, AsymmetricAlgorithm? key, string? keyPem = null, Func<string>? passphrase = null)
        {
            Reject(() => store.ImportCertificate(chain, keyPem ?? key?.ExportPkcs8PrivateKeyPem(), null, passphrase, false), name);
            using var active = store.LoadCertificate();
            Check(Print(active) == Print(original) && !store.Status().Contains("Staged"), name + " leaves the certificate");
        }

        using var leaf = Leaf(leafKey);
        string chain = Pem(leaf, second, first);

        Refuse("import without a key", chain, null);
        Refuse("mismatched key", chain, otherKey);
        Refuse("empty certificate file", "not a certificate", leafKey);
        Refuse("issuer before leaf", Pem(second, leaf, first), leafKey);
        Refuse("issuers out of order", Pem(leaf, first, second), leafKey);
        Refuse("missing link", Pem(leaf, first), leafKey);
        using (var unrelatedKey = ECDsa.Create(ECCurve.NamedCurves.nistP256))
        using (var unrelated = Issue("CN=Unrelated", unrelatedKey, "CN=Unrelated", unrelatedKey, now, authority: true))
        using (var forged = Issue(secondName, unrelatedKey, firstName, unrelatedKey, now, authority: true))
        {
            Refuse("unrelated certificate", Pem(leaf, second, unrelated), leafKey);
            Refuse("issuer with the right name and the wrong key", Pem(leaf, forged), leafKey);
        }
        using (var expiredIssuer = Issue(secondName, secondKey, firstName, firstKey, now, authority: true, to: -2, from: -30))
            Refuse("expired issuer", Pem(leaf, expiredIssuer, first), leafKey);
        Refuse("more than eight certificates", Pem(leaf, second, first, root, root, root, root, root, root), leafKey);
        using (var expired = Leaf(leafKey, from: -30, to: -1))
            Refuse("expired leaf", Pem(expired, second, first), leafKey);
        using (var future = Leaf(leafKey, from: 2, to: 30))
            Refuse("leaf not yet valid", Pem(future, second, first), leafKey);
        using (var authority = Leaf(leafKey, authority: true))
            Refuse("CA leaf", Pem(authority, second, first), leafKey);
        using (var clientOnly = Leaf(leafKey, usage: ClientUsage))
            Refuse("leaf without server authentication", Pem(clientOnly, second, first), leafKey);
        using (var unnamed = Leaf(leafKey, hosts: []))
            Refuse("leaf without names", Pem(unnamed, second, first), leafKey);
        using (var weakHash = Leaf(leafKey, hash: HashAlgorithmName.SHA1))
            Refuse("SHA-1 signature", Pem(weakHash, second, first), leafKey);
        using (var largeKey = ECDsa.Create(ECCurve.NamedCurves.nistP521))
        using (var large = Leaf(largeKey))
            Refuse("unsupported curve", Pem(large, second, first), largeKey);
        using (var shortKey = RSA.Create(1024))
        using (var weak = Leaf(shortKey))
            Refuse("short RSA key", Pem(weak, second, first), shortKey);
        string encrypted = leafKey.ExportEncryptedPkcs8PrivateKeyPem("key passphrase",
            new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 10_000));
        Refuse("encrypted key without a passphrase", chain, null, encrypted);
        Refuse("encrypted key with the wrong passphrase", chain, null, encrypted, () => "wrong");

        // Simulate another process reporting while the operator is at the prompt. The
        // candidate expires while the prompt is open, so the original identity must stay active.
        string Prompt()
        {
            var listener = new CollectorStore(directory, clock);
            string id = listener.IssueKey().Split('.')[2];
            using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            byte[] body = Protocol.Encode(new Report(id, now, "AAAAAAAAAAAAAAAAAAAAAA", "2.6.1",
                [new("reported.example", now.AddDays(30), "ECDSA P-256", "dns-01")]));
            Check(listener.Accept(id, signer.ExportSubjectPublicKeyInfo(), signer.SignData(body, HashAlgorithmName.SHA256), body) &&
                store.Rows().Any(row => row.ClientId == id), "report persisted while waiting for a passphrase");
            clock.UtcNow = leaf.NotAfter.ToUniversalTime();
            return "key passphrase";
        }
        Refuse("PEM expired at the prompt", chain, null, encrypted, Prompt);
        Check(clock.UtcNow > now, "PEM passphrase requested");
        clock.UtcNow = now;
        using (var withKey = leaf.CopyWithPrivateKey(leafKey))
        {
            byte[] pfx = new X509Certificate2Collection { first, second, withKey }.Export(X509ContentType.Pfx, "key passphrase")!;
            Reject(() => store.ImportCertificate(null, null, pfx, Prompt, false), "PFX expired at the prompt");
            using var current = store.LoadCertificate();
            Check(clock.UtcNow > now && Print(current) == Print(original), "PFX prompt leaves the certificate");
            clock.UtcNow = now;
        }

        // Leaf and intermediates in PEM with an unencrypted key.
        using var source = new CertificateSource(store);
        await using var app = CollectorServer.Create(Serve(directory), store, source.Leaf, source);
        await app.StartAsync();
        int port = new Uri(app.Urls.Single()).Port;
        string status = Import(chain, leafKey);
        Check(status.Contains(Print(leaf)) && status.Contains("names: collector.example, localhost") &&
            status.Contains($"issuer: {secondName}") && !status.Contains("Warning"), "PEM import");
        Check(store.CertificateChainPem().ReplaceLineEndings("\n").TrimEnd() == chain.TrimEnd(), "chain exported in order");
        await Task.Delay(1100);
        var served = await Served(port);
        Check(served.Leaf == Print(leaf) && served.Sent.Contains(Print(second)) && served.Sent.Contains(Print(first)),
            "imported leaf and intermediates served without restart");

        // Encrypted key, root included, and a warning for a certificate without localhost.
        using (var remoteOnly = Leaf(leafKey, hosts: ["collector.example"], from: -70, to: 20))
        {
            status = store.ImportCertificate(Pem(remoteOnly, second, first, root), encrypted, null, () => "key passphrase", false);
            Check(status.Contains(Print(remoteOnly)) && status.Contains("expires within 30 days") &&
                status.Contains("does not cover localhost"), "encrypted key and warnings");
            await Task.Delay(1100);
            using var client = Client(app);
            Check((await client.GetStringAsync("/")).Contains("TLS certificate expires on"), "dashboard expiry notice");
        }

        // A short-lived certificate is not reported as expiring from the day it was issued.
        using (var brief = Leaf(leafKey, to: 6))
        {
            Check(!Import(Pem(brief, second, first), leafKey).Contains("Warning"), "no warning for a new short-lived certificate");
            await Task.Delay(1100);
            using var client = Client(app);
            Check(!(await client.GetStringAsync("/")).Contains("TLS certificate expires on"), "no notice for a new short-lived certificate");
        }

        // RSA leaf, staged and then activated.
        using (var rsaKey = RSA.Create(2048))
        using (var rsaLeaf = Leaf(rsaKey))
        {
            using var before = store.LoadCertificate();
            status = Import(Pem(rsaLeaf, second), rsaKey, stage: true);
            using var active = store.LoadCertificate();
            Check(Print(active) == Print(before) && status.Contains("Staged certificate SHA256: " + Print(rsaLeaf)),
                "staged import is not active");
            store.ActivateCertificate();
            using var activated = store.LoadCertificate();
            Check(Print(activated) == Print(rsaLeaf), "staged import activated");
            await Task.Delay(1100);
            Check((await Served(port)).Leaf == Print(rsaLeaf), "RSA certificate served");
        }

        // PKCS#12 with and without a password. Certificate order inside the file does not matter.
        using (var withKey = leaf.CopyWithPrivateKey(leafKey))
        {
            byte[] Pfx(string? password) => new X509Certificate2Collection { first, second, withKey }.Export(X509ContentType.Pfx, password)!;
            Reject(() => store.ImportCertificate(null, null, Pfx("pfx password"), () => "wrong", false), "wrong PFX password");
            status = store.ImportCertificate(null, null, Pfx("pfx password"), () => "pfx password", false);
            Check(status.Contains(Print(leaf)) && store.CertificateChainPem().ReplaceLineEndings("\n").TrimEnd() == chain.TrimEnd(),
                "PFX import with a password sorts the chain");
            store.RenewCertificate(30, null, false);
            int prompts = 0;
            status = store.ImportCertificate(null, null, Pfx(null), () => { ++prompts; return ""; }, false);
            Check(status.Contains(Print(leaf)) && prompts == 0, "PFX import without a password");
            Reject(() => store.ImportCertificate(null, null, new X509Certificate2Collection { leaf, second }.Export(X509ContentType.Pfx)!,
                null, false), "PFX without a private key");
            Reject(() => store.ImportCertificate(null, null, [1, 2, 3], null, false), "unreadable PFX");
        }

        // The chain may end in a cross-signed root.
        string crossName = $"CN=Cross-signed root {run}";
        string olderName = $"CN=Older root {run}";
        using (var crossKey = ECDsa.Create(ECCurve.NamedCurves.nistP384))
        using (var cross = Issue(crossName, crossKey, olderName, rootKey, now, authority: true))
        using (var self = Issue(crossName, crossKey, crossName, crossKey, now, authority: true))
        using (var older = Issue(olderName, rootKey, olderName, rootKey, now, authority: true))
        using (var crossLeaf = Issue("CN=collector.example", leafKey, crossName, crossKey, now, false, names))
        using (var withKey = crossLeaf.CopyWithPrivateKey(leafKey))
        {
            foreach (var issuers in new[] { new[] { cross }, [cross, older], [self] })
                Check(Import(Pem([crossLeaf, .. issuers]), leafKey).Contains(Print(crossLeaf)),
                    $"chain that ends in {issuers[^1].Subject}, issued by {issuers[^1].Issuer}");
            store.ImportCertificate(null, null,
                new X509Certificate2Collection { older, cross, withKey }.Export(X509ContentType.Pfx)!, null, false);
            Check(store.CertificateChainPem().ReplaceLineEndings("\n").TrimEnd() == Pem(crossLeaf, cross, older).TrimEnd(),
                "PFX import sorts a cross-signed root");
            Reject(() => store.ImportCertificate(Pem(crossLeaf, self, cross), leafKey.ExportPkcs8PrivateKeyPem(), null, null, false),
                "certificate after a self-signed root");
        }

        // Issuers that sign with RSA, with either padding.
        foreach (var padding in new[] { RSASignaturePadding.Pkcs1, RSASignaturePadding.Pss })
        {
            using var rsaKey = RSA.Create(2048);
            var authority = new CertificateRequest($"CN=RSA issuer {run}", rsaKey, HashAlgorithmName.SHA256, padding);
            authority.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            using var rsaIssuer = authority.CreateSelfSigned(now.AddDays(-1), now.AddDays(365));
            using var ordinary = Leaf(leafKey);
            var issued = new CertificateRequest("CN=collector.example", leafKey, HashAlgorithmName.SHA384);
            issued.CertificateExtensions.Add(ordinary.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single());
            using var rsaIssued = issued.Create(rsaIssuer.SubjectName, X509SignatureGenerator.CreateForRSA(rsaKey, padding),
                now.AddDays(-1), now.AddDays(90), RandomNumberGenerator.GetBytes(12));
            Check(Import(Pem(rsaIssued, rsaIssuer), leafKey).Contains(Print(rsaIssued)), $"RSA issuer with {padding.Mode} padding");
        }

        // Constraints of an issuer still apply, also when the platform knows a valid certificate for the same issuer.
        using (var noAuthority = Issue(secondName, secondKey, firstName, firstKey, now, authority: false, names))
        using (var noSigning = Issue(secondName, secondKey, firstName, firstKey, now, true, signing: X509KeyUsageFlags.CrlSign))
        using (var shortPath = Issue(firstName, firstKey, rootName, rootKey, now, true, path: 0))
        using (var longPath = Issue(firstName, firstKey, rootName, rootKey, now, true, path: 1))
        {
            Reject(() => Import(Pem(leaf, noAuthority, first), leafKey), "issuer that is not a CA");
            Reject(() => Import(Pem(leaf, noSigning, first), leafKey), "issuer that may not sign certificates");
            Reject(() => Import(Pem(leaf, second, shortPath), leafKey), "issuer with an exceeded path length");
            Check(Import(Pem(leaf, second, longPath), leafKey).Contains(Print(leaf)), "issuer with a sufficient path length");
        }

        // Signing request: the key is created in the state directory and never leaves it.
        Reject(() => store.CreateSigningRequest([]), "signing request without names");
        Reject(() => store.CreateSigningRequest(["bad name"]), "signing request with an invalid name");
        Reject(() => store.CreateSigningRequest([.. Enumerable.Range(1, 33).Select(i => $"host{i}.example")]), "signing request with 33 names");
        string csr = store.CreateSigningRequest(names);
        Check(store.Status().Contains("signing request is pending"), "pending request shown");
        var request = CertificateRequest.LoadSigningRequestPem(csr, HashAlgorithmName.SHA256,
            CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        var extension = request.CertificateExtensions.OfType<X509SubjectAlternativeNameExtension>().Single();
        Check(request.SubjectName.Name == "CN=collector.example" && extension.EnumerateDnsNames().SequenceEqual(names),
            "signing request names");
        using var requestKey = ECDsa.Create();
        requestKey.ImportSubjectPublicKeyInfo(request.PublicKey.ExportSubjectPublicKeyInfo(), out _);
        Reject(() => store.ImportCertificate(chain, null, null, null, false), "certificate for another key");
        Check(store.Status().Contains("signing request is pending"), "rejected import keeps the pending key");
        using var signed = Issue("CN=collector.example", requestKey, secondName, secondKey, now, false, names);
        status = store.ImportCertificate(Pem(signed, second, first), null, null, null, false);
        Check(status.Contains(Print(signed)) && !status.Contains("pending") &&
            !File.Exists(Path.Combine(directory, "state", "dashboard-pending.key")), "signing request completed");
        Reject(() => store.ImportCertificate(Pem(signed, second, first), null, null, null, false), "pending key used once");
        await Task.Delay(1100);
        Check((await Served(port)).Leaf == Print(signed), "requested certificate served");

        // Recovery: a self-signed certificate replaces any imported one.
        store.RenewCertificate(CollectorStore.DefaultDays, null, false);
        using var recovered = store.LoadCertificate();
        Check(store.Status().Contains("issuer: self-signed") && Names(recovered).Contains("collector.example"),
            "self-signed recovery keeps names");
        await app.StopAsync();

        // Imported identities can have SANs that a self-signed renewal cannot reproduce.
        string[] many = Enumerable.Range(1, 33).Select(i => $"host{i}.example").ToArray();
        CheckNameReplacement(["*.example"], "*.example");
        CheckNameReplacement(many, "32");

        void CheckNameReplacement(string[] inherited, string reason)
        {
            using var imported = Leaf(leafKey, hosts: inherited);
            Import(Pem(imported, second, first), leafKey);
            store.RenewCertificate(30, ["staged.example"], stage: true);
            string staged = store.CertificateChainPem(staged: true);
            string error = "";
            try { store.RenewCertificate(30, null, stage: false); }
            catch (CollectorException e) { error = e.Message; }
            using var unchanged = store.LoadCertificate();
            Check(error.Contains("renew-cert --name") && error.Contains(reason) &&
                Print(unchanged) == Print(imported) && store.CertificateChainPem(staged: true) == staged,
                $"renewal explains how to replace unsupported names ({reason}) and leaves both files alone");
            store.RenewCertificate(30, many[..32], stage: false);
            using var replacement = store.LoadCertificate();
            Check(Names(replacement).ToHashSet().SetEquals(["localhost", "127.0.0.1", "::1", .. many[..32]]) &&
                !store.Status().Contains("Staged"), "explicit replacement accepts 32 names and clears the stage");
        }
    }

    private static async Task Cli(string directory)
    {
        Task<(int Code, string Output, string Error)> Execute(string? input, params string[] args) =>
            ExecuteWith(null, input, args);

        // roots replaces the system trust store of the child process on Linux.
        async Task<(int Code, string Output, string Error)> ExecuteWith(string? roots, string? input, params string[] args)
        {
            var info = new ProcessStartInfo("dotnet")
            {
                CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
                RedirectStandardInput = true, UseShellExecute = false
            };
            if (roots != null)
            {
                info.Environment["SSL_CERT_FILE"] = roots;
                info.Environment["SSL_CERT_DIR"] = Path.GetDirectoryName(roots);
            }
            Test.Collector(info);
            foreach (var arg in args) info.ArgumentList.Add(arg);
            info.ArgumentList.Add("--data");
            info.ArgumentList.Add(directory);
            using var process = Process.Start(info)!;
            if (input != null) await process.StandardInput.WriteLineAsync(input);
            process.StandardInput.Close();
            var output = process.StandardOutput.ReadToEndAsync();
            var error = process.StandardError.ReadToEndAsync();
            await process.WaitForExitAsync();
            return (process.ExitCode, (await output).Trim(), (await error).Trim());
        }

        var result = await Execute(null, "init", "--days", "30", "--name", "collector.example");
        Check(result.Code == 0, "CLI init with validity and name");
        result = await Execute(null, "status");
        Check(result.Output.Contains("Dashboard auth mode: local") &&
            result.Output.Contains("names: localhost, collector.example, 127.0.0.1, ::1") &&
            result.Output.Contains("issuer: self-signed"), "CLI status");
        result = await Execute(null, "dashboard-auth", "password");
        Check(result.Code == 1 && result.Error.Contains("Run setup"), "CLI password mode needs an administrator");
        Check((await Execute(null, "dashboard-key")).Code == 0 && (await Execute(null, "dashboard-auth", "password")).Code == 0 &&
            (await Execute(null, "status")).Output.Contains("Dashboard auth mode: password"), "CLI password mode");

        result = await Execute(null, "renew-cert", "--days", "60", "--stage");
        Check(result.Code == 0 && result.Output.Contains("Staged certificate SHA256") && result.Output.Contains("--activate"),
            "CLI staged renewal");
        string exported = (await Execute(null, "server-cert", "--staged")).Output;
        using (var staged = X509Certificate2.CreateFromPem(exported))
        {
            Check(result.Output.Contains("Staged certificate SHA256: " + Print(staged)), "CLI staged export");
            if (OperatingSystem.IsWindows())
                Check(!CngKey.Exists(WindowsKeys.Name(staged)), "CLI child removes its staged fixture key");
        }
        result = await Execute(null, "renew-cert", "--activate");
        Check(result.Code == 0 && !result.Output.Contains("Staged certificate") && result.Output.Contains("(59 days)"),
            "CLI activation");
        Check((await Execute(null, "renew-cert", "--activate")).Code == 1, "CLI activation without a staged certificate");

        var now = DateTimeOffset.UtcNow;
        using var issuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string issuerName = $"CN=Test issuer {Guid.NewGuid():N}";
        using var issuer = Issue(issuerName, issuerKey, issuerName, issuerKey, now, authority: true);
        string[] names = ["collector.example", "localhost"];
        result = await Execute(null, "new-csr", "--name", "collector.example", "--name", "localhost");
        Check(result.Code == 0 && result.Output.StartsWith("-----BEGIN CERTIFICATE REQUEST-----"), "CLI signing request");
        var request = CertificateRequest.LoadSigningRequestPem(result.Output, HashAlgorithmName.SHA256);
        using var requestKey = ECDsa.Create();
        requestKey.ImportSubjectPublicKeyInfo(request.PublicKey.ExportSubjectPublicKeyInfo(), out _);
        using var signed = Issue("CN=collector.example", requestKey, issuerName, issuerKey, now, false, names);
        string files = Directory.CreateDirectory(Path.Combine(directory, "files")).FullName;
        string chain = Path.Combine(files, "chain.pem");
        File.WriteAllText(chain, signed.ExportCertificatePem() + "\n" + issuer.ExportCertificatePem() + "\n");
        string pending = Path.Combine(directory, "state", "dashboard-pending.key");
        using (var held = OperatingSystem.IsWindows() ? File.OpenRead(pending) : null)
            result = await Execute(null, "import-cert", "--cert", chain);
        Check(result.Code == 0 && result.Output.Contains(Print(signed)) && result.Output.Contains("Active"),
            "CLI import for a signing request");
        if (OperatingSystem.IsWindows())
            Check(File.Exists(pending) && result.Output.Contains("pending key could not be removed"),
                "CLI import warns when the used signing request key remains locked");
        result = await Execute(null, "server-cert");
        Check(result.Output.Split("-----BEGIN CERTIFICATE-----").Length == 3, "CLI chain export");

        // Key on standard input, through a link as ACME clients publish files.
        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var leaf = Issue("CN=collector.example", leafKey, issuerName, issuerKey, now, false, names);
        File.WriteAllText(chain, leaf.ExportCertificatePem() + "\n" + issuer.ExportCertificatePem() + "\n");
        string link = chain;
        if (!OperatingSystem.IsWindows())
        {
            link = Path.Combine(files, "fullchain.pem");
            File.CreateSymbolicLink(link, chain);
        }
        result = await Execute(leafKey.ExportPkcs8PrivateKeyPem(), "import-cert", "--cert", link, "--key", "-", "--stage");
        Check(result.Code == 0 && result.Output.Contains("Staged certificate SHA256: " + Print(leaf)), "CLI import with key on input");
        Check((await Execute(null, "renew-cert", "--activate")).Output.Contains(Print(leaf)), "CLI activation of an import");

        // Password-protected PKCS#12 with the password on standard input.
        using var pfxKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var pfxLeaf = Issue("CN=collector.example", pfxKey, issuerName, issuerKey, now, false, names);
        using var pfxIdentity = pfxLeaf.CopyWithPrivateKey(pfxKey);
        string pfx = Path.Combine(files, "identity.pfx");
        File.WriteAllBytes(pfx, new X509Certificate2Collection { issuer, pfxIdentity }.Export(X509ContentType.Pfx, "pfx password")!);
        result = await Execute("wrong", "import-cert", "--pfx", pfx);
        Check(result.Code == 1 && result.Error.Contains("could not be read"), "CLI PFX with the wrong password");
        result = await Execute("pfx password", "import-cert", "--pfx", pfx);
        Check(result.Code == 0 && result.Output.Contains(Print(pfxLeaf)), "CLI PFX import");

        // The host trusts the self-signed root that the file contains as a cross-signed certificate.
        if (OperatingSystem.IsLinux())
        {
            using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
            string rootName = $"CN=Test root {Guid.NewGuid():N}";
            using var trusted = Issue(rootName, rootKey, rootName, rootKey, now, authority: true);
            using var cross = Issue(rootName, rootKey, issuerName, issuerKey, now, authority: true);
            using var crossLeaf = Issue("CN=collector.example", leafKey, rootName, rootKey, now, false, names);
            string roots = Path.Combine(Directory.CreateDirectory(Path.Combine(files, "roots")).FullName, "roots.pem");
            File.WriteAllText(roots, trusted.ExportCertificatePem() + "\n");
            File.WriteAllText(chain, crossLeaf.ExportCertificatePem() + "\n" + cross.ExportCertificatePem() + "\n");
            result = await ExecuteWith(roots, leafKey.ExportPkcs8PrivateKeyPem(), "import-cert", "--cert", chain, "--key", "-", "--stage");
            Check(result.Code == 0 && result.Output.Contains("Staged certificate SHA256: " + Print(crossLeaf)),
                "CLI import of a chain that ends in a cross-signed root");
            result = await ExecuteWith(roots, null, "renew-cert", "--activate");
            Check(result.Code == 0 && result.Output.Contains(Print(crossLeaf)), "CLI activation with a cross-signed root");
            Check((await Execute("pfx password", "import-cert", "--pfx", pfx)).Code == 0, "CLI PFX import after a cross-signed root");
        }

        if (OperatingSystem.IsWindows())
        {
            var store = new CollectorStore(directory);
            store.RenewCertificate(30, ["staged.example"], stage: true);
            string path = Path.Combine(directory, "state", "dashboard-next.pfx");
            byte[] stage = File.ReadAllBytes(path);
            foreach (bool renew in new[] { true, false })
            {
                using var before = store.LoadCertificate();
                using (var held = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.None))
                    result = renew ? await Execute(null, "renew-cert")
                        : await Execute("pfx password", "import-cert", "--pfx", pfx);
                using var active = store.LoadCertificate();
                Check(result.Code == 0 && result.Output.Contains("Active.") &&
                    result.Output.Contains("Dashboard certificate SHA256: " + Print(active)) &&
                    Print(active) != Print(before) && (renew || Print(active) == Print(pfxLeaf)) &&
                    result.Output.Contains("Warning:") && result.Output.Contains("staged certificate") &&
                    File.ReadAllBytes(path).SequenceEqual(stage),
                    $"CLI {(renew ? "renewal" : "import")} reports success and deferred cleanup of a locked stage");
            }
        }

        result = await Execute(null, "import-cert", "--cert", Path.Combine(files, "missing.pem"), "--key", "-");
        Check(result.Code == 1 && result.Error.StartsWith("Cannot read"), "CLI missing file");
        File.WriteAllBytes(chain, new byte[65_537]);
        result = await Execute(null, "import-cert", "--cert", chain, "--key", "-");
        Check(result.Code == 1 && result.Error.Contains("64 KiB"), "CLI file size limit");
        result = await Execute(null, "status");
        Check(result.Code == 0 && result.Output.Contains(Print(pfxLeaf)), "CLI failures leave the certificate");
    }

    // Certificate signed by the given issuer key. Validity is in days relative to now.
    private static X509Certificate2 Issue(string subject, AsymmetricAlgorithm key, string issuer, ECDsa issuerKey,
        DateTimeOffset now, bool authority, string[]? names = null, int from = -1, int to = 365,
        string? usage = ServerUsage, HashAlgorithmName? hash = null, int? path = null,
        X509KeyUsageFlags signing = X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign)
    {
        var request = key is RSA rsa
            ? new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest(subject, (ECDsa)key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(authority, path.HasValue, path ?? 0, true));
        if (authority)
            request.CertificateExtensions.Add(new X509KeyUsageExtension(signing, true));
        else if (usage != null)
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new(usage) }, false));
        if (names is { Length: > 0 })
        {
            var alternative = new SubjectAlternativeNameBuilder();
            foreach (string name in names) alternative.AddDnsName(name);
            request.CertificateExtensions.Add(alternative.Build());
        }
        X509SignatureGenerator generator = hash == HashAlgorithmName.SHA1
            ? new Sha1Generator(issuerKey) : X509SignatureGenerator.CreateForECDsa(issuerKey);
        return request.Create(new X500DistinguishedName(issuer), generator, now.AddDays(from), now.AddDays(to),
            RandomNumberGenerator.GetBytes(12));
    }

    // The built-in generators refuse SHA-1, so this one produces ecdsa-with-SHA1 for the rejection test.
    private sealed class Sha1Generator(ECDsa key) : X509SignatureGenerator
    {
        public override byte[] GetSignatureAlgorithmIdentifier(HashAlgorithmName hashAlgorithm) =>
            [0x30, 0x09, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01];

        public override byte[] SignData(byte[] data, HashAlgorithmName hashAlgorithm) =>
            key.SignData(data, HashAlgorithmName.SHA1, DSASignatureFormat.Rfc3279DerSequence);

        protected override PublicKey BuildPublicKey() => CreateForECDsa(key).PublicKey;
    }

    private static Options Serve(string directory, string listen = "127.0.0.1", bool remote = false) =>
        new("serve", directory, null, IPAddress.Loopback, 0, IPAddress.Parse(listen), 0, remote);

    private static HttpClient Client(WebApplication app) => new(new HttpClientHandler
    {
        UseProxy = false,
        ServerCertificateCustomValidationCallback = (_, _, _, _) => true
    }) { BaseAddress = new Uri(app.Urls.Single()) };

    // Leaf fingerprint and fingerprints of the other certificates a new connection receives.
    private static async Task<(string Leaf, string[] Sent)> Served(int port)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port);
        string leaf = "";
        string[] sent = [];
        await using var stream = new SslStream(client.GetStream(), false, (_, certificate, chain, _) =>
        {
            leaf = Convert.ToHexString(SHA256.HashData(certificate!.GetRawCertData()));
            sent = chain!.ChainPolicy.ExtraStore.Select(Print).ToArray();
            return true;
        });
        await stream.AuthenticateAsClientAsync("localhost");
        return (leaf, sent);
    }

    private static string Print(X509Certificate2 certificate) => certificate.GetCertHashString(HashAlgorithmName.SHA256);

    private static string[] Names(X509Certificate2 certificate)
    {
        var extension = certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single();
        return [.. extension.EnumerateDnsNames(), .. extension.EnumerateIPAddresses().Select(address => address.ToString())];
    }

    private static void Check(bool passed, string name) => Test.Check(passed, name);

    private static void Reject(Action operation, string name) => Test.Reject(operation, name);
}
