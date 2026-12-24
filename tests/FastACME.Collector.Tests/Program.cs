using System.Buffers.Text;
using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FastACME.Collector;

// Only the test executable accepts this option. Execute the real CLI entry point in the child.
if (OperatingSystem.IsWindows() && args is ["--fixture-cli", .., "--data", var directory] &&
    Path.GetRelativePath(Path.GetTempPath(), directory).StartsWith("FastACME-Collector-tests-", StringComparison.Ordinal))
{
    using var keys = new FixtureKeys();
    return await FastACME.Collector.Program.Main(args[1..]);
}

if (args is ["--vectors"])
{
    ManagementTests.WriteVectors();
    return 0;
}

// --filter TEXT runs the sections whose name contains TEXT. --fuzz N sets the fuzzing iterations.
int iterations = 2000;
for (int i = 0; i < args.Length; ++i)
{
    if (args[i] == "--filter" && i + 1 < args.Length) Test.Filter = args[++i];
    else if (args[i] == "--fuzz" && i + 1 < args.Length && int.TryParse(args[i + 1], out iterations)) ++i;
    else
    {
        Console.Error.WriteLine("Usage: [--filter TEXT] [--fuzz N] | --vectors");
        return 2;
    }
}

var data = Directory.CreateTempSubdirectory("FastACME-Collector-tests-");
try
{
    using var keys = OperatingSystem.IsWindows() ? new FixtureKeys() : null;
    await Test.Section("systemd units", CheckUnits);
    await Test.Section("upgrade from earlier layouts", () => CheckUpgrade(data.CreateSubdirectory("upgrade").FullName));
    await Test.Section("storage, validation, dashboard and API", () => CheckStorage(data));
    await Test.Section("state files", () => FileTests.Run(data.CreateSubdirectory("files").FullName));
    await Test.Section("state publication", () => CheckPublication(data.CreateSubdirectory("publication").FullName));
    await Test.Section("state rotation", () => FileTests.Rotation(data.CreateSubdirectory("rotation").FullName));
    await Test.Section("state revocation", () => CheckRevocation(data.CreateSubdirectory("revoke").FullName));
    await Test.Section("listener admission", () => ListenerTests.Run(data.CreateSubdirectory("listener").FullName));
    await Test.Section("UDP exchange", () => UdpTests.Run(data.CreateSubdirectory("udp").FullName));
    await Test.Section("email alerts", () => AlertTests.Run(data.CreateSubdirectory("alerts").FullName));
    await Test.Section("alert inventory", AlertInventoryTests.Run);
    await Test.Section("alert delivery", () => AlertDeliveryTests.Run(data.CreateSubdirectory("delivery").FullName));
    await Test.Section("alert subscriptions", () => AlertSubscriptionTests.Run(data.CreateSubdirectory("alert-subscriptions").FullName));
    await Test.Section("management", () => ManagementTests.Run(data.CreateSubdirectory("management").FullName));
    await Test.Section("accounts", () => AccountTests.Run(data.CreateSubdirectory("accounts").FullName));
    await Test.Section("sign-in", () => SignInTests.Run(data.CreateSubdirectory("sign-in").FullName));
    await Test.Section("dashboard actions", () => DashboardActionTests.Run(data.CreateSubdirectory("actions").FullName));
    await Test.Section("dashboard alert pages", () => DashboardAlertTests.Run(data.CreateSubdirectory("alert-pages").FullName));
    if (OperatingSystem.IsWindows())
        await Test.Section("TLS identity key lifecycle", () => TlsTests.WindowsKeyFiles(data.CreateSubdirectory("keys").FullName));
    await Test.Section("TLS identity", () => TlsTests.Run(data.CreateSubdirectory("tls").FullName));
    await Test.Section("processes", () => CheckProcesses(data.CreateSubdirectory("processes").FullName));
    await Test.Section("service and installers", () => ServiceTests.Run(data.CreateSubdirectory("service").FullName));
    await Test.Section("RFC 9180 known answers", CipherTests.Run);
    await Test.Section("update manifest", UpdateManifestTests.Run);
    await Test.Section("update check", () => UpdateCheckTests.Run(data.CreateSubdirectory("updates").FullName));
    await Test.Section("host updates", () => HostUpdateTests.Run(data.CreateSubdirectory("host-updates").FullName));
    await Test.Section("self-update", () => SelfUpdateTests.Run(data.CreateSubdirectory("self-update").FullName));
    await Test.Section("fuzzing", () => FuzzTests.Run(data.CreateSubdirectory("fuzz").FullName, iterations));
}
finally
{
    data.Delete(recursive: true);
}
return Test.Summary();

static async Task CheckStorage(DirectoryInfo data)
{
    var clock = new TestClock();
    var store = new CollectorStore(data.FullName, clock);
    var port = store.Initialize(0);
    Check(port > 0 && store.Settings().Port == port, "random port persisted");
    Reject(() => store.Initialize(1234), "reinitialization");
    Reject(() => Options.Parse(["serve", "--web-listen", "::", "--remote-dashboard"]), "wildcard dashboard");
    Reject(() => Options.Parse(["api"]), "missing readers");
    var api = Options.Parse(["api", "--readers", data.FullName]);
    Check(api.Port == 49743 && IPAddress.IsLoopback(api.Listen), "API defaults");
    var first = store.IssueKey().Split('.');
    var second = store.IssueKey().Split('.');
    var id = first[2];
    using var ecdh = ECDiffieHellman.Create();
    ecdh.ImportPkcs8PrivateKey(store.Settings().ServerPkcs8, out _);
    Check(first[0] == "fac1" && first[1] == Base64Url.EncodeToString(ecdh.ExportSubjectPublicKeyInfo()) &&
        first[1] == second[1] && first[2] != second[2], "pairing identity");
    var key = store.GetKey(id)!;
    Check(key.SequenceEqual(SHA256.HashData(Base64Url.DecodeFromChars(first[3]))), "derived key");
    CryptographicOperations.ZeroMemory(key);
    Check(!store.GetKey(id)!.SequenceEqual(key) && store.GetKey("nonexistent") is null, "key access");
    Check(!Directory.GetFiles(Path.Combine(data.FullName, "state"), "*.json")
        .Concat(Directory.GetFiles(Path.Combine(data.FullName, "clients"), "*.json"))
        .Any(path => File.ReadAllText(path).Contains(first[3])), "raw token absent");
    Check(Directory.GetFiles(Path.Combine(data.FullName, "state"), "client-*.json").Length == 0 &&
        Directory.GetFiles(Path.Combine(data.FullName, "clients"), "client-*.json").Length == 2,
        "client secrets in their own folder");

    using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    var now = clock.GetUtcNow();
    var example = new CertificateRow("example.org", now.AddDays(9), "RSA 2048", "dns-01");
    var report = new Report(id, now, Nonce(), "2.5.0", [example]);
    var body = Encode(report);
    foreach (char suffix in Enumerable.Range(0, 128).Select(i => (char)i))
    {
        var value = new string('A', 21) + suffix;
        bool canonical = "AQgw".Contains(suffix);
        Check((Protocol.Decode(value, 16) != null) == canonical, "canonical ID trailing bits");
        Check((Protocol.Parse(id, Encode(report with { Nonce = value })) != null) == canonical,
            "canonical nonce trailing bits");
        if (!canonical) Reject(() => Options.Parse(["revoke", value]), "malformed id");
    }
    var signature = signer.SignData(body, HashAlgorithmName.SHA256);
    Check(!store.Accept(id, signer.ExportSubjectPublicKeyInfo(), signature, [.. body, (byte)' ']), "body altered");
    Check(!Submit(store, signer, second[2], report), "signed id mismatch");
    Check(!Submit(store, signer, id, report with { ReportedAt = now.AddMinutes(6) }), "future timestamp");
    Check(!Submit(store, signer, id, report with { ReportedAt = now.AddMinutes(-6) }), "old timestamp");
    Check(!Submit(store, signer, id, report with { Certificates = [null!] }), "null row");
    Check(!Submit(store, signer, id, report with { Certificates = [example with { Website = new string('a', 254) }] }), "website limit");
    Check(!Submit(store, signer, id, report with { Certificates = [example with { Website = "exa\u200Bmple.org" }] }), "website format character");
    Check(!Submit(store, signer, id, report with { Certificates = [example with { Website = "example.org/path" }] }), "website host name");
    Check(!Submit(store, signer, id, report with { Certificates = [example with { ChallengeType = "dns-01\u2028" }] }), "line separator");
    Check(!Submit(store, signer, id, report with { FastAcmeVersion = "2.6.1\u202E" }), "version format character");
    Check(!Submit(store, signer, id, report with { Certificates = Enumerable.Repeat(example, 4097).ToArray() }), "row limit");
    Check(!Submit(store, signer, id, report with { Nonce = null! }), "null nonce");
    Check(!Submit(store, signer, id, report with { ClientId = null! }), "null id");
    Check(!Submit(store, signer, id, report with { FastAcmeVersion = null! }), "null version");
    Check(!Submit(store, signer, id, report with { Certificates = [example with { Website = null! }] }), "null website");
    Check(!Submit(store, signer, id, report with { Certificates = [example with { CertificateType = null! }] }), "null certificate type");
    Check(!Submit(store, signer, id, report with { Certificates = [example with { ChallengeType = null! }] }), "null challenge type");
    Check(!Submit(store, signer, id, report with { Certificates = null! }), "null certificates");
    Check(Protocol.Parse(id, Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(body).Replace("+00:00", "Z"))) != null, "UTC Z");
    Check(Protocol.Parse(id, Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(body).Replace("+00:00", ""))) == null, "zone required");
    Check(Protocol.Parse(id, Encoding.UTF8.GetBytes("{\"nonce\":\"dup\"," + Encoding.UTF8.GetString(body)[1..])) == null, "duplicate key");
    Check(Submit(store, signer, id, report), "first signed report");
    Check(store.Rows().Single().LastUpdated == now, "receipt time");
    var reopened = new CollectorStore(data.FullName, clock);
    Check(!Submit(reopened, signer, id, report), "replay across restart");
    Check(!Submit(reopened, signer, id, report with { ReportedAt = now.AddSeconds(1) }), "reused nonce");
    Check(!Submit(reopened, signer, id, report with { ReportedAt = now.AddSeconds(-1), Nonce = Nonce() }), "rollback");
    var fresh = report with { ReportedAt = now.AddSeconds(1), Nonce = Nonce() };
    Check(!Submit(reopened, other, id, fresh), "client key replacement");
    Check(Submit(reopened, signer, id, fresh), "setup retry by same signer");
    Check(Submit(store, other, second[2], report with { ClientId = second[2] }), "second client");
    Check(store.Rows().Count == 2, "independent snapshots");
    Check(Submit(store, signer, id, fresh with { ReportedAt = now.AddSeconds(2), Nonce = Nonce(), Certificates = [] })
        && store.Rows().Count == 1, "full replacement with empty report");
    var pending = store.IssueKey().Split('.')[2];
    clock.UtcNow = now.AddMinutes(16);
    Check(store.GetKey(pending) == null && store.GetKey(id) != null, "only pending keys expire");
    Check(!Submit(store, signer, pending, report with { ClientId = pending, ReportedAt = clock.UtcNow }), "expired provisioning");
    reopened.Revoke(second[2]);
    Check(!Submit(store, other, second[2], fresh with { ClientId = second[2], ReportedAt = clock.UtcNow })
        && store.Rows().Count == 0, "revocation overrides cached access");
    var corrupted = store.IssueKey().Split('.')[2];
    string name = "client-" + Convert.ToHexString(Base64Url.DecodeFromChars(corrupted)) + ".json";
    File.WriteAllText(Path.Combine(data.FullName, "clients", name), "{");
    var recovered = new CollectorStore(data.FullName, clock);
    Check(recovered.GetKey(corrupted) == null && recovered.GetKey(id) != null &&
        recovered.Status().Contains("invalid client state"), "corrupt client isolated");

    var html = Dashboard.Render([new DashboardRow("<site>", now, now.AddMinutes(-125),
        "<key>", "<challenge>", "<version>", "<client>")], now);
    foreach (var field in new[] { "site", "key", "challenge", "version", "client" })
        Check(html.Contains($"&lt;{field}&gt;") && !html.Contains($"<{field}>"), "dashboard escaped " + field);
    Check(html.Contains("2h 5m ago") && html.Contains("Expired") && !html.Contains("class=\"age stale\""),
        "dashboard expiry and age");
    var quiet = Dashboard.Render([
        new DashboardRow("old.example", now.AddDays(40), now.AddHours(-75), "RSA 2048", "dns-01", "2.6.0", "a", "Web server"),
        new DashboardRow("new.example", now.AddDays(40), now.AddMinutes(-7), "RSA 2048", "dns-01", "2.6.0", "b")], now);
    Check(quiet.Contains("3d 3h ago") && quiet.Contains("7m ago") &&
        System.Text.RegularExpressions.Regex.Matches(quiet, "class=\"age stale\"").Count == 1 &&
        quiet.Contains("1 host has not reported for more than 2 days"), "stale rows marked in days");
    Check(!Dashboard.Render([new DashboardRow("old.example", now.AddDays(40), now.AddHours(-75),
        "RSA 2048", "dns-01", "2.6.0", "a")], now, staleHours: 96).Contains("class=\"age stale\""),
        "configurable stale threshold");
    Check(quiet.Contains("<bdi class=label>Web server</bdi><code>a</code>"), "client label shown");
    Check(Dashboard.Age(TimeSpan.FromMinutes(59)) == "59m ago" && Dashboard.Age(TimeSpan.FromHours(47.5)) == "47h 30m ago" &&
        Dashboard.Age(TimeSpan.FromDays(90)) == "90d 0h ago", "age format");
    var cutoff = new DateTimeOffset(2028, 1, 31, 10, 0, 0, TimeSpan.Zero);
    DashboardRow Site(string host, DateTimeOffset expiry) =>
        new(host, expiry, cutoff, "RSA 2048", "dns-01", "2.5.0", "client");
    var february = cutoff.AddMonths(1);
    var ordered = Dashboard.Render([
        Site("later.example", february.AddTicks(1)),
        Site("leap.example", february),
        Site("now.example", cutoff)
    ], cutoff);
    var rowOne = ordered.IndexOf("<bdi>now.example</bdi>", StringComparison.Ordinal);
    var rowTwo = ordered.IndexOf("<bdi>leap.example</bdi>", StringComparison.Ordinal);
    var rowThree = ordered.IndexOf("<bdi>later.example</bdi>", StringComparison.Ordinal);
    Check(rowOne >= 0 && rowOne < rowTwo && rowTwo < rowThree, "earliest expiry first");
    Check(ordered[rowOne..rowTwo].Contains("class=\"expiry expired\"") &&
          ordered[rowTwo..rowThree].Contains("class=\"expiry soon\"") &&
          ordered[rowThree..].Contains("class=\"expiry valid\""), "inclusive calendar month in leap year");

    // A known lifetime limits the warning to its last quarter.
    foreach (var (days, tone) in new[] { (12, "valid"), (11, "soon") })
        Check(Dashboard.Render([Site("short.example", cutoff.AddDays(days)) with { Lifetime = TimeSpan.FromDays(45) }], cutoff)
            .Contains($"class=\"expiry {tone}\""), $"45-day certificate with {days} days left is {tone}");

    // Labels, offsets and row order.
    var labelled = store.IssueKey("Edge \u05D0 proxy").Split('.')[2];
    Reject(() => store.IssueKey(new string('x', 65)), "label length");
    Reject(() => store.SetLabel(labelled, "bad\u202Elabel"), "label format character");
    using (var labeller = ECDsa.Create(ECCurve.NamedCurves.nistP256))
    {
        var offset = new DateTimeOffset(clock.UtcNow.UtcDateTime.AddDays(30), TimeSpan.Zero).ToOffset(TimeSpan.FromHours(2));
        Check(Submit(store, labeller, labelled, new Report(labelled, clock.UtcNow, Nonce(), "2.7.0", [
            new CertificateRow("b.example", offset, "RSA 2048", "http-01"),
            new CertificateRow("A.example", offset, "RSA 2048", "http-01"),
            new CertificateRow("a.example", offset.AddDays(1), "RSA 2048", "http-01")])), "labelled client report");
        var rows = store.PublishedRows();
        Check(rows.All(r => r.ExpiresAt.Offset == TimeSpan.Zero && r.LastUpdated.Offset == TimeSpan.Zero) &&
            rows.Select(r => r.Website).SequenceEqual(["A.example", "a.example", "b.example"]) &&
            rows.All(r => r.ClientLabel == "Edge \u05D0 proxy") && store.Rows().SequenceEqual(rows),
            "API rows in UTC, in a stable order and labelled");
        store.SetLabel(labelled, null);
        Check(store.PublishedRows().All(r => r.ClientLabel == null) && store.Rows().All(r => r.ClientLabel == null),
            "label cleared");
        Check(Options.Parse(["label", labelled, "Mail"]) is { Command: "label", Arguments: ["Mail"] } &&
            Options.Parse(["label", labelled, "--clear"]) is { Clear: true, Arguments: [] } &&
            Options.Parse(["key", "--label", "Mail"]).Label == "Mail" &&
            Options.Parse(["serve", "--stale-after", "72"]).StaleHours == 72 &&
            Options.Parse(["rotate-reporting-key", "--retire", "--force"]) is { Retire: true, Force: true },
            "new command-line options");
        Reject(() => Options.Parse(["label", labelled, "Mail", "--clear"]), "label and clear");
        Reject(() => Options.Parse(["rotate-reporting-key", "--force"]), "force without retire");
        Reject(() => Options.Parse(["status", "--stale-after", "72"]), "stale threshold outside serve");
        Reject(() => Options.Parse(["serve", "--stale-after", "0"]), "stale threshold range");
        store.Revoke(labelled);
    }

    await CheckDashboard(store, data.FullName, remote: false);
    await CheckDashboard(store, data.FullName, remote: true);
    await HttpLimitTests.Run(store, data.FullName);
    await ApiTests.Run(store, data);
}

static void CheckUnits()
{
    static string[] Unit(string name)
    {
        using var stream = typeof(ManagementTests).Assembly.GetManifestResourceStream(name)!;
        return new StreamReader(stream).ReadToEnd().Split('\n').Select(line => line.Trim()).ToArray();
    }
    string[] hardening =
    [
        "InaccessiblePaths=-/var/lib/fastacme-collector/management", "ProtectProc=invisible", "ProcSubset=pid",
        "ProtectClock=yes", "ProtectHostname=yes", "ProtectKernelLogs=yes", "RestrictNamespaces=yes",
        "SystemCallArchitectures=native", "SystemCallFilter=@system-service", "SystemCallErrorNumber=EPERM",
        "RemoveIPC=yes", "KeyringMode=private", "DevicePolicy=closed", "MemoryMax=512M", "TasksMax=256",
        "NoNewPrivileges=yes", "CapabilityBoundingSet=", "ProtectSystem=strict"
    ];
    var collector = Unit("collector.service");
    var api = Unit("api.service");
    foreach (var unit in new[] { collector, api })
    {
        Check(hardening.All(unit.Contains), "unit hardening directives");
        Check(!unit.Any(line => line.Contains("MemoryDenyWriteExecute") || line.Contains("state/management.key")),
            "unit directives compatible with the runtime");
    }
    Check(api.Contains("InaccessiblePaths=-/var/lib/fastacme-collector/alerts"), "API unit hides alert settings");
    Check(api.Contains("InaccessiblePaths=-/var/lib/fastacme-collector/accounts"), "API unit hides accounts");
    Check(api.Contains("InaccessiblePaths=-/var/lib/fastacme-collector/clients") &&
        api.Contains("InaccessiblePaths=/var/lib/fastacme-collector/state/identity.json") &&
        api.Contains("IPAddressDeny=any") && api.Contains("IPAddressAllow=localhost"), "API unit access");
    Check(!collector.Any(line => line.StartsWith("IPAddress", StringComparison.Ordinal)), "collector unit network");

    // The documented drop-in for access to the management key clears the hidden paths of the unit. It must
    // hide every other one again.
    string[] dropIn = [.. Unit("dashboard-actions.md").SkipWhile(line => line != "[Service]").TakeWhile(line => line != "```")];
    const string hidden = "InaccessiblePaths=", management = "/var/lib/fastacme-collector/management";
    Check(dropIn.Contains(hidden) && dropIn.Contains("ReadOnlyPaths=-" + management) &&
        collector.Where(line => line.StartsWith(hidden, StringComparison.Ordinal) && line != hidden + "-" + management).All(dropIn.Contains) &&
        !dropIn.Contains(hidden + "-" + management), "drop-in for access to the management key");

    var install = Unit("debian-postinst");
    int migrate = Array.FindIndex(install, line => line.Contains(" migrate --data"));
    int probe = Array.FindIndex(install, line => line.Contains(" setup --check --data"));
    int start = Array.FindIndex(install, line => line.StartsWith("deb-systemd-invoke "));
    Check(migrate >= 0 && migrate < probe && probe < start, "package migrates and checks setup before starting services");
    Check(install.Any(line => line.Contains("is-enabled") && line.Contains("$api")) &&
        install.Any(line => line.Contains("deb-systemd-invoke start \"$api\"")),
        "conversion starts the optional read API only when enabled");
}

static void CheckUpgrade(string directory)
{
    var clock = new TestClock();
    var received = clock.UtcNow.AddMinutes(-1);
    var files = new StateFiles(directory);
    files.Create();
    using var server = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
    using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    byte[] serverKey = server.ExportPkcs8PrivateKey();
    byte[] secret = RandomNumberGenerator.GetBytes(32);
    byte[] client = RandomNumberGenerator.GetBytes(16);
    string id = Base64Url.EncodeToString(client);
    string nonce = Nonce();

    // Freeze the Collector 1.0 JSON layout independently of the current client and certificate records.
    files.Write("identity.json", JsonSerializer.SerializeToUtf8Bytes(new { Port = 51877, ServerPkcs8 = serverKey }));
    var rows = new[]
    {
        new { Website = "one.example", ExpiresAt = received.AddDays(10), CertificateType = "RSA 2048", ChallengeType = "dns-01" },
        new { Website = "two.example", ExpiresAt = received.AddDays(20), CertificateType = "ECDSA P-256", ChallengeType = "http-01" }
    };
    files.Write($"client-{Convert.ToHexString(client)}.json", JsonSerializer.SerializeToUtf8Bytes(new
    {
        Id = id,
        Access = new { Secret = secret, PendingUntil = (DateTimeOffset?)null },
        PublicKey = signer.ExportSubjectPublicKeyInfo(),
        Snapshot = new
        {
            ClientId = id, ReportedAt = received.AddSeconds(-5), Nonce = nonce,
            FastAcmeVersion = "2.6.0", Certificates = rows
        },
        ReceivedAt = received,
        Nonces = new[] { nonce }
    }));

    files.Write("management.key", "legacy key"u8.ToArray());
    files.Write("management.pub", "legacy public key"u8.ToArray());
    var store = new CollectorStore(directory, clock);
    Check(store.ExposureWarnings(api: false).Any(w => w.Contains("still in the state folder")),
        "warning for a management key in the state folder");
    store.Upgrade(moveManagementKey: false);
    Check(File.Exists(Path.Combine(directory, "clients", $"client-{Convert.ToHexString(client)}.json")) &&
        File.Exists(Path.Combine(directory, "state", "management.key")) &&
        !Directory.Exists(Path.Combine(directory, "management")), "serve upgrade moves client files only");
    store.Upgrade(moveManagementKey: true);
    Check(File.ReadAllText(Path.Combine(directory, "management", "management.key")) == "legacy key" &&
        File.ReadAllText(Path.Combine(directory, "management", "management.pub")) == "legacy public key" &&
        !File.Exists(Path.Combine(directory, "state", "management.key")) &&
        !File.Exists(Path.Combine(directory, "state", "management.pub")) &&
        Directory.GetFiles(Path.Combine(directory, "state"), "client-*.json").Length == 0,
        "command-line upgrade moves the management key");
    files.Write("management.key", "second"u8.ToArray());
    store.Upgrade(moveManagementKey: true);
    Check(File.ReadAllText(Path.Combine(directory, "management", "management.key")) == "legacy key",
        "upgrade never replaces an existing management key");
    files.Delete("management.key");
    Check(store.PublishedRows().Count == 0, "no published rows before the first publication");
    store.PublishAll();
    var settings = store.Settings();
    Check(settings.Port == 51877 && settings.ServerPkcs8.SequenceEqual(serverKey) &&
        store.GetKey(id)!.SequenceEqual(secret), "Collector 1.0 reporting identity and pairing");
    var expected = rows.Select(r => new DashboardRow(r.Website, r.ExpiresAt, received, r.CertificateType, r.ChallengeType, "2.6.0", id));
    Check(store.Rows().SequenceEqual(expected), "Collector 1.0 rows and original receipt time");
    Check(store.PublishedRows().SequenceEqual(expected), "published rows after upgrade");
    var next = new Report(id, clock.UtcNow, nonce, "2.6.0", rows.Select(r =>
        new CertificateRow(r.Website, r.ExpiresAt, r.CertificateType, r.ChallengeType)).ToArray());
    Check(!Submit(store, signer, id, next), "Collector 1.0 nonce history");
    Check(Submit(store, signer, id, next with { Nonce = Nonce() }) &&
        new CollectorStore(directory, clock).Rows().SequenceEqual(expected.Select(r => r with { LastUpdated = clock.UtcNow })),
        "Collector 1.0 pairing accepts the next report and survives reopening");
    Check(store.PublishedRows().SequenceEqual(store.Rows()), "published rows follow accepted reports");
    string rowsFile = File.ReadAllText(Path.Combine(directory, "rows", $"client-{Convert.ToHexString(client)}.json"));
    using (var document = JsonDocument.Parse(rowsFile))
    {
        var names = document.RootElement.EnumerateArray().SelectMany(row => row.EnumerateObject())
            .Select(property => property.Name).ToHashSet();
        Check(names.SetEquals(["Website", "ExpiresAt", "LastUpdated", "CertificateType", "ChallengeType",
            "FastAcmeVersion", "ClientId", "ClientLabel"]), "published rows hold no secret fields");
    }
    store.Revoke(id);
    Check(!File.Exists(Path.Combine(directory, "rows", $"client-{Convert.ToHexString(client)}.json")) &&
        store.PublishedRows().Count == 0, "revocation removes published rows");

    // Collector 1.1.1 accepted free text in the website field, including for managed clients.
    string fileName = $"client-{Convert.ToHexString(client)}.json";
    var legacyRows = new[]
    {
        next.Certificates[0] with { Website = "bücher.example", RenewalId = "legacy" },
        next.Certificates[1] with { RenewalId = "current" },
        next.Certificates[0] with { Website = "example.org/path", RenewalId = "legacy" }
    };
    var state = new
    {
        Id = id,
        Access = new { Secret = secret, PendingUntil = (DateTimeOffset?)null },
        PublicKey = signer.ExportSubjectPublicKeyInfo(),
        Snapshot = new
        {
            ClientId = id, ReportedAt = received, Nonce = nonce,
            FastAcmeVersion = "2.6.0", Certificates = legacyRows
        },
        ReceivedAt = received,
        Nonces = new[] { nonce },
        Watermark = received,
        Managed = new Managed(received, 0, ["renew"], [], [])
    };
    var legacy = JsonSerializer.SerializeToUtf8Bytes(state);
    files.Write(fileName, legacy);
    var upgraded = new CollectorStore(directory, clock);
    upgraded.Upgrade(moveManagementKey: true);
    upgraded.PublishAll();
    var clients = new StateFiles(directory, StateFiles.Clients);
    Check(clients.Read(fileName).SequenceEqual(legacy) && upgraded.GetKey(id)?.SequenceEqual(secret) == true,
        "Collector 1.1.1 pairing and original snapshot preserved");
    Check(upgraded.Rows().SequenceEqual(expected.Skip(1)) && upgraded.PublishedRows().SequenceEqual(expected.Skip(1)),
        "only compatible websites shown after upgrade");
    upgraded.SetLabel(id, "Upgraded");
    var description = new CollectorStore(directory, clock).Describe(id);
    Check(description.Contains("bücher.example") && description.Contains("legacy website (hidden)"),
        "legacy websites still available for inspection after a label change");
    new StateFiles(directory, StateFiles.Management).Write("management.pub", signer.ExportSubjectPublicKeyInfo());
    Reject(() => upgraded.ExportCommand(id, "renew", "legacy"), "hidden rows do not authorize new commands");
    Check(upgraded.ExportCommand(id, "renew", "current").Length > 0, "compatible renewal still available");
    var corrected = next with
    {
        Nonce = Nonce(),
        Certificates = [next.Certificates[0] with { Website = "xn--bcher-kva.example" }]
    };
    Check(!Submit(upgraded, signer, id, corrected with { Nonce = nonce }) &&
        !Submit(upgraded, signer, id, corrected with { ReportedAt = received }), "legacy replay checks retained");
    var invalid = corrected with { Certificates = [corrected.Certificates[0] with { Website = "bücher.example" }] };
    var managed = new ManagedReport(2, "report", id, clock.UtcNow, Nonce(), "2.6.0",
        Base64Url.EncodeToString(FastACME.Reporting.ReportCipher.Point(server)), Certificates: legacyRows);
    Check(!Submit(upgraded, signer, id, invalid) && Protocol.ParseManaged(id, Protocol.Encode(managed)) == null,
        "legacy website still rejected in both wire versions");
    var poll = Protocol.Encode(managed with { Kind = "poll", ReportedAt = clock.UtcNow.AddSeconds(-1), Certificates = null });
    Check(upgraded.AcceptManaged(id, signer.ExportSubjectPublicKeyInfo(), signer.SignData(poll, HashAlgorithmName.SHA256),
        poll) != null && upgraded.Describe(id).Contains("bücher.example"), "poll preserves legacy snapshot");
    Check(Submit(upgraded, signer, id, corrected) && upgraded.Rows().Single().Website == "xn--bcher-kva.example" &&
        upgraded.PublishedRows().SequenceEqual(upgraded.Rows()), "corrected report replaces the legacy snapshot");
    foreach (string website in new[] { " ", "bad\nname", new string('a', 254) })
    {
        var malformed = state.Snapshot with { Certificates = [legacyRows[0] with { Website = website }] };
        clients.Write(fileName, JsonSerializer.SerializeToUtf8Bytes(state with { Snapshot = malformed }));
        Check(new CollectorStore(directory, clock).GetKey(id) == null, "saved website must meet the original limits");
    }
}

static void CheckPublication(string directory)
{
    var clock = new TestClock();
    var store = new CollectorStore(directory, clock);
    store.Initialize(51877);
    var log = new List<string>();
    store.Log = (message, _) => log.Add(message);
    var pairing = store.IssueKey("Web").Split('.');
    string id = pairing[2];
    using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    var row = new CertificateRow("one.example", clock.UtcNow.AddDays(1), "RSA 2048", "dns-01");
    string rows = Path.Combine(directory, "rows");
    Directory.Move(rows, rows + ".away");
    var receiver = new ReportListener.Receiver(store, time: clock);
    var request = UdpTests.Pack(pairing, signer, new Report(id, clock.UtcNow, Nonce(), "2.7.0", [row]));
    Check(receiver.Process(request.Fragments.Single(), new IPEndPoint(IPAddress.Loopback, 40000)) is [var ack] &&
        ack.SequenceEqual(request.ExpectedAck) &&
        new CollectorStore(directory, clock).Host(id) is { Paired: true } && store.Rows().Count == 1 &&
        store.PublishedRows().Count == 0, "first report acknowledged and saved during an API publication failure");
    Check(log.Any(message => message.Contains(id) && message.Contains("retry")), "API publication failure logged");

    string managed = store.IssueKey("Mail").Split('.')[2];
    using var replyKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
    var first = new ManagedReport(2, "report", managed, clock.UtcNow, Nonce(), "2.8.0",
        Base64Url.EncodeToString(FastACME.Reporting.ReportCipher.Point(replyKey)),
        Certificates: [row with { Website = "mail.example" }]);
    byte[] body = Protocol.Encode(first);
    Check(store.AcceptManaged(managed, signer.ExportSubjectPublicKeyInfo(),
        signer.SignData(body, HashAlgorithmName.SHA256), body) != null && store.Host(managed) is { Paired: true },
        "first managed report acknowledged during an API publication failure");
    store.RetryPublications(CancellationToken.None);
    Check(log.Count(message => message.Contains("retry")) == 2, "one publication warning per affected host");
    Directory.Move(rows + ".away", rows);
    store.RetryPublications(CancellationToken.None);
    var api = new CollectorStore(directory, clock);
    Check(api.PublishedRows().Count == 2 && api.PublishedRows().SequenceEqual(store.Rows()),
        "API publication recovers without another report");
    Check(log.Count(message => message.Contains("synchronized")) == 2, "publication recovery logged for each host");

    // Two replacements within one filesystem tick can have the same timestamp and size.
    string file = $"client-{Convert.ToHexString(Base64Url.DecodeFromChars(id))}.json";
    var stamp = DateTime.UtcNow;
    foreach (string label in new[] { "Web", "App" })
    {
        store.SetLabel(id, label);
        File.SetLastWriteTimeUtc(Path.Combine(directory, "clients", file), stamp);
        File.SetLastWriteTimeUtc(Path.Combine(rows, file), stamp);
        Check(store.Hosts().Single(h => h.Id == id).Label == label &&
            store.Rows().Single(r => r.ClientId == id).ClientLabel == label &&
            api.PublishedRows().Single(r => r.ClientId == id).ClientLabel == label,
            "rapid same-size replacement updates host, dashboard and API caches");
    }
    Directory.Move(rows, rows + ".away");
    clock.UtcNow += TimeSpan.FromMinutes(1);
    Check(Submit(store, signer, id, new Report(id, clock.UtcNow, Nonce(), "2.7.1", [row])),
        "existing host can report during another outage");
    Directory.Move(rows + ".away", rows);
    new CollectorStore(directory, clock).Revoke(id);
    store.RetryPublications(CancellationToken.None);
    Check(store.Hosts().Single().Id == managed && store.Rows().Single().ClientId == managed &&
        api.PublishedRows().SequenceEqual(store.Rows()), "retry after revoke cannot restore deleted rows");
}

static void CheckRevocation(string directory)
{
    var clock = new TestClock();
    var store = new CollectorStore(directory, clock);
    store.Initialize(51877);
    using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    foreach (bool holdRow in new[] { true, false })
    {
        string id = store.IssueKey().Split('.')[2];
        Check(Submit(store, signer, id, new Report(id, clock.UtcNow, Nonce(), "2.7.0",
            [new CertificateRow("one.example", clock.UtcNow.AddDays(1), "RSA 2048", "dns-01")])),
            "report before partial revoke");
        string suffix = Convert.ToHexString(Base64Url.DecodeFromChars(id)) + ".json";
        string row = Path.Combine(directory, "rows", "client-" + suffix);
        string queue = Path.Combine(directory, "state", "commands-" + suffix);
        if (!holdRow) File.WriteAllText(queue, """{"NextSequence":1,"Commands":[]}""");
        Check(store.GetKey(id) != null, "cached access before partial revoke");
        if (OperatingSystem.IsWindows())
        {
            using var held = File.OpenRead(holdRow ? row : queue);
            Test.Reject<IOException>(() => store.Revoke(id), "revoke reports a locked " + (holdRow ? "row" : "queue"));
            Check(store.GetKey(id) == null, "partial revoke immediately clears cached access");
        }
        else
        {
            // Unix permits unlinking an open file. Recreate the equivalent interrupted state.
            File.Delete(Path.Combine(directory, "clients", "client-" + suffix));
            if (!holdRow) File.Delete(row);
        }
        Check(File.Exists(holdRow ? row : queue), "interrupted revoke leaves work to retry");
        store.Revoke(id);
        Check(store.GetKey(id) == null && !File.Exists(row) && !File.Exists(queue) &&
            new CollectorStore(directory, clock).GetKey(id) == null, "retry completes interrupted revocation");
        Reject(() => store.Revoke(id), "fully removed client is unknown");
    }
}

static async Task CheckProcesses(string directory)
{
    async Task<string> Execute(params string[] args) => await Exit(0, args);

    async Task<string> Exit(int code, params string[] args)
    {
        var info = new ProcessStartInfo("dotnet")
        {
            CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
            UseShellExecute = false
        };
        Test.Collector(info);
        foreach (var arg in args) info.ArgumentList.Add(arg);
        info.ArgumentList.Add("--data");
        info.ArgumentList.Add(directory);
        using var process = Process.Start(info)!;
        var output = process.StandardOutput.ReadToEndAsync();
        await process.WaitForExitAsync();
        Check(process.ExitCode == code, "child CLI " + args[0]);
        return (await output).Trim();
    }

    foreach (string host in new[] { "127.0.0.1", "127.0.0.2", "[::1]" })
        Check(FastACME.Collector.Program.SetupTunnel(new Uri($"https://{host}:9555/setup/start?key=fixture")) ==
            $"ssh -L 9555:{host}:9555 USER@THIS-HOST", $"setup forwards to the configured loopback listener {host}");
    Check(FastACME.Collector.Program.SetupTunnel(new Uri("https://collector.example:9443/")) == null,
        "no forwarding hint for a public dashboard origin");
    await Exit(1, "migrate");
    Check(!Directory.EnumerateFileSystemEntries(directory).Any(), "migration never initializes a missing identity");
    await Execute("init", "--port", "54321");
    var store = new CollectorStore(directory);
    Check(store.Settings().Port == 54321, "configured port");
    using var certificate = store.LoadCertificate();
    Check((await Execute("server-cert")).ReplaceLineEndings() == certificate.ExportCertificatePem().ReplaceLineEndings(),
        "public PEM export");
    // Simulate the old single-folder layout, including a file that normal startup sweeps.
    string[] Snapshot() => Directory.EnumerateFileSystemEntries(directory, "*", SearchOption.AllDirectories)
        .Order(StringComparer.Ordinal).Select(path => Path.GetRelativePath(directory, path) +
            (Directory.Exists(path) ? "/" : " " + Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path))))).ToArray();
    _ = store.IssueKey("legacy");
    string client = Directory.EnumerateFiles(Path.Combine(directory, "clients"), "client-*.json").Single();
    string legacy = Path.Combine(directory, "state", Path.GetFileName(client));
    File.Move(client, legacy);
    Directory.Delete(Path.Combine(directory, "clients"));
    Directory.Delete(Path.Combine(directory, "accounts"));
    string abandoned = Path.Combine(directory, "state", ".tmp-old");
    File.WriteAllText(abandoned, "left over");
    File.SetLastWriteTimeUtc(abandoned, DateTime.UtcNow.AddHours(-1));
    string[] before = Snapshot();
    await Exit(3, "setup", "--check");
    Check(before.SequenceEqual(Snapshot()), "setup check preserves the entire legacy tree");
    await Execute("migrate");
    Check(File.Exists(client) && !File.Exists(legacy) && !File.Exists(abandoned),
        "explicit migration moves the legacy client and sweeps temporary files");
    // A 1.3 password becomes a pending account only during migration.
    var state = new StateFiles(directory);
    state.Write("dashboard.sha256", SHA256.HashData("fixture"u8));
    before = Snapshot();
    await Exit(3, "setup", "--check");
    Check(before.SequenceEqual(Snapshot()), "setup check leaves the legacy password and accounts alone");
    await Execute("migrate");
    Check(store.Accounts.Find("collector") is { Complete: false, Setup: not null }, "explicit password migration");
    string link = await Execute("setup");
    const string Start = "https://127.0.0.1:9443/setup/start?key=";
    Check(link.StartsWith(Start) && store.Accounts.FindBySetupLink(link[Start.Length..])?.Name == "collector",
        "setup link alone on standard output");
    await Exit(3, "setup", "--check");
    var created = DateTimeOffset.UtcNow;
    store.Accounts.Change("collector", account => account with
    {
        Setup = null, Password = PasswordHash.Create("fixture", created, 1000),
        Authenticator = new(OneTimeCode.NewSecret(), created, 0), Recovery = new([], created)
    });
    before = Snapshot();
    await Exit(0, "setup", "--check");
    Check(before.SequenceEqual(Snapshot()), "setup check preserves a completed administrator");
    string setup = await Execute("dashboard-key");
    Check(store.Accounts.IsSetupPassword(store.Accounts.Find("collector")!, setup), "setup password alone on standard output");
    setup = await Execute("dashboard-user", "add", "alice", "--email", "alice@example.com");
    Check(store.Accounts.IsSetupPassword(store.Accounts.Find("alice")!, setup) &&
        (await Execute("dashboard-user", "list")).Contains("alice  viewer, setup pending"), "users on the command line");
    await Execute("dashboard-user", "disable", "alice");
    Check(store.Accounts.Find("alice")!.Disabled, "user disabled on the command line");
    await Execute("dashboard-user", "remove", "alice");
    await Execute("dashboard-origin", "https://collector.example.net:9443");
    Check(store.Accounts.List().Count == 1 && store.Origin == "https://collector.example.net:9443", "user removed and address stored");
    var issued = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => Execute("key")));
    var ids = issued.Select(key => key.Split('.')[2]).ToArray();
    Check(ids.Distinct().Count() == 4 && ids.All(id => store.GetKey(id) != null), "concurrent enrollment");
    var now = DateTimeOffset.UtcNow;
    var report = new Report(ids[0], now, Nonce(), "2.5.0", []);
    bool[] racing = await Task.WhenAll(Enumerable.Range(0, 2).Select(_ => Task.Run(() =>
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return Submit(new CollectorStore(directory), key, ids[0], report with { Nonce = Nonce() });
    })));
    Check(racing.Count(value => value) == 1, "atomic first key binding");
    await Task.WhenAll(ids.Select(id => Execute("revoke", id)));
    Check(ids.All(id => new CollectorStore(directory).GetKey(id) == null), "simultaneous revocation");
}

static string Nonce() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));
static byte[] Encode(Report report) => JsonSerializer.SerializeToUtf8Bytes(report, JsonSerializerOptions.Web);
static bool Submit(CollectorStore store, ECDsa key, string id, Report report)
{
    byte[] body = Encode(report);
    return store.Accept(id, key.ExportSubjectPublicKeyInfo(), key.SignData(body, HashAlgorithmName.SHA256), body);
}

static async Task CheckDashboard(CollectorStore store, string directory, bool remote)
{
    string password = store.Accounts.ResetFirst();
    using var cert = store.LoadCertificate();
    var options = new Options("serve", directory, null, IPAddress.Loopback, 0, IPAddress.Loopback, 0, remote);
    await using var app = CollectorServer.Create(options, store, cert);
    await app.StartAsync();
    using var client = new DashboardBrowser(app, cert);
    Check((await client.Send(new(HttpMethod.Post, "/v1/report"))).Status == HttpStatusCode.NotFound, "dashboard does not take reports");
    if (remote)
    {
        Check(await client.Get("/") is { Status: HttpStatusCode.SeeOther, Location: "/login", Body: "" }, "sign-in required on loopback");
        await client.SetUp("collector", password);
    }
    else
    {
        client.Headers.Host = "example.org";
        Check((await client.Get("/")).Status == HttpStatusCode.NotFound, "foreign Host");
        client.Headers.Host = null;
        Check((await client.Get("/login")).Status == HttpStatusCode.NotFound, "no sign-in page in local mode");
    }
    var page = await client.Get("/");
    Check(page.Status == HttpStatusCode.OK && page.Response.Headers.CacheControl?.NoStore == true, "dashboard and no-store");
    if (remote)
    {
        store.Accounts.ResetFirst();
        Check((await client.Get("/")).Location == "/login", "a reset applies at once");
    }
    await app.StopAsync();
}

static void Check(bool passed, string name) => Test.Check(passed, name);

static void Reject(Action operation, string name) => Test.Reject(operation, name);

internal sealed class TestClock : TimeProvider
{
    public DateTimeOffset UtcNow { get; set; } = DateTimeOffset.UtcNow;
    public override DateTimeOffset GetUtcNow() => UtcNow;
}
