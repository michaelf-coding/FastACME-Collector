using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using FastACME.Collector;
using FastACME.Reporting;
using FastACME.Updates;

// Signed requests that update FastACME on a host or return it to the version before the last update.
internal static class HostUpdateTests
{
    private const string Passphrase = "correct horse battery";

    public static async Task Run(string directory)
    {
        Payload();
        Arguments();
        Rules(Path.Combine(directory, "rules"));
        History(Path.Combine(directory, "history"));
        Delivery(Path.Combine(directory, "delivery"));
        Downgrade(Path.Combine(directory, "downgrade"));
        DamagedQueue(Path.Combine(directory, "damaged"));
        Offline(Path.Combine(directory, "offline"));
        Several(Path.Combine(directory, "several"));
        await Site(Path.Combine(directory, "site"));
    }

    private static void Payload()
    {
        using var stream = typeof(HostUpdateTests).Assembly.GetManifestResourceStream("vectors.json")!;
        using var vectors = JsonDocument.Parse(stream);
        var at = new DateTimeOffset(2027, 1, 15, 12, 0, 0, TimeSpan.Zero);
        string client = Base64Url.EncodeToString(Convert.FromHexString(vectors.RootElement.GetProperty("clientId").GetString()!));
        Check(Encoding.UTF8.GetString(Protocol.Encode(new Command(1, client, 8, at, at.AddHours(48), "update", Version: "2.10.0"))) ==
            vectors.RootElement.GetProperty("updatePayload").GetString(), "update payload vector");
        Check(Protocol.Capability("update") == "update" && Protocol.Capability("rollback") == "update", "one capability for both");
    }

    private static void Arguments()
    {
        string id = Base64Url.EncodeToString(new byte[16]);
        Check(Options.Parse(["command", "update", id, "--ttl", "6"]) is { Action: "update", Hours: 6, Arguments.Length: 0 } &&
            Options.Parse(["command", "rollback", id, "--export", "request.json"]) is { Action: "rollback", Export: not null }, "arguments");
        foreach (string[] invalid in new string[][] { ["command", "update"], ["command", "update", "bad"],
            ["command", "update", id, "2.9.0"], ["command", "update", id, "--force"], ["command", "rollback", id, "--cert", "chain.pem"] })
            Reject(() => Options.Parse(invalid), "arguments " + string.Join(' ', invalid));
    }

    private static void Rules(string directory)
    {
        var clock = new TestClock();
        var store = Store(directory, clock);
        using var host = new Host(store, clock);
        host.Report();
        string? Blocked(UpdateState? state = null)
        {
            var target = store.UpdateTarget(store.Host(host.Id)!, state ?? store.Updates(), store.Commands(host.Id), out string? blocked);
            Check(target == null != (blocked == null), "a version or a reason");
            return blocked;
        }
        static UpdateState Latest(string version, bool oneClick = true, bool rollbackSafe = true, string from = "1.0.0",
            string? requires = null) => new(FastAcme: new ProductState().With(UpdateCheckTests.Manifest(UpdateManifest.FastAcme,
                version, oneClick: oneClick, rollbackSafe: rollbackSafe, from: from, requires: requires == null ? null
                    : new Dictionary<string, Version> { [UpdateManifest.Collector] = Version.Parse(requires) }), DateTimeOffset.UnixEpoch));

        Check(Blocked()!.Contains("is not known"), "no release known");
        Reject(() => store.QueueCommand(host.Id, "update", "", Passphrase), "no update without a known release");
        Check(Blocked(Latest("2.9.0")) == null, "update offered");
        Check(Blocked(Latest("2.8.0"))!.Contains("runs the latest"), "current host");
        Check(Blocked(Latest("3.0.0"))!.Contains("new major version"), "major version not allowed");
        Check(Blocked(Latest("2.9.0", oneClick: false))!.Contains("manual steps"), "release with manual steps");
        Check(Blocked(Latest("2.9.0", from: "2.8.1"))!.Contains("Only version 2.8.1 and later") &&
            Blocked(Latest("2.9.0", from: "2.8.0")) == null, "oldest version that can update");
        var future = Version.Parse(store.InstalledVersion.Split('-')[0]);
        Check(Blocked(Latest("2.9.0", requires: $"{future.Major + 1}.0.0"))!.Contains("Update the collector first") &&
            Blocked(Latest("2.9.0", requires: future.ToString())) == null, "collector version that the release needs");
        // A result that an earlier collector version stored has no rules.
        Check(Blocked(new(FastAcme: new(null, "2.9.0")))!.Contains("conditions of the latest release are not known"), "unknown conditions");
        var kept = Latest("2.9.0", oneClick: false).FastAcme!.With(UpdateCheckTests.Manifest(UpdateManifest.FastAcme, "2.8.5"),
            DateTimeOffset.UnixEpoch);
        Check(kept is { Latest: "2.9.0", Rules.OneClick: false }, "conditions stay with their release");

        host.Capabilities = ["renew"];
        host.Report();
        Check(Blocked(Latest("2.9.0"))!.Contains("not allowed remote updates"), "capability required");
        host.Capabilities = ["update", "update-major"];
        host.Report();
        Check(Blocked(Latest("3.0.0")) == null, "major version allowed");
        host.Version = "2.9.0-rc.1";
        host.Report();
        Check(Blocked(Latest("2.9.0")) == null, "prerelease host");
        host.Version = "unknown";
        host.Report();
        Check(Blocked(Latest("2.9.0"))!.Contains("cannot be compared"), "unknown host version");
        host.Version = "2.8.0";
        host.Capabilities = ["update"];
        host.Report();

        // The complete exchange: update, result, rollback, result.
        store.ChangeUpdates(_ => Latest("2.9.0"));
        Reject(() => store.QueueCommand(host.Id, "update", "renewal-a", Passphrase), "no renewal in an update");
        Reject(() => store.QueueCommand(host.Id, "renew", "", Passphrase), "a renewal needs its ID");
        Reject(() => store.QueueCommand(host.Id, "rollback", "", Passphrase), "nothing to undo");
        var queued = store.QueueCommand(host.Id, "update", "", Passphrase, force: true);
        Check(queued is { Sequence: 1, Action: "update", RenewalId: "", Detail: "2.9.0", PreviousVersion: "2.8.0" } &&
            store.Describe(host.Id).Contains("#1  update  2.9.0  queued"), "update queued");
        Check(Blocked()!.Contains("already open"), "one open request");
        Reject(() => store.QueueCommand(host.Id, "update", "", Passphrase), "second request");
        var command = host.Poll().Single();
        Check(command is { Action: "update", Version: "2.9.0", RenewalId: null, Force: null }, "update delivered");
        host.Finish(1, "applied", "2.9.0");
        Check(store.Commands(host.Id)!.Single().Outcome?.Status == "applied" && Rollback(store, host) == "2.8.0", "update applied");
        store.ChangeUpdates(_ => Latest("2.9.0", rollbackSafe: false));
        Check(Rollback(store, host) == null, "release that cannot be undone");
        store.ChangeUpdates(_ => Latest("2.10.0"));
        host.Capabilities = [];
        host.Report();
        Check(Rollback(store, host) == null, "rollback needs the capability");
        host.Capabilities = ["update"];
        host.Report();
        var undo = store.QueueCommand(host.Id, "rollback", "", Passphrase);
        Check(undo is { Sequence: 2, Detail: "2.8.0", PreviousVersion: null } && Blocked()!.Contains("already open") &&
            host.Poll().Single() is { Action: "rollback", Version: "2.8.0", RenewalId: null }, "rollback delivered");
        host.Finish(2, "applied", "2.8.0");
        Check(Rollback(store, host) == null && Blocked() == null, "one step back");

        // A failed or a manual update leaves nothing that the collector can undo.
        store.QueueCommand(host.Id, "update", "", Passphrase);
        host.Poll();
        host.Finish(3, "failed", "2.8.0");
        Check(Rollback(store, host) == null && Blocked() == null, "failed update can be repeated");
        store.QueueCommand(host.Id, "update", "", Passphrase);
        host.Poll();
        host.Finish(4, "applied", "2.10.0");
        Check(Rollback(store, host) == "2.8.0", "second update applied");
        host.Version = "2.11.0";
        host.Report();
        Check(Rollback(store, host) == null, "updated on the host since then");
        host.Version = "2.12.0-rc.1";
        host.Report();
        store.ChangeUpdates(_ => Latest("2.12.0"));
        Check(store.QueueCommand(host.Id, "update", "", Passphrase).PreviousVersion == null, "no return to a prerelease");
    }

    private static void History(string directory)
    {
        var clock = new TestClock();
        var store = Store(directory, clock);
        using var host = new Host(store, clock) { Version = "2.9.0", Capabilities = ["update", "renew"] };
        host.Report();
        var row = store.Rows().Single();
        host.Version = "2.9.1";
        host.Poll();
        var current = row with { FastAcmeVersion = host.Version };
        Check(store.Host(host.Id) is { FastAcmeVersion: "2.9.1" } view && view.ReceivedAt == row.LastUpdated &&
            view.SeenAt == clock.UtcNow && store.Describe(host.Id).Contains("FastACME version: 2.9.1") &&
            store.Rows().Single() == current && store.PublishedRows().Single() == current,
            "poll updates the installed version without refreshing the certificate report");
        Known(store, "2.10.0");
        var update = store.QueueCommand(host.Id, "update", "", Passphrase);
        Check(update.PreviousVersion == "2.9.1", "update records the version from the last poll");
        host.Poll();
        host.Finish(update.Sequence, "applied", "2.10.0");
        Check(Rollback(store, host) == "2.9.1", "restore the version from the last poll");

        // Even a 1.4 rewrite with identical values must supersede the richer snapshot.
        string path = Directory.GetFiles(Path.Combine(directory, "state"), "commands-*.json").Single();
        var legacy = ReadLegacy(path);
        Check(legacy is { NextSequence: 2, Commands: [{ PreviousVersion: "2.9.1", Outcome.Status: "applied" }] },
            "1.4 can read and undo an eligible update");
        File.WriteAllBytes(path, JsonSerializer.SerializeToUtf8Bytes(legacy));
        var older = new CollectorStore(directory, clock);
        Check(older.Commands(host.Id) is [{ RollbackSafe: null }] && Rollback(older, host) == "2.9.1",
            "earlier queues retain an applied update");
        for (int i = 1; i <= 33; ++i)
        {
            var renew = store.QueueCommand(host.Id, "renew", "renewal-a", Passphrase);
            store.CancelCommand(host.Id, renew.Sequence, out _);
            if (i < 31) continue;
            var reopened = new CollectorStore(directory, clock);
            var commands = reopened.Commands(host.Id)!;
            Check(commands.Count == 32 && commands[0].Sequence == (ulong)(i - 30), $"bounded history after {i} renewals");
            Check(Rollback(reopened, host) == "2.9.1", $"rollback survives {i} renewals and a restart");
        }
        Check(Rollback(store, host) == "2.9.1" &&
            store.QueueCommand(host.Id, "rollback", "", Passphrase).Detail == "2.9.1",
            "queue a rollback after the update has left the history");
    }

    private static void Delivery(string directory)
    {
        var clock = new TestClock();
        var store = Store(directory, clock);
        using var host = new Host(store, clock);
        host.Report();
        Known(store, "2.9.0");
        var update = store.QueueCommand(host.Id, "update", "", Passphrase);
        host.Version = "2.8.1";
        host.Poll();
        host.Version = "2.9.0";
        host.Poll();
        host.Finish(update.Sequence, "applied", host.Version);
        Check(Rollback(store, host) == "2.8.1", "first delivery captures a local change and retries keep the predecessor");

        Known(store, "2.10.0", rollbackSafe: false);
        var unsafeUpdate = store.QueueCommand(host.Id, "update", "", Passphrase);
        host.Poll();
        Known(store, "2.11.0");
        host.Finish(unsafeUpdate.Sequence, "applied", "2.10.0");
        var reopened = new CollectorStore(directory, clock);
        Check(reopened.Queue(host.Id) is { LastProgramChange: { PreviousVersion: "2.9.0", RollbackSafe: false },
            Commands: [_, { PreviousVersion: "2.9.0", RollbackSafe: false }] } && Rollback(reopened, host) == null,
            "a newer release does not lift the rollback restriction");
        string path = Directory.GetFiles(Path.Combine(directory, "state"), "commands-*.json").Single();
        Check(ReadLegacy(path).Commands is [{ PreviousVersion: "2.8.1" }, { PreviousVersion: null, Outcome.Status: "applied" }],
            "1.4 sees the refreshed predecessor only for the eligible update");
        Reject(() => store.ExportCommand(host.Id, "rollback", ""), "cannot export a rollback forbidden by the applied release");
    }

    // The strict command file schema in Collector 1.4.0.
    private sealed record LegacyQueue(ulong NextSequence, LegacyCommand[] Commands);
    private sealed record LegacyCommand(ulong Sequence, string Action, string RenewalId, DateTimeOffset IssuedAt,
        DateTimeOffset ExpiresAt, byte[] Payload, byte[] Signature, string? Detail = null, int Deliveries = 0,
        CommandOutcome? Outcome = null,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? PreviousVersion = null);

    private static LegacyQueue ReadLegacy(string path) =>
        JsonSerializer.Deserialize<LegacyQueue>(File.ReadAllBytes(path), JsonSerializerOptions.Strict)!;

    private static void Downgrade(string directory)
    {
        var clock = new TestClock();
        var store = Store(directory, clock);
        using var host = new Host(store, clock) { Capabilities = ["update", "renew"] };
        host.Report();
        Known(store, "2.9.0", rollbackSafe: false);
        var update = store.QueueCommand(host.Id, "update", "", Passphrase);
        store.QueueCommand(host.Id, "renew", "renewal-a", Passphrase);
        string state = Path.Combine(directory, "state");
        string path = Directory.GetFiles(state, "commands-*.json").Single();
        var legacy = ReadLegacy(path);
        Check(legacy is { NextSequence: 3, Commands: [{ PreviousVersion: null, Detail: "2.9.0" }, { Action: "renew" }] } &&
            legacy.Commands[0].Payload.SequenceEqual(update.Payload) && legacy.Commands[0].Signature.SequenceEqual(update.Signature),
            "1.4 can deliver the original signed update without offering rollback");

        // An older collector cancels the renewal before the first update delivery.
        legacy.Commands[1] = legacy.Commands[1] with { Outcome = new("cancelled", null, null, clock.UtcNow) };
        File.WriteAllBytes(path, JsonSerializer.SerializeToUtf8Bytes(legacy));
        Known(store, "2.10.0");
        Check(host.Poll().Single().Version == "2.9.0", "1.4 cancellation supersedes the newer queue");
        host.Finish(update.Sequence, "applied", "2.9.0");
        Check(Rollback(store, host) == null && ReadLegacy(path).Commands[0].PreviousVersion == null,
            "first delivery after a 1.4 rewrite cannot restore a prohibited rollback");

        var next = store.QueueCommand(host.Id, "update", "", Passphrase);
        host.Poll();
        Known(store, "2.10.0", rollbackSafe: false);
        host.Finish(next.Sequence, "applied", "2.10.0");
        Known(store, "2.11.0");
        Check(next is { Sequence: 3, RollbackSafe: true } && Rollback(store, host) == null &&
            ReadLegacy(path).Commands[^1].PreviousVersion == null, "both readers honor a restriction learned at completion");

        File.WriteAllText(path, """{"NextSequence":4,"Commands":null}""");
        Check(new CollectorStore(directory, clock).Commands(host.Id) == null, "invalid queue cannot reuse a stale snapshot");
        Reject(() => store.ExportCommand(host.Id, "update", ""), "invalid queue prevents a new command");
        store.Revoke(host.Id);
        Check(Directory.GetFiles(state, "commands-*").Length == 0, "revoke removes both queue formats");
    }

    // A damaged queue concerns the commands of one host. Reports and other hosts continue.
    private static void DamagedQueue(string directory)
    {
        var clock = new TestClock();
        var store = Store(directory, clock);
        var log = new List<string>();
        store.Log = (line, _) => log.Add(line);
        using var host = new Host(store, clock) { Capabilities = ["renew"] };
        using var other = new Host(store, clock) { Capabilities = ["renew"] };
        host.Report();
        other.Report();
        store.QueueCommand(host.Id, "renew", "renewal-a", Passphrase);
        string path = Directory.GetFiles(Path.Combine(directory, "state"), "commands-*.json").Single();
        byte[] saved = File.ReadAllBytes(path);
        store.QueueCommand(other.Id, "renew", "renewal-a", Passphrase);
        Check(!store.Status().Contains("invalid command queue"), "status without a damaged queue");

        File.WriteAllText(path, "{");
        log.Clear();
        host.Version = "2.9.1";
        host.Report();
        Check(host.Poll().Length == 0 && store.Host(host.Id) is { FastAcmeVersion: "2.9.1" } view && view.ReceivedAt == clock.UtcNow.AddSeconds(-1),
            "reports are accepted while the queue is damaged");
        Check(log.Count(line => line.Contains($"Commands for {host.Id} were skipped. Invalid command queue.")) == 2, "log names the host");
        Check(File.ReadAllText(path) == "{", "a damaged queue is not replaced");
        string[] status = store.Status().Split(Environment.NewLine);
        Check(status.Single(line => line.StartsWith(host.Id)).Contains($"invalid command queue (run show {host.Id})") &&
            !status.Single(line => line.StartsWith(other.Id)).Contains("invalid"), "status names the host");
        Check(store.Describe(host.Id).Contains("host.example") && store.Describe(host.Id).Contains("Commands: Invalid command queue."),
            "show describes the certificates of the host");
        string open = store.OpenCommands();
        Check(open.Contains($"{host.Id}  Invalid command queue.") && open.Contains($"{other.Id}  #1  renew"), "list continues with other hosts");
        Check(store.ClientViews().Single(v => v.Id == host.Id) is { Commands: [], Certificates.Length: 1 }, "alerts see the certificates");
        Reject(() => store.QueueCommand(host.Id, "renew", "renewal-a", Passphrase), "no new command for a damaged queue");
        Check(other.Poll().Length == 1, "commands of other hosts are delivered");

        File.WriteAllBytes(path, saved);
        Check(host.Poll() is [{ Action: "renew" }], "a restored queue is delivered");
    }

    private static void Offline(string directory)
    {
        var clock = new TestClock();
        var store = Store(directory, clock);
        using var host = new Host(store, clock);
        host.Report();
        Known(store, "2.9.0");
        string keyFile = Path.Combine(directory, "management", "management.key");
        string key = File.ReadAllText(keyFile);
        string stale = store.ExportCommand(host.Id, "update", "");
        Known(store, "2.9.1");
        Reject(() => store.ImportSignature(stale, CollectorStore.SignOffline(key, Passphrase, stale)), "export for an earlier release");
        string request = store.ExportCommand(host.Id, "update", "");
        Check(CollectorStore.DescribeRequest(request).Contains("\"version\":\"2.9.1\""), "description names the version");
        Check(store.ImportSignature(request, CollectorStore.SignOffline(key, Passphrase, request)) is
            { Action: "update", Detail: "2.9.1", PreviousVersion: "2.8.0" } && host.Poll().Single().Version == "2.9.1", "import");
    }

    private static void Several(string directory)
    {
        var clock = new TestClock();
        var store = Store(directory, clock);
        using var first = new Host(store, clock);
        using var second = new Host(store, clock) { Capabilities = ["renew"] };
        first.Report();
        second.Report();
        Known(store, "2.9.0");
        string unknown = Base64Url.EncodeToString(new byte[16]);
        var version = new Version(2, 9, 0);
        Test.Reject<PassphraseException>(() => store.QueueUpdates([first.Id], version, "wrong"), "wrong passphrase");
        Check(store.Commands(first.Id)!.Count == 0, "nothing queued with a wrong passphrase");
        var results = store.QueueUpdates([second.Id, unknown, first.Id], version, Passphrase, TimeSpan.FromHours(3));
        Check(results.Count == 3 && results[0] is { Command: null, Problem: not null } && results[1] is { Command: null, Problem: not null } &&
            results[2] is { Problem: null, Command.Detail: "2.9.0" } && first.Poll().Single().Action == "update", "one refusal does not stop the others");
    }

    private static async Task Site(string directory)
    {
        var clock = new TestClock();
        var storeClock = new CallbackClock(clock);
        var dashboardClock = new CallbackClock(clock);
        var store = Store(directory, storeClock);
        string setup = store.Accounts.ResetFirst();
        store.SetDashboardAuth("password");
        store.SetDashboardActions(true);
        using var web = new Host(store, clock, "Web <1>");
        using var mail = new Host(store, clock, "Mail");
        using var plain = new Host(store, clock, "Plain") { Capabilities = ["renew"] };
        foreach (var host in new[] { web, mail, plain })
            host.Report();

        using var certificate = store.LoadCertificate();
        var log = new List<string>();
        var options = new Options("serve", directory, null, IPAddress.Loopback, 0, IPAddress.Loopback, 0, false);
        var checker = new UpdateChecker(store, clock, _ => { }, (product, _) => Task.FromResult(UpdateCheckTests.Manifest(product, "2.9.0")), "2.9.0");
        await using var app = CollectorServer.Create(options, store, certificate, null, (line, _) => { lock (log) log.Add(line); }, dashboardClock,
            updates: checker);
        await app.StartAsync();
        using var user = new DashboardBrowser(app, certificate);
        await user.SetUp("collector", setup, clock);
        async Task<string> Get(string path) => (await user.Get(path)).Body;

        Check(!(await Get("/hosts")).Contains("Update hosts") && (await Get("/update")).Contains("No update to install"), "nothing to update");
        await checker.CheckAsync(CancellationToken.None);
        string page = await Get("/hosts");
        Check(page.Contains("href=\"/update\">Update hosts") && page.Contains($"href=\"/update?client={web.Id}\"") &&
            page.Contains("3 hosts run an older FastACME version") && page.Contains(">Updates</span>") && page.Contains(">Renewals</span>"),
            "updates on the host list");
        page = await Get("/settings");
        Check(page.Contains("<dt>Hosts allowing updates</dt><dd>2 of 3</dd>") && page.Contains("href=\"/update\">Update hosts"), "settings");
        page = await Get("/update");
        Check(page.Contains("Update to FastACME 2.9.0") && page.Contains("releases/tag/v2.9.0") && page.Contains("Web &lt;1&gt;") &&
            Regex.IsMatch(page, $"name=\"client-{Regex.Escape(web.Id)}\" value=1 checked") &&
            Regex.IsMatch(page, $"name=\"client-{Regex.Escape(plain.Id)}\" value=1 disabled") &&
            page.Contains("This host has not allowed remote updates."), "update page");
        page = await Get("/update?client=" + mail.Id);
        Check(page.Contains("Mail") && !page.Contains("Web &lt;1&gt;"), "page for one host");
        Check(page.Contains("<p class=warn>Back up the FastACME configuration folder") && page.Contains("Reporting pauses") &&
            !page.Contains("Rollback is unavailable"), "a rollback-safe release still warns about backup and downtime");
        Known(store, "2.9.0", rollbackSafe: false);
        page = await Get("/update");
        Check(page.Contains("Rollback is unavailable after this update") && !page.Contains("restores the previous") &&
            page.IndexOf("Rollback is unavailable", StringComparison.Ordinal) < page.IndexOf("name=passphrase", StringComparison.Ordinal) &&
            page.Contains("Queue update</button>"), "warn before signing for a release that disallows rollback");
        page = await Get("/update?client=" + plain.Id);
        Check(!page.Contains("Queue update</button>") && !page.Contains("Back up the FastACME configuration folder"),
            "no confirmation for a blocked host");
        Known(store, "2.9.0");
        page = await Get("/host?client=" + web.Id);
        Check(page.Contains($"/update?client={web.Id}&amp;from=host\">Update this host") && !page.Contains("Return to version"), "host page");
        Check((await Get("/host?client=" + plain.Id)).Contains("This host has not allowed remote updates."), "reason on the host page");

        Task<Answer> Update(string version, string passphrase, params Host[] hosts) => user.Submit("/update", "/update",
            [("version", version), ("passphrase", passphrase), ("ttl", "24"), .. hosts.Select(host => ("client-" + host.Id, "1"))]);
        Check((await Update("2.9.0", "not the passphrase", web)).Status == HttpStatusCode.Forbidden, "wrong passphrase");
        Check((await Update("2.9.0", "", web)).Status == HttpStatusCode.BadRequest, "missing passphrase");
        Check((await Update("2.9.0", Passphrase)) is { Status: HttpStatusCode.BadRequest } none && none.Body.Contains("Select at least one host."),
            "no host selected");
        Check((await Update("2.8.9", Passphrase, web)) is { Status: HttpStatusCode.Conflict } changed &&
            changed.Body.Contains("has changed since this page was opened"), "another release than the page showed");
        Check((await user.Post("/update", new() { ["version"] = "2.9.0", ["passphrase"] = Passphrase, ["ttl"] = "24",
            ["client-" + web.Id] = "1", ["csrf"] = "x" })).Status == HttpStatusCode.Forbidden, "form token required");
        Check(new[] { web, mail, plain }.All(host => store.Commands(host.Id)!.Count == 0), "refused updates queue nothing");

        var partial = await Update("2.9.0", Passphrase, web, plain);
        Check(partial.Status == HttpStatusCode.Conflict && partial.Body.Contains("1 of 2 updates were queued.") &&
            partial.Body.Contains("Plain: ") && store.Commands(web.Id)!.Single() is { Action: "update", Detail: "2.9.0" } queued &&
            queued.ExpiresAt - queued.IssuedAt == TimeSpan.FromHours(24), "partial result");
        Check(await Update("2.9.0", Passphrase, mail) is { Status: HttpStatusCode.SeeOther, Location: "/hosts?done=update-queued" } &&
            (await Get("/hosts?done=update-queued")).Contains("Update request queued."), "update queued");
        page = await Get("/host?client=" + web.Id);
        Check(page.Contains("FastACME update to 2.9.0") && page.Contains("already open") && page.Contains("action=\"/cancel\""), "open request");
        Check((await user.Submit("/host?client=" + mail.Id, "/cancel", ("client", mail.Id), ("sequence", "1"), ("from", "host"))).Location ==
            $"/host?client={mail.Id}&done=cancelled" && store.Commands(mail.Id)!.Single().Outcome?.Status == "cancelled", "cancelled");

        web.Poll();
        web.Finish(1, "applied", "2.9.0");
        page = await Get("/host?client=" + web.Id);
        Check(page.Contains($"href=\"/rollback?client={web.Id}\">Return to version 2.8.0"), "rollback offered");
        string form = "/rollback?client=" + web.Id;
        Check((await Get(form)).Contains("Return to FastACME 2.8.0?") &&
            (await Get("/rollback?client=" + mail.Id)).Contains("cannot return to a previous version"), "rollback page");
        Task<Answer> Undo(string version, string passphrase) => user.Submit(form, "/rollback", ("client", web.Id), ("version", version),
            ("passphrase", passphrase), ("ttl", "48"));
        Check((await Undo("2.8.0", "not the passphrase")).Status == HttpStatusCode.Forbidden &&
            (await Undo("2.7.0", Passphrase)).Status == HttpStatusCode.Conflict && store.Commands(web.Id)!.Count == 1, "refused rollback");
        Check((await Undo("2.8.0", Passphrase)).Location == $"/host?client={web.Id}&done=rollback-queued" &&
            store.Commands(web.Id)![^1] is { Action: "rollback", Detail: "2.8.0" } &&
            (await Get("/host?client=" + web.Id)).Contains("Return to FastACME 2.8.0"), "rollback queued");

        using var first = new Host(store, clock, "Web");
        using var second = new Host(store, clock, "Web");
        first.Report();
        second.Report();
        var namesakes = new[] { first, second }.OrderBy(host => host.Id, StringComparer.Ordinal).ToArray();
        page = await Get("/update");
        Check(namesakes.All(host => page.Contains($"<label class=choice><input type=checkbox name=\"client-{host.Id}\" value=1 checked>" +
            $"<span><bdi>Web</bdi> <code>{host.Id[..8]}</code>")), "update labels distinguish hosts with the same name and version");
        Check((await Update("2.9.0", Passphrase, namesakes[1])).Status == HttpStatusCode.SeeOther &&
            store.Commands(namesakes[0].Id) is [] && store.Commands(namesakes[1].Id) is [{ Action: "update" }],
            "only the second Web host receives an update");

        // Without the private key on this host the page explains the way over the command line.
        string keyFile = Path.Combine(directory, "management", "management.key");
        File.Move(keyFile, keyFile + ".away");
        page = await Get("/update");
        Check(page.Contains("signs requests offline") && !page.Contains("name=passphrase") &&
            (await user.Submit("/settings", "/update", ("version", "2.9.0"), ("passphrase", Passphrase), ("ttl", "24"),
                ("client-" + mail.Id, "1"))).Status == HttpStatusCode.Conflict, "offline signing");
        File.Move(keyFile + ".away", keyFile);

        var invited = await user.Submit("/settings/users/add", "/settings/users/add", ("username", "viewer"), ("email", ""), ("role", "viewer"));
        using var viewer = new DashboardBrowser(app, certificate);
        await viewer.SetUp("viewer", Regex.Match(invited.Body, ">([A-Za-z0-9_-]{43})<").Groups[1].Value, clock);
        page = (await viewer.Get("/hosts")).Body;
        Check(!page.Contains("Update hosts") && !page.Contains("/update?client=") &&
            (await viewer.Get("/update")).Status == HttpStatusCode.Forbidden && (await viewer.Get(form)).Status == HttpStatusCode.Forbidden &&
            !(await viewer.Get("/host?client=" + web.Id)).Body.Contains("/rollback"), "viewers cannot update hosts");

        lock (log)
            Check(log.Any(line => line.Contains($"command 1 (update to 2.9.0) queued for {web.Id} by collector from ")) &&
                log.Any(line => line.Contains($"command 2 (rollback to 2.8.0) queued for {web.Id} by collector from ")) &&
                !log.Any(line => line.Contains(Passphrase)), "requests logged");
        // After planning has read the queue, publish a new release when signing checks its pause.
        plain.Capabilities = ["update"];
        plain.Report();
        string token = await user.Token("/update");
        storeClock.Next = () => dashboardClock.Next = () => Known(store, "2.10.0");
        var race = await user.Post("/update", new()
        {
            ["csrf"] = token, ["version"] = "2.9.0", ["passphrase"] = Passphrase, ["ttl"] = "24",
            ["client-" + mail.Id] = "1", ["client-" + plain.Id] = "1"
        });
        Check(race.Status == HttpStatusCode.Conflict && race.Body.Contains("Update to FastACME 2.10.0") &&
            race.Body.Contains("has changed since this page was opened") && store.Commands(mail.Id)!.Count == 1 &&
            store.Commands(plain.Id)!.Count == 0, "release changed during signing queues nothing for any selected host");

        // The host may also finish a different update while a rollback waits to be signed.
        using var changing = new Host(store, clock);
        changing.Report();
        void Apply(string version)
        {
            Known(store, version);
            var update = store.QueueCommand(changing.Id, "update", "", Passphrase);
            changing.Poll();
            changing.Finish(update.Sequence, "applied", version);
        }
        Apply("2.10.0");
        token = await user.Token("/rollback?client=" + changing.Id);
        storeClock.Next = () => dashboardClock.Next = () => Apply("2.11.0");
        var stale = await user.Post("/rollback", new()
        {
            ["csrf"] = token, ["client"] = changing.Id, ["version"] = "2.8.0", ["passphrase"] = Passphrase, ["ttl"] = "24"
        });
        Check(stale.Status == HttpStatusCode.Conflict && stale.Body.Contains("Return to FastACME 2.10.0?") &&
            store.Commands(changing.Id) is [{ Action: "update" }, { Action: "update" }],
            "a changed rollback target needs fresh confirmation");
        await app.StopAsync();
    }

    private sealed class CallbackClock(TimeProvider clock) : TimeProvider
    {
        public Action? Next;
        public override DateTimeOffset GetUtcNow()
        {
            Interlocked.Exchange(ref Next, null)?.Invoke();
            return clock.GetUtcNow();
        }
    }

    private static CollectorStore Store(string directory, TimeProvider clock)
    {
        var store = new CollectorStore(directory, clock);
        store.Initialize(0);
        store.CreateManagementKey(Passphrase);
        return store;
    }

    private static void Known(CollectorStore store, string version, bool rollbackSafe = true) => store.ChangeUpdates(state =>
        state.With(UpdateManifest.FastAcme, new ProductState().With(
            UpdateCheckTests.Manifest(UpdateManifest.FastAcme, version, rollbackSafe: rollbackSafe), DateTimeOffset.UnixEpoch)));

    private static string? Rollback(CollectorStore store, Host host) => store.RollbackTarget(store.Host(host.Id)!);

    // A paired host that allows remote updates.
    private sealed class Host(CollectorStore store, TestClock clock, string? label = null) : IDisposable
    {
        private readonly ECDsa signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        private readonly ECDiffieHellman reply = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        private ulong last;

        public string Id { get; } = store.IssueKey(label).Split('.')[2];
        public string Version { get; set; } = "2.8.0";
        public string[] Capabilities { get; set; } = ["update"];

        public void Report() => Send("report");

        public Command[] Poll() => [.. Send("poll").Commands.Select(command => JsonSerializer.Deserialize<Command>(
            Base64Url.DecodeFromChars(command.Payload), JsonSerializerOptions.Web)!)];

        // Reports the result of a request after the restart in the given version.
        public void Finish(ulong sequence, string status, string version)
        {
            last = sequence;
            Version = version;
            Send("report", new CommandResult(sequence, status));
        }

        private ReplyBody Send(string kind, params CommandResult[] results)
        {
            clock.UtcNow += TimeSpan.FromSeconds(1);
            byte[] body = Protocol.Encode(new ManagedReport(2, kind, Id, clock.UtcNow,
                Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16)), Version,
                Base64Url.EncodeToString(ReportCipher.Point(reply)), last, Capabilities, results, [], null, kind == "poll" ? null :
                    [new("host.example", clock.UtcNow.AddDays(60), "RSA 2048", "http-01", "renewal-a")]));
            var answer = store.AcceptManaged(Id, signer.ExportSubjectPublicKeyInfo(), signer.SignData(body, HashAlgorithmName.SHA256), body);
            Check(answer != null, kind + " accepted");
            return JsonSerializer.Deserialize<ReplyBody>(answer!.Body, JsonSerializerOptions.Web)!;
        }

        public void Dispose()
        {
            signer.Dispose();
            reply.Dispose();
        }
    }

    private static void Check(bool passed, string name) => Test.Check(passed, name);

    private static void Reject(Action operation, string name) => Test.Reject(operation, name);
}
