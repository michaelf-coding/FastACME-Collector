using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using FastACME.Collector;
using FastACME.Updates;

// The daily update check: the stored result, the schedule, the dashboard and the command line.
internal static class UpdateCheckTests
{
    public static async Task Run(string directory)
    {
        Compare();
        Arguments();
        await Checker(Path.Combine(directory, "checker"));
        await Site(Path.Combine(directory, "site"));
        await PartialChecksAndEligibility(Path.Combine(directory, "eligibility"));
    }

    private static void Compare()
    {
        var state = new UpdateState(true, null, new(null, "1.5.0", "1.4.0"));
        AvailableUpdate? For(string? installed) => state.For(UpdateManifest.Collector, installed);
        Check(For("1.3.0") is { Security: true, Title: "FastACME Collector 1.5.0 (security release)" } update &&
            update.Notes == "https://github.com/michaelf-coding/FastACME-Collector/releases/tag/v1.5.0",
            "a skipped security release marks the update");
        Check(For("1.4.0") is { Security: false } && For("1.5.0-rc.1") is { Security: false }, "update without security fix");
        foreach (var installed in new[] { "1.5.0", "1.6.0", "1.6.0-rc.1", "", null, "unknown", "1.4" })
            Check(For(installed) == null, $"no update for '{installed}'");
        Check(state.For(UpdateManifest.FastAcme, "2.8.0") == null, "no result for the other product");
        Check(For("1.4.0")?.InstallBlocked?.Contains("not known") == true, "unknown release rules require another check");
        var previous = DateTimeOffset.UnixEpoch;
        var legacy = new UpdateState(true, previous.AddDays(1), new(previous, "1.5.0"));
        Check(legacy.CheckFailed(UpdateManifest.Collector), "legacy check state identifies a stale result by time");
        var seen = new ProductState().With(Manifest(UpdateManifest.FastAcme, "2.9.1", true), DateTimeOffset.UnixEpoch)
            .With(Manifest(UpdateManifest.FastAcme, "2.8.0"), DateTimeOffset.UnixEpoch);
        Check(seen is { Latest: "2.9.1", LatestSecurity: "2.9.1" }, "an older manifest does not hide a known release");
    }

    private static void Arguments()
    {
        Check(Options.Parse(["update-check"]).Arguments.Length == 0 &&
            Options.Parse(["update-check", "off"]).Arguments is ["off"], "arguments");
        foreach (string[] invalid in new string[][] { ["update-check", "yes"], ["update-check", "on", "off"],
            ["update-check", "--force"] })
            Test.Reject(() => Options.Parse(invalid), "arguments " + string.Join(' ', invalid));
    }

    private static async Task Checker(string directory)
    {
        var clock = new TestClock();
        var store = new CollectorStore(directory, clock);
        Test.Reject(() => store.ChangeUpdates(state => state), "setting before init");
        store.Initialize(0);
        Report(store, clock, "2.8.0");
        Report(store, clock, "2.9.0");
        Check(store.Updates() is { Enabled: true, AttemptedAt: null } && store.Status().Contains("Update check: on, not run yet"),
            "check on by default");

        var log = new List<string>();
        var requests = new List<string>();
        Exception? failure = null;
        string collector = "1.4.0";
        var checker = new UpdateChecker(store, clock, log.Add, (product, _) =>
        {
            requests.Add(product);
            return product == UpdateManifest.FastAcme && failure != null ? Task.FromException<UpdateManifest>(failure)
                : Task.FromResult(product == UpdateManifest.Collector ? Manifest(product, collector) : Manifest(product, "2.9.0", true));
        }, "1.3.0");
        Check(checker.Due(store.Updates()), "first check is due");
        var (state, problems) = await checker.CheckAsync(CancellationToken.None);
        Check(problems.Count == 0 && requests.SequenceEqual([UpdateManifest.Collector, UpdateManifest.FastAcme]) &&
            state.AttemptedAt == clock.UtcNow && new CollectorStore(directory, clock).Updates() == state, "result stored");
        Check(log.Count == 2 && log[0].StartsWith("FastACME Collector 1.4.0 is available. This collector runs 1.3.0.") &&
            log[1].StartsWith("FastACME 2.9.0 (security release) is available. 1 host runs an older version."), "new releases logged");
        Check(store.OutdatedHosts(state) is [{ Host.FastAcmeVersion: "2.8.0" }], "outdated host");
        Check(store.DescribeUpdates(state, "1.3.0").Contains("Latest FastACME version: 2.9.0, 1 host runs an older version"),
            "result as text");

        clock.UtcNow = clock.UtcNow.AddHours(23.9);
        Check(!checker.Due(store.Updates()), "one check a day");
        clock.UtcNow = clock.UtcNow.AddHours(1.2);
        Check(checker.Due(store.Updates()), "next check is due");
        clock.UtcNow = clock.UtcNow.AddDays(-9);
        Check(checker.Due(store.Updates()), "check is due after the clock was set back");
        clock.UtcNow = clock.UtcNow.AddDays(10);

        log.Clear();
        collector = "1.5.0";
        failure = new HttpRequestException("name\u202E resolution\r\nfailed");
        (state, problems) = await checker.CheckAsync(CancellationToken.None);
        Check(problems is ["The update check for FastACME failed: name? resolution failed"] && log.Count == 2 &&
            state is { Collector.Latest: "1.5.0", FastAcme.Latest: "2.9.0" } && state.AttemptedAt == clock.UtcNow &&
            state.FastAcme.CheckedAt < clock.UtcNow, "one failure keeps both results");
        failure = new HttpRequestException("", null, HttpStatusCode.NotFound);
        Check((await checker.CheckAsync(CancellationToken.None)).Problems is [var missing] &&
            missing.EndsWith("has no update information."), "release without a manifest");
        failure = new UpdateManifestException("not signed");
        Check((await checker.CheckAsync(CancellationToken.None)).Problems is [var unsigned] && unsigned.EndsWith("not signed"),
            "unsigned manifest");
        failure = new TaskCanceledException();
        Check((await checker.CheckAsync(CancellationToken.None)).Problems is [var timeout] && timeout.EndsWith("timed out."),
            "timeout");

        store.ChangeUpdates(s => s with { Enabled = false });
        Check(checker.Current() == null && !checker.Due(store.Updates()) && store.Updates().Collector?.Latest == "1.5.0" &&
            store.Status().Contains("Update check: off"), "check turned off");
        int before = requests.Count;
        using (var stop = new CancellationTokenSource(TimeSpan.FromMilliseconds(100)))
            await checker.RunAsync(stop.Token);
        Check(requests.Count == before, "no request while off");
        File.WriteAllText(Path.Combine(directory, "state", "update-check.json"), "{");
        Check(store.Updates() == new UpdateState(), "damaged result");
        using (var stop = new CancellationTokenSource(TimeSpan.FromMilliseconds(500)))
            await checker.RunAsync(stop.Token);
        Check(requests.Count == before + 2 && store.Updates().Collector?.Latest == "1.5.0", "background check");

        store.IssueKey("Pending");
        Report(store, clock, "unknown");
        Report(store, clock, "2.9.0-rc.1");
        var snapshot = store.Hosts();
        Report(store, clock, "2.8.1");
        Check(store.OutdatedHosts(state, snapshot).Select(item => item.Host.FastAcmeVersion).Order(StringComparer.Ordinal)
            .SequenceEqual(["2.8.0", "2.9.0-rc.1"]), "the snapshot excludes pending, current, unknown and later hosts");
        Check(store.OutdatedHosts(state).Count == 3, "a fresh update check includes the later report");
    }

    private static async Task Site(string directory)
    {
        var clock = new TestClock();
        var store = new CollectorStore(directory, clock);
        store.Initialize(0);
        string password = store.Accounts.ResetFirst();
        string id = Report(store, clock, "2.8.0");
        Report(store, clock, "2.9.0");
        bool security = false, fail = false;
        var checker = new UpdateChecker(store, clock, _ => { }, (product, _) => fail
            ? Task.FromException<UpdateManifest>(new HttpRequestException("<offline>"))
            : Task.FromResult(Manifest(product, product == UpdateManifest.Collector ? "1.4.0" : "2.9.0", security)), "1.3.0");

        using var cert = store.LoadCertificate();
        var options = new Options("serve", directory, null, IPAddress.Loopback, 0, IPAddress.Loopback, 0, false);
        var log = new List<string>();
        await using var app = CollectorServer.Create(options, store, cert, null, (line, _) => log.Add(line), clock, updates: checker);
        await app.StartAsync();
        using var user = new DashboardBrowser(app, cert);
        async Task<string> Get(string path) => (await user.Get(path)).Body;
        Task<Answer> Post(string action, string token, DashboardBrowser? browser = null) => (browser ?? user).Post("/settings/updates",
            new() { ["csrf"] = token, ["action"] = action });
        static int Count(string text, string part) => Regex.Count(text, Regex.Escape(part));

        string page = await Get("/");
        Check(!page.Contains(" is available") && !page.Contains("class=\"update"), "nothing shown before the first check");
        await checker.CheckAsync(CancellationToken.None);
        page = await Get("/");
        Check(page.Contains("<p class=\"notice info\" role=status>FastACME Collector 1.4.0 is available. <a href=\"" +
            "https://github.com/michaelf-coding/FastACME-Collector/releases/tag/v1.4.0\">Release notes</a></p>"),
            "collector update on the read-only page");
        Check(Count(page, "<a class=\"update\"") == 1 && page.Contains(">2.9.0 available</a>"), "outdated host on the read-only page");
        Check((await Post("off", "")).Status == HttpStatusCode.NotFound, "no change from the read-only page");

        store.SetDashboardAuth("password");
        // The stored mode is read again after one second.
        await Task.Delay(1100);
        await user.SetUp("collector", password, clock);
        foreach (string path in new[] { "/", "/hosts", $"/host?client={id}" })
        {
            page = await Get(path);
            Check(page.Contains("Collector 1.4.0 is available.") && Count(page, "<a class=\"update\"") == 1, "updates on " + path);
        }
        Check(page.Contains(".update{") && !page.Contains("{{{"), "styles of the pages");
        page = await Get("/settings");
        Check(page.Contains("1 host on an older version") && page.Contains("value=off>Turn off") && page.Contains("1.3.0"),
            "settings section");
        string token = Regex.Match(page, "name=csrf value=\"([^\"]+)\"").Groups[1].Value;
        var invited = await user.Submit("/settings/users/add", "/settings/users/add", ("username", "viewer"), ("email", ""), ("role", "viewer"));
        using (var viewer = new DashboardBrowser(app, cert))
        {
            await viewer.SetUp("viewer", Regex.Match(invited.Body, ">([A-Za-z0-9_-]{43})<").Groups[1].Value, clock);
            Check((await viewer.Get("/hosts")).Body.Contains(">2.9.0 available</a>"), "viewers see updates");
            Check((await Post("off", await viewer.Token("/settings/profile"), viewer)).Status == HttpStatusCode.Forbidden &&
                store.Updates().Enabled, "administrators only");
        }
        Check((await Post("off", "wrong")).Status == HttpStatusCode.Forbidden && store.Updates().Enabled, "form token required");
        Check((await Post("other", token)).Status == HttpStatusCode.BadRequest, "unknown action");

        security = true;
        Check(await Post("check", token) is { Status: HttpStatusCode.SeeOther, Location: "/settings?done=updates-checked" },
            "check from the settings page");
        page = await Get("/");
        Check(page.Contains("<p class=\"notice\" role=status>FastACME Collector 1.4.0 (security release) is available.") &&
            page.Contains("<a class=\"update security\"") && page.Contains(">2.9.0 security update</a>"), "security release marked");
        clock.UtcNow += TimeSpan.FromMinutes(16);
        Check(await Post("off", token) is { Location: "/confirm?next=%2Fsettings" } && store.Updates().Enabled &&
            (await Post("check", token)).Location == "/settings?done=updates-checked", "only a change needs a recent sign-in");
        await user.Submit("/confirm", "/confirm", ("password", DashboardBrowser.Password), ("next", "/settings"));
        fail = true;
        Check(await Post("check", token) is { Status: HttpStatusCode.OK } failed && Count(failed.Body, "notice failed") == 2 &&
            failed.Body.Contains("&lt;offline&gt;"), "failed check shown");

        Check(await Post("off", token) is { Location: "/settings?done=updates-off" } && !store.Updates().Enabled &&
            log.Any(line => line.StartsWith("Dashboard: update check turned off by collector from ")), "turned off");
        page = await Get("/");
        Check(!page.Contains(" is available") && !page.Contains("class=\"update"), "nothing shown while off");
        Check((await Get("/settings?done=updates-off")).Contains("value=on>Turn on"), "can be turned on again");
        Check(await Post("on", token) is { Location: "/settings?done=updates-on" } && store.Updates().Enabled, "turned on");
    }

    private static async Task PartialChecksAndEligibility(string directory)
    {
        var clock = new TestClock();
        var store = new CollectorStore(directory, clock);
        store.Initialize(0);
        string password = store.Accounts.ResetFirst();
        store.SetDashboardAuth("password");
        string? offline = null;
        var collector = Manifest(UpdateManifest.Collector, "1.4.0");
        var checker = new UpdateChecker(store, clock, _ => { }, (product, _) => product == offline
            ? Task.FromException<UpdateManifest>(new HttpRequestException("offline"))
            : Task.FromResult(product == UpdateManifest.Collector ? collector : Manifest(product, "2.9.0")), "1.4.0");
        var package = new PackageInstallation("deb", directory, Path.Combine(directory, "home"));
        Directory.CreateDirectory(package.Home);
        int starts = 0;
        using var cert = store.LoadCertificate();
        var options = new Options("serve", directory, null, IPAddress.Loopback, 0, IPAddress.Loopback, 0, false);
        await using var app = CollectorServer.Create(options, store, cert, null, null, clock, updates: checker,
            install: new UpdateRequests(store, package, clock, () => ++starts > 0));
        await app.StartAsync();
        using var user = new DashboardBrowser(app, cert);
        await user.SetUp("collector", password, clock);
        string token = await user.Token("/settings");
        async Task<string> Get(string path) => (await user.Get(path)).Body;
        void CommandRefuses(string reason, IReadOnlyList<string> problems)
        {
            string? refusal = null;
            try { UpdateCommand.CheckUpdate(store.Updates(), checker.Installed, problems); }
            catch (CollectorException e) { refusal = e.Message; }
            Check(refusal?.Contains(reason) == true, "command refuses before confirmation: " + reason);
        }

        offline = UpdateManifest.FastAcme;
        var first = await checker.CheckAsync(CancellationToken.None);
        Check((await Get("/settings")).Contains("No successful check yet") &&
            store.DescribeUpdates(first.State, checker.Installed).Contains("no successful check yet"),
            "a failed initial check has no earlier result");
        offline = null;
        await checker.CheckAsync(CancellationToken.None);
        foreach (string failed in new[] { UpdateManifest.Collector, UpdateManifest.FastAcme })
        {
            var previous = clock.UtcNow;
            clock.UtcNow += TimeSpan.FromMinutes(2);
            offline = failed;
            await checker.CheckAsync(CancellationToken.None);
            bool collectorFailed = failed == UpdateManifest.Collector;
            string page = await Get("/settings");
            string Field(string label) => Regex.Match(page, $"<dt>{label}</dt><dd>(.*?)</dd>").Groups[1].Value;
            string stale = Field(collectorFailed ? "Collector version" : "Latest FastACME");
            string fresh = Field(collectorFailed ? "Latest FastACME" : "Collector version");
            Check(Field("Last attempt").Contains(Dashboard.Iso(clock.UtcNow)) &&
                stale.Contains("Stale") && stale.Contains(Dashboard.Iso(previous)) && !stale.Contains("Up to date") &&
                !fresh.Contains("Stale") && fresh.Contains(Dashboard.Iso(clock.UtcNow)) && (collectorFailed || fresh.Contains("Up to date")),
                "settings distinguish last success from failed attempt for " + failed);
            string text = store.DescribeUpdates(store.Updates(), checker.Installed);
            Check(text.Contains($"last attempt {clock.UtcNow:O}") && text.Contains($"last successful check {previous:O}") &&
                text.Contains($"last successful check {clock.UtcNow:O}") && Regex.Count(text, "stale") == 1 &&
                text.Contains("up to date") != collectorFailed, "command shows partial results for " + failed);
        }

        collector = Manifest(UpdateManifest.Collector, "1.5.0");
        var partial = await checker.CheckAsync(CancellationToken.None);
        Check(partial.Problems.Count == 1 && UpdateCommand.CheckUpdate(partial.State, checker.Installed, partial.Problems) != null &&
            (await Get("/settings/update")).Contains("Install update</button>"), "a FastACME failure does not block a Collector update");
        // A failed retry can share a timestamp with the preceding success.
        offline = UpdateManifest.Collector;
        var response = await user.Post("/settings/updates", new() { ["csrf"] = token, ["action"] = "check" });
        Check(response.Body.Contains("Stale") && !response.Body.Contains(">Install</a>") &&
            !(await Get("/settings/update")).Contains("Install update</button>"), "failed retry removes the cached install offer");
        CommandRefuses("offline", ["Collector offline"]);

        offline = null;
        foreach (var (release, reason) in new[]
        {
            (Manifest(UpdateManifest.Collector, "1.5.0", oneClick: false), "needs manual steps"),
            (Manifest(UpdateManifest.Collector, "1.5.0", rollbackSafe: false), "needs manual steps"),
            (Manifest(UpdateManifest.Collector, "1.5.0", from: "1.4.5"), "Update to 1.4.5 first")
        })
        {
            collector = release;
            var check = await checker.CheckAsync(CancellationToken.None);
            CommandRefuses(reason, check.Problems);
            string notice = await Get("/");
            string settings = await Get("/settings");
            string install = await Get("/settings/update");
            Check(notice.Contains("1.5.0 is available") && !notice.Contains(">Install</a>") &&
                settings.Contains(reason) && !settings.Contains(">Install</a>") &&
                install.Contains("Automatic update unavailable") && install.Contains(reason) &&
                !install.Contains("Install update</button>"), "dashboard explains " + reason);
        }
        await user.Post("/settings/update", new() { ["csrf"] = token, ["version"] = "1.5.0" });
        Check(starts == 0 && store.UpdateRequested() == null, "a previously offered release now requires a manual step");
    }

    internal static UpdateManifest Manifest(string product, string version, bool security = false,
        IReadOnlyList<UpdateFile>? files = null, bool oneClick = true, bool rollbackSafe = true, string from = "1.0.0",
        IReadOnlyDictionary<string, Version>? requires = null) => new()
    {
        Product = product, Version = Version.Parse(version), Published = DateTimeOffset.UnixEpoch, Notes = "", Security = security,
        OneClick = oneClick, RollbackSafe = rollbackSafe, MinUpdateFrom = Version.Parse(from), Requires = requires ?? new Dictionary<string, Version>(),
        Files = files ?? [], Sha256 = ""
    };

    private static string Report(CollectorStore store, TestClock clock, string version)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string id = store.IssueKey().Split('.')[2];
        byte[] body = Protocol.Encode(new Report(id, clock.UtcNow, Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16)),
            version, [new("host.example", clock.UtcNow.AddDays(60), "RSA 2048", "http-01")]));
        Check(store.Accept(id, key.ExportSubjectPublicKeyInfo(), key.SignData(body, HashAlgorithmName.SHA256), body),
            "report from " + version);
        return id;
    }

    private static void Check(bool passed, string name) => Test.Check(passed, name);
}
