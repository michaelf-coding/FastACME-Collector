using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using FastACME.Collector;
using FastACME.Updates;

// Installing a collector release: the update service with stand-ins for GitHub and the package manager,
// the requests of the running collector and the update page.
internal static partial class SelfUpdateTests
{
    public static async Task Run(string directory)
    {
        await Install(Path.Combine(directory, "install"));
        await Readiness(Path.Combine(directory, "readiness"));
        await Recovery(Path.Combine(directory, "recovery"));
        await Cleanup(Path.Combine(directory, "cleanup"));
        await Failures(Path.Combine(directory, "failures"));
        await Refusals(Path.Combine(directory, "refusals"));
        await Interruption(Path.Combine(directory, "interruption"));
        await Rollback(Path.Combine(directory, "rollback"));
        await Requests(Path.Combine(directory, "transactions"));
        Progress(Path.Combine(directory, "progress"));
        await Command();
        await Site(Path.Combine(directory, "site"));
    }

    private static async Task Install(string directory)
    {
        var test = new Fixture(directory);
        var request = test.Request("1.5.0");
        var result = await test.Run(request);
        Check(result is { Outcome: UpdateOutcome.Updated, From: "1.4.0", To: "1.5.0" } && result == test.Package.Result() &&
            result.RequestId == request.Id, "update installed");
        Check(test.Host.Calls.SequenceEqual(["before", "install 1.5.0", "after"]) && !File.Exists(test.Package.JournalFile), "steps");
        Check(test.Packages().SequenceEqual(["collector-1.4.0", "collector-1.5.0"]), "both packages kept");
        Check(await test.Run(request) == null, "a request is used once");

        // The package of the installed version is already there.
        test.Releases.Requests.Clear();
        test.Releases.Add("1.6.0");
        Check(await test.Run(test.Request("1.6.0")) is { Outcome: UpdateOutcome.Updated, From: "1.5.0" } &&
            test.Releases.Requests.SequenceEqual(["latest", "collector-1.6.0"]), "kept package reused");
        Check(test.Packages().SequenceEqual(["collector-1.5.0", "collector-1.6.0"]), "older package deleted");

        test.Host.Active = false;
        test.Host.Starts = false;
        test.Releases.Add("1.7.0");
        Check(await test.Run(test.Request("1.7.0")) is { Outcome: UpdateOutcome.Updated }, "a stopped service is not required to start");
    }

    private static async Task Readiness(string directory)
    {
        var slow = new Fixture(Path.Combine(directory, "slow"));
        slow.Host.InstallTime = TimeSpan.FromSeconds(91);
        Check(await slow.Run(slow.Request("1.5.0")) is { Outcome: UpdateOutcome.Updated } && slow.Host.Installed == "1.5.0",
            "a slow package still gets a readiness check");

        foreach (var signal in new[] { "silent", "stale" })
        {
            var test = new Fixture(Path.Combine(directory, signal));
            test.Host.InstallTime = TimeSpan.FromSeconds(80);
            test.Host.ProbeTime = TimeSpan.FromSeconds(15);
            if (signal == "silent")
                test.Host.Silent = "1.5.0";
            else
                test.Host.Stale = "1.5.0";
            Check(await test.Run(test.Request("1.5.0")) is { Outcome: UpdateOutcome.Restored } result &&
                result.Reason!.Contains("did not become ready") && test.Host.Installed == "1.4.0" &&
                test.Clock.Delays >= TimeSpan.FromSeconds(90 + 10),
                "the readiness timeout starts after the version check and restore gets a fresh wait: " + signal);
        }
    }

    private static async Task Recovery(string directory)
    {
        foreach (bool rollback in new[] { false, true })
        foreach (bool active in new[] { false, true })
        {
            string name = (rollback ? "rollback" : "upgrade") + (active ? "-active" : "-stopped");
            var test = new Fixture(Path.Combine(directory, name));
            if (rollback)
                await test.Run(test.Request("1.5.0"));
            test.Host.Active = test.Host.Starts = active;
            test.Host.FailInstall = "*";
            var request = test.Request(rollback ? "1.4.0" : "1.5.0") with { Rollback = rollback };
            if (rollback)
                UpdateFiles.Write(test.Package.RequestFile, request);
            Check(await test.Run(rollback ? null : request) is { Outcome: UpdateOutcome.Broken } &&
                File.Exists(test.Package.JournalFile), "journal left after both installs failed: " + name);
            test.Host.FailInstall = null;
            if (active)
            {
                test.Host.Active = test.Host.Starts = false;
                Check(await test.Run(null) is { Outcome: UpdateOutcome.Broken } && File.Exists(test.Package.JournalFile),
                    "the installed version alone cannot confirm recovery: " + name);
                test.Host.Active = test.Host.Starts = true;
                test.Host.Crashes = "1.4.0";
                Check(await test.Run(null) is { Outcome: UpdateOutcome.Broken } && File.Exists(test.Package.JournalFile),
                    "recovery needs a stable service: " + name);
                test.Host.Crashes = null;
            }
            var result = await test.Run(null);
            Check(result?.Outcome == (rollback ? UpdateOutcome.RolledBack : UpdateOutcome.Restored) &&
                result.RequestId == request.Id && test.Host.Installed == "1.4.0" && test.Host.Active == active &&
                !File.Exists(test.Package.JournalFile) && !File.Exists(test.Package.PreviousFile), "recovered: " + name);
        }
    }

    private static async Task Cleanup(string directory)
    {
        var test = new Fixture(Path.Combine(directory, "host"));
        UpdateResult? recorded = null;
        test.Host.OnAfterChanges = () =>
        {
            recorded = test.Package.Result();
            throw new IOException("cleanup failed");
        };
        var result = await test.Run(test.Request("1.5.0"));
        Check(result is { Outcome: UpdateOutcome.Updated } && result == recorded && result == test.Package.Result() &&
            test.Log.Any(line => line.Contains("cleanup failed")), "success recorded before cleanup and cleanup failure logged");
        var refused = await test.Run(test.Request("1.6.0"));
        test.Host.OnAfterChanges = null;
        test.Host.Calls.Clear();
        Check(refused is { Outcome: UpdateOutcome.Refused } && await test.Run(null) == null &&
            test.Package.Result() == refused && test.Host.Calls.SequenceEqual(["after"]),
            "deferred cleanup survives an unrelated refusal and leaves its result intact");

        // A restart just after the result was saved can leave both the result and the journal.
        var committed = new Fixture(Path.Combine(directory, "committed"));
        var request = committed.Request("1.5.0");
        result = await committed.Run(request);
        UpdateFiles.Write(committed.Package.JournalFile, new UpdateJournal(request.Id, "1.4.0", "1.5.0", "collector-1.4.0", true));
        committed.Host.Calls.Clear();
        Check(await committed.Run(null) == result && committed.Host.Calls.SequenceEqual(["after"]) &&
            committed.Host.Installed == "1.5.0" && !File.Exists(committed.Package.JournalFile),
            "a committed update is never undone by cleanup on restart");

        committed.Host.OnAfterChanges = () => throw new IOException("cleanup failed");
        UpdateFiles.Write(committed.Package.RequestFile, committed.Request("1.4.0") with { Rollback = true });
        Check(await committed.Run(null) is { Outcome: UpdateOutcome.RolledBack } && File.Exists(committed.Package.PreviousFile),
            "rollback cleanup can be deferred");
        committed.Host.OnAfterChanges = null;
        var replacement = new PreviousVersion("1.5.0", "collector-1.5.0", "1.6.0", "collector-1.6.0");
        UpdateFiles.Write(committed.Package.PreviousFile, replacement);
        Check(await committed.Run(null) == null && UpdateFiles.Read<PreviousVersion>(committed.Package.PreviousFile) == replacement,
            "deferred rollback cleanup leaves a later backup intact");

        // Windows prevents deletion of an open file unless the reader shares delete access.
        if (!OperatingSystem.IsWindows())
            return;
        var locked = new Fixture(Path.Combine(directory, "locked"));
        await locked.Run(locked.Request("1.5.0"));
        locked.Releases.Add("1.6.0");
        string obsolete = Path.Combine(locked.Package.Packages, "collector-1.4.0");
        using (File.OpenRead(obsolete))
        {
            result = await locked.Run(locked.Request("1.6.0"));
            Check(result is { Outcome: UpdateOutcome.Updated, To: "1.6.0" } && result == locked.Package.Result() &&
                File.Exists(obsolete) && !File.Exists(locked.Package.JournalFile), "a locked old package cannot undo the update");
        }
        Check(await locked.Run(null) == null && locked.Package.Result() == result &&
            locked.Packages().SequenceEqual(["collector-1.5.0", "collector-1.6.0"]), "obsolete package deletion retried");
        using (File.OpenRead(locked.Package.PreviousFile))
        {
            UpdateFiles.Write(locked.Package.RequestFile, locked.Request("1.5.0") with { Rollback = true });
            result = await locked.Run(null);
            Check(result is { Outcome: UpdateOutcome.RolledBack, To: "1.5.0" } && result == locked.Package.Result() &&
                File.Exists(locked.Package.PreviousFile), "a locked backup record cannot undo the rollback");
        }
        Check(await locked.Run(null) == null && locked.Package.Result() == result &&
            !File.Exists(locked.Package.PreviousFile), "backup record deletion retried");
    }

    private static async Task Failures(string directory)
    {
        foreach (var (name, change, reason) in new (string, Action<FakeHost>, string)[]
        {
            ("package", host => host.FailInstall = "1.5.0", "dpkg failed"),
            ("program", host => host.Reported["1.5.0"] = null, "Version 1.5.0 does not start."),
            ("version", host => host.Reported["1.5.0"] = "1.4.9", "reports version 1.4.9"),
            ("service", host => host.Silent = "1.5.0", "did not become ready"),
            ("crash", host => host.Crashes = "1.5.0", "stopped after it was started")
        })
        {
            var test = new Fixture(Path.Combine(directory, name));
            change(test.Host);
            var result = await test.Run(test.Request("1.5.0"));
            Check(result is { Outcome: UpdateOutcome.Restored, From: "1.4.0", To: "1.5.0" } && result.Reason!.Contains(reason) &&
                test.Host.Installed == "1.4.0" && test.Host.Active && !File.Exists(test.Package.JournalFile), "restored after a failure: " + name);
            Check(!File.Exists(test.Package.PreviousFile), "nothing to roll back to: " + name);
        }

        var restarted = new Fixture(Path.Combine(directory, "restarted"));
        restarted.Host.Restarts = "1.5.0";
        Check(await restarted.Run(restarted.Request("1.5.0")) is { Outcome: UpdateOutcome.Updated }, "a service that starts twice is accepted");

        var broken = new Fixture(Path.Combine(directory, "both"));
        broken.Host.FailInstall = "*";
        Check(await broken.Run(broken.Request("1.5.0")) is { Outcome: UpdateOutcome.Broken } both && both.Reason!.Contains("1.4.0 could not be restored") &&
            File.Exists(broken.Package.JournalFile), "a failed restoration is tried again later");
        broken.Host.FailInstall = null;
        Check(await broken.Run(null) is { Outcome: UpdateOutcome.Restored } && broken.Host.Installed == "1.4.0", "restored by the next start");
    }

    private static async Task Refusals(string directory)
    {
        int number = 0;
        async Task Refused(string reason, Action<Fixture> change, string version = "1.5.0")
        {
            var test = new Fixture(Path.Combine(directory, $"{++number}"));
            change(test);
            var result = await test.Run(test.Request(version));
            Check(result is { Outcome: UpdateOutcome.Refused } && result.Reason!.Contains(reason) && test.Host.Calls.Count == 0,
                "refused: " + reason);
        }
        await Refused("is the latest release", test => test.Releases.Latest = "1.4.0", "1.4.0");
        await Refused("is the latest release", test => { test.Releases.Add("1.3.0"); test.Releases.Latest = "1.3.0"; }, "1.3.0");
        await Refused("The latest release is 1.5.0 and not 1.4.5", _ => { }, "1.4.5");
        await Refused("needs manual steps", test => test.Releases.Change("1.5.0", oneClick: false));
        await Refused("needs manual steps", test => test.Releases.Change("1.5.0", rollbackSafe: false));
        await Refused("Update to 1.4.5 first", test => test.Releases.Change("1.5.0", from: "1.4.5"));
        await Refused("does not match the signed", test => test.Releases.Content["collector-1.5.0"] = "changed content!");
        await Refused("does not match the signed", test => test.Releases.Content["collector-1.5.0"] = "short");
        await Refused("does not match the signed", test => test.Releases.Content["collector-1.4.0"] += "longer");
        await Refused("package of the installed version 1.4.0 is not available", test => test.Releases.Content.Remove("collector-1.4.0"));
        await Refused("has no package for this installation", test => test.Releases.Kind = "archive");
        await Refused("is not a release", test => test.Host.Installed = "1.5.0-rc.1");
        await Refused("offline", test => test.Releases.Failure = new HttpRequestException("offline"));

        // The program folder cannot be trusted. Nothing is downloaded or installed until it can.
        const string problem = "The folder is not protected.";
        var folder = new Fixture(Path.Combine(directory, "folder"));
        Check(await folder.Run(folder.Request("1.5.0"), problem) is { Outcome: UpdateOutcome.Refused, Reason: problem } &&
            folder.Host.Calls.Count == 0 && folder.Releases.Requests.Count == 0, "refused: program folder");
        var interrupted = new UpdateJournal(folder.LastRequest!.Id, "1.4.0", "1.5.0", "collector-1.4.0");
        UpdateFiles.Write(folder.Package.JournalFile, interrupted);
        var waiting = folder.Request("1.5.0");
        Check(await folder.Run(waiting, problem) == null && folder.Host.Calls.Count == 0 && File.Exists(folder.Package.JournalFile) &&
            folder.Package.ResultFor(waiting.Id) is { Outcome: UpdateOutcome.Refused, Reason: problem }, "an interrupted update waits for the program folder");

        var fixture = new Fixture(Path.Combine(directory, "requests"));
        var valid = fixture.Request("1.5.0");
        foreach (var (name, request) in new (string, UpdateRequest)[]
        {
            ("old", valid with { RequestedAt = fixture.Clock.GetUtcNow() - TimeSpan.FromMinutes(11) }),
            ("future", valid with { RequestedAt = fixture.Clock.GetUtcNow() + TimeSpan.FromMinutes(11) }),
            ("rollback by the collector service", valid with { Rollback = true }),
            ("identifier", valid with { Id = "../result" }), ("version", valid with { Version = "1.5.0; reboot" }),
            ("no version", valid with { Version = null })
        })
            Check(await fixture.Run(request) == null && fixture.Package.Result() == null, "ignored request: " + name);

        using (new FileStream(Path.Combine(fixture.Package.Home, ".lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None))
            Check(await fixture.Run(valid) == null, "one update at a time");
        Check(await fixture.Run(valid) is { Outcome: UpdateOutcome.Updated }, "accepted afterwards");

        string file = Path.Combine(directory, "damaged.json");
        foreach (string content in new[] { "", "{", "[]", "null", new string(' ', 5000) })
        {
            File.WriteAllText(file, content);
            Check(UpdateFiles.Read<UpdateRequest>(file) == null, "damaged file ignored");
        }
    }

    private static async Task Interruption(string directory)
    {
        var test = new Fixture(directory);
        await test.Run(test.Request("1.5.0"));
        // The state after a power failure right after the package was installed.
        UpdateFiles.Write(test.Package.JournalFile, new UpdateJournal(test.LastRequest!.Id, "1.4.0", "1.5.0", "collector-1.4.0"));
        test.Host.Calls.Clear();
        // The request file is still there and must not start the update again.
        Check(await test.Run(test.LastRequest) is { Outcome: UpdateOutcome.Restored, From: "1.4.0" } result &&
            result.Reason == "The update was interrupted." && test.Host.Installed == "1.4.0" &&
            test.Host.Calls.SequenceEqual(["install 1.4.0", "after"]), "undone after the restart");
        Check(await test.Run(test.LastRequest) == null, "not repeated");
    }

    private static async Task Rollback(string directory)
    {
        var test = new Fixture(directory);
        UpdateRequest Administrator() => test.Request("1.4.0") with { Rollback = true };
        async Task<UpdateResult?> Back()
        {
            UpdateFiles.Write(test.Package.RequestFile, Administrator());
            return await test.Run(null);
        }
        Check(await Back() is { Outcome: UpdateOutcome.Refused } && !File.Exists(test.Package.RequestFile), "nothing to restore");
        await test.Run(test.Request("1.5.0"));
        test.Host.FailInstall = "1.4.0";
        Check(await Back() is { Outcome: UpdateOutcome.Restored, From: "1.5.0", To: "1.4.0" } && test.Host.Installed == "1.5.0",
            "current version kept when the older one fails");
        test.Host.FailInstall = null;
        Check(await Back() is { Outcome: UpdateOutcome.RolledBack, From: "1.5.0", To: "1.4.0" } && test.Host.Installed == "1.4.0", "restored");
        Check(await Back() is { Outcome: UpdateOutcome.Refused }, "one version only");
        await test.Run(test.Request("1.5.0"));
        test.Host.Installed = "1.5.1";
        Check(await Back() is { Outcome: UpdateOutcome.Refused }, "not after a manual update");
    }

    private static async Task Command()
    {
        var release = new AvailableUpdate(UpdateManifest.Collector, new Version(1, 5, 0), false);
        using var output = new StringWriter();
        Check(!UpdateCommand.ConfirmUpdate(release, false, new StringReader("\n"), output) &&
            output.ToString() == $"Warning: {UpdateWarnings.Collector}{Environment.NewLine}Install FastACME Collector 1.5.0? [y/N] ",
            "the CLI and tray warn before the default-no confirmation");
        Check(UpdateCommand.ConfirmUpdate(release, false, new StringReader("yes\n"), TextWriter.Null), "interactive installation");
        Test.Reject(() => UpdateCommand.ConfirmUpdate(release, false, null, TextWriter.Null), "redirected input requires --yes");
        output.GetStringBuilder().Clear();
        Check(UpdateCommand.ConfirmUpdate(release, true, null, output) &&
            output.ToString().Trim() == $"Warning: {UpdateWarnings.Collector}", "--yes skips the question and keeps the warning");

        foreach (string[] invalid in new string[][] { ["--force"], ["1.5.0"], ["--yes", "--yes"], ["--data"], ["--run", "--yes"],
            ["--run", "--data", "x"], ["--wait", "5"], ["--status", "--yes"], ["--windows-service"], ["--run", "--wait", "x"] })
        {
            string? message = null;
            try { await UpdateCommand.RunAsync(invalid); }
            catch (CollectorException e) { message = e.Message; }
            Check(message?.StartsWith("Invalid arguments") == true, "arguments " + string.Join(' ', invalid));
        }
        string? manual = null;
        try { await UpdateCommand.RunAsync([]); }
        catch (CollectorException e) { manual = e.Message; }
        Check(manual?.Contains("was not installed from") == true, "other installations are updated manually");
    }

    private static async Task Site(string directory)
    {
        var clock = new TestClock();
        var store = new CollectorStore(Path.Combine(directory, "data"), clock);
        store.Initialize(0);
        string password = store.Accounts.ResetFirst();
        store.SetDashboardAuth("password");
        var package = new PackageInstallation("deb", directory, Path.Combine(directory, "home"));
        Directory.CreateDirectory(package.Home);
        int starts = 0, logged = 0;
        void Log(string line, string? id)
        {
            if (line.StartsWith("Dashboard: update to 1.5.0 requested by collector from ", StringComparison.Ordinal))
                ++logged;
        }
        var checker = new UpdateChecker(store, clock, _ => { }, (product, _) => Task.FromResult(UpdateCheckTests.Manifest(product, "1.5.0")), "1.4.0");
        await checker.CheckAsync(CancellationToken.None);
        using var cert = store.LoadCertificate();
        var options = new Options("serve", Path.Combine(directory, "data"), null, IPAddress.Loopback, 0, IPAddress.Loopback, 0, false);
        await using var app = CollectorServer.Create(options, store, cert, null, Log, clock, updates: checker,
            install: new UpdateRequests(store, package, clock, () => ++starts > 0));
        await app.StartAsync();
        await using var manual = CollectorServer.Create(options, store, cert, null, null, clock, updates: checker,
            install: new UpdateRequests(store, null, clock));
        await manual.StartAsync();
        using var user = new DashboardBrowser(app, cert);
        await user.SetUp("collector", password, clock);

        string page = (await user.Get("/")).Body;
        Check(page.Contains("Release notes</a> · <a href=\"/settings/update\">Install</a>"), "link in the notice");
        page = (await user.Get("/settings")).Body;
        Check(page.Contains("· <a href=\"/settings/update\">Install</a>") && !page.Contains("Last update<"), "link in the settings");
        var shown = await user.Get("/settings/update");
        Check(shown.Body.Contains("Install FastACME Collector 1.5.0?") && !shown.Body.Contains("data-poll"), "update page");
        Check(shown.Body.Contains("<p class=warn>Back up the entire Collector data directory") &&
            shown.Body.Contains("briefly unavailable") && shown.Body.Contains("Paired hosts retry missed reports") &&
            shown.Body.IndexOf(UpdateWarnings.Collector, StringComparison.Ordinal) < shown.Body.IndexOf("Install update</button>", StringComparison.Ordinal) &&
            store.UpdateRequested() == null && starts == 0, "Collector warning precedes installation and viewing it starts nothing");
        string token = await user.Token("/settings/update");
        Task<Answer> Post(string version, string? form = null) => user.Post("/settings/update",
            new() { ["csrf"] = form ?? token, ["version"] = version });

        Check((await Post("1.5.0", "wrong")).Status == HttpStatusCode.Forbidden && store.UpdateRequested() == null, "form token required");
        Check(await Post("1.4.9") is { Status: HttpStatusCode.SeeOther, Location: "/settings/update" } &&
            store.UpdateRequested() == null && starts == 0 && logged == 0, "only the version that was shown");
        clock.UtcNow += TimeSpan.FromMinutes(16);
        Check((await Post("1.5.0")).Location == "/confirm?next=%2Fsettings%2Fupdate" && store.UpdateRequested() == null, "recent sign-in required");
        await user.Submit("/confirm", "/confirm", ("password", DashboardBrowser.Password), ("next", "/settings/update"));
        Check(await Post("1.5.0") is { Status: HttpStatusCode.SeeOther, Location: "/settings/update" } && starts == 1 && logged == 1 &&
            store.UpdateRequested() is { Version: "1.5.0", Rollback: false } request && request.RequestedAt == clock.UtcNow, "request written");
        var requested = store.UpdateRequested()!;
        page = (await user.Get("/settings/update")).Body;
        Check(page.Contains("data-poll") && page.Contains("The update service is starting.") && page.Contains("/assets/sign-in.js"), "waiting");
        await Post("1.5.0");
        Check(starts == 1 && store.UpdateRequested() == requested, "one request at a time");

        async Task<string> With(UpdateOutcome outcome, string? reason = null)
        {
            UpdateFiles.Write(package.ResultFile, new UpdateResult(requested.Id, outcome, "1.4.0", "1.5.0", clock.UtcNow, reason));
            return (await user.Get("/settings/update")).Body;
        }
        Check((await With(UpdateOutcome.Running)).Contains("FastACME Collector 1.5.0 is being downloaded and installed."), "running");
        Check(await Post("1.5.0") is { Status: HttpStatusCode.SeeOther, Location: "/settings/update" } &&
            store.UpdateRequested() == requested && starts == 1 && logged == 1, "no second request during installation");
        Check((await user.Get("/settings")).Body.Contains("In progress"), "progress in the settings");
        page = await With(UpdateOutcome.Restored, "<reason>");
        Check(page.Contains("1.4.0 was restored. &lt;reason&gt;") && page.Contains("Install update</button>") && !page.Contains("data-poll"),
            "failure shown and can be repeated");
        Check((await With(UpdateOutcome.Updated)).Contains("was updated from 1.4.0 to 1.5.0."), "success shown");
        Check((await user.Get("/settings")).Body.Contains(">Installed</span>"), "result in the settings");
        await With(UpdateOutcome.Running);
        clock.UtcNow += TimeSpan.FromMinutes(46);
        Check((await user.Get("/settings/update")).Body.Contains("The update did not report a result."), "missing result");
        await user.Submit("/confirm", "/confirm", ("password", DashboardBrowser.Password), ("next", "/settings/update"));
        await Post("1.5.0");
        clock.UtcNow += TimeSpan.FromMinutes(2);
        Check((await user.Get("/settings/update")).Body.Contains("The update service did not start."), "service without an answer");

        using var other = new DashboardBrowser(manual, cert);
        store.Accounts.ResetFirst();
        await other.SetUp("collector", store.Accounts.ResetFirst(), clock);
        page = (await other.Get("/")).Body;
        Check(page.Contains("Collector 1.5.0 is available.") && !page.Contains("/settings/update\""), "no link for a manual installation");
        Check((await other.Get("/settings/update")).Body.Contains("No update to install"), "nothing to install on a manual installation");
        var invited = await other.Submit("/settings/users/add", "/settings/users/add", ("username", "viewer"), ("email", ""), ("role", "viewer"));
        using var viewer = new DashboardBrowser(app, cert);
        await viewer.SetUp("viewer", Regex.Match(invited.Body, ">([A-Za-z0-9_-]{43})<").Groups[1].Value, clock);
        Check(!(await viewer.Get("/")).Body.Contains("/settings/update\"") &&
            (await viewer.Get("/settings/update")).Status == HttpStatusCode.Forbidden, "administrators only");
    }

    private static void Check(bool passed, string name) => Test.Check(passed, name);

    // Every delay ends at once and moves the time forward.
    private sealed class Clock : TimeProvider
    {
        private DateTimeOffset now = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => now;
        public TimeSpan Delays { get; private set; }
        public void Advance(TimeSpan span) => now += span;
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            if (dueTime > TimeSpan.Zero)
            {
                Delays += dueTime;
                now += dueTime;
            }
            return System.CreateTimer(callback, state, TimeSpan.Zero, period);
        }
    }

    private sealed class Fixture
    {
        public Clock Clock { get; } = new();
        public FakeHost Host { get; }
        public FakeReleases Releases { get; } = new();
        public List<string> Log { get; } = [];
        public PackageInstallation Package { get; }
        public UpdateRequest? LastRequest { get; private set; }

        public Fixture(string directory)
        {
            Package = new("deb", directory, Path.Combine(directory, "home"));
            Directory.CreateDirectory(Package.Home);
            Host = new(Clock);
            Releases.Add("1.4.0");
            Releases.Add("1.5.0");
        }

        public UpdateRequest Request(string version) =>
            LastRequest = new(Guid.NewGuid().ToString("N"), version, Clock.GetUtcNow(), From: Host.Installed);

        public Task<UpdateResult?> Run(UpdateRequest? request, string? problem = null) =>
            new SelfUpdater(Package, Host, Releases, Log.Add, Clock, Host.Installed, problem).RunAsync(() => request, CancellationToken.None);

        public string[] Packages() => [.. Directory.GetFiles(Package.Packages).Select(file => Path.GetFileName(file)!).Order()];
    }

    private sealed class FakeHost(Clock clock) : IUpdateHost
    {
        public string Installed = "1.4.0";
        public bool Active = true, Starts = true;
        public string? FailInstall, Silent, Crashes, Restarts, Stale;
        public TimeSpan InstallTime, ProbeTime;
        public Action? OnAfterChanges;
        public readonly Dictionary<string, string?> Reported = [];
        public readonly List<string> Calls = [];
        private RunningCollector? running;
        private int reads;

        public bool ServiceRunning() => Active;

        public RunningCollector? Running()
        {
            if (running != null && ((running.Version == Crashes && ++reads > 2) || (running.Version == Restarts && ++reads == 3)))
                running = running with { StartedAt = clock.GetUtcNow() };
            return running;
        }

        public Task Install(string package, CancellationToken cancellationToken)
        {
            string version = File.ReadAllText(package).Split(' ')[1];
            Calls.Add("install " + version);
            if (FailInstall == "*" || FailInstall == version)
                throw new UpdateFailure("dpkg failed");
            var started = clock.GetUtcNow();
            clock.Advance(InstallTime);
            Installed = version;
            if (Starts && Silent != version)
                running = new(version, Stale == version ? started.AddSeconds(-1) : clock.GetUtcNow());
            return Task.CompletedTask;
        }

        public Task<string?> InstalledVersion(CancellationToken cancellationToken)
        {
            clock.Advance(ProbeTime);
            return Task.FromResult(Reported.TryGetValue(Installed, out var version) ? version : Installed);
        }

        public void BeforeChanges() => Calls.Add("before");
        public void AfterChanges()
        {
            Calls.Add("after");
            OnAfterChanges?.Invoke();
        }
    }

    private sealed class FakeReleases : IReleaseSource
    {
        private readonly Dictionary<string, UpdateManifest> manifests = [];
        public readonly Dictionary<string, string> Content = [];
        public readonly List<string> Requests = [];
        public string Latest = "", Kind = "deb";
        public Exception? Failure;

        public void Add(string version)
        {
            Latest = version;
            Content["collector-" + version] = $"package {version} content";
            Change(version);
        }

        public void Change(string version, bool oneClick = true, bool rollbackSafe = true, string from = "1.0.0")
        {
            byte[] content = Encoding.UTF8.GetBytes(Content["collector-" + version]);
            manifests[version] = UpdateCheckTests.Manifest(UpdateManifest.Collector, version, files:
            [
                new("collector-" + version, "deb", null, null, content.Length, Convert.ToHexStringLower(SHA256.HashData(content)))
            ], oneClick: oneClick, rollbackSafe: rollbackSafe, from: from);
        }

        public Task<UpdateManifest> Manifest(Version? version, CancellationToken cancellationToken)
        {
            Requests.Add(version?.ToString() ?? "latest");
            if (Failure != null)
                throw Failure;
            string name = version?.ToString() ?? Latest;
            if (!Content.ContainsKey("collector-" + name))
                throw new HttpRequestException(null, null, HttpStatusCode.NotFound);
            var manifest = manifests[name];
            return Task.FromResult(Kind == "deb" ? manifest : UpdateCheckTests.Manifest(UpdateManifest.Collector, name));
        }

        public Task<Stream> Open(Version version, UpdateFile file, CancellationToken cancellationToken)
        {
            Requests.Add(file.Name);
            return Task.FromResult<Stream>(new MemoryStream(Encoding.UTF8.GetBytes(Content[file.Name])));
        }
    }
}
