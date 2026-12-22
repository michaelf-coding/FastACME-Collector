using FastACME.Collector;
using FastACME.Updates;

internal static partial class SelfUpdateTests
{
    private static async Task Requests(string directory)
    {
        var interrupted = new Fixture(Path.Combine(directory, "interrupted"));
        await interrupted.Run(interrupted.Request("1.5.0"));
        interrupted.Releases.Add("1.6.0");
        interrupted.Host.FailInstall = "*";
        Check(await interrupted.Run(interrupted.Request("1.6.0")) is { Outcome: UpdateOutcome.Broken },
            "both installations failed");
        interrupted.Host.FailInstall = null;
        var rollback = interrupted.Request("1.4.0") with { Rollback = true };
        UpdateFiles.Write(interrupted.Package.RequestFile, rollback);
        var pending = interrupted.Request("1.6.0");
        Check(await interrupted.Run(pending) is { Outcome: UpdateOutcome.Restored, From: "1.5.0" } &&
            !File.Exists(interrupted.Package.RequestFile), "recovery retires the pending administrator request");
        Check(await interrupted.Run(pending) == null && interrupted.Host.Installed == "1.5.0",
            "recovery declines the competing service request");
        Check(interrupted.Package.ResultFor(rollback.Id)?.Outcome == UpdateOutcome.Refused &&
            interrupted.Package.ResultFor(pending.Id)?.Outcome == UpdateOutcome.Refused &&
            interrupted.Package.Result()?.Outcome == UpdateOutcome.Restored, "each displaced request keeps its own refusal");
        interrupted.Clock.Advance(TimeSpan.FromDays(2));
        Check(await interrupted.Run(interrupted.Request("1.6.0")) is { Outcome: UpdateOutcome.Updated, To: "1.6.0" } &&
            interrupted.Host.Installed == "1.6.0", "the next request installs exactly the requested version");

        var locked = new Fixture(Path.Combine(directory, "held"));
        locked.Host.FailInstall = "*";
        await locked.Run(locked.Request("1.5.0"));
        locked.Host.FailInstall = null;
        var held = locked.Request("1.3.0") with { Rollback = true };
        UpdateFiles.Write(locked.Package.RequestFile, held);
        using (File.OpenRead(locked.Package.RequestFile))
            Check(await locked.Run(null) is { Outcome: UpdateOutcome.Restored } &&
                locked.Package.ResultFor(held.Id)?.Outcome == UpdateOutcome.Refused, "a held request cannot block recovery");
        Check(await locked.Run(null) == null && !File.Exists(locked.Package.RequestFile),
            "a declined request left on disk is retired without another install");

        var repeat = new Fixture(Path.Combine(directory, "repeat"));
        var upgrade = repeat.Request("1.5.0");
        await repeat.Run(upgrade);
        UpdateFiles.Write(repeat.Package.RequestFile, repeat.Request("1.4.0") with { Rollback = true });
        Check(await repeat.Run(upgrade) is { Outcome: UpdateOutcome.RolledBack }, "quick rollback");
        Check(await repeat.Run(upgrade) == null && repeat.Host.Installed == "1.4.0" &&
            repeat.Package.Result()?.Outcome == UpdateOutcome.RolledBack, "a completed upgrade stays consumed after rollback");
        Check(UpdateProgress.Read(repeat.Package, upgrade, repeat.Clock.GetUtcNow(), followRequest: true)
            is { Stage: UpdateStage.Finished, Result.Outcome: UpdateOutcome.Updated },
            "a caller following the original request still sees the upgrade result");

        foreach (string name in new[] { "old", "future", "target", "source", "legacy" })
        {
            var test = new Fixture(Path.Combine(directory, name));
            await test.Run(test.Request("1.5.0"));
            var request = test.Request(name == "target" ? "1.3.0" : "1.4.0") with { Rollback = true };
            if (name is "old" or "future")
                request = request with { RequestedAt = request.RequestedAt.AddDays(name == "old" ? -2 : 2) };
            if (name is "source" or "legacy")
                request = request with { From = name == "legacy" ? null : "1.5.1" };
            UpdateFiles.Write(test.Package.RequestFile, request);
            Check(await test.Run(null) is { Outcome: UpdateOutcome.Refused } && test.Host.Installed == "1.5.0" &&
                !File.Exists(test.Package.RequestFile), $"rollback refused after change to {name}");
        }
        var changed = new Fixture(Path.Combine(directory, "source-changed"));
        var earlier = changed.Request("1.5.0");
        changed.Host.Installed = "1.4.1";
        Check(await changed.Run(earlier) is { Outcome: UpdateOutcome.Refused } && changed.Releases.Requests.Count == 0,
            "a changed source version is refused before downloading");
        changed.Host.Installed = "1.4.0";
        changed.Host.Reported["1.4.0"] = "1.4.1";
        Check(await changed.Run(changed.Request("1.5.0")) is { Outcome: UpdateOutcome.Refused } &&
            changed.Releases.Requests.Count == 0, "worker copy and installed version must agree");

        var competing = new Fixture(Path.Combine(directory, "competing"));
        await competing.Run(competing.Request("1.5.0"));
        competing.Releases.Add("1.6.0");
        var old = competing.Request("1.4.0") with { Rollback = true };
        UpdateFiles.Write(competing.Package.RequestFile, old);
        competing.Clock.Advance(TimeSpan.FromMinutes(1));
        Check(await competing.Run(competing.Request("1.6.0")) is { Outcome: UpdateOutcome.Updated, To: "1.6.0" } &&
            competing.Package.ResultFor(old.Id)?.Outcome == UpdateOutcome.Refused,
            "a newer upgrade supersedes a still-fresh rollback");

        var verbose = new Fixture(Path.Combine(directory, "verbose"));
        var retry = verbose.Request("1.5.0");
        verbose.Releases.Failure = new HttpRequestException(new string('é', 1024));
        var failure = await verbose.Run(retry);
        Check(failure is { Outcome: UpdateOutcome.Refused } && verbose.Package.Result() == failure &&
            await verbose.Run(retry) == null, "a long error still leaves a readable receipt");
    }

    private static void Progress(string directory)
    {
        var clock = new TestClock();
        var store = new CollectorStore(Path.Combine(directory, "data"), clock);
        store.Initialize(0);
        var package = new PackageInstallation("deb", directory, Path.Combine(directory, "home"));
        Directory.CreateDirectory(package.Home);
        var updates = new UpdateRequests(store, package, clock);
        var request = store.RequestUpdate("1.5.0", "1.4.0");
        Check(updates.Progress().Stage == UpdateStage.Starting && UpdateCommand.Status(updates) == "The update service is starting.",
            "waiting for a new service request");
        var running = new UpdateResult(request.Id, UpdateOutcome.Running, "1.4.0", "1.5.0", clock.UtcNow);
        UpdateFiles.Write(package.ResultFile, running);
        Check(updates.Progress().Stage == UpdateStage.Running && UpdateCommand.Status(updates).Contains("1.5.0 is being downloaded"),
            "worker acknowledged the request");
        clock.UtcNow += TimeSpan.FromMinutes(2);
        var rollback = new UpdateResult(Guid.NewGuid().ToString("N"), UpdateOutcome.RolledBack, "1.5.0", "1.4.0", clock.UtcNow);
        UpdateFiles.Write(package.ResultFile, rollback);
        Check(updates.Progress() == new UpdateProgress(rollback, UpdateStage.Finished) &&
            UpdateCommand.Status(updates).Contains("1.4.0 was restored"),
            "a recent service request does not hide the newer rollback");
        UpdateFiles.Write(package.ResultFile, running);
        clock.UtcNow += TimeSpan.FromMinutes(44);
        Check(updates.Progress().Stage == UpdateStage.NoAnswer &&
            UpdateCommand.Status(updates).Contains("The update did not report a result."), "an interrupted download times out");
        var admin = new UpdateRequest(Guid.NewGuid().ToString("N"), "1.4.0", clock.UtcNow, Rollback: true, From: "1.5.0");
        UpdateFiles.Write(package.RequestFile, admin);
        Check(UpdateCommand.Status(updates) == "The update service is starting.", "administrator request appears before worker startup");
        clock.UtcNow += TimeSpan.FromMinutes(2);
        Check(UpdateCommand.Status(updates) == "The update service did not start.", "administrator request times out");
        var declined = new UpdateResult(admin.Id, UpdateOutcome.Refused, "1.5.0", "1.4.0", clock.UtcNow, "Recovery in progress.");
        package.Remember(declined);
        Check(updates.Progress() == new UpdateProgress(declined, UpdateStage.Finished),
            "a displaced request shows its refusal while an earlier result stays published");
    }
}
