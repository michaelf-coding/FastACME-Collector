using System.Security.Cryptography;
using FastACME.Collector;

namespace FastACME.Updates;

// The version that the last update replaced and the version that it installed, with their packages.
internal sealed record PreviousVersion(string Version, string Package, string ReplacedBy, string ReplacedByPackage);

// Recovery always installs From. For a rollback this is the requested older version.
// Older journals did not record whether the service was running.
internal sealed record UpdateJournal(string RequestId, string From, string To, string Package,
    bool? WasRunning = null, bool Rollback = false);

// Where releases come from. Tests replace it.
internal interface IReleaseSource
{
    /// <summary>The verified manifest of one release, or of the latest one.</summary>
    Task<UpdateManifest> Manifest(Version? version, CancellationToken cancellationToken);
    Task<Stream> Open(Version version, UpdateFile file, CancellationToken cancellationToken);
}

// Installs packages and observes the collector service. Tests replace it.
internal interface IUpdateHost
{
    /// <summary>True when the collector service is running.</summary>
    bool ServiceRunning();

    /// <summary>What the running collector reported after its last start, or null.</summary>
    RunningCollector? Running();

    /// <summary>Installs a package over the current version. The package scripts restart the service.</summary>
    Task Install(string package, CancellationToken cancellationToken);

    /// <summary>The version of the installed program, or null when it does not start.</summary>
    Task<string?> InstalledVersion(CancellationToken cancellationToken);

    /// <summary>Makes sure that an update that was interrupted is undone after a restart of the system.</summary>
    void BeforeChanges();
    void AfterChanges();
}

/// <summary>An update that was refused or that failed. The message is for the user.</summary>
internal sealed class UpdateFailure(string message) : Exception(message);

// Installs the latest release over an installation from a package, with administrator rights and outside
// of the collector service. The package of the installed version is available before anything changes.
// When the new version does not work, that package is installed again. With a problem, which is the reason why
// the program folder cannot be trusted, requests are refused and an interrupted update waits.
internal sealed class SelfUpdater(PackageInstallation installation, IUpdateHost host, IReleaseSource releases,
    Action<string> log, TimeProvider time, string installed, string? problem = null)
{
    public static readonly TimeSpan RequestAge = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan StartLimit = TimeSpan.FromSeconds(90), Observe = TimeSpan.FromSeconds(10),
        Poll = TimeSpan.FromMilliseconds(500);

    // Handles an interrupted update or one request. Requests in the update folder were written by an
    // administrator. Any other request comes from the collector service. Returns null without a request.
    public async Task<UpdateResult?> RunAsync(Func<UpdateRequest?> readServiceRequest, CancellationToken cancellationToken)
    {
        using var guard = installation.TryLock();
        if (guard == null)
        {
            log("Another update is running.");
            return null;
        }
        var admin = UpdateFiles.Read<UpdateRequest>(installation.RequestFile);
        var service = readServiceRequest();
        if (service != null && (service.Rollback || !Pending(service)))
            service = null;
        if (admin != null && !Pending(admin))
            admin = null;

        if (UpdateFiles.Read<UpdateJournal>(installation.JournalFile) is { } interrupted)
        {
            string reason = problem ?? "An interrupted change must be recovered first. Check the result and try again.";
            if (admin != null && admin.Id != interrupted.RequestId)
                Decline(admin, reason);
            if (service != null && service.Id != interrupted.RequestId)
                Decline(service, reason);
            RetireRequest();
            if (problem != null)
            {
                log($"The interrupted update was not recovered. {problem}");
                return null;
            }
            return await Restore(interrupted, "The update was interrupted.");
        }

        RetryCleanup();
        PruneHistory();
        if (service != null && !Fresh(service))
            service = null;
        // Only the latest confirmation can be used. A stale rollback must never take priority
        // over a fresh upgrade, even if the clock changed while the worker was stopped.
        if (admin != null && service != null)
        {
            const string reason = "A newer update request took precedence.";
            if (!Fresh(admin) || service.RequestedAt >= admin.RequestedAt)
            {
                Decline(admin, reason);
                admin = null;
            }
            else
                Decline(service, reason);
        }
        var request = admin ?? service;
        if (request == null)
        {
            RetireRequest();
            log("There is no update request.");
            return null;
        }
        Report(request.Id, UpdateOutcome.Running, request.Version);
        RetireRequest();
        try
        {
            if (!Fresh(request) || request.Rollback != (admin != null))
                throw new UpdateFailure("The request is invalid or expired. Check the version and try again.");
            if (problem != null)
                throw new UpdateFailure(problem);
            if (request.From != installed || await host.InstalledVersion(cancellationToken) != installed)
                throw new UpdateFailure("The installed version does not match the request. Check the version and try again.");
            return request.Rollback ? await Rollback(request) : await Update(request, cancellationToken);
        }
        catch (Exception e) when (!File.Exists(installation.JournalFile) && e is (UpdateFailure or HttpRequestException
            or UpdateManifestException or IOException or UnauthorizedAccessException or OperationCanceledException))
        {
            return Report(request.Id, UpdateOutcome.Refused, request.Version, e switch
            {
                OperationCanceledException => "The download took too long.",
                HttpRequestException => $"The download from github.com failed. {e.Message}",
                _ => e.Message
            });
        }
    }

    private bool Pending(UpdateRequest request) => UpdateRequest.ValidId(request.Id) &&
        UpdateManifest.TryParseVersion(request.Version, out _) && installation.ResultFor(request.Id) == null;

    // A receipt already prevents reuse. A file held open must not block recovery.
    private void RetireRequest()
    {
        try
        {
            File.Delete(installation.RequestFile);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            log($"Update request cleanup deferred. {e.Message}");
        }
    }

    private bool Fresh(UpdateRequest request)
    {
        var age = time.GetUtcNow() - request.RequestedAt;
        return age >= TimeSpan.Zero && age < RequestAge;
    }

    // A competing command follows its own receipt without displacing the primary result.
    private void Decline(UpdateRequest request, string reason)
    {
        var result = new UpdateResult(request.Id, UpdateOutcome.Refused, installed, request.Version, time.GetUtcNow(), reason);
        installation.Remember(result);
        log(Describe(result));
    }

    private async Task<UpdateResult> Update(UpdateRequest request, CancellationToken cancellationToken)
    {
        if (!UpdateManifest.TryParseVersion(installed, out var current))
            throw new UpdateFailure($"Version {installed} is not a release. Install the package manually.");
        var latest = await releases.Manifest(null, cancellationToken);
        CheckRelease(latest, current);
        if (latest.Version.ToString() != request.Version)
            throw new UpdateFailure($"The latest release is {latest.Version} and not {request.Version}. Check for updates again.");

        // The package of the installed version comes from its own signed manifest unless an earlier update kept it.
        if (!OperatingSystem.IsWindows())
            Directory.CreateDirectory(installation.Packages, (UnixFileMode)Convert.ToInt32("755", 8));
        else
            Directory.CreateDirectory(installation.Packages);
        string before = await Keep(current, cancellationToken);
        string package = await Download(latest, cancellationToken);

        bool active = host.ServiceRunning();
        var journal = new UpdateJournal(request.Id, installed, latest.Version.ToString(), before, active);
        host.BeforeChanges();
        UpdateFiles.Write(installation.JournalFile, journal);
        try
        {
            log($"Installing FastACME Collector {latest.Version}.");
            await Install(package, journal.To, active);
            UpdateFiles.Write(installation.PreviousFile, new PreviousVersion(installed, before, journal.To, package));
        }
        catch (Exception e)
        {
            return await Restore(journal, e.Message);
        }
        return Finish(journal, UpdateOutcome.Updated);
    }

    // The reason why a release cannot be installed from the dashboard, or nothing.
    internal static void CheckRelease(UpdateManifest latest, Version current)
    {
        if (ReleaseRules.CollectorInstallBlocked(latest.Version, current, ReleaseRules.From(latest)) is { } reason)
            throw new UpdateFailure(latest.Version > current ? $"{reason} See {latest.Notes}" : reason);
    }

    private async Task<UpdateResult> Rollback(UpdateRequest request)
    {
        var previous = UpdateFiles.Read<PreviousVersion>(installation.PreviousFile);
        if (previous == null || previous.ReplacedBy != installed || previous.Version != request.Version ||
            !File.Exists(PackagePath(previous.Package)))
            throw new UpdateFailure("There is no previous version to restore.");
        // After an interruption the rollback is completed.
        bool active = host.ServiceRunning();
        var journal = new UpdateJournal(request.Id, previous.Version, installed, previous.Package, active, Rollback: true);
        host.BeforeChanges();
        UpdateFiles.Write(installation.JournalFile, journal);
        try
        {
            log($"Restoring FastACME Collector {previous.Version}.");
            await Install(previous.Package, previous.Version, active);
        }
        catch (Exception e)
        {
            return await Restore(new(request.Id, installed, previous.Version, previous.ReplacedByPackage, active), e.Message);
        }
        return Finish(journal, UpdateOutcome.RolledBack);
    }

    private async Task<UpdateResult> Restore(UpdateJournal journal, string reason)
    {
        // A restart between publishing the result and removing the journal must only finish cleanup.
        if (journal.WasRunning != null && installation.Result() is { } result && result.RequestId == journal.RequestId &&
            result.Outcome is UpdateOutcome.Updated or UpdateOutcome.RolledBack or UpdateOutcome.Restored)
        {
            RetryCleanup(result);
            return result;
        }
        log($"{reason} Restoring FastACME Collector {journal.From}.");
        try
        {
            await Install(journal.Package, journal.From, journal.WasRunning ?? true);
        }
        catch (Exception e)
        {
            // The journal stays, so the next start of the system tries again.
            return Finish(journal, UpdateOutcome.Broken,
                $"{reason} FastACME Collector {journal.From} could not be restored: {e.Message}");
        }
        return journal.Rollback ? Finish(journal, UpdateOutcome.RolledBack) : Finish(journal, UpdateOutcome.Restored, reason);
    }

    private UpdateResult Finish(UpdateJournal journal, UpdateOutcome outcome, string? reason = null)
    {
        var result = journal.Rollback
            ? Report(journal.RequestId, outcome, journal.From, reason, journal.To)
            : Report(journal.RequestId, outcome, journal.To, reason, journal.From);
        if (outcome != UpdateOutcome.Broken)
            RetryCleanup(result);
        return result;
    }

    // Save the cleanup work separately so even a later refusal cannot hide it. Only touch the
    // backup that belongs to this change. A later upgrade may have replaced it.
    private void RetryCleanup(UpdateResult? committed = null)
    {
        string path = Path.Combine(installation.Home, "cleanup.json");
        // A restore leaves the previous backup in place, including any pending work for it.
        var result = committed is { Outcome: UpdateOutcome.Updated or UpdateOutcome.RolledBack }
            ? committed : UpdateFiles.Read<UpdateResult>(path) ?? committed;
        if (result == null)
            return;
        try
        {
            if (committed != null)
            {
                UpdateFiles.Write(path, result with { Reason = null });
                File.Delete(installation.JournalFile);
            }

            host.AfterChanges();
            if (UpdateFiles.Read<PreviousVersion>(installation.PreviousFile) is { } previous)
            {
                if (result.Outcome == UpdateOutcome.RolledBack && previous.Version == result.To && previous.ReplacedBy == result.From)
                    File.Delete(installation.PreviousFile);
                if (result.Outcome == UpdateOutcome.Updated && previous.Version == result.From && previous.ReplacedBy == result.To)
                {
                    foreach (var file in Directory.EnumerateFiles(installation.Packages))
                        if (Path.GetFileName(file) != previous.Package && Path.GetFileName(file) != previous.ReplacedByPackage)
                            File.Delete(file);
                }
            }
            else if (File.Exists(installation.PreviousFile))
                throw new IOException("The previous version could not be read.");
            File.Delete(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or UpdateFailure)
        {
            log($"Update cleanup deferred until the next start. {e.Message}");
        }
    }

    // Installs a package and waits until its version answers. An update has to finish once it has started,
    // so nothing here can be cancelled.
    private async Task Install(string package, string version, bool active)
    {
        var started = time.GetUtcNow();
        await host.Install(PackagePath(package), CancellationToken.None);
        string? found = await host.InstalledVersion(CancellationToken.None);
        if (found != version)
            throw new UpdateFailure(found == null ? $"Version {version} does not start."
                : $"The installed program reports version {found}.");
        if (!active)
            return;

        RunningCollector? Ready() => host.Running() is { } running && running.Version == version &&
            running.StartedAt >= started && host.ServiceRunning() ? running : null;
        RunningCollector? observed = null;
        // Only the marker check includes installation time. The service gets its full wait
        // after the package manager and the version check have both finished.
        var since = time.GetUtcNow();
        var deadline = since + StartLimit;
        bool answered = false;
        while (observed == null || time.GetUtcNow() - since < Observe)
        {
            // A service that was started again is observed from the beginning.
            var current = Ready();
            if (current == null || current != observed)
            {
                if (time.GetUtcNow() > deadline)
                    throw new UpdateFailure($"The service of version {version} " +
                        (answered ? "stopped after it was started." : "did not become ready."));
                (observed, since) = (current, time.GetUtcNow());
                answered |= current != null;
            }
            await Task.Delay(Poll, time);
        }
    }

    private string PackagePath(string name) => Path.Combine(installation.Packages, Path.GetFileName(name));

    private async Task<string> Keep(Version current, CancellationToken cancellationToken)
    {
        if (UpdateFiles.Read<PreviousVersion>(installation.PreviousFile) is { } known &&
            known.ReplacedBy == current.ToString() && File.Exists(PackagePath(known.ReplacedByPackage)))
            return known.ReplacedByPackage;
        UpdateManifest manifest;
        try
        {
            manifest = await releases.Manifest(current, cancellationToken);
        }
        catch (HttpRequestException e) when (e.StatusCode == System.Net.HttpStatusCode.NotFound)
        {
            throw new UpdateFailure($"The package of the installed version {current} is not available, so it could not be " +
                "restored after a failure. Install the update manually.");
        }
        if (manifest.Version != current)
            throw new UpdateFailure($"The package of version {current} has the wrong version information.");
        return await Download(manifest, cancellationToken);
    }

    // Downloads the package of a release and compares it with the signed manifest.
    private async Task<string> Download(UpdateManifest manifest, CancellationToken cancellationToken)
    {
        var file = manifest.Files.SingleOrDefault(f => f.Kind == installation.Kind)
            ?? throw new UpdateFailure($"FastACME Collector {manifest.Version} has no package for this installation.");
        string path = PackagePath(file.Name), partial = path + ".partial";
        log($"Downloading {file.Name}.");
        try
        {
            using (var target = new FileStream(partial, FileMode.Create, FileAccess.Write))
            using (var source = await releases.Open(manifest.Version, file, cancellationToken))
            using (var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
            {
                var buffer = new byte[81920];
                long total = 0;
                int read;
                while (total <= file.Size && (read = await source.ReadAsync(buffer, cancellationToken)) > 0)
                {
                    total += read;
                    hash.AppendData(buffer, 0, read);
                    await target.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
                }
                if (total != file.Size || Convert.ToHexStringLower(hash.GetHashAndReset()) != file.Sha256)
                    throw new UpdateFailure($"{file.Name} does not match the signed update information.");
                target.Flush(flushToDisk: true);
            }
            File.Move(partial, path, overwrite: true);
        }
        finally
        {
            File.Delete(partial);
        }
        return file.Name;
    }

    private UpdateResult Report(string id, UpdateOutcome outcome, string? to, string? reason = null, string? from = null)
    {
        // Even a long installer message must fit the 4 KiB reader after JSON escaping.
        if (reason is { Length: > 512 })
            reason = reason[..(char.IsHighSurrogate(reason[511]) ? 511 : 512)] + "…";
        var result = new UpdateResult(id, outcome, from ?? installed, to, time.GetUtcNow(),
            reason == null ? null : Protocol.Printable(reason.ReplaceLineEndings(" ")));
        if (installation.Result() is { } last && last.RequestId != id)
            installation.Remember(last);
        UpdateFiles.Write(installation.ResultFile, result);
        if (outcome != UpdateOutcome.Running)
            log(Describe(result));
        return result;
    }

    // One sentence for the log, the command line and the dashboard.
    public static string Describe(UpdateResult result) => result.Outcome switch
    {
        UpdateOutcome.Running => $"The update from {result.From} to {result.To} is running.",
        UpdateOutcome.Updated => $"FastACME Collector was updated from {result.From} to {result.To}.",
        UpdateOutcome.Refused => $"The update was not installed. {result.Reason}",
        UpdateOutcome.Restored => $"The change to {result.To} failed and {result.From} was restored. {result.Reason}",
        UpdateOutcome.RolledBack => $"FastACME Collector {result.To} was restored.",
        _ => $"The update failed and the installation needs attention. {result.Reason}"
    };

    // Keep receipts well past the request lifetime and the time a command can spend following it.
    private void PruneHistory()
    {
        if (!Directory.Exists(installation.History))
            return;
        try
        {
            var cutoff = time.GetUtcNow().AddDays(-1);
            foreach (string file in Directory.EnumerateFiles(installation.History, "*.json"))
                if (UpdateFiles.Read<UpdateResult>(file)?.At < cutoff)
                    File.Delete(file);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            log($"Update history cleanup deferred. {e.Message}");
        }
    }
}
