using System.Security.Cryptography;
using FastACME.Collector;

namespace FastACME.Updates;

// The version that the last update replaced and the version that it installed, with their packages.
internal sealed record PreviousVersion(string Version, string Package, string ReplacedBy, string ReplacedByPackage);

// Written before the first change and deleted after the last one, so an interrupted update can be undone.
internal sealed record UpdateJournal(string RequestId, string From, string To, string Package);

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
// When the new version does not work, that package is installed again.
internal sealed class SelfUpdater(PackageInstallation installation, IUpdateHost host, IReleaseSource releases,
    Action<string> log, TimeProvider time, string installed)
{
    public static readonly TimeSpan RequestAge = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan StartLimit = TimeSpan.FromSeconds(90), Observe = TimeSpan.FromSeconds(10),
        Poll = TimeSpan.FromMilliseconds(500);

    // Handles an interrupted update or one request. Requests in the update folder were written by an
    // administrator. Any other request comes from the collector service. Returns null without a request.
    public async Task<UpdateResult?> RunAsync(UpdateRequest? serviceRequest, CancellationToken cancellationToken)
    {
        using var guard = Lock();
        if (guard == null)
        {
            log("Another update is running.");
            return null;
        }
        if (UpdateFiles.Read<UpdateJournal>(installation.JournalFile) is { } interrupted)
            return await Restore(interrupted, "The update was interrupted.");

        var request = UpdateFiles.Read<UpdateRequest>(installation.RequestFile);
        File.Delete(installation.RequestFile);
        if (request == null)
        {
            request = serviceRequest;
            if (request == null || !Acceptable(request))
            {
                log("There is no update request.");
                return null;
            }
        }
        Report(request.Id, UpdateOutcome.Running, request.Version);
        try
        {
            return request.Rollback ? await Rollback(request) : await Update(request, cancellationToken);
        }
        catch (Exception e) when (e is UpdateFailure or HttpRequestException or UpdateManifestException or IOException
            or UnauthorizedAccessException or OperationCanceledException)
        {
            return Report(request.Id, UpdateOutcome.Refused, request.Version, e switch
            {
                OperationCanceledException => "The download took too long.",
                HttpRequestException => $"The download from github.com failed. {e.Message}",
                _ => e.Message
            });
        }
    }

    // The collector service can ask for the next release. It cannot ask for an older version, repeat a
    // request or leave one for later.
    private bool Acceptable(UpdateRequest request) => !request.Rollback &&
        request.Id is { Length: 32 } && request.Id.All(char.IsAsciiHexDigit) &&
        UpdateManifest.TryParseVersion(request.Version, out _) &&
        request.Id != installation.Result()?.RequestId &&
        (time.GetUtcNow() - request.RequestedAt).Duration() < RequestAge;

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

        var journal = new UpdateJournal(request.Id, installed, latest.Version.ToString(), before);
        bool active = host.ServiceRunning();
        host.BeforeChanges();
        UpdateFiles.Write(installation.JournalFile, journal);
        try
        {
            log($"Installing FastACME Collector {latest.Version}.");
            await Install(package, journal.To, active);
        }
        catch (Exception e)
        {
            return await Restore(journal, e.Message, active);
        }
        UpdateFiles.Write(installation.PreviousFile, new PreviousVersion(installed, before, journal.To, package));
        Complete();
        foreach (var file in Directory.EnumerateFiles(installation.Packages)
            .Where(file => Path.GetFileName(file) != before && Path.GetFileName(file) != package))
            File.Delete(file);
        return Report(request.Id, UpdateOutcome.Updated, journal.To);
    }

    // The reason why a release cannot be installed from the dashboard, or nothing.
    internal static void CheckRelease(UpdateManifest latest, Version current)
    {
        if (latest.Version <= current)
            throw new UpdateFailure($"FastACME Collector {current} is the latest release.");
        if (!latest.OneClick || !latest.RollbackSafe)
            throw new UpdateFailure($"FastACME Collector {latest.Version} needs manual steps. See {latest.Notes}");
        if (current < latest.MinUpdateFrom)
            throw new UpdateFailure($"Update to {latest.MinUpdateFrom} first. FastACME Collector {latest.Version} cannot " +
                "be installed directly over this version.");
    }

    private async Task<UpdateResult> Rollback(UpdateRequest request)
    {
        var previous = UpdateFiles.Read<PreviousVersion>(installation.PreviousFile);
        if (previous == null || previous.ReplacedBy != installed || !File.Exists(PackagePath(previous.Package)))
            throw new UpdateFailure("There is no previous version to restore.");
        bool active = host.ServiceRunning();
        // After an interruption the rollback is completed.
        host.BeforeChanges();
        UpdateFiles.Write(installation.JournalFile, new UpdateJournal(request.Id, previous.Version, installed, previous.Package));
        try
        {
            log($"Restoring FastACME Collector {previous.Version}.");
            await Install(previous.Package, previous.Version, active);
        }
        catch (Exception e)
        {
            return await Restore(new(request.Id, installed, previous.Version, previous.ReplacedByPackage), e.Message, active);
        }
        Complete();
        File.Delete(installation.PreviousFile);
        return Report(request.Id, UpdateOutcome.RolledBack, previous.Version);
    }

    // Puts the previous version back. After an interruption it is unknown whether the service was running.
    private async Task<UpdateResult> Restore(UpdateJournal journal, string reason, bool active = false)
    {
        log($"{reason} Restoring FastACME Collector {journal.From}.");
        try
        {
            await Install(journal.Package, journal.From, active);
        }
        catch (Exception e)
        {
            // The journal stays, so the next start of the system tries again.
            return Report(journal.RequestId, UpdateOutcome.Broken, journal.To,
                $"{reason} FastACME Collector {journal.From} could not be restored: {e.Message}", journal.From);
        }
        Complete();
        return Report(journal.RequestId, UpdateOutcome.Restored, journal.To, reason, journal.From);
    }

    private void Complete()
    {
        File.Delete(installation.JournalFile);
        host.AfterChanges();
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
        var since = started;
        bool answered = false;
        while (observed == null || time.GetUtcNow() - since < Observe)
        {
            // A service that was started again is observed from the beginning.
            var current = Ready();
            if (current == null || current != observed)
            {
                if (time.GetUtcNow() - started > StartLimit)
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
        var result = new UpdateResult(id, outcome, from ?? installed, to, time.GetUtcNow(),
            reason == null ? null : Protocol.Printable(reason.ReplaceLineEndings(" ")));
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

    private FileStream? Lock()
    {
        try
        {
            return new FileStream(Path.Combine(installation.Home, ".lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        }
        catch (IOException)
        {
            return null;
        }
    }
}
