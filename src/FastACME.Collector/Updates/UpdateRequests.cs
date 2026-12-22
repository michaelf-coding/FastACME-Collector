using FastACME.Collector;

namespace FastACME.Updates;

internal enum UpdateStage { None, Starting, Running, Finished, NoAnswer }

// The latest update as the collector sees it. Result is null until the update service has answered.
internal sealed record UpdateProgress(UpdateResult? Result, UpdateStage Stage)
{
    private static readonly TimeSpan StartLimit = TimeSpan.FromMinutes(1), RunLimit = TimeSpan.FromMinutes(45);

    public bool Active => Stage is UpdateStage.Starting or UpdateStage.Running;
    public string Description => Stage switch
    {
        UpdateStage.Starting => "The update service is starting.",
        UpdateStage.Running => $"FastACME Collector {Result!.To} is being downloaded and installed.",
        UpdateStage.NoAnswer => Result == null ? "The update service did not start." : "The update did not report a result.",
        UpdateStage.Finished => SelfUpdater.Describe(Result!),
        _ => "No update was installed by this command."
    };

    // A waiting command follows one request. The dashboard and --status follow the latest change.
    public static UpdateProgress Read(PackageInstallation installation, UpdateRequest? request, DateTimeOffset now,
        bool followRequest = false)
    {
        var result = installation.Result();
        if (request != null && request.Id != result?.RequestId &&
            (followRequest || result == null || request.RequestedAt > result.At))
        {
            // Recovery can decline a competing request without replacing the published outcome.
            result = installation.ResultFor(request.Id);
            if (result == null)
                return new(null, now - request.RequestedAt < StartLimit ? UpdateStage.Starting : UpdateStage.NoAnswer);
        }
        return new(result, result == null ? UpdateStage.None : result.Outcome != UpdateOutcome.Running ? UpdateStage.Finished
            : now - result.At < RunLimit ? UpdateStage.Running : UpdateStage.NoAnswer);
    }
}

// Lets the running collector ask the update service for an update and follow it. The service runs with
// administrator rights and decides on its own whether it accepts the request.
internal sealed class UpdateRequests(CollectorStore store, PackageInstallation? installation, TimeProvider time,
    Func<bool>? start = null)
{
    // False for installations that are updated manually.
    public bool Available => installation != null;

    public void Request(string version, string from)
    {
        store.RequestUpdate(version, from);
        // On Linux systemd watches the request file. Progress reports a service that does not start.
        if (start != null)
            start();
        else if (OperatingSystem.IsWindows())
            WindowsHost.StartUpdateService();
    }

    public UpdateProgress Progress()
    {
        if (installation == null)
            return new(null, UpdateStage.None);
        var now = time.GetUtcNow();
        var request = store.UpdateRequested();
        if (request?.RequestedAt > now)
            request = null;
        if (UpdateFiles.Read<UpdateRequest>(installation.RequestFile) is { } admin && admin.RequestedAt <= now &&
            (request == null || admin.RequestedAt > request.RequestedAt))
            request = admin;
        return UpdateProgress.Read(installation, request, now);
    }
}
