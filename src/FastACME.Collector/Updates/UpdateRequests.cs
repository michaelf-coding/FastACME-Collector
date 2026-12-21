using FastACME.Collector;

namespace FastACME.Updates;

internal enum UpdateStage { None, Starting, Running, Finished, NoAnswer }

// The latest update as the collector sees it. Result is null until the update service has answered.
internal sealed record UpdateProgress(UpdateResult? Result, UpdateStage Stage)
{
    public bool Active => Stage is UpdateStage.Starting or UpdateStage.Running;
}

// Lets the running collector ask the update service for an update and follow it. The service runs with
// administrator rights and decides on its own whether it accepts the request.
internal sealed class UpdateRequests(CollectorStore store, PackageInstallation? installation, TimeProvider time,
    Func<bool>? start = null)
{
    private static readonly TimeSpan StartLimit = TimeSpan.FromMinutes(1), RunLimit = TimeSpan.FromMinutes(45);

    // False for installations that are updated manually.
    public bool Available => installation != null;

    public void Request(string version)
    {
        store.RequestUpdate(version);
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
        var result = installation.Result();
        var now = time.GetUtcNow();
        if (store.UpdateRequested() is { } request && request.Id != result?.RequestId && now - request.RequestedAt < SelfUpdater.RequestAge)
            return new(null, now - request.RequestedAt < StartLimit ? UpdateStage.Starting : UpdateStage.NoAnswer);
        return new(result, result == null ? UpdateStage.None : result.Outcome != UpdateOutcome.Running ? UpdateStage.Finished
            : now - result.At < RunLimit ? UpdateStage.Running : UpdateStage.NoAnswer);
    }
}
