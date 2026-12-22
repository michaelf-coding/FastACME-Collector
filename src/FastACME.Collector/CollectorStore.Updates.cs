using System.Text.Json;
using FastACME.Updates;

namespace FastACME.Collector;

// Written when serve is ready to receive reports. The update service uses it to see that a new version works,
// and the setup command to find the dashboard.
internal sealed record RunningCollector(string Version, DateTimeOffset StartedAt, string? Dashboard = null);

internal sealed partial class CollectorStore
{
    public const string RunningFile = "running.json", UpdateRequestFile = "update-request.json";
    private const string UpdatesFile = "update-check.json";

    // The check is on until an administrator turns it off. A damaged file is replaced by the next check.
    public UpdateState Updates()
    {
        if (!files.Exists(UpdatesFile))
            return new();
        try
        {
            return JsonSerializer.Deserialize<UpdateState>(files.Read(UpdatesFile), JsonSerializerOptions.Web) ?? new();
        }
        catch (JsonException)
        {
            return new();
        }
    }

    // The command line and serve both change this file, so each change is applied under the state lock.
    public UpdateState ChangeUpdates(Func<UpdateState, UpdateState> change)
    {
        ReadIdentity();
        using var guard = files.Lock();
        var updated = change(Updates());
        files.Write(UpdatesFile, JsonSerializer.SerializeToUtf8Bytes(updated, JsonSerializerOptions.Web));
        return updated;
    }

    // The collector also runs when this file cannot be written.
    public void ReportRunning(string version, string? dashboard = null)
    {
        try
        {
            files.Write(RunningFile, UpdateFiles.Serialize(new RunningCollector(version, time.GetUtcNow(), dashboard)));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Log?.Invoke($"The running version could not be saved ({e.GetType().Name}).", null);
        }
    }

    private const string DefaultDashboardAddress = "https://127.0.0.1:9443";

    // The dashboard address of the latest serve process, without a path.
    private string? DashboardAddress() =>
        UpdateFiles.Read<RunningCollector>(Path.Combine(files.FolderPath, RunningFile))?.Dashboard;

    // The update service runs with more rights than the collector. It accepts only the version of the latest
    // signed release from this file.
    public UpdateRequest RequestUpdate(string version, string from)
    {
        ReadIdentity();
        var request = new UpdateRequest(Guid.NewGuid().ToString("N"), version, time.GetUtcNow(), From: from);
        files.Write(UpdateRequestFile, UpdateFiles.Serialize(request));
        return request;
    }

    public UpdateRequest? UpdateRequested() => UpdateFiles.Read<UpdateRequest>(Path.Combine(files.FolderPath, UpdateRequestFile));

    // Paired hosts that report an older FastACME version than the latest release.
    public IReadOnlyList<(HostView Host, AvailableUpdate Update)> OutdatedHosts(UpdateState state,
        IReadOnlyList<HostView>? hosts = null) =>
        [.. (hosts ?? Hosts()).Where(host => host.Paired)
            .Select(host => (Host: host, Update: state.For(UpdateManifest.FastAcme, host.FastAcmeVersion)))
            .Where(entry => entry.Update != null).Select(entry => (entry.Host, entry.Update!))];

    // The setting and the result as text, for status and update-check.
    public string DescribeUpdates(UpdateState state, string installed)
    {
        string LastCheck(string product)
        {
            if (state.AttemptedAt == null)
                return "";
            if (state.Product(product).CheckedAt is not { } success)
                return ", check failed, no successful check yet";
            return (state.CheckFailed(product) ? ", check failed, stale result" : "") + $", last successful check {success:O}";
        }

        var text = new System.Text.StringBuilder();
        text.AppendLine($"Update check: {(state.Enabled ? "on" : "off")}, " +
            (state.AttemptedAt is { } last ? $"last attempt {last:O}" : "not run yet"));
        text.Append($"Collector version: {installed}");
        text.Append(state.For(UpdateManifest.Collector, installed) is { } collector
            ? $", {collector.Title} is available: {collector.Notes}"
            : state.Collector?.Latest != null && !state.CheckFailed(UpdateManifest.Collector) ? ", up to date" : "");
        text.AppendLine(LastCheck(UpdateManifest.Collector));
        if (state.FastAcme?.Latest is { } latest)
        {
            int outdated = OutdatedHosts(state).Count;
            text.AppendLine($"Latest FastACME version: {latest}, {outdated} {(outdated == 1 ? "host runs" : "hosts run")} " +
                "an older version" + LastCheck(UpdateManifest.FastAcme));
        }
        else if (state.AttemptedAt != null)
            text.AppendLine("Latest FastACME version: unknown" + LastCheck(UpdateManifest.FastAcme));
        return text.ToString();
    }
}
