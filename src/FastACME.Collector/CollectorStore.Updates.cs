using System.Text.Json;
using FastACME.Updates;

namespace FastACME.Collector;

internal sealed partial class CollectorStore
{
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

    // Paired hosts that report an older FastACME version than the latest release.
    public IReadOnlyList<(HostView Host, AvailableUpdate Update)> OutdatedHosts(UpdateState state) =>
        [.. Hosts().Where(host => host.Paired)
            .Select(host => (Host: host, Update: state.For(UpdateManifest.FastAcme, host.FastAcmeVersion)))
            .Where(entry => entry.Update != null).Select(entry => (entry.Host, entry.Update!))];

    // The setting and the result as text, for status and update-check.
    public string DescribeUpdates(UpdateState state, string installed)
    {
        var text = new System.Text.StringBuilder();
        text.AppendLine($"Update check: {(state.Enabled ? "on" : "off")}, " +
            (state.AttemptedAt is { } last ? $"last run {last:O}" : "not run yet"));
        text.Append($"Collector version: {installed}");
        text.AppendLine(state.For(UpdateManifest.Collector, installed) is { } collector
            ? $", {collector.Title} is available: {collector.Notes}"
            : state.Collector?.Latest != null ? ", up to date" : "");
        if (state.FastAcme?.Latest is { } latest)
        {
            int outdated = OutdatedHosts(state).Count;
            text.AppendLine($"Latest FastACME version: {latest}, {outdated} {(outdated == 1 ? "host runs" : "hosts run")} " +
                "an older version");
        }
        return text.ToString();
    }
}
