using FastACME.Updates;

namespace FastACME.Collector;

// Decides which hosts can be updated or returned to their previous version with a signed command. The host
// checks the signed release again before it changes anything.
internal sealed partial class CollectorStore
{
    private const string NoRollback = "There is no update of this host to undo.";
    internal const string ReleaseChanged = "The latest release has changed since this page was opened. Review it and confirm again.";

    // Compared with the version of the collector that a FastACME release needs.
    internal string InstalledVersion { get; init; } = UpdateState.InstalledCollector;

    // The version to install on the host. When it is null, blocked says why.
    internal Version? UpdateTarget(HostView host, UpdateState state, IReadOnlyList<QueuedCommand>? commands, out string? blocked)
    {
        var release = state.Product(UpdateManifest.FastAcme);
        blocked = null;
        if (state.For(UpdateManifest.FastAcme, host.FastAcmeVersion) is not { } update)
        {
            blocked = release.Latest == null ? "The latest FastACME version is not known. Run update-check first."
                : UpdateManifest.TryParseVersion(host.FastAcmeVersion?.Split('-')[0], out _)
                    ? "This host runs the latest known FastACME version."
                    : "The version that this host reports cannot be compared with the latest release.";
            return null;
        }
        UpdateManifest.TryParseVersion(host.FastAcmeVersion?.Split('-')[0], out var installed);
        if (!host.Managed)
            blocked = "This host has not turned on remote management.";
        else if (!host.Confirmed)
            blocked = "The latest report did not confirm this host's management settings. Wait for its next report.";
        else if (!host.Allows("update"))
            blocked = "This host has not allowed remote updates.";
        else if (update.Version.Major > installed.Major && !host.Allows(Protocol.UpdateMajor))
            blocked = $"This host has not allowed updates to a new major version such as {update.Version}.";
        else if (release.Rules is not { } rules)
            blocked = "The conditions of the latest release are not known. Run update-check first.";
        else if (!rules.OneClick)
            blocked = $"FastACME {update.Version} needs manual steps. See its release notes.";
        else if (UpdateManifest.TryParseVersion(rules.MinUpdateFrom, out var oldest) && installed < oldest)
            blocked = $"Only version {oldest} and later can update directly to {update.Version}. Update this host manually.";
        else if (UpdateManifest.TryParseVersion(rules.Requires, out var collector) &&
            UpdateManifest.TryParseVersion(InstalledVersion.Split('-')[0], out var own) && own < collector)
            blocked = $"FastACME {update.Version} needs FastACME Collector {collector}. Update the collector first.";
        else
            blocked = OpenProgramRequest(commands);
        return blocked == null ? update.Version : null;
    }

    // The version that the last applied update of the host replaced, or null when it cannot be restored.
    internal string? RollbackTarget(HostView host) => RollbackTarget(host, Updates(), Queue(host.Id));

    internal static string? RollbackTarget(HostView host, UpdateState state, CommandQueue? queue)
    {
        var release = state.Product(UpdateManifest.FastAcme);
        return queue?.LastProgramChange is { PreviousVersion: { } previous, RollbackSafe: not false } last &&
            last.Version == host.FastAcmeVersion && host.Allows("update") && OpenProgramRequest(queue.Commands) == null &&
            !(release.Latest == last.Version && release.Rules is { RollbackSafe: false }) ? previous : null;
    }

    // Queues an update for several hosts with one use of the passphrase. A host that cannot be updated does
    // not stop the others.
    public IReadOnlyList<(string Id, QueuedCommand? Command, string? Problem)> QueueUpdates(IEnumerable<string> ids,
        Version confirmedVersion, ReadOnlySpan<char> passphrase, TimeSpan? lifetime = null)
    {
        CheckRequest("update", "", lifetime);
        if (!HasManagementKey)
            throw new CollectorException("Run manage-key first.");
        using var signer = LoadManagementKey(passphrase);
        using var guard = files.Lock();
        var updates = Updates();
        if (updates.FastAcme?.Latest != confirmedVersion.ToString())
            throw new CollectorException(ReleaseChanged);
        var results = new List<(string, QueuedCommand?, string?)>();
        foreach (var id in ids)
        {
            try
            {
                var (queue, draft) = Draft(id, "update", "", false, null, null, lifetime, null, updates);
                results.Add((id, Enqueue(id, queue, draft with
                {
                    Signature = FastACME.Reporting.ReportCommand.Sign(signer, draft.Payload)
                }), null));
            }
            catch (CollectorException e)
            {
                results.Add((id, null, e.Message));
            }
        }
        return results;
    }

    private static string? OpenProgramRequest(IReadOnlyList<QueuedCommand>? commands) =>
        commands == null ? "The request queue of this host cannot be read."
        : commands.Any(c => c.Outcome == null && Protocol.ChangesProgram(c.Action))
            ? "An update request for this host is already open. Cancel it or wait for its result." : null;

    // Commands name only stable version numbers. A prerelease of the target has the same number.
    private static string? PreviousVersion(string installed, string? target) =>
        UpdateManifest.TryParseVersion(installed.Split('-')[0], out var current) &&
        UpdateManifest.TryParseVersion(target, out var next) && current < next ? current.ToString() : null;
}
