using System.Globalization;
using FastACME.Updates;

namespace FastACME.Collector.Alerts;

// One alert. Summary names the website, Hidden replaces it for relays outside the organization.
internal sealed record AlertEvent(string Type, string? ClientId, string Summary, string Hidden, string Detail,
    DateTimeOffset At, bool Security = false);

// Everything the monitor remembers between evaluations, so that each change is reported once,
// including across restarts.
internal sealed record MonitorState(bool Baselined, Dictionary<string, HostState> Hosts,
    string? CollectorCertificate = null, int[]? CollectorSent = null, string? LatestVersion = null,
    Dictionary<string, DateTimeOffset>? RefusalAlerts = null, string? LatestFastAcme = null)
{
    public static MonitorState Empty => new(false, []);
}

internal sealed record HostState(string? Label, bool Paired, DateTimeOffset? ReceivedAt, bool Stale,
    bool PendingAlerted, Dictionary<string, GroupState> Groups, Dictionary<string, string?> Commands);

// The certificates of one renewal on one host, or one row when the host reports no renewal ID.
internal sealed record GroupState(string[] Websites, DateTimeOffset ExpiresAt, int[] DueSent, bool ExpiredSent,
    DateTimeOffset? FailureAt);

internal sealed record CollectorCertificateView(string Thumbprint, DateTimeOffset ExpiresAt);

// Derives alerts by comparing the current client views with the state of the previous evaluation.
// The first evaluation records a baseline and reports only current problems: due and expired
// certificates, failed scheduled renewals and quiet hosts.
internal static class AlertMonitor
{
    public static readonly int[] CollectorThresholds = [30, 7];
    public const int RefusalThreshold = 3;
    private static readonly TimeSpan RefusalQuiet = TimeSpan.FromHours(24);

    public static (List<AlertEvent> Events, MonitorState State) Evaluate(MonitorState previous,
        IReadOnlyList<ClientView> views, DateTimeOffset now, TimeSpan staleAfter, int[] dueDays,
        CollectorCertificateView? collector = null, IReadOnlyDictionary<string, int>? refusals = null,
        UpdateState? updates = null, string? currentVersion = null)
    {
        var events = new List<AlertEvent>();
        bool baseline = !previous.Baselined;
        var hosts = new Dictionary<string, HostState>();
        var thresholds = dueDays.OrderDescending().ToArray();

        foreach (var view in views)
        {
            previous.Hosts.TryGetValue(view.Id, out var before);
            string host = HostName(view.Id, view.Label);
            bool pendingAlerted = before?.PendingAlerted ?? false;
            if (!view.Paired)
            {
                if (!pendingAlerted && view.PendingUntil <= now)
                {
                    pendingAlerted = true;
                    if (!baseline)
                        events.Add(new("pairing-expired", view.Id, $"Pairing key for {host} expired unused",
                            $"Pairing key for {host} expired unused",
                            $"The pairing key issued for {host} was not used within 15 minutes. Issue a new key " +
                            "with the key command if the host still needs to be paired.", now));
                }
                hosts[view.Id] = new(view.Label, false, null, false, pendingAlerted, [], []);
                continue;
            }

            if (!baseline && before is not { Paired: true })
                events.Add(new("host-paired", view.Id, $"New host paired: {host}", $"New host paired: {host}",
                    $"{host} sent its first report with {Count(view.Certificates.Length, "certificate")}.", now));

            bool reported = before?.ReceivedAt != null && view.ReceivedAt > before.ReceivedAt;
            bool stale = before?.Stale ?? false;
            if (stale && reported)
            {
                stale = false;
                events.Add(new("host-resumed", view.Id, $"{host} is reporting again", $"{host} is reporting again",
                    $"{host} sent a report at {Time(view.ReceivedAt!.Value)} after being quiet.", now));
            }
            else if (!stale && view.ReceivedAt is { } received && now - received > staleAfter)
            {
                stale = true;
                events.Add(new("host-stale", view.Id, $"{host} stopped reporting", $"{host} stopped reporting",
                    $"The last accepted report from {host} arrived {Age(now - received)} ago, at {Time(received)}. " +
                    "Its certificates on the dashboard may be out of date. Check the reporter service on the host.",
                    now));
            }

            var groups = new Dictionary<string, GroupState>();
            foreach (var group in view.Certificates.GroupBy(GroupKey))
            {
                var websites = group.Select(c => c.Website).Distinct().Order(StringComparer.Ordinal).ToArray();
                var expires = group.Min(c => c.ExpiresAt).ToUniversalTime();
                var last = group.Select(c => c.LastRenewal).Where(r => r != null).MaxBy(r => r!.At);
                GroupState? old = null;
                before?.Groups.TryGetValue(group.Key, out old);
                var state = old == null ? new GroupState(websites, expires, [], false, null)
                    : old with { Websites = websites };
                string names = Names(websites);

                if (old != null && expires > old.ExpiresAt.AddDays(1))
                {
                    events.Add(new("certificate-renewed", view.Id, $"{names} renewed on {host}",
                        $"A certificate was renewed on {host}",
                        $"The certificate for {names} on {host} now expires {Date(expires)}, previously " +
                        $"{Date(old.ExpiresAt)}.", now));
                    state = state with { ExpiresAt = expires, DueSent = [], ExpiredSent = false };
                }
                state = state with { ExpiresAt = expires };

                if (last is { Status: "failed" } && (state.FailureAt == null || last.At > state.FailureAt))
                {
                    state = state with { FailureAt = last.At };
                    events.Add(new("renewal-failed", view.Id, $"Scheduled renewal failed for {names} on {host}",
                        $"A scheduled renewal failed on {host}",
                        $"The renewal attempt at {Time(last.At)} failed" +
                        (last.Failures > 1 ? $", {last.Failures} attempts in a row" : "") +
                        $". The current certificate expires {Date(expires)} ({Remaining(expires - now)}). " +
                        "Check the FastACME log on the host for the cause.", now));
                }

                if (expires <= now)
                {
                    if (!state.ExpiredSent)
                    {
                        events.Add(new("certificate-expired", view.Id, $"{names} expired on {host}",
                            $"A certificate expired on {host}",
                            $"The certificate for {names} on {host} expired {Date(expires)}. " +
                            $"Last report from the host: {Time(view.ReceivedAt!.Value)}.", now));
                        state = state with { ExpiredSent = true, DueSent = thresholds };
                    }
                }
                else
                {
                    var crossed = thresholds.Where(t => expires - now <= TimeSpan.FromDays(t)).ToArray();
                    var fresh = crossed.Except(state.DueSent).ToArray();
                    if (fresh.Length > 0)
                    {
                        events.Add(new("certificate-due", view.Id, $"{names} expires in {Remaining(expires - now)}",
                            $"A certificate on {host} expires in {Remaining(expires - now)}",
                            $"The certificate for {names} on {host} expires {Date(expires)}. FastACME normally " +
                            "renews certificates well before this point, so check scheduled renewals on the host. " +
                            $"Last report from the host: {Time(view.ReceivedAt!.Value)}.", now));
                        state = state with { DueSent = [.. state.DueSent.Union(crossed).OrderDescending()] };
                    }
                }
                groups[group.Key] = state;
            }

            if (before != null && reported)
                foreach (var (key, removed) in before.Groups.Where(g => !groups.ContainsKey(g.Key)))
                    events.Add(new("certificate-removed", view.Id, $"{Names(removed.Websites)} removed from {host}",
                        $"A certificate was removed from {host}",
                        $"The latest report from {host} no longer lists {Names(removed.Websites)}, which expired " +
                        $"{Date(removed.ExpiresAt)}.", now));

            var commands = new Dictionary<string, string?>();
            foreach (var command in view.Commands)
            {
                string sequence = command.Sequence.ToString(CultureInfo.InvariantCulture);
                bool known = before != null && before.Commands.ContainsKey(sequence);
                string? previousStatus = known ? before!.Commands[sequence] : null;
                commands[sequence] = command.Status;
                string action = ActionName(command.Action);
                bool program = Protocol.ChangesProgram(command.Action);
                string subject = program ? "" : $" for renewal {command.RenewalId}";
                if (!known && !baseline)
                    events.Add(new("command-queued", view.Id, $"{action} requested for {host}",
                        $"{action} requested for {host}",
                        $"Command {sequence} ({action.ToLowerInvariant()}{(program ? "" : $" of renewal {command.RenewalId}")}) was queued " +
                        $"at {Time(command.IssuedAt)}. The host receives it on its next poll.", now));
                if (baseline || command.Status == previousStatus || command.Status is null or "cancelled")
                    continue;
                if (command.Status == "applied")
                    events.Add(new("command-applied", view.Id, $"{action} succeeded on {host}",
                        $"{action} succeeded on {host}",
                        $"Command {sequence}{subject} was applied by {host}.", now));
                else
                    events.Add(new("command-failed", view.Id, $"{action} {command.Status} on {host}",
                        $"{action} {command.Status} on {host}",
                        $"Command {sequence}{subject} ended as {command.Status}" +
                        (command.Reason != null ? $" with reason {Protocol.Printable(command.Reason)}" : "") +
                        (command.Message != null ? $": {Protocol.Printable(command.Message)}" : "") + ".", now));
            }

            hosts[view.Id] = new(view.Label, true, view.ReceivedAt, stale, false, groups, commands);
        }

        if (!baseline)
            foreach (var (id, gone) in previous.Hosts.Where(h => h.Value.Paired && !hosts.ContainsKey(h.Key)))
            {
                string host = HostName(id, gone.Label);
                events.Add(new("host-revoked", id, $"{host} was revoked", $"{host} was revoked",
                    $"{host} and its certificate rows were removed from the collector. Its reports are no longer " +
                    "accepted.", now));
            }

        string? collectorThumbprint = previous.CollectorCertificate;
        int[] collectorSent = previous.CollectorSent ?? [];
        if (collector != null)
        {
            if (collector.Thumbprint != collectorThumbprint)
                (collectorThumbprint, collectorSent) = (collector.Thumbprint, []);
            var crossed = CollectorThresholds.Where(t => collector.ExpiresAt - now <= TimeSpan.FromDays(t)).ToArray();
            if (crossed.Except(collectorSent).Any())
            {
                events.Add(new("collector-certificate", null,
                    $"Collector certificate expires in {Remaining(collector.ExpiresAt - now)}",
                    $"Collector certificate expires in {Remaining(collector.ExpiresAt - now)}",
                    $"The dashboard and API certificate expires {Date(collector.ExpiresAt)}. Run renew-cert or " +
                    "import-cert on the collector, then update API readers that pin it.", now));
                collectorSent = [.. collectorSent.Union(crossed)];
            }
        }

        var refusalAlerts = new Dictionary<string, DateTimeOffset>(
            (previous.RefusalAlerts ?? []).Where(r => now - r.Value < RefusalQuiet && hosts.ContainsKey(r.Key)));
        foreach (var (id, count) in refusals ?? new Dictionary<string, int>())
        {
            if (count < RefusalThreshold || refusalAlerts.ContainsKey(id) || !hosts.TryGetValue(id, out var refused))
                continue;
            refusalAlerts[id] = now;
            string host = HostName(id, refused.Label);
            events.Add(new("reports-refused", id, $"Reports from {host} are being refused",
                $"Reports from {host} are being refused",
                $"The collector refused {count} requests from {host} within an hour. Run status on the collector " +
                "and wacs --collector status on the host, and check both clocks.", now));
        }

        string? latest = previous.LatestVersion;
        if (updates?.For(UpdateManifest.Collector, currentVersion) is { } collectorUpdate &&
            collectorUpdate.Version.ToString() != latest)
        {
            latest = collectorUpdate.Version.ToString();
            events.Add(new("update-available", null, $"{collectorUpdate.Title} is available",
                $"{collectorUpdate.Title} is available",
                $"This collector runs {currentVersion}. Read the release notes before installing the new version: " +
                collectorUpdate.Notes, now, collectorUpdate.Security));
        }

        // One alert for all hosts. It counts hosts by version and does not name them, because it also
        // reaches recipients that receive alerts for selected hosts only.
        string? latestFastAcme = previous.LatestFastAcme;
        var outdated = views.Where(v => v.Paired)
            .Select(v => (v.FastAcmeVersion, Update: updates?.For(UpdateManifest.FastAcme, v.FastAcmeVersion)))
            .Where(v => v.Update != null).ToArray();
        if (outdated.Length > 0 && outdated[0].Update!.Version.ToString() != latestFastAcme)
        {
            // One host that misses a security release makes this a security alert.
            var update = outdated.Select(v => v.Update!).MaxBy(u => u.Security)!;
            latestFastAcme = update.Version.ToString();
            string versions = string.Join(", ", outdated.CountBy(v => v.FastAcmeVersion!)
                .OrderBy(v => v.Key, StringComparer.Ordinal)
                .Select(v => $"{Count(v.Value, "host")} on {Protocol.Printable(v.Key)}"));
            string summary = $"{update.Title} is available for {Count(outdated.Length, "host")}";
            events.Add(new("update-available", null, summary, summary,
                $"Installed versions: {versions}. Release notes: {update.Notes}", now, update.Security));
        }

        return (events, new(true, hosts, collectorThumbprint, collectorSent, latest, refusalAlerts, latestFastAcme));
    }

    internal static string GroupKey(CertificateRow row) =>
        row.RenewalId != null ? "r:" + row.RenewalId : $"w:{row.Website}|{row.CertificateType}|{row.ChallengeType}";

    internal static string HostName(string id, string? label) =>
        label == null ? id : $"{Protocol.Printable(label)} ({id})";

    private static string ActionName(string action) => action switch
    {
        "renew" => "Renewal",
        "setChallengeProfile" => "Challenge profile change",
        "requestCsr" => "Signing request",
        "installCertificate" => "Certificate installation",
        "update" => "FastACME update",
        "rollback" => "FastACME rollback",
        _ => "Command"
    };

    private static string Names(string[] websites) => websites.Length switch
    {
        1 => websites[0],
        2 => $"{websites[0]} and {websites[1]}",
        _ => $"{websites[0]} and {websites.Length - 1} more names"
    };

    private static string Count(int count, string noun) => count == 1 ? $"1 {noun}" : $"{count} {noun}s";

    internal static string Remaining(TimeSpan left) =>
        left <= TimeSpan.Zero ? "already expired" : left.TotalDays >= 1 ? Count((int)left.TotalDays, "day") : left.TotalHours >= 1
            ? Count((int)left.TotalHours, "hour") : "less than an hour";

    private static string Age(TimeSpan age) =>
        age.TotalDays >= 1 ? $"{Count((int)age.TotalDays, "day")} and {Count(age.Hours, "hour")}"
            : Count((int)age.TotalHours, "hour");

    internal static string Date(DateTimeOffset value) =>
        value.ToUniversalTime().ToString("MMM d, yyyy", CultureInfo.InvariantCulture);

    internal static string Time(DateTimeOffset value) =>
        value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
}
