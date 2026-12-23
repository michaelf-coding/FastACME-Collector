using System.Globalization;
using System.Text.Json.Serialization;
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
    bool PendingAlerted, Dictionary<string, string?> Commands, CertificateState[]? Certificates = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Dictionary<string, GroupState>? Groups = null);

// Read the legacy renewal-level minimum once when upgrading an existing runtime.
internal sealed record GroupState(string[] Websites, DateTimeOffset ExpiresAt, int[] DueSent, bool ExpiredSent,
    DateTimeOffset? FailureAt);

internal sealed record CertificateState(string Website, string? RenewalId, string? CertificateType,
    string? ChallengeType, DateTimeOffset ExpiresAt, int[] DueSent, bool ExpiredSent, DateTimeOffset? FailureAt)
{
    // A legacy minimum cannot establish a previous expiry for any particular order.
    internal bool SharedExpiry { get; init; }
}

internal sealed record CollectorCertificateView(string Thumbprint, DateTimeOffset ExpiresAt, TimeSpan? Lifetime = null);

// Derives alerts by comparing the current client views with the state of the previous evaluation.
// The first evaluation records a baseline and reports only current problems: due and expired
// certificates, failed renewal attempts and quiet hosts.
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

            var certificates = Inventory(view, before, reported, host, now, thresholds, events);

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
                {
                    string summary = (command.Action, command.Reason) switch
                    {
                        ("renew", "not-due") => $"Renewal not due on {host}",
                        ("renew", _) => $"Renewal command applied on {host}",
                        _ => $"{action} succeeded on {host}"
                    };
                    string detail = command is { Action: "renew", Reason: "not-due" }
                        ? $"{host} completed the check for command {sequence}{subject}. Renewal was not due."
                        : $"Command {sequence}{subject} was applied by {host}.";
                    events.Add(new("command-applied", view.Id, summary, summary, detail, now));
                }
                else
                    events.Add(new("command-failed", view.Id, $"{action} {command.Status} on {host}",
                        $"{action} {command.Status} on {host}",
                        $"Command {sequence}{subject} ended as {command.Status}" +
                        (command.Reason != null ? $" with reason {Protocol.Printable(command.Reason)}" : "") +
                        (command.Message != null ? $": {Protocol.Printable(command.Message)}" : "") + ".", now));
            }

            hosts[view.Id] = new(view.Label, true, view.ReceivedAt, stale, false, commands, certificates);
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
            var crossed = CollectorThresholds
                .Where(t => TimeSpan.FromDays(t).Within(collector.ExpiresAt, now, collector.Lifetime)).ToArray();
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
                $"The collector refused at least {count} requests from {host} within an hour. Run status on the collector " +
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

    private static CertificateState[] Inventory(ClientView view, HostState? before, bool reported, string host,
        DateTimeOffset now, int[] thresholds, List<AlertEvent> events)
    {
        var current = view.Certificates.Select(row => new CertificateState(row.Website, row.RenewalId,
            row.CertificateType, row.ChallengeType, row.ExpiresAt.ToUniversalTime(), [], false, null)).ToArray();
        var previous = before?.Certificates ?? LegacyInventory(before?.Groups).ToArray();
        var matches = Match(previous, current, out var missing);

        // A failed attempt belongs to the renewal, even if its set of orders changes. The report
        // does not identify the attempt as scheduled, manual or requested by a particular command.
        var failures = previous.ToLookup(RenewalKey, c => c.FailureAt);
        foreach (var renewal in Enumerable.Range(0, current.Length).GroupBy(i => RenewalKey(current[i])))
        {
            var failureAt = renewal.Select(i => matches[i]?.FailureAt).Concat(failures[renewal.Key]).Max();
            var last = renewal.Select(i => view.Certificates[i].LastRenewal).OfType<LastRenewal>().MaxBy(r => r.At);
            if (last is { Status: "failed" } && (failureAt == null || last.At > failureAt))
            {
                failureAt = last.At;
                string names = Names(renewal.Select(i => current[i].Website));
                var expires = current[renewal.First()].ExpiresAt;
                string expiry = renewal.All(i => current[i].ExpiresAt == expires)
                    ? $" The reported expiry is {Date(expires)} ({Remaining(expires - now)})." : "";
                events.Add(new("renewal-failed", view.Id, $"Latest renewal attempt failed for {names} on {host}",
                    $"Latest renewal attempt failed on {host}",
                    $"The latest recorded renewal attempt at {Time(last.At)} failed" +
                    (last.Failures > 1 ? $", {last.Failures} attempts in a row" : "") + "." + expiry +
                    " Check the FastACME log on the host for the cause.", now));
            }
            foreach (int i in renewal)
                current[i] = current[i] with { FailureAt = failureAt };
        }

        var changes = new List<(string Type, CertificateState Row, DateTimeOffset? From)>();
        for (int i = 0; i < current.Length; i++)
        {
            var row = current[i];
            var old = matches[i];
            if (old != null && !old.SharedExpiry && row.ExpiresAt - old.ExpiresAt > TimeSpan.FromDays(1))
                changes.Add(("certificate-renewed", row, old.ExpiresAt));
            else if (old != null && (!old.SharedExpiry || row.ExpiresAt == old.ExpiresAt))
                row = row with { DueSent = old.DueSent, ExpiredSent = old.ExpiredSent };

            if (row.ExpiresAt <= now)
            {
                if (!row.ExpiredSent)
                {
                    changes.Add(("certificate-expired", row, null));
                    row = row with { ExpiredSent = true, DueSent = thresholds };
                }
            }
            else
            {
                var lifetime = view.Certificates[i].Lifetime();
                var crossed = thresholds.Where(t => TimeSpan.FromDays(t).Within(row.ExpiresAt, now, lifetime)).ToArray();
                if (crossed.Except(row.DueSent).Any())
                {
                    changes.Add(("certificate-due", row, null));
                    row = row with { DueSent = [.. row.DueSent.Union(crossed).OrderDescending()] };
                }
            }
            current[i] = row;
        }
        if (reported)
            foreach (var removed in missing)
                changes.Add(("certificate-removed", removed, null));

        // Names may share a message only after determining the outcome of each row.
        foreach (var group in changes.GroupBy(c => (c.Type, Renewal: RenewalKey(c.Row), c.Row.ExpiresAt, c.From)))
        {
            string names = Names(group.Select(c => c.Row.Website));
            var expires = group.Key.ExpiresAt;
            string type = group.Key.Type;
            switch (type)
            {
                case "certificate-renewed":
                    events.Add(new(type, view.Id, $"{names} renewed on {host}",
                        $"A certificate was renewed on {host}",
                        $"The certificate for {names} on {host} now expires {Date(expires)}, previously " +
                        $"{Date(group.Key.From!.Value)}.", now));
                    break;
                case "certificate-expired":
                    events.Add(new(type, view.Id, $"{names} expired on {host}",
                        $"A certificate expired on {host}",
                        $"The certificate for {names} on {host} expired {Date(expires)}. " +
                        $"Last report from the host: {Time(view.ReceivedAt!.Value)}.", now));
                    break;
                case "certificate-due":
                    events.Add(new(type, view.Id, $"{names} expires in {Remaining(expires - now)}",
                        $"A certificate on {host} expires in {Remaining(expires - now)}",
                        $"The certificate for {names} on {host} expires {Date(expires)}. FastACME normally " +
                        "renews certificates well before this point, so check scheduled renewals on the host. " +
                        $"Last report from the host: {Time(view.ReceivedAt!.Value)}.", now));
                    break;
                case "certificate-removed":
                    events.Add(new(type, view.Id, $"{names} removed from {host}",
                        $"A certificate was removed from {host}",
                        $"The latest report from {host} no longer lists the certificate for {names}." +
                        (group.First().Row.SharedExpiry ? "" : $" Its reported expiry was {Date(expires)}."), now));
                    break;
            }
        }
        return current;
    }

    private static (string? Id, string? Website, string? CertificateType, string? ChallengeType)
        RenewalKey(CertificateState row) => row.RenewalId != null
            ? (row.RenewalId, null, null, null)
            : (null, row.Website, row.CertificateType, row.ChallengeType);

    private static CertificateState?[] Match(CertificateState[] previous, CertificateState[] current,
        out HashSet<CertificateState> missing)
    {
        var remaining = new HashSet<CertificateState>(previous, ReferenceEqualityComparer.Instance);
        var matches = new CertificateState?[current.Length];
        // First reserve unchanged rows, including repeated names with different expiries. With no
        // order ID in the protocol, only pair changed rows where there is one candidate either way.
        Pair(c => (c.RenewalId, c.Website, c.CertificateType, c.ChallengeType, c.ExpiresAt), identical: true);
        Pair(c => (c.RenewalId, c.Website, c.CertificateType, c.ChallengeType));
        // A managed renewal can change its challenge or key type.
        Pair(c => (c.RenewalId, c.Website, c.ExpiresAt), (old, _) => old.RenewalId != null && !old.SharedExpiry);
        Pair(c => (c.RenewalId, c.Website), (old, _) => old.RenewalId != null);

        // A reporter can switch between managed reports and reports without renewal IDs.
        Pair(c => (c.Website, c.CertificateType, c.ChallengeType, c.ExpiresAt), ChangedFormat);
        Pair(c => (c.Website, c.CertificateType, c.ChallengeType), ChangedFormat);
        if (remaining.Any(c => c.CertificateType == null))
            Pair(c => c.Website, (old, row) => old.CertificateType == null && ChangedFormat(old, row));
        missing = remaining;
        return matches;

        static bool ChangedFormat(CertificateState old, CertificateState row) =>
            (old.RenewalId == null) != (row.RenewalId == null);

        void Pair<TKey>(Func<CertificateState, TKey> key, Func<CertificateState, CertificateState, bool>? accept = null,
            bool identical = false)
        {
            if (remaining.Count == 0)
                return;
            var candidates = remaining.ToLookup(key);
            foreach (var group in Enumerable.Range(0, current.Length).Where(i => matches[i] == null)
                .GroupBy(i => key(current[i])))
            {
                var old = candidates[group.Key];
                if (!identical && (group.Count() != 1 || old.Count() != 1))
                    continue;
                foreach (var (i, prior) in group.Zip(old))
                    if (accept == null || accept(prior, current[i]))
                    {
                        matches[i] = prior;
                        remaining.Remove(prior);
                    }
            }
        }
    }

    private static IEnumerable<CertificateState> LegacyInventory(Dictionary<string, GroupState>? groups)
    {
        if (groups == null)
            yield break;
        foreach (var (key, group) in groups)
        {
            string? id = key.StartsWith("r:", StringComparison.Ordinal) ? key[2..] : null;
            // Only the old ID-less key contains the certificate and challenge types.
            var fields = id == null ? key.Split('|', 3) : [];
            foreach (var name in group.Websites)
                yield return new(name, id, fields.ElementAtOrDefault(1), fields.ElementAtOrDefault(2),
                    group.ExpiresAt, group.DueSent, group.ExpiredSent, group.FailureAt)
                { SharedExpiry = group.Websites.Length > 1 };
        }
    }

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

    private static string Names(IEnumerable<string> names)
    {
        var websites = names.Distinct().Order(StringComparer.Ordinal).ToArray();
        return websites.Length switch
        {
            1 => websites[0],
            2 => $"{websites[0]} and {websites[1]}",
            _ => $"{websites[0]} and {websites.Length - 1} more names"
        };
    }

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
