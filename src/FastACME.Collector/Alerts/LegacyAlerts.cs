using System.Text.Json;

namespace FastACME.Collector.Alerts;

// 1.4 rejects unknown settings fields and silently discards an unreadable runtime.
// Keep its strict schema at the original paths, including delivery and monitor history.
internal static class LegacyAlerts
{
    public static byte[] Settings(AlertSettings settings) => JsonSerializer.SerializeToUtf8Bytes(new
    {
        settings.Enabled, settings.Smtp, settings.DueDays, settings.DigestHour,
        settings.HideWebsites, settings.DashboardUrl, settings.Recipients
    }, AlertStore.Json);

    public static byte[] Runtime(AlertRuntime runtime)
    {
        var monitor = runtime.Monitor;
        return JsonSerializer.SerializeToUtf8Bytes(new
        {
            Monitor = new
            {
                monitor.Baselined,
                Hosts = monitor.Hosts.ToDictionary(h => h.Key, h => new
                {
                    h.Value.Label, h.Value.Paired, h.Value.ReceivedAt, h.Value.Stale, h.Value.PendingAlerted,
                    Groups = Groups(h.Value), h.Value.Commands
                }),
                monitor.CollectorCertificate, monitor.CollectorSent, monitor.LatestVersion,
                monitor.RefusalAlerts, monitor.LatestFastAcme
            },
            Outbox = Outbox(runtime.Outbox),
            runtime.Digest, runtime.LastDigest, runtime.Sent, runtime.LastSuccess,
            runtime.LastError, runtime.LastErrorAt, runtime.Accounts
        }, AlertStore.Json);
    }

    // The older monitor compares the earliest expiry per renewal, and the most
    // recent failure of any order. Rows without an ID use a separate composite key.
    private static Dictionary<string, GroupState> Groups(HostState host)
    {
        if (host.Certificates == null)
            return host.Groups ?? [];
        return host.Certificates.GroupBy(c => c.RenewalId != null ? "r:" + c.RenewalId
            : $"w:{c.Website}|{c.CertificateType}|{c.ChallengeType}").ToDictionary(g => g.Key, g =>
        {
            var expiry = g.Min(c => c.ExpiresAt);
            var first = g.Where(c => c.ExpiresAt == expiry);
            return new GroupState([.. g.Select(c => c.Website).Distinct().Order(StringComparer.Ordinal)],
                expiry, [.. first.SelectMany(c => c.DueSent).Distinct().OrderDescending()],
                first.Any(c => c.ExpiredSent), g.Max(c => c.FailureAt));
        });
    }

    private sealed record Mail(string To, AlertEvent[] Events, bool Digest, int Attempts,
        DateTimeOffset Created, DateTimeOffset NextAttempt, string? Account);

    private static IEnumerable<Mail> Outbox(PendingMail[] pending)
    {
        // 1.4 stores a single creation time per message and trims the queue before
        // delivery. Only split batches when they fit. Otherwise use its oldest-first
        // retry deadline for each batch so a rollback does not evict waiting mail.
        bool split = pending.Sum(m => m.CreatedPerEvent?.Distinct().Count() ?? 1) <= AlertService.MaxOutbox;
        foreach (var mail in pending)
        {
            if (mail.CreatedPerEvent is not { Length: > 0 } times || times.Length != mail.Events.Length)
                yield return new(mail.To, mail.Events, mail.Digest, mail.Attempts,
                    mail.Created, mail.NextAttempt, mail.Account);
            else if (!split)
                yield return new(mail.To, mail.Events, mail.Digest, mail.Attempts,
                    times.Min(), mail.NextAttempt, mail.Account);
            else
                foreach (var batch in mail.Items().GroupBy(i => i.Created))
                    yield return new(mail.To, [.. batch.Select(i => i.Event)], mail.Digest, mail.Attempts,
                        batch.Key, mail.NextAttempt, mail.Account);
        }
    }
}
