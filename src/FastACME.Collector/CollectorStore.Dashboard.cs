using System.Security.Cryptography.X509Certificates;

namespace FastACME.Collector;

// One paired or pending client as the dashboard shows it. Capabilities are empty unless the
// latest contact confirmed them, so a row offers only actions that the host currently allows.
internal sealed record HostView(string Id, string? Label, DateTimeOffset? PendingUntil, DateTimeOffset? ReceivedAt,
    string? FastAcmeVersion, bool Managed, bool Confirmed, string[] Capabilities, DateTimeOffset? SeenAt,
    ulong LastSequence, CertificateRow[] Certificates, int Hidden)
{
    public bool Paired => PendingUntil == null;
    public bool Allows(string capability) => Capabilities.Contains(capability);
}

internal sealed record CertificateFacts(string Fingerprint, DateTime ExpiresAt, string[] Names, string? Issuer);

// Read models for the dashboard. They hold no key material.
internal sealed partial class CollectorStore
{
    private readonly Dictionary<string, ((DateTime, long) Stamp, HostView? Host)> hostCache = new();
    private readonly Dictionary<string, ((DateTime, long) Stamp, QueuedCommand[]? Commands)> queueCache = new();

    // Every client in ID order. Client files are parsed again only when they change.
    public IReadOnlyList<HostView> Hosts()
    {
        lock (rowLock)
        {
            var hosts = new List<HostView>();
            var seen = new HashSet<string>();
            foreach (var name in clients.ClientFiles().Order(StringComparer.Ordinal))
            {
                seen.Add(name);
                var stamp = clients.Stamp(name);
                if (!hostCache.TryGetValue(name, out var entry) || entry.Stamp != stamp)
                {
                    var fresh = ReadClient(name) is { } client ? View(client) : null;
                    bool settled = clients.Stamp(name) == stamp && DateTime.UtcNow - stamp.Modified > TimeSpan.FromSeconds(2);
                    hostCache[name] = entry = (settled ? stamp : default, fresh);
                }
                if (entry.Host != null)
                    hosts.Add(entry.Host);
            }
            foreach (var name in hostCache.Keys.Where(name => !seen.Contains(name)).ToList())
                hostCache.Remove(name);
            return hosts;
        }
    }

    public HostView? Host(string id) =>
        Protocol.Decode(id, 16) != null && clients.Exists(FileName(id)) && ReadClient(FileName(id)) is { } client
            ? View(client) : null;

    private static HostView View(Client client)
    {
        bool confirmed = client.LastContactWasV2();
        var compatible = client.CompatibleCertificates().ToArray();
        return new(client.Id, client.Label, client.Access.PendingUntil, client.ReceivedAt,
            client.Snapshot?.FastAcmeVersion, client.Managed != null, confirmed,
            confirmed ? client.Managed!.Capabilities : [], client.Managed?.SeenAt, client.Managed?.LastSequence ?? 0,
            compatible, (client.Snapshot?.Certificates.Length ?? 0) - compatible.Length);
    }

    // Commands of one client, oldest first, with expiry applied. Null when the queue file cannot be
    // read. Queue files are parsed again only when they change.
    public IReadOnlyList<QueuedCommand>? Commands(string id)
    {
        string name = QueueName(id);
        lock (rowLock)
        {
            var stamp = files.Stamp(name);
            if (!queueCache.TryGetValue(name, out var entry) || entry.Stamp != stamp)
            {
                QueuedCommand[]? fresh;
                try
                {
                    fresh = [.. ReadQueue(id).Commands.OrderBy(c => c.Sequence)];
                }
                catch (CollectorException)
                {
                    fresh = null;
                }
                bool settled = files.Stamp(name) == stamp && DateTime.UtcNow - stamp.Modified > TimeSpan.FromSeconds(2);
                if (queueCache.Count >= 4096)
                    queueCache.Clear();
                queueCache[name] = entry = (settled ? stamp : default, fresh);
            }
            return entry.Commands == null ? null : new CommandQueue(0, entry.Commands).CloseExpired(time.GetUtcNow()).Commands;
        }
    }

    // The fingerprint of the current reporting key and whether a previous key is still accepted.
    public (string Current, string? Previous) ReportingFingerprints()
    {
        var keyring = ReportingKeys().Keys;
        return (keyring[0].Fingerprint, keyring.Count > 1 ? keyring[1].Fingerprint : null);
    }

    public static CertificateFacts Facts(X509Certificate2 leaf) => new(
        leaf.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256), leaf.NotAfter.ToUniversalTime(),
        [.. Names(leaf)],
        leaf.SubjectName.RawData.AsSpan().SequenceEqual(leaf.IssuerName.RawData) ? null : leaf.Issuer);

    // The UDP port that reporters use, for the pairing instructions.
    public int ReportingPort() => ReadIdentity().Port;
}
