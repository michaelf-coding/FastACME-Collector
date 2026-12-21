namespace FastACME.Collector;

// Read-only views of client state for email alerts. Alerts compare successive views, so they also
// notice changes made by separate command-line processes, such as revoke or a queued command.
internal sealed record ClientView(string Id, string? Label, bool Paired, DateTimeOffset? PendingUntil,
    DateTimeOffset? ReceivedAt, CertificateRow[] Certificates, CommandView[] Commands,
    string? FastAcmeVersion = null);

internal sealed record CommandView(ulong Sequence, string Action, string RenewalId, DateTimeOffset IssuedAt,
    string? Status, string? Reason, string? Message);

internal sealed partial class CollectorStore
{
    public string DataPath => data;

    // Every readable client with its current certificates and command history.
    public IReadOnlyList<ClientView> ClientViews()
    {
        files.Check();
        var now = time.GetUtcNow();
        var views = new List<ClientView>();
        foreach (var client in Clients())
        {
            CommandView[] commands;
            try
            {
                commands = ReadQueue(client.Id).CloseExpired(now).Commands
                    .Select(c => new CommandView(c.Sequence, c.Action, c.RenewalId, c.IssuedAt, c.Outcome?.Status,
                        c.Outcome?.Reason, c.Outcome?.Message)).ToArray();
            }
            catch (CollectorException)
            {
                commands = []; // An unreadable queue is reported by show and status.
            }
            views.Add(new(client.Id, client.Label, client.Access.PendingUntil == null, client.Access.PendingUntil,
                client.ReceivedAt, client.CompatibleCertificates().ToArray(), commands,
                client.Snapshot?.FastAcmeVersion));
        }
        return views;
    }
}
