using System.Text.Json.Serialization;

namespace FastACME.Collector.Alerts;

[JsonConverter(typeof(JsonStringEnumConverter<Delivery>))]
internal enum Delivery { Off, Instant, Digest }

// AdministratorsOnly marks alerts that name other recipients.
internal sealed record AlertType(string Id, string Group, string Title, Delivery Default, bool Failure,
    bool AdministratorsOnly = false);

// Every alert a recipient can choose. Identifiers are stored in alerts.json and accepted by the
// command line, so they never change once released.
internal static class AlertCatalog
{
    public static readonly AlertType[] Types =
    [
        new("certificate-due", "Certificates", "Certificate due for renewal", Delivery.Instant, false),
        new("certificate-expired", "Certificates", "Certificate expired", Delivery.Instant, true),
        new("certificate-renewed", "Certificates", "Certificate renewed", Delivery.Digest, false),
        new("certificate-removed", "Certificates", "Certificate removed from a host", Delivery.Off, false),
        new("renewal-failed", "Renewals", "Scheduled renewal failed", Delivery.Instant, true),
        new("command-failed", "Renewals", "Requested renewal or command failed", Delivery.Instant, true),
        new("command-applied", "Renewals", "Requested renewal or command succeeded", Delivery.Digest, false),
        new("command-queued", "Renewals", "Renewal or command requested", Delivery.Digest, false),
        new("host-stale", "Hosts", "Host stopped reporting", Delivery.Instant, true),
        new("host-resumed", "Hosts", "Host reporting again", Delivery.Instant, false),
        new("host-paired", "Hosts", "New host paired", Delivery.Instant, false),
        new("pairing-expired", "Hosts", "Pairing key expired unused", Delivery.Digest, false),
        new("host-revoked", "Hosts", "Host revoked", Delivery.Instant, false),
        new("reports-refused", "Hosts", "Reports refused", Delivery.Instant, true),
        new("collector-certificate", "Collector", "Collector certificate expiring", Delivery.Instant, false),
        new("update-available", "Collector", "Collector update available", Delivery.Digest, false),
        new("delivery-failed", "Collector", "Alert email could not be delivered", Delivery.Instant, true, true),
    ];

    public static AlertType? Find(string id) => Types.FirstOrDefault(t => t.Id == id);

    // The alerts that a dashboard user can choose.
    public static IEnumerable<AlertType> For(Account account) =>
        Types.Where(t => account.Administrator || !t.AdministratorsOnly);

    // Leaves out alerts that are off, unknown or not available to the user.
    public static Dictionary<string, Delivery> For(Account account, Dictionary<string, Delivery> events) =>
        For(account).Where(t => events.GetValueOrDefault(t.Id) != Delivery.Off).ToDictionary(t => t.Id, t => events[t.Id]);

    public static Dictionary<string, Delivery> Defaults() =>
        Types.Where(t => t.Default != Delivery.Off).ToDictionary(t => t.Id, t => t.Default);

    // Expands a comma-separated list of identifiers, "all" and "failures".
    public static IEnumerable<string> Expand(string list)
    {
        foreach (var item in list.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            if (item == "all")
                foreach (var type in Types) yield return type.Id;
            else if (item == "failures")
                foreach (var type in Types.Where(t => t.Failure)) yield return type.Id;
            else
                yield return Find(item)?.Id ?? throw new CollectorException(
                    $"Unknown alert \"{Protocol.Printable(item)}\". Run alerts events to list them.");
        }
    }
}
