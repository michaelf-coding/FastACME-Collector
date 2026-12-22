namespace FastACME.Collector.Alerts;

internal static class AlertSubscriptions
{
    // Each confirmed subscription must match both the host and the event. An address may
    // have several subscriptions, and any immediate choice takes precedence.
    public static Delivery For(IEnumerable<Recipient> choices, AlertEvent item)
    {
        var delivery = Delivery.Off;
        foreach (var recipient in choices)
        {
            if (item.ClientId != null && recipient.Hosts?.Contains(item.ClientId) == false)
                continue;
            var chosen = recipient.Events.GetValueOrDefault(item.Type);
            if (chosen == Delivery.Instant || (chosen == Delivery.Digest && item.Security))
                return Delivery.Instant;
            if (chosen == Delivery.Digest)
                delivery = Delivery.Digest;
        }
        return delivery;
    }
}
