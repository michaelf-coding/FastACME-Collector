using System.Text.Json;
using FastACME.Collector;
using FastACME.Collector.Alerts;

internal static class AlertSubscriptionTests
{
    public static async Task Run(string data)
    {
        const string address = "ops@example.net";
        const string muted = "muted@example.net";
        var clock = new TestClock();
        var store = new CollectorStore(data, clock);
        store.Initialize(0);
        string web = DashboardAlertTests.Pair(store, clock, "Web");
        string portal = DashboardAlertTests.Pair(store, clock, "Portal");
        var alerts = new AlertStore(data);
        var mail = new DashboardAlertTests.Transport();
        var editor = new AlertEditor(store, alerts, mail, clock);
        var service = new AlertService(store, alerts, mail, clock, TimeSpan.FromHours(48), () => null, _ => { });
        var settings = alerts.Update(s => s with
        {
            Enabled = true, DigestHour = 0,
            Smtp = new("mail.example.net", 587, SmtpSecurity.StartTls, "alerts@example.net"),
            Recipients = [new(address, true, AlertCatalog.Defaults()), new(muted, true, AlertCatalog.Defaults())]
        });

        // Persist the batches as they were before the administrator narrowed the subscription.
        var now = clock.UtcNow;
        AlertEvent Item(string type, string? id, string text) => new(type, id, text, text, "", now);
        var queued = AlertService.Route(AlertRuntime.Empty, AlertService.Recipients(settings, []),
        [
            Item("certificate-renewed", web, "Web renewed"), Item("certificate-renewed", portal, "Portal renewed"),
            Item("command-applied", portal, "Portal command"), Item("host-stale", web, "Web stale"),
            Item("certificate-due", web, "Web due"), Item("certificate-due", portal, "Portal due"),
            Item("collector-certificate", null, "Collector expiry")
        ], now);
        Test.Check(queued.Digest[address].Length == 3 && queued.Outbox.Single(m => m.To == address).Events.Length == 4,
            "both hosts queued for instant mail and the daily summary");
        var accountMail = new PendingMail(address, [Item("account", null, "Account change")], false, 0, now, now, "ops");
        alerts.Files.Write(AlertService.RuntimeFile, JsonSerializer.SerializeToUtf8Bytes(queued with
        {
            Outbox = [.. queued.Outbox, accountMail]
        }, AlertStore.Json));
        editor.Save(address, r => r with { Hosts = [portal] });
        editor.Save(muted, r => r with { Events = [] });
        store.Accounts.ResetFirst();
        store.Accounts.Change(AccountStore.FirstAccount, a => a with
        {
            Email = "Ops@example.net", EmailConfirmed = true,
            Alerts = new(new() { ["host-stale"] = Delivery.Instant }, [web])
        });

        // A relay failure leaves both batches available to inspect, including the promoted digest.
        mail.Failure = new IOException("relay unavailable");
        await service.TickAsync(CancellationToken.None);
        var pending = service.LoadRuntime().Outbox;
        Test.Check(pending.All(m => m.To != muted), "turning off all categories leaves no empty batches");
        Test.Check(pending.Where(m => m.Digest).SelectMany(m => m.Events).Select(e => e.Summary)
            .ToHashSet().SetEquals(["Portal renewed", "Portal command"]), "summary drops the excluded host");
        Test.Check(pending.Where(m => !m.Digest && m.Account == null).SelectMany(m => m.Events).Select(e => e.Summary)
            .ToHashSet().SetEquals(["Web stale", "Portal due", "Collector expiry"]),
            "pending mail respects each subscription's own host and category choices");

        editor.Save(address, r => r with { Events = new()
        {
            ["certificate-renewed"] = Delivery.Digest, ["collector-certificate"] = Delivery.Instant
        } });
        clock.UtcNow += TimeSpan.FromMinutes(2);
        mail.Failure = null;
        await service.TickAsync(CancellationToken.None);
        var sent = mail.Sent.Select(m => m.Message.TextBody!).ToArray();
        Test.Check(sent.Length == 3 && sent.Any(m => m.Contains("Portal renewed")) &&
            sent.Any(m => m.Contains("Web stale") && m.Contains("Collector expiry")) &&
            sent.All(m => !m.Contains("Web renewed") && !m.Contains("Web due") && !m.Contains("Portal due") &&
                !m.Contains("Portal command")), "instant and digest retries drop disabled categories");
        Test.Check(sent.Any(m => m.Contains("dashboard account ops") && m.Contains("Account change") &&
            !m.Contains("Web stale")), "account changes stay separate from subscriptions");
    }
}
