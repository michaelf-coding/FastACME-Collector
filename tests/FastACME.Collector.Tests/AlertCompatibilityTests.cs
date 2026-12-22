using System.Text.Json;
using FastACME.Collector;
using FastACME.Collector.Alerts;

internal static class AlertCompatibilityTests
{
    // The 1.4.0 constructors. Its strict reader rejects unknown members, including
    // those on nested hosts and pending messages.
    private sealed record Settings(bool Enabled, SmtpSettings? Smtp, int[] DueDays, int DigestHour,
        bool HideWebsites, string? DashboardUrl, Recipient[] Recipients);
    private sealed record Host(string? Label, bool Paired, DateTimeOffset? ReceivedAt, bool Stale,
        bool PendingAlerted, Dictionary<string, GroupState> Groups, Dictionary<string, string?> Commands);
    private sealed record Monitor(bool Baselined, Dictionary<string, Host> Hosts,
        string? CollectorCertificate = null, int[]? CollectorSent = null, string? LatestVersion = null,
        Dictionary<string, DateTimeOffset>? RefusalAlerts = null, string? LatestFastAcme = null);
    private sealed record Mail(string To, AlertEvent[] Events, bool Digest, int Attempts,
        DateTimeOffset Created, DateTimeOffset NextAttempt, string? Account = null);
    private sealed record Runtime(Monitor Monitor, Mail[] Outbox, Dictionary<string, AlertEvent[]> Digest,
        DateOnly? LastDigest, Dictionary<string, DateTimeOffset[]> Sent, DateTimeOffset? LastSuccess = null,
        string? LastError = null, DateTimeOffset? LastErrorAt = null, Dictionary<string, AccountState>? Accounts = null);

    private const string Address = "ops@example.net";
    private static readonly DateTimeOffset Now = new(2027, 1, 15, 6, 0, 0, TimeSpan.Zero);
    private static readonly AlertEvent Item = new("certificate-expired", null, "expired", "expired", "", Now);

    public static async Task Run(string data)
    {
        Groups();
        Capacity();
        await RoundTrip(data);
    }

    private static void Groups()
    {
        var later = new CertificateState("b.example.net", "renewal", "RSA", "http-01", Now.AddDays(30),
            [30], false, Now);
        var first = later with
        {
            Website = "a.example.net", ExpiresAt = Now, DueSent = [30, 7], ExpiredSent = true, FailureAt = null
        };
        var host = new HostState("Web", true, Now, false, false, new() { ["4"] = "applied" },
            [later, first, later with { RenewalId = null }]);
        var state = AlertRuntime.Empty with
        {
            Monitor = new(true, new() { ["host"] = host }, "thumbprint", [30], "1.5.0",
                new() { ["host"] = Now }, "2.9.0"),
            Accounts = new() { ["id"] = new(Address, Now) }
        };
        var old = JsonSerializer.Deserialize<Runtime>(LegacyAlerts.Runtime(state), AlertStore.Json)!;
        var view = old.Monitor.Hosts["host"];
        Test.Check(view.Groups["r:renewal"] is
            { Websites: ["a.example.net", "b.example.net"], DueSent: [30, 7], ExpiredSent: true } group &&
            group.ExpiresAt == Now && group.FailureAt == Now &&
            view.Groups["w:b.example.net|RSA|http-01"].ExpiresAt == later.ExpiresAt,
            "1.4 groups by renewal minimum or composite key and retains the latest failure");
        Test.Check(view.Commands["4"] == "applied" && old.Monitor.RefusalAlerts?["host"] == Now &&
            old.Monitor is { CollectorSent: [30], LatestVersion: "1.5.0", LatestFastAcme: "2.9.0" } &&
            old.Accounts?["id"] == new AccountState(Address, Now), "1.4 keeps monitor and account history");
    }

    private static void Capacity()
    {
        var batch = new PendingMail(Address, [Item, Item], false, 1, Now, Now.AddHours(1),
            CreatedPerEvent: [Now, Now.AddMinutes(-1)]);
        var state = AlertRuntime.Empty with { Outbox = [.. Enumerable.Repeat(batch, AlertService.MaxOutbox)] };
        var old = JsonSerializer.Deserialize<Runtime>(LegacyAlerts.Runtime(state), AlertStore.Json)!;
        Test.Check(old.Outbox.Length == AlertService.MaxOutbox &&
            old.Outbox.All(m => m.Events.Length == 2 && m.Created == Now.AddMinutes(-1)),
            "a full queue fits the 1.4 pre-delivery limit without dropping any events");
    }

    private static async Task RoundTrip(string data)
    {
        var clock = new TestClock { UtcNow = Now };
        var store = new CollectorStore(data, clock);
        store.Initialize(0);
        string host = DashboardAlertTests.Pair(store, clock, "Web");
        var alerts = new AlertStore(data);
        var files = alerts.Files;
        var relay = new SmtpSettings("mail.example.net", 587, SmtpSecurity.StartTls, "alerts@example.net");
        var mail = new DashboardAlertTests.Transport();
        AlertService Worker() => new(store, new AlertStore(data), mail, clock, TimeSpan.FromHours(48),
            () => new("cert", Now.AddDays(2)), _ => { });
        Settings ReadSettings() => JsonSerializer.Deserialize<Settings>(files.Read("settings.json"), AlertStore.Json)!;
        Runtime ReadRuntime() => JsonSerializer.Deserialize<Runtime>(files.Read("runtime.json"), AlertStore.Json)!;
        void WriteRuntime(Runtime old) => files.Write("runtime.json", JsonSerializer.SerializeToUtf8Bytes(old, AlertStore.Json));

        alerts.Update(s => s with { Enabled = true, Smtp = relay, Recipients = [new(Address, true, AlertCatalog.Defaults())] });
        var reset = alerts.Update(s => s with { Enabled = false }).ResetId;
        alerts.Update(s => s with { Enabled = true });
        alerts.SetRelay(relay with { Port = 2525 }, null);
        var settings = ReadSettings();
        Test.Check(settings is { Enabled: true, Smtp.Port: 2525, Recipients: [{ Address: Address }] } &&
            settings.Recipients[0].Events["certificate-expired"] == Delivery.Instant &&
            reset != Guid.Empty && new AlertStore(data).Load().ResetId == reset,
            "1.4 reads relay and recipients while 1.5 retains the reset marker");

        // Roll back, let 1.4 save its queue, and upgrade again without touching settings.
        var earlier = Now.AddMinutes(-10);
        var next = Now.AddMinutes(5);
        var today = DateOnly.FromDateTime(clock.GetLocalNow().DateTime);
        WriteRuntime(new(new(true, new() { [host] = new("Web", true, Now, false, false, [], []) }, "cert", [30, 7]),
            [new(Address, [Item], false, 2, earlier, next), new(Address, [Item], false, 2, Now, next),
             new(Address, [Item], false, 3, Now, next, "user")],
            new() { [Address] = [Item] }, today, new() { [Address] = [earlier] }, earlier, "offline", Now));
        await Worker().TickAsync(default);
        var current = Worker().LoadRuntime();
        Test.Check(mail.Sent.Count == 0 && current.ResetId == reset && current.Monitor.Hosts[host].Certificates != null &&
            current.Outbox is [{ CreatedPerEvent: [var a, var b] }, { Account: "user" }] && a == earlier && b == Now,
            "upgrade preserves delivery backoff and 1.5 reads per-event deadlines after restart");
        var old = ReadRuntime();
        Test.Check(old.Monitor.Hosts[host].Groups.Count == 0 && old.Monitor.CollectorSent is [30, 7] &&
            old.Outbox is [{ Attempts: 2 }, { Attempts: 2 }, { Account: "user" }] &&
            old.Outbox[0].Created == earlier && old.Outbox[1].Created == Now && old.Outbox.All(m => m.NextAttempt == next) &&
            old.Digest[Address].Length == 1 && old.LastDigest == today && old.Sent[Address].Single() == earlier &&
            old.LastSuccess == earlier && old.LastError == "offline" && old.LastErrorAt == Now,
            "1.4 reads split retry deadlines, pending account mail, digest, hourly limit and delivery history");

        WriteRuntime(old with { Outbox = [old.Outbox[1]], LastError = "from 1.4" });
        Test.Check(Worker().LoadRuntime() is { Outbox.Length: 1, LastError: "from 1.4" },
            "an older runtime write replaces the 1.5 queue without resetting delivery");
        await Worker().TickAsync(default);
        files.Write("settings.json", JsonSerializer.SerializeToUtf8Bytes(settings with { HideWebsites = true }, AlertStore.Json));
        Test.Check(alerts.Load() is { HideWebsites: true } updated && updated.ResetId == Guid.Empty &&
            Worker().LoadRuntime().Outbox.Length == 1, "an older settings edit keeps the 1.5 queue");
        clock.UtcNow = next;
        await Worker().TickAsync(default);
        await Worker().TickAsync(default);
        Test.Check(mail.Sent.Count == 1 && ReadRuntime().Outbox.Length == 0, "deliver only the remaining retry once");

        // A quick off/on while a retry becomes due must also stop a worker with a
        // cached, byte-for-byte identical checkpoint from sending the former queue.
        WriteRuntime(old with { Outbox = [old.Outbox[1] with { NextAttempt = next.AddMinutes(1) }] });
        var worker = new AlertService(store, alerts, mail, clock, TimeSpan.FromHours(48), () =>
        {
            if (clock.UtcNow > next)
            {
                alerts.Update(s => s with { Enabled = false });
                alerts.Update(s => s with { Enabled = true });
            }
            return new("cert", Now.AddDays(2));
        }, _ => { });
        await worker.TickAsync(default);
        clock.UtcNow = next.AddMinutes(1);
        await worker.TickAsync(default);
        Test.Check(mail.Sent.Count == 1 && !files.Exists("runtime.json") && !Worker().LoadRuntime().Monitor.Baselined,
            "a stale worker neither delivers nor republishes the disabled queue");
        WriteRuntime(old);
        alerts.SetRelay(null, null);
        Test.Check(!files.Exists("runtime.json") && ReadSettings() is { Enabled: false, Smtp: null },
            "relay removal clears the rollback view even before serve runs again");
    }
}
