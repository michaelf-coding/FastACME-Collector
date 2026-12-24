using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text.Json;
using FastACME.Collector;
using FastACME.Collector.Alerts;
using MimeKit;

internal static class AlertDeliveryTests
{
    private const string Ops = "ops@example.net";
    private const string Backup = "backup@example.net";

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2027, 1, 15, 6, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
        public override TimeZoneInfo LocalTimeZone => TimeZoneInfo.Utc;
    }

    private sealed class Fixture : IMailTransport
    {
        private readonly CollectorStore store;
        private readonly AlertStore alerts;
        public Clock Time { get; } = new();
        public List<(string To, string Text)> Calls { get; } = [];
        public List<string> Log { get; } = [];
        public Action<string>? OnSend { get; set; }
        public CollectorCertificateView? Certificate { get; set; }
        public ILookup<string, Recipient> Recipients { get; }
        public AlertRuntime Runtime => AlertService.LoadRuntime(alerts);

        public Fixture(string data, params string[] addresses)
        {
            store = new(data, Time);
            store.Initialize(0);
            alerts = new(data);
            var settings = alerts.Update(s => s with
            {
                Enabled = true,
                Smtp = new("mail.example.net", 587, SmtpSecurity.StartTls, "alerts@example.net"),
                Recipients = [.. addresses.Select(a => new Recipient(a, true, AlertCatalog.Defaults()))]
            });
            Recipients = AlertService.Recipients(settings, []);
        }

        public void Save(AlertRuntime runtime) =>
            alerts.Files.Write(AlertService.RuntimeFile, JsonSerializer.SerializeToUtf8Bytes(runtime, AlertStore.Json));

        // A pre-upgrade runtime has only one creation time per queued message.
        public void SaveLegacy(PendingMail[] outbox)
        {
            var state = AlertRuntime.Empty;
            alerts.Files.Write(AlertService.RuntimeFile, JsonSerializer.SerializeToUtf8Bytes(new
            {
                state.Monitor, state.Digest, state.LastDigest, state.Sent,
                outbox = outbox.Select(m => new { m.To, m.Events, m.Digest, m.Attempts, m.Created, m.NextAttempt, m.Account })
            }, AlertStore.Json));
        }

        // Start a new worker for each tick so that every retry uses the persisted runtime.
        public Task Tick(CancellationToken token = default) =>
            new AlertService(store, alerts, this, Time, TimeSpan.FromHours(48), () => Certificate, Log.Add)
                .TickAsync(token);

        public Task SendAsync(SmtpSettings smtp, string? password, MimeMessage message, CancellationToken token)
        {
            string to = message.To.Mailboxes.Single().Address;
            Calls.Add((to, message.TextBody ?? ""));
            OnSend?.Invoke(to);
            return Task.CompletedTask;
        }
    }

    public static async Task Run(string data)
    {
        await AlertCompatibilityTests.Run(Path.Combine(data, "compatibility"));
        await Retry(Path.Combine(data, "retry"));
        await Deadline(Path.Combine(data, "deadline"));
        await RelayCertificate(Path.Combine(data, "relay"));
        await HourlyLimit(Path.Combine(data, "hourly"));
        await CoalescedRetry(Path.Combine(data, "coalesced"));
        await Capacity(Path.Combine(data, "capacity"));
        await Shutdown(Path.Combine(data, "shutdown"));
    }

    private static AlertEvent Expiry(string name, DateTimeOffset now) =>
        new("certificate-expired", null, name, name, "", now);

    private static async Task Retry(string data)
    {
        var fixture = new Fixture(data, Ops, Backup);
        var now = fixture.Time.Now;
        fixture.SaveLegacy(
        [
            new(Ops, [Expiry("old", now.AddHours(-25))], false, 12, now.AddHours(-25), now),
            new(Ops, [Expiry("recent", now.AddHours(-1))], false, 3, now.AddHours(-1), now),
            new(Ops, [Expiry("fresh", now)], false, 0, now, now),
            new(Ops, [Expiry("future", now)], false, 2, now, now.AddMinutes(2))
        ]);
        Test.Check(fixture.Runtime is { Outbox.Length: 4, DroppedAlerts: 0 }, "read the legacy retry queue");
        fixture.OnSend = _ => throw new IOException("mailbox unavailable");
        await fixture.Tick();
        var pending = fixture.Runtime.Outbox;
        Test.Check(fixture.Calls is [(Ops, var text)] && text.Contains("old") && text.Contains("recent") &&
            text.Contains("fresh") && !text.Contains("future"), "send due alerts together without early retries");
        Test.Check(pending.Any(m => m is { To: Ops, Attempts: 1, Events: [{ Summary: "fresh" }] } &&
            m.Created == now && m.NextAttempt == now.AddMinutes(1)), "new expiry keeps its own retry deadline");
        Test.Check(pending.Any(m => m is { To: Ops, Attempts: 4, Events: [{ Summary: "recent" }] } &&
            m.Created == now.AddHours(-1) && m.NextAttempt == now.AddMinutes(8)),
            "older alert retains its own attempt count and backoff");
        Test.Check(pending.Count(m => m.To == Ops) == 3 && pending.Any(m => m is
            { To: Ops, Attempts: 2, Events: [{ Summary: "future" }] } && m.NextAttempt == now.AddMinutes(2)),
            "only expired retries leave the queue");
        Test.Check(pending.Where(m => m.Events.Any(e => e.Type == "delivery-failed")).ToArray() is
            [{ To: Backup, Events.Length: 1 }], "delivery failure goes only to the other recipient");
        fixture.OnSend = null;
        fixture.Time.Now = now.AddMinutes(1);
        await fixture.Tick();
        Test.Check(fixture.Calls.Skip(1).Any(m => m.To == Ops && m.Text.Contains("fresh") &&
            !m.Text.Contains("recent")) && fixture.Calls.Any(m => m.To == Backup && m.Text.Contains(Ops)),
            "restart delivers the fresh expiry and the failure notice separately");
    }

    // The 24 hours count from the first failed attempt, not from the time the alert was queued.
    private static async Task Deadline(string data)
    {
        var fixture = new Fixture(data, Ops, Backup);
        var now = fixture.Time.Now;
        fixture.SaveLegacy([new(Ops, [Expiry("held", now.AddHours(-30))], false, 0, now.AddHours(-30), now)]);
        fixture.OnSend = to => { if (to == Ops) throw new IOException("mailbox unavailable"); };
        await fixture.Tick();
        Test.Check(fixture.Runtime.Outbox is [{ To: Ops, Attempts: 1 } first] && first.Created == now,
            "mail that waited for a day survives its first failure");
        fixture.Time.Now = now.AddHours(23);
        await fixture.Tick();
        Test.Check(fixture.Runtime.Outbox is [{ To: Ops, Attempts: 2 } second] && second.Created == now, "retry within the day");
        fixture.Time.Now = now.AddHours(25);
        await fixture.Tick();
        Test.Check(fixture.Runtime.Outbox is [{ To: Backup, Events: [{ Type: "delivery-failed" }] }], "dropped a day after the first failure");
    }

    // The stored error names the reason why a relay certificate was refused.
    private static async Task RelayCertificate(string data)
    {
        var store = new CollectorStore(data);
        store.Initialize(0);
        using var certificate = store.LoadCertificate();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var relay = Task.Run(async () =>
        {
            using var socket = await listener.AcceptTcpClientAsync();
            await using var stream = new SslStream(socket.GetStream());
            try { await stream.AuthenticateAsServerAsync(certificate); }
            catch (Exception e) when (e is AuthenticationException or IOException) { }
        });
        var smtp = new SmtpSettings("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, SmtpSecurity.Tls, "alerts@example.net");
        string error = "";
        try
        {
            await new SmtpTransport().SendAsync(smtp, null, AlertMail.Test(AlertSettings.Default with { Smtp = smtp }, Ops), default);
        }
        catch (Exception e) { error = AlertService.Describe(e); }
        await relay;
        Test.Check(error.StartsWith("SslHandshakeException: The server's SSL certificate could not be validated") &&
            error.Contains("Pin the relay certificate"), "relay certificate error: " + error);
        Test.Check(AlertService.Describe(new IOException("first\r\nsecond")) == "IOException: first second", "other errors stay on one line");
    }

    private static async Task HourlyLimit(string data)
    {
        string[] addresses = [.. Enumerable.Range(1, AlertSettings.MaxRecipients).Select(i => $"r{i}@example.net")];
        var fixture = new Fixture(data, addresses);
        var start = fixture.Time.Now;
        var state = AlertRuntime.Empty with
        {
            Sent = addresses.ToDictionary(a => a, _ => Enumerable.Repeat(start, AlertService.MaxPerHour).ToArray())
        };
        for (int minute = 1; minute <= 8; ++minute)
        {
            var now = fixture.Time.Now = start.AddMinutes(minute);
            fixture.Save(AlertService.Route(state, fixture.Recipients, [Expiry($"site-{minute}", now)], now));
            await fixture.Tick();
            state = fixture.Runtime;
        }
        Test.Check(fixture.Calls.Count == 0 && state.Outbox.Length == addresses.Length &&
            state.Outbox.All(m => m.Events.Length == 8 && m.NextAttempt == start.AddHours(1)) &&
            state.DroppedAlerts == 0, "hourly cap coalesces all 512 alerts without eviction");
        fixture.Time.Now = start.AddHours(1);
        await fixture.Tick();
        Test.Check(fixture.Calls.Count == addresses.Length && fixture.Calls.Select(m => m.To).ToHashSet().SetEquals(addresses) &&
            fixture.Calls.All(m => Enumerable.Range(1, 8).All(i => m.Text.Contains($"site-{i}"))) &&
            fixture.Runtime.Outbox.Length == 0, "all recipients receive the entire backlog at the hourly boundary");
    }

    private static async Task CoalescedRetry(string data)
    {
        var fixture = new Fixture(data, Ops);
        var now = fixture.Time.Now;
        var old = now.AddHours(-23);
        fixture.Save(AlertRuntime.Empty with
        {
            Sent = new() { [Ops] = [.. Enumerable.Repeat(now, AlertService.MaxPerHour)] },
            Outbox =
            [
                new(Ops, [Expiry("old", old)], false, 1, old, now),
                new(Ops, [Expiry("recent", now)], false, 1, now, now)
            ]
        });
        await fixture.Tick();
        Test.Check(fixture.Runtime.Outbox is [{ Events.Length: 2, Attempts: 1 }],
            "combine batches waiting for the same hourly slot");
        fixture.Time.Now = now.AddHours(1);
        fixture.OnSend = _ => throw new IOException("relay unavailable");
        await fixture.Tick();
        Test.Check(fixture.Runtime.Outbox is [{ Events: [{ Summary: "recent" }], Attempts: 2 } retry] &&
            retry.Created == now && retry.NextAttempt == fixture.Time.Now.AddMinutes(2),
            "a combined batch retains each 24-hour deadline across restart");
    }

    private static async Task Capacity(string data)
    {
        var fixture = new Fixture(data, Ops);
        var now = fixture.Time.Now;
        var item = Expiry("due", now);
        // Distinct account names cannot share a pending message.
        var waiting = Enumerable.Range(0, AlertService.MaxOutbox + 1).Select(i =>
            new PendingMail(Ops, [item, item], false, 1, now, now.AddHours(1), $"user{i}"));
        var state = AlertRuntime.Empty with { Outbox = [new(Ops, [item], false, 0, now, now), .. waiting] };
        var digest = item with { Type = "certificate-renewed" };
        fixture.Save(AlertService.Route(state, fixture.Recipients,
            [.. Enumerable.Repeat(digest, AlertService.MaxDigestEvents + 3)], now));
        await fixture.Tick();
        state = fixture.Runtime;
        Test.Check(fixture.Calls is [(Ops, _)] && state.Outbox.Length == AlertService.MaxOutbox,
            "drain due mail before applying the outbox limit");
        Test.Check(state.Digest.GetValueOrDefault(Ops)?.Length == AlertService.MaxDigestEvents &&
            state.DroppedAlerts == 5, "count lost events at both queue limits");
        await fixture.Tick();
        Test.Check(fixture.Runtime.DroppedAlerts == 5 && fixture.Log.Count(l => l.Contains("Dropped 5 alerts")) == 1,
            "report queue loss once and retain the count after a restart");
        using var output = new StringWriter();
        await AlertCommand.RunAsync(["status", "--data", data], fixture, fixture.Time, output);
        Test.Check(output.ToString().Contains("Alerts dropped at queue limits: 5"), "show queue loss in status");
    }

    private static async Task Shutdown(string data)
    {
        const string Third = "third@example.net";
        var fixture = new Fixture(data, Ops, Backup, Third);
        fixture.Certificate = new("AA", fixture.Time.Now.AddDays(2));
        using var stop = new CancellationTokenSource();
        fixture.OnSend = to =>
        {
            if (to == Ops)
                Test.Check(fixture.Runtime is { Monitor.Baselined: true, Outbox.Length: 3 },
                    "checkpoint evaluated alerts before the first send");
            if (to == Backup)
            {
                stop.Cancel();
                stop.Token.ThrowIfCancellationRequested();
            }
        };
        try
        {
            await fixture.Tick(stop.Token);
            Test.Check(false, "shutdown interrupts delivery");
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
        }
        var state = fixture.Runtime;
        Test.Check(state.Monitor.Baselined && state.LastSuccess == fixture.Time.Now &&
            state.Sent.GetValueOrDefault(Ops)?.Length == 1 && state.LastError == null &&
            state.Outbox is [{ To: Backup, Attempts: 0 }, { To: Third, Attempts: 0 }],
            "shutdown retains the interrupted and unsent mail and records completed sends");
        fixture.OnSend = null;
        await fixture.Tick();
        Test.Check(fixture.Calls.Select(m => m.To).SequenceEqual([Ops, Backup, Backup, Third]) &&
            fixture.Runtime.Outbox.Length == 0, "restart skips the accepted address and resumes unfinished mail");
    }
}
