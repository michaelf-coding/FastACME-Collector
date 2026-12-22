using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FastACME.Collector;
using FastACME.Collector.Alerts;
using FastACME.Updates;
using MimeKit;

internal static class AlertTests
{
    private sealed class Clock(TimeZoneInfo? zone = null) : TimeProvider
    {
        public DateTimeOffset UtcNow { get; set; } = new(2027, 1, 15, 6, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => UtcNow;
        public override TimeZoneInfo LocalTimeZone => zone ?? TimeZoneInfo.Utc;
    }

    private sealed class Transport : IMailTransport
    {
        public List<(string To, MimeMessage Message)> Sent { get; } = [];
        public Exception? Failure { get; set; }

        public Task SendAsync(SmtpSettings smtp, string? password, MimeMessage message, CancellationToken token)
        {
            if (Failure != null)
                throw Failure;
            Sent.Add((message.To.Mailboxes.Single().Address, message));
            return Task.CompletedTask;
        }

        public string Text(int index) => Sent[index].Message.TextBody ?? "";
    }

    public static async Task Run(string data)
    {
        Wire();
        Settings();
        Monitor();
        Commands();
        Mail();
        await Service(Path.Combine(data, "service"), TimeZoneInfo.Utc);
        await Service(Path.Combine(data, "west"),
            TimeZoneInfo.CreateCustomTimeZone("UTC-08", TimeSpan.FromHours(-8), "UTC-08", "UTC-08"));
        await Reset(Path.Combine(data, "reset"));
        await Cli(Path.Combine(data, "cli"));
    }

    private static void Wire()
    {
        string id = Base64UrlId();
        using var reply = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var point = reply.ExportParameters(false).Q;
        string replyKey = System.Buffers.Text.Base64Url.EncodeToString([4, .. point.X!, .. point.Y!]);
        string Body(string lastRenewal, int version = 2) => "{" + (version == 2
            ? "\"protocol\":2,\"kind\":\"report\",\"replyKey\":\"" + replyKey + "\"," : "") +
            "\"clientId\":\"" + id + "\",\"reportedAt\":\"2027-01-15T12:00:00Z\",\"nonce\":\"" + Base64UrlId() +
            "\",\"fastAcmeVersion\":\"2.9.0\",\"certificates\":[{\"website\":\"example.org\"," +
            "\"expiresAt\":\"2027-03-16T12:00:00Z\",\"certificateType\":\"ECDSA P-256\",\"challengeType\":\"http-01\"," +
            "\"renewalId\":\"r1\"" + lastRenewal + "}]}";
        ManagedReport? Parse(string lastRenewal) => Protocol.ParseManaged(id, Encoding.UTF8.GetBytes(Body(lastRenewal)));
        var parsed = Parse(",\"lastRenewal\":{\"at\":\"2027-01-15T11:00:00Z\",\"status\":\"failed\",\"failures\":3}");
        Check(parsed?.Certificates![0].LastRenewal is { Status: "failed", Failures: 3 }, "last renewal accepted");
        Check(Parse("") is { } plain && plain.Certificates![0].LastRenewal == null, "last renewal optional");
        Check(Parse(",\"lastRenewal\":{\"at\":\"2027-01-15T11:00:00Z\",\"status\":\"succeeded\",\"failures\":0}")
            != null, "successful renewal accepted");
        foreach (var bad in new[]
        {
            "{\"at\":\"2027-01-15T11:00:00Z\",\"status\":\"failed\",\"failures\":0}",
            "{\"at\":\"2027-01-15T11:00:00Z\",\"status\":\"succeeded\",\"failures\":2}",
            "{\"at\":\"2027-01-15T11:00:00Z\",\"status\":\"skipped\",\"failures\":0}",
            "{\"at\":\"2027-01-15T11:00:00+01:00\",\"status\":\"succeeded\",\"failures\":0}",
            "{\"at\":\"2027-01-15T11:00:00Z\",\"status\":\"failed\",\"failures\":10001}",
            "{\"status\":\"failed\",\"failures\":1}",
        })
            Check(Parse(",\"lastRenewal\":" + bad) == null, $"last renewal rejected: {bad}");
        string v1 = Body("", 1).Replace(",\"renewalId\":\"r1\"", "");
        Check(Protocol.Parse(id, Encoding.UTF8.GetBytes(v1)) != null &&
            Protocol.Parse(id, Encoding.UTF8.GetBytes(v1.Replace("}]}",
                ",\"lastRenewal\":{\"at\":\"2027-01-15T11:00:00Z\",\"status\":\"succeeded\",\"failures\":0}}]}")))
                ?.Certificates[0].LastRenewal?.Status == "succeeded" &&
            Protocol.Parse(id, Encoding.UTF8.GetBytes(v1.Replace("}]}", ",\"renewalId\":\"r1\"}]}"))) == null,
            "version 1 rows accept a last renewal");
        var row = new CertificateRow("example.org", DateTimeOffset.UnixEpoch, "RSA", "http-01");
        Check(!JsonSerializer.Serialize(row).Contains("LastRenewal"), "stored rows omit an absent last renewal");
    }

    private static void Settings()
    {
        Check(AlertStore.NormalizeAddress("ops@example.net") == "ops@example.net", "plain address");
        foreach (var bad in new[] { "Ops <ops@example.net>", "ops@example.net\r\nBcc: x@example.org", "ops",
            "a@example.net, b@example.net", " ops@example.net", "ops@example.net\u202E" })
            Check(AlertStore.NormalizeAddress(bad) == null, $"address rejected: {bad}");
        Check(AlertStore.ValidSender("FastACME Collector <alerts@example.net>"), "sender with name");
        Check(!AlertStore.ValidSender("x <alerts@example.net>\nBcc: y@example.org"), "sender header injection");
        var smtp = new SmtpSettings("mail.example.net", 587, SmtpSecurity.StartTls, "alerts@example.net");
        Check(AlertStore.Valid(AlertSettings.Default with { Smtp = smtp }), "valid relay");
        Check(!AlertStore.Valid(AlertSettings.Default with { Smtp = smtp with { Security = SmtpSecurity.None } }),
            "plain relay must be local");
        Check(AlertStore.Valid(AlertSettings.Default with
        {
            Smtp = smtp with { Host = "127.0.0.1", Security = SmtpSecurity.None }
        }), "plain loopback relay");
        Check(!AlertStore.Valid(AlertSettings.Default with { Smtp = smtp with { PinnedCertificate = "AB" } }),
            "pin length");
        Check(!AlertStore.Valid(AlertSettings.Default with { DueDays = [7, 7] }), "duplicate thresholds");
        Check(!AlertStore.Valid(AlertSettings.Default with { DashboardUrl = "http://collector.example.net/" }),
            "dashboard link must use https");
        var now = DateTimeOffset.UtcNow;
        var (recipient, code) = AlertStore.WithCode(new("ops@example.net", false, AlertCatalog.Defaults()), now);
        Check(AlertStore.Matches(recipient, code.ToLowerInvariant(), now), "code matches regardless of case");
        Check(!AlertStore.Matches(recipient, code, now.AddHours(25)), "code expires");
        Check(!AlertStore.Matches(recipient, "AAAAAAAAAA", now), "wrong code");
        Check(AlertCatalog.Expand("failures").All(id => AlertCatalog.Find(id)!.Failure) &&
            AlertCatalog.Expand("all").Count() == AlertCatalog.Types.Length, "alert lists");
        Reject(() => AlertCatalog.Expand("certificate-due,unknown").ToList(), "unknown alert name");
        Check(AlertCatalog.Types.Select(t => t.Id).Distinct().Count() == AlertCatalog.Types.Length, "unique alert IDs");
    }

    private static void Monitor()
    {
        var now = new DateTimeOffset(2027, 1, 15, 6, 0, 0, TimeSpan.Zero);
        var stale = TimeSpan.FromHours(48);
        int[] due = [30, 14, 7];
        string host = Base64UrlId();
        CertificateRow Row(string site, DateTimeOffset expires, string? renewal = "r1", LastRenewal? last = null) =>
            new(site, expires, "ECDSA P-256", "http-01", renewal, null, last);
        ClientView View(DateTimeOffset received, params CertificateRow[] rows) =>
            new(host, "Web server", true, null, received, rows, []);

        // Baseline: only current problems.
        var views = new[] { View(now, Row("a.example.org", now.AddDays(20)), Row("www.a.example.org", now.AddDays(20)),
            Row("b.example.org", now.AddDays(60), "r2")) };
        var (events, state) = AlertMonitor.Evaluate(MonitorState.Empty, views, now, stale, due);
        Check(events.Count == 1 && events[0].Type == "certificate-due" && events[0].Summary.Contains("a.example.org and www.a.example.org"),
            "baseline reports a due renewal once per renewal");
        (events, state) = AlertMonitor.Evaluate(state, views, now.AddMinutes(1), stale, due);
        Check(events.Count == 0, "no repeat");

        var start = now;
        now = now.AddDays(3);
        views = [View(now, Row("a.example.org", start.AddDays(20)), Row("www.a.example.org", start.AddDays(20)),
            Row("b.example.org", start.AddDays(60), "r2"))];
        (events, state) = AlertMonitor.Evaluate(state, views, now, stale, due);
        Check(events.Count == 0, "same threshold not repeated as time passes");
        now = start.AddDays(14);
        views = [View(now, Row("a.example.org", now.AddDays(6)), Row("www.a.example.org", now.AddDays(6)),
            Row("b.example.org", start.AddDays(60), "r2"))];
        (events, state) = AlertMonitor.Evaluate(state, views, now, stale, due);
        Check(events.Count == 1 && events[0].Type == "certificate-due", "next threshold");

        var failed = new LastRenewal(now.AddHours(-1), "failed", 2);
        views = [View(now.AddMinutes(5), Row("a.example.org", now.AddDays(6), last: failed),
            Row("www.a.example.org", now.AddDays(6), last: failed), Row("b.example.org", start.AddDays(60), "r2"))];
        (events, state) = AlertMonitor.Evaluate(state, views, now.AddMinutes(5), stale, due);
        Check(events.Count == 1 && events[0].Type == "renewal-failed" && events[0].Detail.Contains("2 attempts in a row"),
            "latest renewal attempt failed");
        (events, state) = AlertMonitor.Evaluate(state, views, now.AddMinutes(6), stale, due);
        Check(events.Count == 0, "same failure reported once");

        var renewedAt = now.AddDays(1);
        views = [View(renewedAt, Row("a.example.org", renewedAt.AddDays(90), last: new(renewedAt, "succeeded", 0)),
            Row("www.a.example.org", renewedAt.AddDays(90)))];
        (events, state) = AlertMonitor.Evaluate(state, views, renewedAt, stale, due);
        Check(events.Select(e => e.Type).Order().SequenceEqual(["certificate-removed", "certificate-renewed"]),
            "renewal and removal");

        var quiet = renewedAt + stale + TimeSpan.FromHours(1);
        (events, state) = AlertMonitor.Evaluate(state, views, quiet, stale, due);
        Check(events.Count == 1 && events[0].Type == "host-stale", "stale host");
        (events, state) = AlertMonitor.Evaluate(state, views, quiet.AddHours(1), stale, due);
        Check(events.Count == 0, "stale reported once");
        views = [View(quiet.AddHours(2), Row("a.example.org", renewedAt.AddDays(90)),
            Row("www.a.example.org", renewedAt.AddDays(90)))];
        (events, state) = AlertMonitor.Evaluate(state, views, quiet.AddHours(2), stale, due);
        Check(events.Count == 1 && events[0].Type == "host-resumed", "host resumed");

        var expiredAt = renewedAt.AddDays(91);
        views = [View(expiredAt, Row("a.example.org", renewedAt.AddDays(90)),
            Row("www.a.example.org", renewedAt.AddDays(90)))];
        (events, state) = AlertMonitor.Evaluate(state, views, expiredAt, stale, due);
        Check(events.Count == 1 && events[0].Type == "certificate-expired", "expired");

        string fresh = Base64UrlId(), pending = Base64UrlId();
        var more = views.Append(new ClientView(fresh, null, true, null, expiredAt, [], []))
            .Append(new ClientView(pending, null, false, expiredAt.AddMinutes(10), null, [], [])).ToArray();
        (events, state) = AlertMonitor.Evaluate(state, more, expiredAt, stale, due);
        Check(events.Count == 1 && events[0].Type == "host-paired" && events[0].ClientId == fresh, "paired");
        (events, state) = AlertMonitor.Evaluate(state, more, expiredAt.AddMinutes(11), stale, due);
        Check(events.Count == 1 && events[0].Type == "pairing-expired", "pairing key expired");
        (events, state) = AlertMonitor.Evaluate(state, views, expiredAt.AddMinutes(12), stale, due);
        Check(events.Count == 1 && events[0].Type == "host-revoked" && events[0].ClientId == fresh,
            "revoked host, pending key removal is quiet");

        var refusals = new Dictionary<string, int> { [host] = 3 };
        (events, state) = AlertMonitor.Evaluate(state, views, expiredAt.AddMinutes(13), stale, due, refusals: refusals);
        Check(events.Count == 1 && events[0].Type == "reports-refused", "refused reports");
        (events, state) = AlertMonitor.Evaluate(state, views, expiredAt.AddHours(2), stale, due, refusals: refusals);
        Check(events.Count == 0, "refusal alerts limited to one a day");

        var leaf = new CollectorCertificateView("AA", expiredAt.AddDays(20));
        (events, state) = AlertMonitor.Evaluate(state, views, expiredAt, stale, due, leaf);
        Check(events.Count == 1 && events[0].Type == "collector-certificate", "collector certificate");
        (events, state) = AlertMonitor.Evaluate(state, views, expiredAt.AddDays(1), stale, due, leaf);
        Check(events.Count == 0, "collector certificate once per threshold");
        var releases = new UpdateState(true, now, new(now, "1.5.0", "1.5.0"), new(now, "2.9.0"));
        (events, state) = AlertMonitor.Evaluate(state, views, expiredAt, stale, due, null, null, releases, "1.4.0");
        Check(events.Count == 1 && events[0].Security && events[0].Type == "update-available", "update available");
        (events, _) = AlertMonitor.Evaluate(state, views, expiredAt, stale, due, null, null, releases, "1.4.0");
        Check(events.Count == 0, "update reported once");
        var outdated = new[] { "2.8.0", "2.8.0", "2.7.1", "2.9.0" }.Select(version =>
            new ClientView(Base64UrlId(), "Private label", true, null, expiredAt, [], [], version)).ToArray();
        (_, state) = AlertMonitor.Evaluate(state, outdated, expiredAt, stale, due);
        (events, state) = AlertMonitor.Evaluate(state, outdated, expiredAt, stale, due, updates: releases, currentVersion: "1.5.0");
        Check(events.Count == 1 && events[0].Summary == "FastACME 2.9.0 is available for 3 hosts" && !events[0].Security &&
            events[0].Detail.Contains("1 host on 2.7.1, 2 hosts on 2.8.0") && !events[0].Detail.Contains("Private"),
            "one alert for all outdated hosts, without their names");
        (events, _) = AlertMonitor.Evaluate(state, outdated, expiredAt, stale, due, updates: releases, currentVersion: "1.5.0");
        Check(events.Count == 0, "host update reported once");
        (events, _) = AlertMonitor.Evaluate(state, outdated, expiredAt, stale, due, updates: null, currentVersion: "1.4.0");
        Check(events.Count == 0, "no update alerts while the check is off");
    }

    private static void Commands()
    {
        var now = DateTimeOffset.UtcNow;
        string host = Base64UrlId();
        ClientView View(params CommandView[] commands) => new(host, null, true, null, now, [], commands);
        var (events, state) = AlertMonitor.Evaluate(MonitorState.Empty,
            [View(new CommandView(1, "renew", "r1", now, "applied", null, null))], now, TimeSpan.FromHours(48), [30]);
        Check(events.Count == 0, "existing commands are baseline");
        (events, state) = AlertMonitor.Evaluate(state, [View(new CommandView(1, "renew", "r1", now, "applied", null, null),
            new CommandView(2, "renew", "r1", now, null, null, null))], now, TimeSpan.FromHours(48), [30]);
        Check(events.Count == 1 && events[0].Type == "command-queued", "queued");
        (events, state) = AlertMonitor.Evaluate(state, [View(new CommandView(1, "renew", "r1", now, "applied", null, null),
            new CommandView(2, "renew", "r1", now, "failed", "rate-limited", "Try again later"))], now,
            TimeSpan.FromHours(48), [30]);
        Check(events.Count == 1 && events[0].Type == "command-failed" && events[0].Detail.Contains("rate-limited"),
            "failed with reason");
        (events, _) = AlertMonitor.Evaluate(state, [View(new CommandView(1, "renew", "r1", now, "applied", null, null),
            new CommandView(2, "renew", "r1", now, "applied", null, null))], now, TimeSpan.FromHours(48), [30]);
        Check(events.Count == 1 && events[0].Type == "command-applied", "host result replaces a failure");
        (events, state) = AlertMonitor.Evaluate(state, [View(new CommandView(3, "update", "", now, null, null, null))], now,
            TimeSpan.FromHours(48), [30]);
        Check(events.Count == 1 && events[0].Summary.StartsWith("FastACME update requested for ") &&
            events[0].Detail.StartsWith("Command 3 (fastacme update)", StringComparison.OrdinalIgnoreCase), "update queued");
        (events, _) = AlertMonitor.Evaluate(state, [View(new CommandView(3, "update", "", now, "failed", "restored", null))], now,
            TimeSpan.FromHours(48), [30]);
        Check(events.Count == 1 && events[0].Detail == "Command 3 ended as failed with reason restored.", "failed update without a renewal");
    }

    private static void Mail()
    {
        var settings = AlertSettings.Default with
        {
            Smtp = new("mail.example.net", 587, SmtpSecurity.StartTls, "FastACME Collector <alerts@example.net>"),
            DashboardUrl = "https://collector.example.net:9443/"
        };
        var item = new AlertEvent("command-failed", null, "Renewal failed on <b>Edge</b>", "Renewal failed on host",
            "Reason: <script>alert(1)</script>", DateTimeOffset.UtcNow);
        var message = AlertMail.Build(settings, "ops@example.net", [item]);
        Check(message.Subject == "[FastACME Collector] Renewal failed on <b>Edge</b>", "single alert subject");
        Check(!message.HtmlBody!.Contains("<script>") && message.HtmlBody!.Contains("&lt;script&gt;") &&
            !message.HtmlBody!.Contains("<b>Edge</b>"), "HTML encoding");
        Check(message.TextBody!.Contains("https://collector.example.net:9443/") &&
            message.Headers["Auto-Submitted"] == "auto-generated", "footer and headers");
        var hidden = AlertMail.Build(settings with { HideWebsites = true }, "ops@example.net", [item, item]);
        Check(hidden.Subject == "[FastACME Collector] 2 alerts" && !hidden.TextBody!.Contains("script") &&
            !hidden.TextBody!.Contains("Edge"), "hidden names");
    }

    private static async Task Service(string data, TimeZoneInfo zone)
    {
        var clock = new Clock(zone);
        var store = new CollectorStore(data, clock);
        store.Initialize(0);
        var alerts = new AlertStore(data);
        var transport = new Transport();
        var log = new List<string>();
        var service = new AlertService(store, alerts, transport, clock, TimeSpan.FromHours(48), () => null, log.Add);

        // A paired host with one certificate that is due.
        var pairing = store.IssueKey("Web server").Split('.');
        string id = pairing[2];
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        bool Report(params CertificateRow[] rows)
        {
            var report = new Report(id, clock.UtcNow, Base64UrlId(), "2.9.0", rows);
            byte[] body = JsonSerializer.SerializeToUtf8Bytes(report, JsonSerializerOptions.Web);
            return store.Accept(id, signer.ExportSubjectPublicKeyInfo(), signer.SignData(body, HashAlgorithmName.SHA256), body);
        }
        Check(Report(new CertificateRow("example.org", clock.UtcNow.AddDays(10), "RSA 2048", "http-01")), "report");

        await service.TickAsync(CancellationToken.None);
        Check(transport.Sent.Count == 0 && !File.Exists(Path.Combine(alerts.Files.FolderPath, AlertService.RuntimeFile)),
            "off by default");

        var smtp = new SmtpSettings("mail.example.net", 587, SmtpSecurity.StartTls, "alerts@example.net", "relay");
        var all = AlertCatalog.Types.ToDictionary(t => t.Id, _ => Delivery.Instant);
        alerts.Update(s => s with
        {
            Enabled = true, Smtp = smtp,
            Recipients =
            [
                new("ops@example.net", true, AlertCatalog.Defaults()),
                new("web@example.net", true, all, [Base64UrlId()]),
                new("new@example.net", false, all, null, new byte[32], clock.UtcNow.AddDays(1)),
            ]
        });
        alerts.SetRelay(smtp, "relay password");
        await service.TickAsync(CancellationToken.None);
        Check(transport.Sent.Count == 1 && transport.Sent[0].To == "ops@example.net" &&
            transport.Text(0).Contains("example.org"), "instant alert to confirmed recipient with matching hosts");
        Check(log.Any(l => l.Contains("Alert email sent to ops@example.net")), "send logged");
        Check(!File.ReadAllText(Path.Combine(alerts.Files.FolderPath, "settings.json")).Contains("relay password"),
            "password kept apart from settings");

        // A renewal goes to the daily summary.
        clock.UtcNow = clock.UtcNow.AddMinutes(1);
        Check(Report(new CertificateRow("example.org", clock.UtcNow.AddDays(90), "RSA 2048", "http-01")), "renewed report");
        await service.TickAsync(CancellationToken.None);
        Check(transport.Sent.Count == 1 && AlertService.LoadRuntime(alerts).Digest["ops@example.net"].Length == 1,
            "renewal held for the summary");
        // The summary runs at 08:00 local time. Both fixture zones have a fixed offset.
        clock.UtcNow = clock.UtcNow.UtcDateTime.Date.AddHours(8).AddMinutes(1) - zone.BaseUtcOffset;
        Check(clock.UtcNow.Offset == TimeSpan.Zero && clock.GetLocalNow().Hour == 8, "UTC report clock at local digest hour");
        await service.TickAsync(CancellationToken.None);
        Check(transport.Sent.Count == 2 && transport.Sent[1].Message.Subject!.Contains("Daily summary"), "daily summary");
        await service.TickAsync(CancellationToken.None);
        Check(transport.Sent.Count == 2, "one summary a day");

        // Failed delivery is retried with backoff and dropped after a day.
        transport.Failure = new IOException("relay unavailable");
        clock.UtcNow = clock.UtcNow.AddMinutes(1);
        Check(Report(new CertificateRow("example.org", clock.UtcNow.AddDays(3), "RSA 2048", "http-01")), "short report");
        await service.TickAsync(CancellationToken.None);
        var runtime = AlertService.LoadRuntime(alerts);
        Check(runtime.Outbox.Length == 1 && runtime.Outbox[0].Attempts == 1 &&
            runtime.LastError!.Contains("relay unavailable"), "failure queued");
        await service.TickAsync(CancellationToken.None);
        Check(AlertService.LoadRuntime(alerts).Outbox is [{ Attempts: 1 }], "backoff respected");
        transport.Failure = null;
        clock.UtcNow = clock.UtcNow.AddMinutes(2);
        await service.TickAsync(CancellationToken.None);
        Check(transport.Sent.Count == 3 && AlertService.LoadRuntime(alerts).Outbox.Length == 0, "retry delivered");

        transport.Failure = new IOException("relay unavailable");
        alerts.Update(s => s with
        {
            Recipients = [.. s.Recipients.Select(r => r.Address == "web@example.net" ? r with { Hosts = null } : r)]
        });
        clock.UtcNow = clock.UtcNow.AddMinutes(1);
        Check(Report(new CertificateRow("example.org", clock.UtcNow.AddDays(1), "RSA 2048", "http-01")), "expiring report");
        await service.TickAsync(CancellationToken.None);
        clock.UtcNow = clock.UtcNow.AddHours(25);
        transport.Failure = null;
        var dropped = AlertService.LoadRuntime(alerts) with
        {
            Outbox = [.. AlertService.LoadRuntime(alerts).Outbox.Where(m => m.To == "ops@example.net")]
        };
        File.WriteAllBytes(Path.Combine(alerts.Files.FolderPath, AlertService.RuntimeFile),
            JsonSerializer.SerializeToUtf8Bytes(dropped, AlertStore.Json));
        service = new AlertService(store, alerts, new FailingFor("ops@example.net", transport), clock,
            TimeSpan.FromHours(48), () => null, log.Add);
        await service.TickAsync(CancellationToken.None);
        await service.TickAsync(CancellationToken.None);
        Check(transport.Sent.Any(m => m.To == "web@example.net" && m.Message.TextBody!.Contains("could not be delivered")),
            "dropped mail reported to other recipients");
        Check(AlertService.LoadRuntime(alerts).Outbox is
            [{ To: "ops@example.net", Attempts: 1, Events: [{ Type: "certificate-expired" }] }],
            "old mail removed while the new expiry keeps its own retry");

        // Hourly limit merges a backlog.
        var limit = AlertService.Route(AlertRuntime.Empty with
        {
            Sent = new() { ["ops@example.net"] = [.. Enumerable.Repeat(clock.UtcNow, AlertService.MaxPerHour)] }
        }, AlertService.Recipients(alerts.Load(), []), [new("host-stale", null, "x", "x", "x", clock.UtcNow)], clock.UtcNow);
        Check(limit.Outbox.Length == 2, "routing to each recipient");
        var update = new AlertEvent("update-available", null, "x", "x", "x", clock.UtcNow);
        bool Immediate(AlertEvent item) => AlertService.Route(AlertRuntime.Empty, AlertService.Recipients(alerts.Load(), []), [item], clock.UtcNow)
            .Outbox.Any(m => m.To == "ops@example.net");
        Check(!Immediate(update) && Immediate(update with { Security = true }),
            "security release does not wait for the daily summary");

        // Turning alerts off clears the runtime state, so turning them on again starts a new baseline.
        alerts.Update(s => s with { Enabled = false });
        await service.TickAsync(CancellationToken.None);
        Check(!AlertService.LoadRuntime(alerts).Monitor.Baselined, "baseline reset when off");
    }

    private static async Task Reset(string data)
    {
        var clock = new TestClock();
        var store = new CollectorStore(data, clock);
        store.Initialize(0);
        string id = DashboardAlertTests.Pair(store, clock, "Web");
        var alerts = new AlertStore(data);
        var transport = new Transport();
        var editor = new AlertEditor(store, alerts, transport, clock);
        AlertService Worker() => new(store, new AlertStore(data), transport, clock, TimeSpan.FromHours(48),
            () => null, _ => { });
        var service = Worker();
        void Refuse(int count)
        {
            for (int i = 0; i < count; i++)
                service.RecordRefusal(id, "old");
        }
        var relay = new SmtpSettings("mail.example.net", 587, SmtpSecurity.StartTls, "alerts@example.net");
        const string address = "ops@example.net";
        alerts.Update(s => s with
        {
            Smtp = relay, DigestHour = 0, Recipients = [new(address, true, AlertCatalog.Defaults())]
        });
        for (int i = 0; i < 2; i++)
        {
            await service.TickAsync(default);
            Refuse(100);
            Check(service.RefusalCounts(clock.UtcNow).Count == 0, "refusals ignored when alerts are disabled");
        }
        editor.Switch(true);
        await service.TickAsync(default);
        Check(transport.Sent.Count == 0, "disabled refusals do not cross an enable");
        Refuse(100);
        Check(service.RefusalCounts(clock.UtcNow).GetValueOrDefault(id) == AlertMonitor.RefusalThreshold,
            "refusal history retains only the timestamps needed for the threshold");
        clock.UtcNow += TimeSpan.FromMinutes(59);
        Refuse(2);
        clock.UtcNow += TimeSpan.FromMinutes(2);
        Check(service.RefusalCounts(clock.UtcNow).GetValueOrDefault(id) == 2, "old refusal timestamps expire");
        Refuse(1);
        await service.TickAsync(default);
        Check(transport.Sent.Count == 1 && transport.Text(0).Contains("being refused"), "recent refusals still alert");

        void Queue()
        {
            var now = clock.UtcNow;
            var runtime = service.LoadRuntime() with
            {
                LastDigest = null,
                Digest = new() { [address] = [new("certificate-renewed", id, "old", "old", "", now)] },
                Outbox = [new(address, [new("host-stale", id, "old", "old", "", now)], false, 0, now, now)]
            };
            alerts.Files.Write(AlertService.RuntimeFile, JsonSerializer.SerializeToUtf8Bytes(runtime, AlertStore.Json));
        }
        Queue();
        editor.Switch(false);
        Refuse(3);
        editor.Switch(true);
        await service.TickAsync(default);
        Check(transport.Sent.Count == 1 && service.LoadRuntime().Monitor.RefusalAlerts?.Count == 0,
            "a quick off/on resets the queue, digest and refusal history together");

        Queue();
        editor.ClearRelay();
        editor.SetRelay(relay, null);
        editor.Switch(true);
        await Worker().TickAsync(default);
        Check(transport.Sent.Count == 1, "relay removal survives a restart before the next tick");
    }

    private sealed class FailingFor(string address, Transport inner) : IMailTransport
    {
        public Task SendAsync(SmtpSettings smtp, string? password, MimeMessage message, CancellationToken token) =>
            message.To.Mailboxes.Single().Address == address ? throw new IOException("mailbox unavailable")
                : inner.SendAsync(smtp, password, message, token);
    }

    private static async Task Cli(string data)
    {
        var clock = new Clock();
        new CollectorStore(data, clock).Initialize(0);
        var transport = new Transport();
        var output = new StringWriter();
        Task Run(params string[] args) => AlertCommand.RunAsync([.. args, "--data", data], transport, clock, output,
            _ => "relay password");

        await RejectAsync(() => Run("on"), "on needs a relay");
        await RejectAsync(() => Run("smtp", "mail.example.net", "25", "none", "--from", "a@example.net"),
            "plain remote relay");
        await RejectAsync(() => Run("smtp", "mail.example.net", "587", "starttls"), "sender required");
        await Run("smtp", "mail.example.net", "587", "starttls", "--from", "Collector <alerts@example.net>",
            "--user", "relay", "--pin", new string('a', 64));
        var settings = new AlertStore(data).Load();
        Check(settings.Smtp is { Host: "mail.example.net", User: "relay" } &&
            settings.Smtp.PinnedCertificate == new string('A', 64) && new AlertStore(data).Password() == "relay password",
            "relay saved");
        await Run("add", "ops@example.net", "--instant", "certificate-renewed", "--off", "host-resumed");
        string code = transport.Text(0).Split('\n').Select(l => l.Trim()).First(l => l.Length == 10 && l.All(char.IsAsciiLetterOrDigit));
        await RejectAsync(() => Run("add", "OPS@example.net"), "duplicate recipient");
        await RejectAsync(() => Run("confirm", "ops@example.net", "WRONGCODE1"), "wrong code");
        await Run("confirm", "ops@example.net", code);
        var recipient = new AlertStore(data).Load().Recipients.Single();
        Check(recipient.Confirmed && recipient.CodeHash == null &&
            recipient.Events["certificate-renewed"] == Delivery.Instant && !recipient.Events.ContainsKey("host-resumed"),
            "recipient confirmed with chosen alerts");
        await Run("set", "ops@example.net", "--digest", "failures");
        Check(new AlertStore(data).Load().Recipients.Single().Events["host-stale"] == Delivery.Digest, "set alerts");
        await RejectAsync(() => Run("set", "ops@example.net", "--hosts", Base64UrlId()), "unknown host filter");
        await Run("rules", "--due-days", "7,30", "--digest-hour", "6", "--dashboard-url", "https://collector.example.net:9443");
        settings = new AlertStore(data).Load();
        Check(settings.DueDays.SequenceEqual([30, 7]) && settings.DigestHour == 6 &&
            settings.DashboardUrl == "https://collector.example.net:9443/", "rules");
        await Run("on");
        await Run("test", "ops@example.net");
        Check(transport.Sent.Count == 2 && transport.Sent[1].Message.Subject!.Contains("Test"), "test message");
        transport.Failure = new IOException("connection refused");
        await RejectAsync(() => Run("test", "ops@example.net"), "test reports relay failure");
        await Run("status");
        Check(output.ToString().Contains("Alerts: on") && output.ToString().Contains("password saved") &&
            !output.ToString().Contains("relay password"), "status hides the password");
        await Run("remove", "ops@example.net");
        await Run("smtp", "--clear");
        Check(new AlertStore(data).Load() is { Smtp: null, Enabled: false, Recipients.Length: 0 } &&
            new AlertStore(data).Password() == null, "relay cleared");
        await RejectAsync(() => Run("status", "extra"), "extra argument");
        await RejectAsync(() => Run("add", "ops@example.net", "--due-days", "7"), "flag for another action");
    }

    private static async Task RejectAsync(Func<Task> operation, string name)
    {
        try
        {
            await operation();
            Check(false, $"{name} (expected rejection)");
        }
        catch (CollectorException)
        {
            Check(true, name);
        }
        catch (Exception e)
        {
            Check(false, $"{name} (unexpected {e.GetType().Name})");
        }
    }

    private static string Base64UrlId() => System.Buffers.Text.Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));

    private static void Check(bool passed, string name) => Test.Check(passed, name);

    private static void Reject(Action operation, string name) => Test.Reject(operation, name);
}
