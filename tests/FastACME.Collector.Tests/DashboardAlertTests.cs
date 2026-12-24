using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using FastACME.Collector;
using FastACME.Collector.Alerts;
using MimeKit;

// Email alert pages of the dashboard: the relay, the rules and the recipients.
internal static class DashboardAlertTests
{
    private const string RelayPassword = "relay-password-1";

    internal sealed class Transport : IMailTransport
    {
        public List<(string To, string? Password, MimeMessage Message)> Sent { get; } = [];
        public Exception? Failure { get; set; }

        public Task SendAsync(SmtpSettings smtp, string? password, MimeMessage message, CancellationToken token)
        {
            if (Failure != null)
                throw Failure;
            Sent.Add((message.To.Mailboxes.Single().Address, password, message));
            return Task.CompletedTask;
        }

        public string Code() => Regex.Match(Sent[^1].Message.TextBody!, @"^\s+([A-Z2-9]{10})\s*$", RegexOptions.Multiline)
            .Groups[1].Value;
    }

    public static async Task Run(string data)
    {
        Relay(Path.Combine(data, "relay"));
        await Site(Path.Combine(data, "site"));
        await Personal(Path.Combine(data, "personal"));
    }

    // The saved password belongs to one relay and is never sent to another.
    private static void Relay(string directory)
    {
        var store = new CollectorStore(directory);
        store.Initialize(0);
        var alerts = new AlertStore(directory);
        var relay = AlertEditor.Relay("SMTP.example.net", "587", "starttls", "alerts@example.net", " user ", "");
        Check(relay is { Host: "smtp.example.net", User: "user", PinnedCertificate: null }, "relay values normalized");
        Test.Reject<AlertInputException>(() => alerts.SetRelay(relay, null), "user name without a password");
        Check(alerts.Load().Smtp == null && alerts.Password() == null, "refused relay changes nothing");
        alerts.SetRelay(relay, RelayPassword);
        alerts.SetRelay(relay with { From = "other@example.net" }, null);
        Check(alerts.Load().Smtp!.From == "other@example.net" && alerts.Password() == RelayPassword,
            "sender change keeps the password");
        foreach (var changed in new[]
        {
            relay with { Host = "smtp.example.org" }, relay with { Port = 25 }, relay with { Security = SmtpSecurity.Tls },
            relay with { User = "other" }, relay with { PinnedCertificate = new string('A', 64) }
        })
            Test.Reject<AlertInputException>(() => alerts.SetRelay(changed, null), $"password required for {changed}");
        Check(alerts.Load().Smtp!.Host == "smtp.example.net" && alerts.Password() == RelayPassword,
            "refused changes keep the relay and its password");
        alerts.SetRelay(relay with { User = null }, null);
        Check(alerts.Load().Smtp!.User == null && alerts.Password() == null, "password removed with the user name");
        foreach (var (host, port, security, from, user, pin) in new (string, string, string, string, string?, string?)[]
        {
            ("", "587", "tls", "a@example.net", null, null), ("a b", "587", "tls", "a@example.net", null, null),
            ("smtp.example.net", "0", "tls", "a@example.net", null, null),
            ("smtp.example.net", "x", "tls", "a@example.net", null, null),
            ("smtp.example.net", "25", "none", "a@example.net", null, null),
            ("smtp.example.net", "25", "other", "a@example.net", null, null),
            ("smtp.example.net", "587", "tls", "a@example.net\r\nBcc: b@example.net", null, null),
            ("smtp.example.net", "587", "tls", "a@example.net", "a\nb", null),
            ("smtp.example.net", "587", "tls", "a@example.net", null, "AB:CD")
        })
            Test.Reject<AlertInputException>(() => AlertEditor.Relay(host, port, security, from, user, pin),
                $"relay {host}:{port} {security} {from.Length} {user?.Length} {pin}");
        Check(AlertEditor.Relay("127.0.0.1", "25", "none", "a@example.net", null,
            string.Join(':', Enumerable.Repeat("ab", 32))).PinnedCertificate == string.Concat(Enumerable.Repeat("AB", 32)),
            "fingerprint with separators");
    }

    private static async Task Site(string directory)
    {
        var clock = new TestClock();
        var store = new CollectorStore(directory, clock);
        store.Initialize(0);
        string password = store.Accounts.ResetFirst();
        store.SetDashboardAuth("password");
        var alerts = new AlertStore(directory);
        var ids = new List<string>();
        foreach (string? label in new[] { "Web <1>", "Portal", null })
            ids.Add(Pair(store, clock, label));
        string unused = store.IssueKey("Unused").Split('.')[2];

        var log = new List<string>();
        var mail = new Transport();
        using var cert = store.LoadCertificate();
        var options = new Options("serve", directory, null, IPAddress.Loopback, 0, IPAddress.Loopback, 0, false);
        await using var app = CollectorServer.Create(options, store, cert, null,
            (line, _) => { lock (log) log.Add(line); }, clock, mail: mail);
        await app.StartAsync();
        using var user = new DashboardBrowser(app, cert);
        string token = "";
        async Task<(int Status, string Body)> Get(string path, DashboardBrowser? browser = null)
        {
            var answer = await (browser ?? user).Get(path);
            return ((int)answer.Status, answer.Body);
        }
        async Task<(int Status, string Body, string? Location)> Post(string path, params (string Name, string Value)[] fields)
        {
            var answer = await user.Post(path, fields.Prepend(("csrf", token)).ToDictionary(field => field.Item1, field => field.Item2));
            return ((int)answer.Status, answer.Body, answer.Location);
        }

        // Only administrators open the pages.
        string[] posts = ["switch", "relay", "relay/remove", "rules", "add", "recipient", "confirm", "resend", "test", "remove"];
        string[] pages = ["/settings/alerts", "/settings/alerts/add", "/settings/alerts/recipient"];
        foreach (string path in pages)
            Check((await user.Get(path)).Location?.StartsWith("/login", StringComparison.Ordinal) == true, "sign-in required: " + path);
        await user.SetUp("collector", password, clock);
        var invited = await user.Submit("/settings/users/add", "/settings/users/add", ("username", "viewer"), ("email", ""), ("role", "viewer"));
        string viewerPassword = Regex.Match(invited.Body, ">([A-Za-z0-9_-]{43})<").Groups[1].Value;
        using (var viewer = new DashboardBrowser(app, cert))
        {
            await viewer.SetUp("viewer", viewerPassword, clock);
            string viewerToken = await viewer.Token("/settings/profile");
            foreach (string path in pages)
                Check((await Get(path, viewer)).Status == 403, "administrators only: " + path);
            foreach (string path in posts)
                Check((await viewer.Post("/settings/alerts/" + path, new() { ["csrf"] = viewerToken, ["alerts"] = "on" })).Status ==
                    HttpStatusCode.Forbidden, "administrators only: post " + path);
            Check(!(await Get("/settings/profile", viewer)).Body.Contains("/settings/alerts"), "no tab for viewers");
        }

        var page = await Get("/settings");
        Check(page.Status == 200 && page.Body.Contains("id=email") && page.Body.Contains("href=\"/settings/alerts\"") &&
            page.Body.Contains("Not set"), "settings card");
        page = await Get("/settings/alerts");
        Check(page.Status == 200 && page.Body.Contains("No recipients yet.") && !page.Body.Contains("<script") &&
            !page.Body.Contains("Turn alerts") && !Directory.EnumerateFiles(alerts.Files.FolderPath, "settings.json").Any(),
            "alerts page before setup writes nothing");
        foreach (string path in posts)
            Check((await Post("/settings/alerts/" + path)).Status == 403, "post without a form token: " + path);
        token = Regex.Match(page.Body, "name=csrf value=\"([^\"]+)\"").Groups[1].Value;
        Check((await Post("/settings/alerts/switch", ("alerts", "on"))) is (400, var needsRelay, _) &&
            needsRelay.Contains("Set a mail relay before turning alerts on.") && !alerts.Load().Enabled, "relay needed first");

        // Relay.
        (string, string)[] Relay(string host = "smtp.example.net", string port = "587", string security = "starttls",
            string from = "Collector <alerts@example.net>", string name = "relay", string secret = "", string pin = "") =>
            [("host", host), ("port", port), ("security", security), ("from", from), ("user", name), ("password", secret), ("pin", pin)];
        var refused = await Post("/settings/alerts/relay", Relay(host: "smtp.example.net", port: "70000", from: "\"><b> <x@example.net>",
            secret: RelayPassword));
        Check(refused.Status == 400 && refused.Body.Contains("Use a relay port from 1 to 65535.") &&
            refused.Body.Contains("value=\"smtp.example.net\"") && refused.Body.Contains("value=\"&quot;&gt;&lt;b&gt;") &&
            !refused.Body.Contains(RelayPassword) && alerts.Load().Smtp == null, "refused relay keeps the entered values");
        Check((await Post("/settings/alerts/relay", Relay())).Status == 400, "relay user without a password");
        Check((await Post("/settings/alerts/relay", Relay(name: "", secret: RelayPassword))).Status == 400, "relay password without a user");
        Check((await Post("/settings/alerts/relay", Relay(secret: RelayPassword))).Location == "/settings/alerts?done=relay-saved" &&
            alerts.Load().Smtp is { Host: "smtp.example.net", Port: 587, User: "relay" } && alerts.Password() == RelayPassword,
            "relay saved");
        page = await Get("/settings/alerts?done=relay-saved");
        Check(page.Body.Contains("Mail relay saved.") && page.Body.Contains("A password is saved") &&
            !page.Body.Contains(RelayPassword), "password is never shown");
        Check((await Post("/settings/alerts/relay", Relay(host: "smtp.example.org"))) is (400, var again, _) &&
            again.Contains("Enter the relay password.") && alerts.Load().Smtp!.Host == "smtp.example.net" &&
            alerts.Password() == RelayPassword, "saved password does not follow to another relay");
        Check((await Post("/settings/alerts/relay", Relay(from: "ops@example.net"))).Status == 303 &&
            alerts.Load().Smtp!.From == "ops@example.net" && alerts.Password() == RelayPassword, "sender changed");

        // Rules.
        (string, string)[] Rules(string due = "30, 7", string hour = "6", string url = "", params (string, string)[] more) =>
            [("due", due), ("hour", hour), ("url", url), .. more];
        Check((await Post("/settings/alerts/rules", Rules(url: "https://collector.example.net:9443", more: [("hide", "1")]))).Location ==
            "/settings/alerts?done=rules-saved" && alerts.Load() is { DigestHour: 6, HideWebsites: true,
                DashboardUrl: "https://collector.example.net:9443/" } saved && saved.DueDays.SequenceEqual([30, 7]), "rules saved");
        Check((await Post("/settings/alerts/rules", Rules())).Status == 303 &&
            alerts.Load() is { HideWebsites: false, DashboardUrl: null }, "unchecked and empty rules");
        foreach (var bad in new[] { Rules(due: "0"), Rules(due: ""), Rules(hour: "24"), Rules(hour: ""), Rules(url: "http://x.example/") })
            Check((await Post("/settings/alerts/rules", bad)).Status == 400, "refused rules " + string.Join(' ', bad));
        Check((await Post("/settings/alerts/rules", Rules(due: "<i>"))).Body.Contains("value=\"&lt;i&gt;\"") &&
            alerts.Load().DueDays.SequenceEqual([30, 7]), "refused rules shown again");

        // Recipients.
        page = await Get("/settings/alerts/add");
        Check(page.Status == 200 && AlertCatalog.Types.All(type => page.Body.Contains(
                $"name={type.Id} value={type.Default.ToString().ToLowerInvariant()} checked")) &&
            page.Body.Contains("Web &lt;1&gt;") && page.Body.Contains($"name=client-{ids[2]} value=1><span><code>{ids[2]}</code>") &&
            !page.Body.Contains(unused),
            "new recipient starts with the defaults and lists paired hosts");
        (string, string)[] Choices(string address, params (string, string)[] more) =>
            [("address", address), ("scope", "all"), ("certificate-due", "instant"), ("host-stale", "digest"),
             ("certificate-renewed", "off"), .. more];
        var filled = await Post("/settings/alerts/add", Choices("ops@example.net", ("preset", "problems")));
        Check(filled.Status == 200 && filled.Body.Contains("value=\"ops@example.net\"") &&
            AlertCatalog.Types.All(type => filled.Body.Contains($"name={type.Id} value={(type.Failure ? "instant" : "off")} checked")) &&
            alerts.Load().Recipients.Length == 0 && mail.Sent.Count == 0, "filled in choices are not saved");
        foreach (string address in new[] { "", "ops", "a@example.net, b@example.net", "x@example.net\r\nBcc: y@example.net" })
            Check((await Post("/settings/alerts/add", Choices(address))).Status == 400, "refused address " + address.Length);
        var added = await Post("/settings/alerts/add", Choices(" ops@example.net "));
        Check(added.Location == "/settings/alerts/recipient?address=ops%40example.net&done=code-sent" &&
            mail.Sent is [("ops@example.net", RelayPassword, _)] && alerts.Load().Recipients.Single() is
                { Confirmed: false, Hosts: null, Events: { Count: 2 } events } && events["host-stale"] == Delivery.Digest,
            "recipient added with its choices");
        Check((await Post("/settings/alerts/add", Choices("OPS@example.net"))).Status == 400, "duplicate recipient");
        page = await Get(added.Location!);
        Check(page.Body.Contains("Awaiting confirmation") && page.Body.Contains("Confirmation code sent.") &&
            !page.Body.Contains(mail.Code()), "code is not shown on the page");
        string first = mail.Code();
        Check((await Post("/settings/alerts/resend", ("address", "ops@example.net"))).Status == 303 && mail.Code() != first,
            "new code sent");
        Check((await Post("/settings/alerts/confirm", ("address", "ops@example.net"), ("code", first))).Status == 400 &&
            !alerts.Load().Recipients[0].Confirmed, "earlier code refused");
        Check((await Post("/settings/alerts/confirm", ("address", "ops@example.net"), ("code", mail.Code().ToLowerInvariant()))).Status == 303 &&
            alerts.Load().Recipients[0].Confirmed, "address confirmed");
        Check((await Post("/settings/alerts/resend", ("address", "ops@example.net"))).Status == 400, "no code for a confirmed address");

        var some = await Post("/settings/alerts/recipient", Choices("ops@example.net", ("client-" + ids[0], "1"), ("client-" + ids[1], "1"))
            .Select(field => field.Item1 == "scope" ? ("scope", "some") : field).ToArray());
        Check(some.Location == "/settings/alerts/recipient?address=ops%40example.net&done=recipient-saved" &&
            alerts.Load().Recipients[0].Hosts!.Order().SequenceEqual(new[] { ids[0], ids[1] }.Order()), "hosts selected");
        page = await Get(some.Location!);
        Check(page.Body.Contains($"name=client-{ids[0]} value=1 checked") && page.Body.Contains($"name=client-{ids[2]} value=1>"),
            "selected hosts shown");
        foreach (var hosts in new (string, string)[][] { [], [("client-AAAAAAAAAAAAAAAAAAAAAA", "1")], [("client-<b>", "1")] })
            Check((await Post("/settings/alerts/recipient", [("address", "ops@example.net"), ("scope", "some"), .. hosts])).Status == 400 &&
                alerts.Load().Recipients[0].Hosts!.Length == 2, $"refused hosts {hosts.Length}");
        Check((await Post("/settings/alerts/recipient", Choices("ops@example.net", [.. Enumerable.Range(0, 600)
            .Select(i => ($"client-{i:D22}", "1"))]))).Status == 303 && alerts.Load().Recipients[0].Hosts == null,
            "a form with many hosts fits");
        Check((await Post("/settings/alerts/recipient", Choices("none@example.net"))).Status == 404 &&
            (await Get("/settings/alerts/recipient?address=none%40example.net")).Status == 404 &&
            (await Get("/settings/alerts/recipient")).Status == 404, "unknown recipient");

        // Turning alerts on and off.
        Check((await Post("/settings/alerts/switch", ("alerts", "on"))).Location == "/settings/alerts?done=alerts-on" && alerts.Load().Enabled,
            "alerts on");
        alerts.Files.Write(AlertService.RuntimeFile, System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(
            AlertRuntime.Empty with { DroppedAlerts = 5 }, AlertStore.Json));
        page = await Get("/settings/alerts");
        Check(page.Body.Contains("Alerts dropped at queue limits since alerts were enabled: 5"), "show queue loss");
        Check(page.Body.Contains("Turn alerts off") && page.Body.Contains("ops@example.net") && page.Body.Contains("Confirmed"),
            "alerts page");
        Check((await Get("/settings")).Body.Contains("1 confirmed"), "settings card counts recipients");
        Check((await Post("/settings/alerts/switch", ("alerts", "off"))).Location == "/settings/alerts?done=alerts-off" && !alerts.Load().Enabled,
            "alerts off");

        // Mail from the dashboard: failures are shown and the number of messages is limited.
        Check((await Post("/settings/alerts/test", ("address", "ops@example.net"))).Status == 303 &&
            mail.Sent[^1].Message.Subject!.Contains("Test"), "test message");
        mail.Failure = new IOException("relay <unavailable>");
        var failed = await Post("/settings/alerts/test", ("address", "ops@example.net"));
        Check(failed.Status == 502 && failed.Body.Contains("The test message was not sent.") &&
            failed.Body.Contains("relay &lt;unavailable&gt;"), "relay failure shown");
        failed = await Post("/settings/alerts/add", Choices("web@example.net"));
        Check(failed.Status == 502 && alerts.Load().Recipients.Length == 2 && failed.Body.Contains("Send new code"),
            "recipient kept when its code is not sent");
        mail.Failure = null;
        int before = mail.Sent.Count, accepted = 0;
        byte[] hash = [];
        for (int i = 0; i < 12; ++i)
        {
            hash = alerts.Load().Recipients.Single(r => r.Address == "web@example.net").CodeHash!;
            var sent = await Post("/settings/alerts/resend", ("address", "web@example.net"));
            if (sent.Status == 303) ++accepted;
            else Check(sent.Status == 429, "message limit");
        }
        Check(accepted == 5 && mail.Sent.Count == before + 5 &&
            alerts.Load().Recipients.Single(r => r.Address == "web@example.net").CodeHash!.SequenceEqual(hash),
            "message limit keeps the last code");
        clock.UtcNow += TimeSpan.FromMinutes(11);
        Check((await Post("/settings/alerts/test", ("address", "ops@example.net"))).Status == 303, "message limit ends");

        // Removal.
        Check((await Post("/settings/alerts/remove", ("address", "web@example.net"))).Location == "/settings/alerts?done=recipient-removed" &&
            alerts.Load().Recipients.Length == 1, "recipient removed");
        Check((await Post("/settings/alerts/relay/remove")).Location == "/settings/alerts?done=relay-removed" &&
            alerts.Load() is { Smtp: null, Enabled: false, Recipients.Length: 1 } && alerts.Password() == null, "relay removed");
        Check((await Post("/settings/alerts/test", ("address", "ops@example.net"))) is (400, var noRelay, _) &&
            noRelay.Contains("Set a mail relay first."), "test without a relay");
        Check((await Post("/settings/alerts/add", Choices("late@example.net"))).Location!.EndsWith("done=recipient-added", StringComparison.Ordinal),
            "recipient added without a relay");

        // Changes need a recent sign-in. The user returns to the page that contains the form.
        clock.UtcNow += TimeSpan.FromMinutes(16);
        Check((await user.Get("/settings/alerts")).Location == "/confirm?next=%2Fsettings%2Falerts" &&
            (await Post("/settings/alerts/relay", Relay(secret: RelayPassword))).Location == "/confirm?next=%2Fsettings%2Falerts" &&
            (await Post("/settings/alerts/remove", ("address", "ops@example.net"))).Location ==
                "/confirm?next=" + Uri.EscapeDataString("/settings/alerts/recipient?address=ops%40example.net") &&
            alerts.Load() is { Smtp: null, Recipients.Length: 2 }, "changes need a recent confirmation");
        await user.Submit("/confirm?next=/settings/alerts", "/confirm", ("next", "/settings/alerts"), ("password", DashboardBrowser.Password));
        Check((await Get("/settings/alerts")).Status == 200, "confirmed with the password");

        lock (log)
        {
            Check(log.Any(line => line.Contains("mail relay set to smtp.example.net:587 by collector from 127.0.0.1")) &&
                log.Any(line => line.Contains("alert recipient ops@example.net added")) &&
                log.Any(line => line.Contains("alert recipient ops@example.net confirmed")) &&
                log.Any(line => line.Contains("alerts for ops@example.net changed")) &&
                log.Any(line => line.Contains("email alerts turned on")) && log.Any(line => line.Contains("alert rules changed")) &&
                log.Any(line => line.Contains("alert recipient web@example.net removed")), "changes logged");
            Check(log.All(line => line.StartsWith("Dashboard: ", StringComparison.Ordinal)) &&
                !log.Any(line => line.Contains(RelayPassword) || line.Contains(first) || line.Contains(token)),
                "log lines carry no secrets");
        }

        // Damaged alert settings do not hide the other settings.
        File.WriteAllText(Path.Combine(alerts.Files.FolderPath, "settings.json"), "{}");
        page = await Get("/settings");
        Check(page.Status == 200 && page.Body.Contains("Unreadable") && (await Get("/settings/alerts")).Status == 500,
            "damaged alert settings");
        await app.StopAsync();
    }

    // Alerts that users choose in their profile, the address that receives them and mail about account changes.
    private static async Task Personal(string directory)
    {
        var clock = new TestClock();
        var store = new CollectorStore(directory, clock);
        store.Initialize(0);
        string password = store.Accounts.ResetFirst();
        string viewerPassword = store.Accounts.Add("dana", Account.ViewerRole, "dana@example.net");
        store.SetDashboardAuth("password");
        var namesakes = new[] { Pair(store, clock, "Web"), Pair(store, clock, "Web") }.Order(StringComparer.Ordinal).ToArray();
        string web = namesakes[1], otherWeb = namesakes[0];
        var alerts = new AlertStore(directory);
        var mail = new Transport();
        var log = new List<string>();
        using var cert = store.LoadCertificate();
        var options = new Options("serve", directory, null, IPAddress.Loopback, 0, IPAddress.Loopback, 0, false);
        await using var app = CollectorServer.Create(options, store, cert, null,
            (line, _) => { lock (log) log.Add(line); }, clock, mail: mail);
        await app.StartAsync();
        var service = new AlertService(store, alerts, mail, clock, TimeSpan.FromHours(48), () => null, _ => { });
        async Task Tick()
        {
            clock.UtcNow += TimeSpan.FromMinutes(1);
            mail.Sent.Clear();
            await service.TickAsync(CancellationToken.None);
        }
        using var dana = new DashboardBrowser(app, cert);
        using var admin = new DashboardBrowser(app, cert);
        Check((await dana.Get("/settings/profile/alerts")).Location?.StartsWith("/login", StringComparison.Ordinal) == true,
            "sign-in required for personal alerts");
        await dana.SetUp("dana", viewerPassword, clock);
        await admin.SetUp("collector", password, clock);
        Account Dana() => store.Accounts.Find("dana")!;

        // Without a relay the address cannot be confirmed, but choices can be made.
        const string confirm = "/settings/profile/email/confirm", choose = "/settings/profile/alerts";
        var page = await dana.Get("/settings/profile");
        Check(page.Body.Contains("No alerts chosen") && page.Body.Contains("href=\"/settings/profile/email/confirm\"") &&
            page.Body.Contains("An administrator can turn them on.") && !page.Body.Contains("href=\"/settings/alerts\""),
            "profile explains why no alerts arrive");
        Check((await dana.Get(confirm)).Body.Contains("no mail relay is set") &&
            (await dana.Submit(confirm, "/settings/profile/email/code")).Status == HttpStatusCode.Conflict && Dana().EmailCode == null,
            "no code without a relay");
        alerts.SetRelay(AlertEditor.Relay("smtp.example.net", "587", "starttls", "alerts@example.net", null, null), null);
        alerts.Update(s => s with { Enabled = true });

        // Choices. Alerts that name other recipients are for administrators.
        page = await dana.Get(choose);
        Check(page.Status == HttpStatusCode.OK && AlertCatalog.For(Dana()).All(type => page.Body.Contains(
                $"name={type.Id} value={type.Default.ToString().ToLowerInvariant()} checked")) &&
            !page.Body.Contains("name=delivery-failed") && page.Body.Contains("These are the defaults.") && Dana().Alerts == null,
            "personal alerts start with the defaults");
        Check(namesakes.All(id => page.Body.Contains($"<label class=tick><input type=checkbox name=client-{id} value=1>" +
            $"<span><bdi>Web</bdi> <code>{id[..8]}</code></span></label>")),
            "alert labels distinguish hosts with the same name");
        Check((await admin.Get(choose)).Body.Contains("name=delivery-failed"), "administrators can choose every alert");
        page = await dana.Submit(choose, choose, ("scope", "all"), ("preset", "all"));
        Check(page.Status == HttpStatusCode.OK && page.Body.Contains("Choices filled in.") && Dana().Alerts == null, "filled in, not saved");
        Check((await dana.Submit(choose, choose, ("scope", "some"), ("host-stale", "instant"))).Status == HttpStatusCode.BadRequest &&
            (await dana.Submit(choose, choose, ("scope", "some"), ("client-AAAAAAAAAAAAAAAAAAAAAA", "1"))).Status ==
                HttpStatusCode.BadRequest && Dana().Alerts == null, "refused hosts");
        Check((await dana.Post(choose, new() { ["scope"] = "all" })).Status == HttpStatusCode.Forbidden, "form token required");
        var saved = await dana.Submit(choose, choose, ("scope", "some"), ("client-" + web, "1"), ("host-stale", "instant"),
            ("certificate-renewed", "digest"), ("delivery-failed", "instant"), ("certificate-due", "off"));
        Check(saved.Location == "/settings/profile?done=my-alerts" && Dana().Alerts is { Events.Count: 2, Hosts: [var only] } &&
            only == web && Dana().Alerts!.Events["certificate-renewed"] == Delivery.Digest, "personal choices include only the second Web host");
        page = await dana.Get(saved.Location!);
        Check(page.Body.Contains("1 alert immediately, 1 in the daily summary") && page.Body.Contains("1 selected host"), "profile summary");
        Check(Regex.IsMatch(File.ReadAllText(Path.Combine(directory, StateFiles.Accounts, "user-dana.json")),
            "\"certificate-renewed\":\"Digest\""), "choices stored by name");

        // Nothing is sent before the address is confirmed.
        var stale = new AlertEvent("host-stale", web, "Web stopped", "Web stopped", "", clock.UtcNow);
        AlertRuntime Routed(params AlertEvent[] events) => AlertService.Route(AlertRuntime.Empty,
            AlertService.Recipients(alerts.Load(), store.Accounts.List()), events, clock.UtcNow);
        Check(Routed(stale).Outbox.Length == 0, "no alerts to an unconfirmed address");
        Check((await dana.Submit(confirm, "/settings/profile/email/code")).Location == confirm + "?done=code-sent" &&
            mail.Sent is [("dana@example.net", _, _)] && mail.Sent[0].Message.TextBody!.Contains("dashboard account dana"), "code sent");
        string first = mail.Code();
        page = await dana.Get(confirm + "?done=code-sent");
        Check(page.Body.Contains("Confirmation code sent.") && !page.Body.Contains(first), "code is not shown on the page");
        Check((await dana.Submit(confirm, confirm, ("code", "AAAAAAAAAA"))).Status == HttpStatusCode.BadRequest && !Dana().EmailConfirmed,
            "wrong code refused");
        await dana.Submit(confirm, "/settings/profile/email/code");
        Check((await dana.Submit(confirm, confirm, ("code", first))).Status == HttpStatusCode.BadRequest, "earlier code refused");
        Check((await dana.Submit(confirm, confirm, ("code", " " + mail.Code().ToLowerInvariant()))).Location ==
            "/settings/profile?done=email-confirmed" && Dana() is { EmailConfirmed: true, EmailCode: null }, "address confirmed");
        Check((await dana.Get(confirm)).Location == "/settings/profile", "nothing left to confirm");

        // Routing: host filter, both kinds of recipient at one address, roles and disabled accounts.
        Check(Routed(stale, stale with { ClientId = otherWeb }).Outbox is [{ To: "dana@example.net", Events.Length: 1 }], "personal host filter");
        alerts.Update(s => s with { Recipients = [new("Dana@example.net", true, new() { ["host-stale"] = Delivery.Digest })] });
        var both = Routed(stale, stale with { ClientId = otherWeb });
        Check(both.Outbox is [{ Events.Length: 1 }] && both.Digest.Single().Value is [{ ClientId: var other }] && other == otherWeb,
            "one address with two entries receives each alert once");
        alerts.Update(s => s with { Recipients = [] });
        Check((await admin.Get("/settings/alerts")).Body.Contains("1 dashboard user also receives"), "administrators see the number of users");
        var output = new StringWriter();
        await AlertCommand.RunAsync(["status", "--data", directory], mail, clock, output);
        Check(output.ToString().Contains("Dashboard users with alerts of their own: 1"), "status counts users");
        store.Accounts.Change("collector", account => account with
        {
            Email = "admin@example.net", EmailConfirmed = true, Alerts = new(new() { ["delivery-failed"] = Delivery.Instant })
        });
        var undelivered = new AlertEvent("delivery-failed", null, "x", "x", "", clock.UtcNow);
        Check(Routed(undelivered).Outbox is [{ To: "admin@example.net" }], "administrators receive delivery failures");
        store.Accounts.Change("collector", account => account with { Role = Account.ViewerRole });
        Check(Routed(undelivered).Outbox.Length == 0, "viewers do not, also after a change of the role");
        store.Accounts.Change("collector", account => account with { Role = Account.AdministratorRole, Email = null, EmailConfirmed = false });

        // Security changes are mailed once, and not those from before alerts were turned on.
        await Tick();
        Check(mail.Sent.Count == 0, "earlier account activity is not mailed");
        store.Accounts.Note("dana", "sign-in", "10.8.0.20", null, "a passkey");
        store.Accounts.Note("dana", "recovery-created", "10.8.0.20", "Firefox on Linux");
        for (int i = 0; i < 25; ++i)
            store.Accounts.Note("dana", "sign-in", "10.8.0.20", null, "a passkey");
        await Tick();
        Check(mail.Sent is [("dana@example.net", _, _)] && mail.Sent[0].Message.Subject!.EndsWith("Recovery codes created", StringComparison.Ordinal) &&
            mail.Sent[0].Message.TextBody!.Contains("UTC, 10.8.0.20, Firefox on Linux") &&
            !mail.Sent[0].Message.TextBody!.Contains("Signed in"), "security change mailed");
        await Tick();
        Check(mail.Sent.Count == 0, "security change mailed once");
        mail.Failure = new IOException("relay unavailable");
        store.Accounts.SetDisabled("dana", true);
        store.Accounts.Note("dana", "user-disabled", "command line");
        await Tick();
        mail.Failure = null;
        await Tick();
        Check(mail.Sent is [("dana@example.net", _, var disabled)] && disabled.TextBody!.Contains("Account disabled") &&
            Routed(stale).Outbox.Length == 0, "change is retried and a disabled account receives no alerts");
        store.Accounts.SetDisabled("dana", false);

        // A new address must be confirmed. The earlier one learns about the change.
        await dana.SignIn("dana", DashboardBrowser.Password);
        await dana.Submit("/login/code", "/login/code", ("code", OneTimeCode.Generate(Dana().Authenticator!.Secret, clock.UtcNow)));
        await Tick();
        var renamed = await dana.Submit("/settings/profile/email", "/settings/profile/email", ("email", "new@example.net"));
        Check(renamed.Location == confirm + "?done=code-sent" && mail.Sent is [("new@example.net", _, _)] &&
            Dana() is { Email: "new@example.net", EmailConfirmed: false, Alerts: not null }, "new address needs a code");
        Check(Routed(stale).Outbox.Length == 0, "alerts wait for the new address");
        string code = mail.Code();
        await Tick();
        Check(mail.Sent is [("dana@example.net", _, var moved)] && moved.TextBody!.Contains("Email address changed"),
            "earlier address told about the change");
        store.Accounts.Note("dana", "recovery-created", "10.8.0.20");
        clock.UtcNow += TimeSpan.FromSeconds(1);
        await dana.Submit(confirm, confirm, ("code", code));
        clock.UtcNow += TimeSpan.FromSeconds(1);
        store.Accounts.Note("dana", "app-added", "10.8.0.20");
        await Tick();
        Check(mail.Sent is [("new@example.net", _, var later)] && later.TextBody!.Contains("Authenticator app turned on") &&
            !later.TextBody!.Contains("Recovery codes"), "a new address learns only about later changes");
        Check(Routed(stale).Outbox is [{ To: "new@example.net" }], "alerts continue at the new address");
        await dana.Submit("/settings/profile/email", "/settings/profile/email", ("email", "new@example.net"));
        Check(Dana().EmailConfirmed, "saving the same address keeps it confirmed");

        // Limits and failures of the confirmation mail.
        clock.UtcNow += TimeSpan.FromMinutes(11);
        await dana.Submit("/confirm?next=/", "/confirm", ("next", "/"), ("password", DashboardBrowser.Password));
        mail.Failure = new IOException("relay <unavailable>");
        page = await dana.Submit("/settings/profile/email", "/settings/profile/email", ("email", "third@example.net"));
        Check(page.Status == HttpStatusCode.BadGateway && page.Body.Contains("relay &lt;unavailable&gt;") &&
            Dana().Email == "third@example.net", "relay failure shown");
        mail.Failure = null;
        int accepted = 0;
        for (int i = 0; i < 12; ++i)
            if ((await dana.Submit(confirm, "/settings/profile/email/code")).Status == HttpStatusCode.SeeOther)
                ++accepted;
        Check(accepted == 9, "message limit for each user");
        clock.UtcNow += TimeSpan.FromHours(25);
        Check(!AlertStore.Matches("third@example.net", Dana().EmailCode!.Hash, Dana().EmailCode!.ExpiresAt, mail.Code(), clock.UtcNow),
            "code expires");
        lock (log)
            Check(log.Any(line => line.Contains("alerts for user dana changed by dana from 127.0.0.1")) &&
                !log.Any(line => line.Contains(first) || line.Contains(code)), "changes logged without codes");
        await app.StopAsync();
    }

    internal static string Pair(CollectorStore store, TestClock clock, string? label)
    {
        string id = store.IssueKey(label).Split('.')[2];
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] report = Protocol.Encode(new Report(id, clock.GetUtcNow(),
            System.Buffers.Text.Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16)), "2.8.0", []));
        Check(store.Accept(id, key.ExportSubjectPublicKeyInfo(), key.SignData(report, HashAlgorithmName.SHA256), report),
            "host paired");
        return id;
    }

    private static void Check(bool passed, string name) => Test.Check(passed, name);
}
