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

    private sealed class Transport : IMailTransport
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
            "/settings/alerts?done=rules-saved" && alerts.Load() is { DigestHour: 6, HideWebsites: true, UpdateCheck: false,
                DashboardUrl: "https://collector.example.net:9443/" } saved && saved.DueDays.SequenceEqual([30, 7]), "rules saved");
        Check((await Post("/settings/alerts/rules", Rules(more: [("updates", "1")]))).Status == 303 &&
            alerts.Load() is { HideWebsites: false, UpdateCheck: true, DashboardUrl: null }, "unchecked and empty rules");
        foreach (var bad in new[] { Rules(due: "0"), Rules(due: ""), Rules(hour: "24"), Rules(hour: ""), Rules(url: "http://x.example/") })
            Check((await Post("/settings/alerts/rules", bad)).Status == 400, "refused rules " + string.Join(' ', bad));
        Check((await Post("/settings/alerts/rules", Rules(due: "<i>"))).Body.Contains("value=\"&lt;i&gt;\"") &&
            alerts.Load().DueDays.SequenceEqual([30, 7]), "refused rules shown again");

        // Recipients.
        page = await Get("/settings/alerts/add");
        Check(page.Status == 200 && AlertCatalog.Types.All(type => page.Body.Contains(
                $"name={type.Id} value={type.Default.ToString().ToLowerInvariant()} checked")) &&
            page.Body.Contains("Web &lt;1&gt;") && page.Body.Contains($"name=client-{ids[2]} ") && !page.Body.Contains(unused),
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
        page = await Get("/settings/alerts");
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

    private static string Pair(CollectorStore store, TestClock clock, string? label)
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
