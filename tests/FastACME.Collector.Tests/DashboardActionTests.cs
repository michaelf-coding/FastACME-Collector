using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using FastACME.Collector;
using FastACME.Reporting;

// Dashboard actions: the stored setting, the pages, and the form posts that change state.
internal static class DashboardActionTests
{
    private const string Passphrase = "correct horse battery";

    public static async Task Run(string data)
    {
        Setting(Path.Combine(data, "setting"));
        await Site(Path.Combine(data, "site"));
    }

    private static void Setting(string directory)
    {
        var store = new CollectorStore(directory);
        store.Initialize(0);
        string file = Path.Combine(directory, "state", "settings.json");
        Check(!store.DashboardActions() && !store.ActionsMode && store.Status().Contains("Dashboard actions: off"),
            "actions off by default");
        Reject(() => store.SetDashboardActions(true), "actions need password mode");
        store.RotatePassword();
        Reject(() => store.SetDashboardActions(true), "actions need the stored password mode");
        store.SetDashboardAuth("password");
        store.SetDashboardActions(true);
        Check(store.DashboardActions() && store.ActionsMode && store.Status().Contains("Dashboard actions: on"),
            "actions stored");
        Reject(() => store.SetDashboardAuth("local"), "local mode while actions are on");
        Check(store.DashboardAuth() == "password" && store.DashboardActions(), "rejected mode change leaves both settings");
        store.SetDashboardActions(false);
        Check(File.ReadAllText(file) == "{\"DashboardAuth\":\"password\"}", "settings stay readable by earlier versions");
        store.SetDashboardAuth("local");

        File.WriteAllText(file, "{\"DashboardAuth\":\"local\",\"DashboardActions\":true}");
        Check(new CollectorStore(directory) is var local && local.DashboardAuth() == "local" && !local.DashboardActions(),
            "no actions in local mode");
        File.WriteAllText(file, "{\"DashboardAuth\":\"password\",\"DashboardActions\":true,\"Other\":1}");
        Check(new CollectorStore(directory) is var unknown && unknown.DashboardAuth() == "password" &&
            !unknown.DashboardActions(), "unknown setting fails closed without actions");
        File.WriteAllText(file, "{\"DashboardAuth\":\"password\",\"DashboardActions\":\"yes\"}");
        Check(!new CollectorStore(directory).DashboardActions(), "malformed setting fails closed without actions");

        Check(Options.Parse(["dashboard-actions", "on", "--data", directory]).Arguments.SequenceEqual(["on"]) &&
            Options.Parse(["dashboard-actions", "off"]).Command == "dashboard-actions", "arguments");
        foreach (string[] invalid in new string[][]
        {
            ["dashboard-actions"], ["dashboard-actions", "yes"], ["dashboard-actions", "on", "off"],
            ["dashboard-actions", "on", "--force"]
        })
            Reject(() => Options.Parse(invalid), "arguments " + string.Join(' ', invalid));
    }

    private static async Task Site(string directory)
    {
        var clock = new TestClock();
        var store = new CollectorStore(directory, clock);
        store.Initialize(0);
        string password = store.RotatePassword();
        store.SetDashboardAuth("password");
        store.CreateManagementKey(Passphrase);
        byte[] managementKey = File.ReadAllBytes(Path.Combine(directory, "management", "management.pub"));
        var now = clock.GetUtcNow();

        // One host that allows renewals, one that only reports and one unused pairing key.
        using var managedKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var replyKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        string managed = store.IssueKey("Web").Split('.')[2];
        int tick = 0;
        ManagedReport Request(string kind) => new(2, kind, managed, clock.GetUtcNow().AddSeconds(++tick), Nonce(), "2.8.0",
            Base64Url.EncodeToString(ReportCipher.Point(replyKey)), 0, ["renew"], null, [], null, kind == "poll" ? null :
            [
                new("a.example", now.AddDays(40), "ECDSA P-256", "http-01", "renewal-a"),
                new("b.example", now.AddDays(50), "RSA 2048", "dns-01", "renewal b&c")
            ]);
        ReplyBody Send(string kind)
        {
            byte[] body = Protocol.Encode(Request(kind));
            var reply = store.AcceptManaged(managed, managedKey.ExportSubjectPublicKeyInfo(),
                managedKey.SignData(body, HashAlgorithmName.SHA256), body);
            return JsonSerializer.Deserialize<ReplyBody>(reply!.Body, JsonSerializerOptions.Web)!;
        }
        Check(Send("report").Status == "ok", "managed host reports");
        using var plainKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string plain = store.IssueKey().Split('.')[2];
        byte[] report = Protocol.Encode(new Report(plain, now, Nonce(), "2.5.0",
            [new("<plain>.example", now.AddDays(10), "RSA 2048", "http-01")]));
        Check(!store.Accept(plain, plainKey.ExportSubjectPublicKeyInfo(),
            plainKey.SignData(report, HashAlgorithmName.SHA256), report), "website names are validated");
        report = Protocol.Encode(new Report(plain, now, Nonce(), "2.5.0",
            [new("plain.example", now.AddDays(10), "RSA 2048", "http-01")]));
        Check(store.Accept(plain, plainKey.ExportSubjectPublicKeyInfo(),
            plainKey.SignData(report, HashAlgorithmName.SHA256), report), "reporting host reports");
        string pending = store.IssueKey("Spare <1>").Split('.')[2];

        var log = new List<string>();
        using var cert = store.LoadCertificate();
        var options = new Options("serve", directory, null, IPAddress.Loopback, 0, IPAddress.Loopback, 0, false);
        await using var app = CollectorServer.Create(options, store, cert, null,
            (line, _) => { lock (log) log.Add(line); }, clock);
        await app.StartAsync();
        string origin = app.Urls.Single().TrimEnd('/');
        HttpClient Client(bool signedIn = true)
        {
            var client = new HttpClient(new SocketsHttpHandler
            {
                UseProxy = false,
                AllowAutoRedirect = false,
                SslOptions = { RemoteCertificateValidationCallback = (_, server, _, _) => cert.Equals(server) }
            }) { BaseAddress = new Uri(origin) };
            if (signedIn)
                client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Basic",
                    Convert.ToBase64String(Encoding.ASCII.GetBytes($"collector:{password}")));
            return client;
        }
        using var user = Client();
        using var guest = Client(signedIn: false);
        async Task<(HttpStatusCode Status, string Body, HttpResponseMessage Response)> Get(HttpClient client, string path)
        {
            var response = await client.GetAsync(path);
            return (response.StatusCode, await response.Content.ReadAsStringAsync(), response);
        }
        // Sends a form the way a browser does. Null header values leave the header out.
        async Task<(HttpStatusCode Status, string Body, string? Location)> Post(string path,
            Dictionary<string, string> fields, string? from = "", string? site = "same-origin",
            string type = "application/x-www-form-urlencoded", HttpClient? client = null)
        {
            var request = new HttpRequestMessage(HttpMethod.Post, path)
            {
                Content = new ByteArrayContent(Encoding.UTF8.GetBytes(string.Join('&', fields.Select(field =>
                    $"{Uri.EscapeDataString(field.Key)}={Uri.EscapeDataString(field.Value)}"))))
            };
            request.Content.Headers.ContentType = MediaTypeHeaderValue.Parse(type);
            // The server closes a connection whose request body it did not read.
            request.Headers.ConnectionClose = true;
            if (from != null)
                request.Headers.TryAddWithoutValidation("Origin", from.Length == 0 ? origin : from);
            if (site != null)
                request.Headers.TryAddWithoutValidation("Sec-Fetch-Site", site);
            using var response = await (client ?? user).SendAsync(request);
            return (response.StatusCode, await response.Content.ReadAsStringAsync(),
                response.Headers.Location?.OriginalString);
        }

        // Read-only by default: one page, two icons and no forms.
        var page = await Get(user, "/");
        Check(page.Status == HttpStatusCode.OK && !page.Body.Contains("Actions") && !page.Body.Contains("<form") &&
            page.Body.Contains("a.example") && page.Body.Contains("rel=\"icon\" href=\"/favicon.ico\""),
            "read-only page without actions");
        Check(Policy(page.Response).Contains("form-action 'none'") && Policy(page.Response).Contains("img-src 'self'") &&
            page.Response.Headers.GetValues("Referrer-Policy").Single() == "no-referrer", "read-only page policy");
        foreach (string path in new[] { "/hosts", "/settings", "/pair", "/host?client=" + managed, "/revoke?client=" + managed })
        {
            Check((await Get(user, path)).Status == HttpStatusCode.NotFound, "no action page while actions are off: " + path);
            Check((await Get(guest, path)).Status == HttpStatusCode.Unauthorized, "known path asks for the password: " + path);
        }
        Check((await Get(guest, "/unknown")).Status == HttpStatusCode.NotFound, "unknown path");
        Check((await Post("/revoke", new() { ["client"] = plain, ["csrf"] = "x" })).Status == HttpStatusCode.NotFound &&
            store.Host(plain) != null, "no form posts while actions are off");
        var icon = await guest.GetAsync("/favicon.ico");
        byte[] iconBytes = await icon.Content.ReadAsByteArrayAsync();
        Check(icon.IsSuccessStatusCode && icon.Content.Headers.ContentType?.MediaType == "image/x-icon" &&
            iconBytes.AsSpan(0, 4).SequenceEqual<byte>([0, 0, 1, 0]) && icon.Headers.CacheControl?.MaxAge > TimeSpan.Zero,
            "icon without a password");
        var image = await Get(guest, "/favicon.svg");
        Check(image.Status == HttpStatusCode.OK && image.Body.StartsWith("<svg ", StringComparison.Ordinal) &&
            image.Response.Content.Headers.ContentType?.MediaType == "image/svg+xml", "vector icon");
        Check((await user.SendAsync(new(HttpMethod.Put, "/favicon.ico"))).StatusCode == HttpStatusCode.NotFound,
            "other methods");

        // Another instance stands for the command line. The running server follows within a second.
        new CollectorStore(directory).SetDashboardActions(true);
        await Task.Delay(1100);
        page = await Get(user, "/");
        Check(page.Status == HttpStatusCode.OK && page.Body.Contains("<th scope=\"col\">Actions</th>") &&
            page.Body.Contains($"href=\"/renew?client={managed}&amp;renewal=renewal-a\">Renew</a>") &&
            page.Body.Contains("renewal=renewal%20b%26c&amp;force=1") &&
            page.Body.Contains("aria-disabled=true title=\"This host has not turned on remote management.\""),
            "certificate rows offer the renewals that hosts allow");
        Check(Policy(page.Response).Contains("form-action 'self'") && !Policy(page.Response).Contains("script") &&
            page.Response.Headers.GetValues("Referrer-Policy").Single() == "same-origin" &&
            page.Response.Headers.CacheControl?.NoStore == true && !page.Body.Contains("<script"), "action page policy");
        Check((await Get(guest, "/hosts")).Status == HttpStatusCode.Unauthorized &&
            (await Post("/revoke", new() { ["client"] = plain }, client: guest)).Status == HttpStatusCode.Unauthorized,
            "action pages and posts need the password");

        var hosts = await Get(user, "/hosts");
        Check(hosts.Status == HttpStatusCode.OK && hosts.Body.Contains("2 hosts paired. 1 pairing key waiting") &&
            hosts.Body.Contains("Spare &lt;1&gt;") && !hosts.Body.Contains("Spare <1>") && hosts.Body.Contains(pending) &&
            hosts.Body.Contains("Reporting only") && hosts.Body.Contains("Allowed"), "host list");
        var settings = await Get(user, "/settings");
        Check(settings.Body.Contains(store.ReportingFingerprints().Current) && settings.Body.Contains("On this collector") &&
            settings.Body.Contains(cert.GetCertHashString(HashAlgorithmName.SHA256)) &&
            settings.Body.Contains($"<code>{origin}</code>") && settings.Body.Contains("1 of 2"), "settings page");
        var details = await Get(user, "/host?client=" + managed);
        Check(details.Status == HttpStatusCode.OK && details.Body.Contains("renewal b&amp;c") &&
            details.Body.Contains("No requests have been queued"), "host page");
        Check((await Get(user, "/host?client=AAAAAAAAAAAAAAAAAAAAAA")).Status == HttpStatusCode.NotFound &&
            (await Get(user, "/host?client=..%2F..")).Status == HttpStatusCode.NotFound &&
            (await Get(user, "/host")).Status == HttpStatusCode.NotFound, "unknown and malformed client IDs");
        Check((await Get(user, $"/renew?client={managed}&renewal=other")).Status == HttpStatusCode.NotFound &&
            (await Get(user, $"/renew?client={plain}&renewal=renewal-a")).Status == HttpStatusCode.NotFound,
            "renewal page for a certificate the host does not report");

        string token = Regex.Match((await Get(user, "/pair")).Body, "name=csrf value=\"([^\"]+)\"").Groups[1].Value;
        Check(token.Length == 43, "form token");
        Dictionary<string, string> Form(params (string Name, string Value)[] fields)
        {
            var form = new Dictionary<string, string> { ["csrf"] = token };
            foreach (var (name, value) in fields) form[name] = value;
            return form;
        }

        // A post is accepted only from a page of this dashboard.
        var label = Form(("client", managed), ("label", "Changed"));
        Check((await Post("/label", label, from: null)).Status == HttpStatusCode.Forbidden, "post without an origin");
        Check((await Post("/label", label, from: "https://other.example")).Status == HttpStatusCode.Forbidden,
            "post from another origin");
        Check((await Post("/label", label, from: origin.Replace("https:", "http:"))).Status == HttpStatusCode.Forbidden,
            "post from another scheme");
        Check((await Post("/label", label, from: "null")).Status == HttpStatusCode.Forbidden, "post from an opaque origin");
        Check((await Post("/label", label, site: "cross-site")).Status == HttpStatusCode.Forbidden &&
            (await Post("/label", label, site: "same-site")).Status == HttpStatusCode.Forbidden, "cross-site post");
        Check((await Post("/label", label, type: "text/plain")).Status == HttpStatusCode.BadRequest &&
            (await Post("/label", label, type: "multipart/form-data; boundary=x")).Status == HttpStatusCode.BadRequest,
            "other content types");
        foreach (string wrong in new[] { "", token[..^1], token[..^1] + (token[^1] == 'A' ? 'B' : 'A'), token + token })
        {
            label["csrf"] = wrong;
            Check((await Post("/label", label)).Status == HttpStatusCode.Forbidden, "post with a wrong form token");
        }
        label.Remove("csrf");
        Check((await Post("/label", label)).Status == HttpStatusCode.Forbidden, "post without a form token");
        bool refused;
        try
        {
            refused = (await Post("/label", Form(("client", managed), ("label", new string('x', 9000))))).Status ==
                HttpStatusCode.RequestEntityTooLarge;
        }
        catch (HttpRequestException)
        {
            refused = true; // The connection may close before the client has sent the whole body.
        }
        Check(refused, "oversized form");
        Check(store.Host(managed)!.Label == "Web", "refused posts change nothing");
        Check((await Post("/label", Form(("client", managed), ("label", "Changed")), site: null)).Location ==
            $"/host?client={managed}&done=labelled" && store.Host(managed)!.Label == "Changed",
            "post from a browser without fetch metadata");

        // Labels.
        var saved = await Post("/label", Form(("client", managed), ("label", "  Web <prod>  ")));
        Check(saved.Status == HttpStatusCode.SeeOther && saved.Location == $"/host?client={managed}&done=labelled" &&
            store.Host(managed)!.Label == "Web <prod>", "label saved");
        details = await Get(user, saved.Location!);
        Check(details.Body.Contains("Label saved.") && details.Body.Contains("value=\"Web &lt;prod&gt;\"") &&
            !details.Body.Contains("<prod>"), "label shown and encoded");
        Check((await Post("/label", Form(("client", managed), ("label", "a\u0007b")))).Status == HttpStatusCode.BadRequest &&
            (await Post("/label", Form(("client", managed), ("label", new string('x', 65))))).Status == HttpStatusCode.BadRequest &&
            store.Host(managed)!.Label == "Web <prod>", "invalid label");
        Check((await Post("/label", Form(("client", plain), ("label", "")))).Status == HttpStatusCode.SeeOther &&
            store.Host(plain)!.Label == null, "empty label clears");
        Check((await Post("/label", Form(("client", "AAAAAAAAAAAAAAAAAAAAAA"), ("label", "x")))).Status == HttpStatusCode.NotFound &&
            (await Post("/label", Form(("label", "x")))).Status == HttpStatusCode.NotFound, "label for an unknown client");

        // Pairing keys.
        var paired = await Post("/pair", Form(("label", "Backup")));
        string issued = Regex.Match(paired.Body, @"fac1\.[A-Za-z0-9_-]+\.([A-Za-z0-9_-]{22})\.[A-Za-z0-9_-]{43}").Groups[1].Value;
        Check(paired.Status == HttpStatusCode.OK && store.Host(issued) is { Paired: false, Label: "Backup" } &&
            paired.Body.Contains($"<code>{store.ReportingPort()}</code>"), "pairing key issued and shown once");
        Check(store.GetKey(issued) != null, "issued pairing key is usable");
        Check((await Post("/pair", Form(("label", "a\u0000b")))).Status == HttpStatusCode.BadRequest, "invalid pairing label");

        // Renewals need the management passphrase for every request.
        Dictionary<string, string> Renewal(string renewal, string passphrase, string mode = "due", string ttl = "48",
            string? client = null) => Form(("client", client ?? managed), ("renewal", renewal), ("mode", mode),
            ("ttl", ttl), ("passphrase", passphrase));
        var form = await Get(user, $"/renew?client={managed}&renewal=renewal-a&force=1");
        Check(form.Status == HttpStatusCode.OK && form.Body.Contains("value=force checked") &&
            form.Body.Contains("type=password name=passphrase autocomplete=off"), "renewal form");
        Check((await Post("/renew", Renewal("renewal-a", "not the passphrase"))).Status == HttpStatusCode.Forbidden,
            "wrong passphrase");
        Check((await Post("/renew", Renewal("renewal-a", ""))).Status == HttpStatusCode.BadRequest, "missing passphrase");
        foreach (string ttl in new[] { "0", "721", "-1", "1.5", "" })
            Check((await Post("/renew", Renewal("renewal-a", Passphrase, ttl: ttl))).Status == HttpStatusCode.BadRequest,
                "lifetime " + ttl);
        Check((await Post("/renew", Renewal("other", Passphrase))).Status == HttpStatusCode.NotFound, "unknown renewal");
        Check((await Post("/renew", Renewal("renewal-a", Passphrase, client: plain))).Status == HttpStatusCode.NotFound,
            "renewal for a host that does not report it");
        Check(store.Commands(managed)!.Count == 0, "refused renewals queue nothing");

        var queued = await Post("/renew", Renewal("renewal-a", Passphrase, "force", "24"));
        var command = store.Commands(managed)!.Single();
        Check(queued.Status == HttpStatusCode.SeeOther && queued.Location == "/?done=queued" &&
            command is { Sequence: 1, Action: "renew", RenewalId: "renewal-a", Detail: "forced", Outcome: null } &&
            command.ExpiresAt - command.IssuedAt == TimeSpan.FromHours(24), "renewal queued");
        page = await Get(user, queued.Location!);
        Check(page.Body.Contains("Renewal request queued.") && page.Body.Contains("<span class=\"pill wait\">Queued</span>") &&
            page.Body.Contains("action=\"/cancel\"") && page.Body.Contains("content=\"60;url=/\""), "queued renewal shown");
        Check((await Post("/renew", Renewal("renewal-a", Passphrase))).Status == HttpStatusCode.Conflict &&
            store.Commands(managed)!.Count == 1, "one open renewal per certificate");
        var delivered = Send("poll").Commands.Single();
        Check(ReportCommand.Verify(managementKey, Base64Url.DecodeFromChars(delivered.Payload),
            Base64Url.DecodeFromChars(delivered.Signature)) &&
            JsonSerializer.Deserialize<Command>(Base64Url.DecodeFromChars(delivered.Payload), JsonSerializerOptions.Web)
                is { ClientId: var target, Sequence: 1, Action: "renew", RenewalId: "renewal-a", Force: true } &&
            target == managed, "host receives the command with a valid signature");
        Check((await Get(user, "/")).Body.Contains("<span class=\"pill wait\">Sent</span>"), "delivered renewal shown");

        // Requests are cancelled without the passphrase.
        var cancel = await Post("/cancel", Form(("client", managed), ("sequence", "1")));
        Check(cancel.Location == "/?done=sent" && store.Commands(managed)!.Single().Outcome?.Status == "cancelled",
            "delivered request cancelled");
        Check((await Post("/cancel", Form(("client", managed), ("sequence", "1"), ("from", "host")))).Location ==
            $"/host?client={managed}&done=closed", "closed request");
        var fromHost = Renewal("renewal b&c", Passphrase);
        fromHost["from"] = "host";
        Check((await Post("/renew", fromHost)).Location == $"/host?client={managed}&done=queued",
            "renewal from the host page returns to it");
        Check((await Post("/cancel", Form(("client", managed), ("sequence", "2")))).Location == "/?done=cancelled",
            "queued request cancelled");
        foreach (string sequence in new[] { "0", "9", "x", "-1", "" })
            Check((int)(await Post("/cancel", Form(("client", managed), ("sequence", sequence)))).Status is 400 or 404,
                "cancel " + sequence);
        details = await Get(user, "/host?client=" + managed);
        Check(details.Body.Contains("Forced renewal") && details.Body.Contains("Cancelled") &&
            details.Body.Contains("Renewal when due"), "request history");

        // Repeated wrong passphrases pause signing from the dashboard.
        for (int i = 0; i < 5; ++i)
            Check((await Post("/renew", Renewal("renewal-a", "wrong passphrase " + i))).Status == HttpStatusCode.Forbidden,
                "wrong passphrase " + i);
        Check((await Post("/renew", Renewal("renewal-a", Passphrase))).Status == HttpStatusCode.TooManyRequests &&
            store.Commands(managed)!.All(c => c.Outcome != null), "signing paused after repeated wrong passphrases");
        clock.UtcNow += TimeSpan.FromMinutes(6);
        Check((await Post("/renew", Renewal("renewal-a", Passphrase))).Location == "/?done=queued", "signing resumes");

        // Without the private key on this host the dashboard offers no renewals.
        string keyFile = Path.Combine(directory, "management", "management.key");
        File.Move(keyFile, keyFile + ".away");
        page = await Get(user, "/");
        Check(!page.Body.Contains(">Renew</a>") && page.Body.Contains("signs requests offline") &&
            (await Get(user, "/settings")).Body.Contains("Signed offline") &&
            (await Post("/renew", Renewal("renewal b&c", Passphrase))).Status == HttpStatusCode.Conflict,
            "no renewals without the management key");
        File.Move(keyFile + ".away", keyFile);

        // Revocation.
        var confirm = await Get(user, "/revoke?client=" + plain);
        Check(confirm.Status == HttpStatusCode.OK && confirm.Body.Contains("1 row will be removed") &&
            store.Host(plain) != null, "revocation asks first");
        var revoked = await Post("/revoke", Form(("client", plain)));
        Check(revoked.Location == "/hosts?done=revoked" && store.Host(plain) == null && store.GetKey(plain) == null,
            "host revoked");
        Check((await Post("/revoke", Form(("client", pending)))).Location == "/hosts?done=withdrawn" &&
            store.Host(pending) == null, "pairing key withdrawn");
        Check((await Post("/revoke", Form(("client", plain)))).Status == HttpStatusCode.NotFound, "second revocation");
        Check((await Get(user, "/hosts?done=revoked")).Body.Contains("Host revoked.") &&
            !(await Get(user, "/hosts?done=<b>")).Body.Contains("<b>"), "confirmations come from a fixed list");

        // Every change is logged with the client ID, and no line can pass for a sign-in record.
        lock (log)
        {
            Check(log.Any(line => line.Contains($"command 1 (renew, forced) queued for {managed} by collector from 127.0.0.1")) &&
                log.Any(line => line.Contains($"command 1 for {managed} cancelled")) &&
                log.Any(line => line.Contains($"client {plain} revoked")) &&
                log.Any(line => line.Contains($"pairing key issued for {issued}")) &&
                log.Any(line => line.Contains($"label set for {managed}")) &&
                log.Any(line => line.Contains("wrong management passphrase")) &&
                log.Count(line => line.Contains("paused for 5 minutes")) == 1 &&
                log.Any(line => line.Contains("form token mismatch")) &&
                log.Any(line => line.Contains("not sent by this dashboard")), "changes and refusals logged");
            Check(log.All(line => line.StartsWith("Dashboard: ", StringComparison.Ordinal)) &&
                !log.Any(line => line.Contains(Passphrase) || line.Contains(password) || line.Contains(token)),
                "log lines carry no secrets");
        }

        // Turning actions off takes effect without a restart.
        new CollectorStore(directory).SetDashboardActions(false);
        await Task.Delay(1100);
        Check((await Post("/label", Form(("client", managed), ("label", "Late")))).Status == HttpStatusCode.NotFound &&
            (await Get(user, "/hosts")).Status == HttpStatusCode.NotFound && store.Host(managed)!.Label == "Web <prod>" &&
            !(await Get(user, "/")).Body.Contains("Actions"), "actions off again");
        await app.StopAsync();
    }

    private static string Policy(HttpResponseMessage response) =>
        response.Headers.GetValues("Content-Security-Policy").Single();

    private static string Nonce() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));

    private static void Check(bool passed, string name) => Test.Check(passed, name);

    private static void Reject(Action operation, string name) => Test.Reject(operation, name);
}
