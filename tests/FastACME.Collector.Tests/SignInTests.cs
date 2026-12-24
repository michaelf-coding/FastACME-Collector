using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using FastACME.Collector;
using Microsoft.AspNetCore.Builder;

// Signing in to the dashboard over HTTPS: the first sign-in, second steps, passkeys, the profile,
// user administration, pauses, and the log lines that fail2ban reads.
internal static class SignInTests
{
    // The failure expression of deploy/fail2ban/filter.d/fastacme-collector.conf with the address filled in.
    private const string FailureLine = @"^auth: failure client=[0-9a-f.:]+ reason=[a-z-]+ user=\S+$";

    public static async Task Run(string data)
    {
        await Flow(Path.Combine(data, "flow"));
        await SetupLink(Path.Combine(data, "link"));
        await Pauses(Path.Combine(data, "pauses"));
        await Passkeys(Path.Combine(data, "passkeys"));
    }

    private sealed class Site(string directory) : IAsyncDisposable
    {
        public readonly TestClock Clock = new();
        public readonly List<string> Log = [];
        public CollectorStore Store = null!;
        public WebApplication App = null!;

        public async Task<Site> Start(IPAddress? proxy = null)
        {
            Store = new CollectorStore(directory, Clock);
            if (!Directory.Exists(directory))
            {
                Store.Initialize(0);
                Setup = Store.Accounts.ResetFirst();
                Store.SetDashboardAuth("password");
            }
            using var certificate = Store.LoadCertificate();
            App = CollectorServer.Create(new("serve", directory, null, IPAddress.Loopback, 0, IPAddress.Loopback, 0, false,
                TrustedProxy: proxy), Store, Store.LoadCertificate(), null, (line, _) => { lock (Log) Log.Add(line); }, Clock,
                (line, _) => { lock (Log) Log.Add(line); });
            await App.StartAsync();
            return this;
        }

        public string Setup { get; private set; } = "";

        public AccountStore Accounts => Store.Accounts;

        public DashboardBrowser Browser(string? host = null, IPAddress? source = null) => new(App, host: host, source: source);

        public string[] Lines(string start)
        {
            lock (Log) return [.. Log.Where(line => line.StartsWith(start, StringComparison.Ordinal))];
        }

        public ValueTask DisposeAsync() => App.DisposeAsync();
    }

    // A new collector shows the table and a hint. The link of the setup command creates the administrator.
    private static async Task SetupLink(string directory)
    {
        var clock = new TestClock();
        var log = new List<string>();
        var store = new CollectorStore(directory, clock);
        store.Initialize(0);
        await using var app = CollectorServer.Create(new("serve", directory, null, IPAddress.Loopback, 0, IPAddress.Loopback, 0, false),
            store, store.LoadCertificate(), clock: clock, signIns: (line, _) => log.Add(line));
        await app.StartAsync();
        using var admin = new DashboardBrowser(app);
        var page = await admin.Get("/");
        Check(page.Status == HttpStatusCode.OK && page.Body.Contains("Sign-in is not set up") && page.Body.Contains("run the setup command") &&
            (await admin.Get("/setup/start?key=x")).Status == HttpStatusCode.NotFound, "hint before the setup");

        var command = new CollectorStore(directory, clock);
        command.SetDashboardOrigin("https://collector.example.net:10443");
        Check((await admin.Get("/")).Body.Contains("Sign-in is not set up"), "setting an address first keeps the setup hint");
        command.SetDashboardOrigin(null);
        command.SetDashboardActions(false);
        Check(new CollectorStore(directory, clock).ModeUndecided, "clearing the address and disabling actions do not choose a mode");
        command.SetDashboardAuth("local");
        command.SetDashboardOrigin("https://collector.example.net:10443");
        Check(!(await admin.Get("/")).Body.Contains("Sign-in is not set up"), "an explicit choice of local mode dismisses the setup hint");
        command.SetDashboardOrigin(null);

        // Another process changes the mode. The link works at once.
        string link = new Uri(new CollectorStore(directory, clock).SetUpDashboard().Address).PathAndQuery;
        string key = link.Split('=')[1];
        page = await admin.Get(link);
        Check(page.Status == HttpStatusCode.OK && page.Body.Contains("Create your administrator account") &&
            page.Body.Contains("action=\"/setup/start\"") && DashboardBrowser.Field(page.Body, "key") == key &&
            page.Response.Headers.CacheControl?.NoStore == true && admin.Cookie("__Host-collector-session") == null &&
            (await admin.Get(link)).Status == HttpStatusCode.OK, "opening the link changes nothing");
        Check((await admin.Get("/")).Location == "/login" && (await admin.Get("/setup/start")).Status == HttpStatusCode.Gone &&
            (await admin.Get("/setup/start?key=x")).Body.Contains("no longer works"), "pages without the link");
        async Task<Answer> Create(DashboardBrowser browser, string password, string? repeat = null) => await browser.Submit(link, "/setup/start",
            ("key", key), ("new-password", password), ("repeat-password", repeat ?? password));
        var fields = new Dictionary<string, string> { ["csrf"] = "x", ["key"] = key, ["new-password"] = DashboardBrowser.Password, ["repeat-password"] = DashboardBrowser.Password };
        Check((await admin.Post("/setup/start", fields)).Status == HttpStatusCode.Forbidden &&
            (await admin.Post("/setup/start", fields, from: "https://evil.example")).Status == HttpStatusCode.Forbidden, "setup form of another site");
        page = await Create(admin, "short");
        Check(page.Status == HttpStatusCode.BadRequest && page.Body.Contains("Use at least 12 characters.") &&
            DashboardBrowser.Field(page.Body, "key") == key && admin.Cookie("__Host-collector-session") == null, "refused password keeps the link");

        using var late = new DashboardBrowser(app);
        string token = DashboardBrowser.Field((await late.Get(link)).Body, "csrf");
        page = await Create(admin, DashboardBrowser.Password);
        Check(page is { Status: HttpStatusCode.SeeOther, Location: "/setup" } && (await admin.Get("/setup")).Location == "/setup/second-step" &&
            log.SequenceEqual(["auth: change client=127.0.0.1 user=collector event=password-changed",
                "auth: success client=127.0.0.1 method=setup-link user=collector"]), "password from the setup link");
        fields["csrf"] = token;
        Check((await late.Post("/setup/start", fields)).Status == HttpStatusCode.Gone && (await late.Get(link)).Status == HttpStatusCode.Gone,
            "the link works once");
        byte[] secret = DashboardBrowser.Secret((await admin.Get("/setup/app")).Body);
        await admin.Submit("/setup/app", "/setup/app", ("code", OneTimeCode.Generate(secret, clock.UtcNow)));
        Check((await admin.Submit("/setup/recovery", "/setup/recovery", ("saved", "yes"))).Location == "/?done=welcome" &&
            (await admin.Get("/pair")).Status == HttpStatusCode.OK && (await admin.Get("/settings/users")).Status == HttpStatusCode.OK,
            "setup ends with an administrator who can pair hosts and manage users");
        Check((await late.Get(link)).Body.Contains("already set up") && !log.Any(line => line.Contains(key)), "link after the setup");
    }

    private static async Task Flow(string directory)
    {
        await using var site = await new Site(directory).Start();
        var accounts = site.Accounts;
        using var admin = site.Browser();

        // Without a session, every page leads to the sign-in page.
        var page = await admin.Get("/");
        Check(page is { Status: HttpStatusCode.SeeOther, Location: "/login", Body: "" }, "start page asks to sign in");
        Check((await admin.Get("/host?client=x&done=y")).Location == "/login?next=%2Fhost%3Fclient%3Dx%26done%3Dy", "requested page is kept");
        Check((await admin.Post("/settings/users/add", new())).Location == "/login" && (await admin.Get("/setup")).Location == "/login?next=%2Fsetup",
            "forms and setup need a session");
        page = await admin.Get("/login?next=/hosts");
        Check(page.Status == HttpStatusCode.OK && page.Body.Contains("autocomplete=\"username\"") && page.Body.Contains("autocomplete=current-password") &&
            DashboardBrowser.Field(page.Body, "next") == "/hosts" && !page.Body.Contains("data-passkey") &&
            page.Response.Headers.GetValues("Content-Security-Policy").Single().Contains("script-src 'self'") &&
            page.Response.Headers.CacheControl?.NoStore == true, "sign-in page");
        string cookie = page.Response.Headers.GetValues("Set-Cookie").Single();
        Check(cookie.StartsWith("__Host-collector-form=", StringComparison.Ordinal) && cookie.Contains("secure") && cookie.Contains("httponly") &&
            cookie.Contains("samesite=strict") && cookie.Contains("path=/") && !cookie.Contains("expires"), "cookie attributes");
        foreach (string next in new[]
        {
            "https://evil.example", "//evil.example", "/\\evil.example", "/unknown", "/login", "/logout", "/confirm?next=/", "/setup",
            "javascript:alert(1)", "/hosts\r\nSet-Cookie: a=b", "/" + new string('a', 600), "hosts"
        })
            Check(DashboardBrowser.Field((await admin.Get("/login?next=" + Uri.EscapeDataString(next))).Body, "next") == "/", "next page " + next[..Math.Min(20, next.Length)]);
        admin.Headers.Authorization = new("Basic", Convert.ToBase64String(System.Text.Encoding.ASCII.GetBytes("collector:" + site.Setup)));
        Check((await admin.Get("/")).Location == "/login", "HTTP Basic is not accepted");
        admin.Headers.Authorization = null;

        // A link in another site opens the dashboard without its strict cookie. The page loads itself again.
        var request = new HttpRequestMessage(HttpMethod.Get, "/host?client=\"x");
        request.Headers.Add("Sec-Fetch-Site", "cross-site");
        request.Headers.Add("Sec-Fetch-Dest", "document");
        page = await admin.Send(request);
        Check(page.Status == HttpStatusCode.OK && page.Body.Contains("http-equiv=\"refresh\" content=\"0;url=/host?client=") &&
            !page.Body.Contains("client=\"x"), "link from another site");

        // Refused sign-ins.
        page = await admin.SignIn("collector", "wrong");
        Check(page.Status == HttpStatusCode.Forbidden && page.Body.Contains("The username or password is not correct.") &&
            page.Body.Contains("value=\"collector\""), "wrong password");
        var unknown = await admin.SignIn("nobody", "wrong");
        Check(unknown.Status == page.Status && Plain(unknown.Body).Replace("nobody", "collector") == Plain(page.Body), "unknown user gets the same answer");
        Check((await admin.SignIn("collector\nauth: failure client=192.0.2.9", "x")).Status == HttpStatusCode.Forbidden, "username with a line break");
        Check(site.Lines("auth: ").SequenceEqual(["auth: failure client=127.0.0.1 reason=password user=collector",
            "auth: failure client=127.0.0.1 reason=password user=-", "auth: failure client=127.0.0.1 reason=password user=-"]) &&
            site.Lines("auth: ").All(line => Regex.IsMatch(line, FailureLine)), "log lines for failures never contain typed text");
        var fields = new Dictionary<string, string> { ["username"] = "collector", ["password"] = site.Setup };
        Check((await admin.Post("/login", fields)).Status == HttpStatusCode.Forbidden, "sign-in without a form token");
        fields["csrf"] = await admin.Token("/login");
        Check((await admin.Post("/login", fields, from: "https://evil.example")).Status == HttpStatusCode.Forbidden &&
            (await admin.Post("/login", fields, site: "cross-site")).Status == HttpStatusCode.Forbidden, "sign-in from another site");
        using (var other = site.Browser())
        {
            await other.Get("/login");
            Check((await other.Post("/login", fields)).Status == HttpStatusCode.Forbidden, "form token of another browser");
        }

        // The first sign-in: a password, a second step, then recovery codes. No step can be skipped.
        page = await admin.SignIn(" Collector ", site.Setup, "/hosts");
        Check(page is { Status: HttpStatusCode.SeeOther, Location: "/setup" }, "setup password accepted");
        foreach (string path in new[] { "/", "/hosts", "/settings/users", "/setup/second-step", "/setup/app", "/setup/recovery", "/setup/recovery-codes.txt" })
            Check((await admin.Get(path)).Location == "/setup/password", "password comes first: " + path);
        Check((await admin.Post("/settings/users/add", new() { ["csrf"] = "x" })).Location == "/setup/password", "no changes before setup");
        async Task<Answer> NewPassword(string password, string? repeat = null) => await admin.Submit("/setup/password", "/setup/password",
            ("new-password", password), ("repeat-password", repeat ?? password));
        Check((await NewPassword("short")).Body.Contains("Use at least 12 characters.") &&
            (await NewPassword(DashboardBrowser.Password, "different-one-here")).Body.Contains("do not match") &&
            (await NewPassword(site.Setup)).Body.Contains("differs from the setup password") &&
            accounts.Find("collector")!.Password == null, "refused new passwords");
        string? before = admin.Cookie("__Host-collector-session");
        Check((await NewPassword(DashboardBrowser.Password)).Location == "/setup/second-step" && before != null &&
            admin.Cookie("__Host-collector-session") is { } after && after != before, "new password renews the session cookie");
        Check(!accounts.IsSetupPassword(accounts.Find("collector")!, site.Setup), "setup password works once");
        using var parallel = site.Browser();
        Check((await parallel.SignIn("collector", site.Setup)).Status == HttpStatusCode.Forbidden &&
            (await parallel.SignIn("collector", DashboardBrowser.Password)).Location == "/setup" &&
            (await parallel.Get("/setup")).Location == "/setup/second-step", "interrupted setup continues with the second step");
        page = await admin.Get("/setup/second-step");
        Check(page.Body.Contains("/setup/app") && !page.Body.Contains("data-passkey=create") && page.Body.Contains("127.0.0.1"), "no passkeys at an IP address");
        Check((await admin.Post("/setup/passkey/options", new() { ["csrf"] = await admin.Token("/setup/app") })).Status == HttpStatusCode.BadRequest &&
            (await admin.Get("/setup/password")).Location == "/setup/second-step" && (await admin.Get("/")).Location == "/setup/second-step",
            "second step is required");
        page = await admin.Get("/setup/app");
        byte[] secret = DashboardBrowser.Secret(page.Body);
        string Code(int offset = 0) => OneTimeCode.Generate(secret, site.Clock.UtcNow.AddSeconds(30 * offset));
        Check(secret.Length == 20 && page.Body.Contains("<svg") && DashboardBrowser.Secret((await admin.Get("/setup/app")).Body).SequenceEqual(secret),
            "authenticator secret stays the same while the page is open");
        Check((await admin.Submit("/setup/app", "/setup/app", ("code", Code(5)))).Status == HttpStatusCode.BadRequest &&
            !accounts.Find("collector")!.HasSecondStep, "wrong first code");
        Check((await admin.Submit("/setup/app", "/setup/app", ("code", Code()))).Location == "/setup/recovery", "authenticator app turned on");
        Check((await parallel.Get("/setup/recovery")).Location == "/login?next=%2Fsetup%2Frecovery" && (await parallel.Get("/")).Location == "/login" &&
            (await admin.Get("/")).Location == "/setup/recovery", "the first authenticator app ends the other sessions");
        page = await admin.Get("/setup/recovery");
        string[] codes = DashboardBrowser.RecoveryCodes(page.Body);
        var file = await admin.Get("/setup/recovery-codes.txt");
        Check(codes.Length == 10 && codes.All(file.Body.Contains) && file.Response.Content.Headers.ContentDisposition?.DispositionType == "attachment",
            "recovery codes shown and downloaded");
        Check((await admin.Submit("/setup/recovery", "/setup/recovery")).Status == HttpStatusCode.BadRequest && (await admin.Get("/")).Location == "/setup/recovery",
            "recovery codes must be confirmed");
        Check((await admin.Submit("/setup/recovery", "/setup/recovery", ("saved", "yes"))).Location == "/hosts" && accounts.Find("collector")!.Complete,
            "setup opens the requested page");
        page = await admin.Get("/?done=welcome");
        Check(page.Status == HttpStatusCode.OK && page.Body.Contains("Your account is ready.") && page.Body.Contains("content=\"60;url=/?refresh=1\"") &&
            !page.Response.Headers.GetValues("Content-Security-Policy").Single().Contains("script"), "dashboard after setup");
        Check((await admin.Get("/setup")).Location == "/" && (await admin.Get("/login")).Location == "/" && (await admin.Get("/setup/recovery-codes.txt")).Location == "/",
            "sign-in pages after signing in");
        Check((await admin.Get("/settings/profile/recovery-codes.txt")).Status == HttpStatusCode.NotFound, "recovery codes are not shown again");

        // Later sign-ins need both steps.
        using var second = site.Browser();
        site.Clock.UtcNow += TimeSpan.FromSeconds(30);
        Check((await second.SignIn("collector", DashboardBrowser.Password, "/settings")).Location == "/login/code" &&
            (await second.Get("/")).Location == "/login/code" && (await second.Get("/setup")).Location == "/login/code", "password alone opens nothing");
        Check((await second.Submit("/login/code", "/login/code", ("code", Code(9)))).Status == HttpStatusCode.Forbidden, "wrong code");
        site.Clock.UtcNow += TimeSpan.FromMinutes(2); // The fifth failure paused the address for a minute.
        string stolen = second.Cookie("__Host-collector-session")!;
        Check((await second.Submit("/login/code", "/login/code", ("code", Code()))).Location == "/settings" &&
            (await second.Get("/settings")).Status == HttpStatusCode.OK && second.Cookie("__Host-collector-session") != stolen, "password and code");
        using (var other = site.Browser())
        {
            other.Cookies.Add(new Cookie("__Host-collector-session", stolen, "/", "127.0.0.1") { Secure = true });
            Check((await other.Get("/")).Location == "/login", "token from before the second step is worthless");
            await other.SignIn("collector", DashboardBrowser.Password);
            Check((await other.Submit("/login/code", "/login/code", ("code", Code()))).Status == HttpStatusCode.Forbidden, "code works for one sign-in");
            Check((await other.Submit("/login/recovery", "/login/recovery", ("code", codes[0].ToLowerInvariant()))).Location == "/" &&
                accounts.Find("collector")!.Recovery!.Digests.Length == 9, "recovery code");
            page = await other.Get("/settings/profile");
            Check(page.Body.Contains("9 of 10 left") && page.Body.Contains("Recovery code used, 9 codes left") &&
                page.Body.Contains("Signed in with password and recovery code"), "profile shows the use of a recovery code");
            Check((await other.Submit("/", "/logout")).Location == "/login" && (await other.Get("/")).Location == "/login", "sign out");
        }
        Check(site.Lines("auth: success client=127.0.0.1 method=code user=collector").Length == 1 &&
            site.Lines("auth: success client=127.0.0.1 method=recovery user=collector").Length == 1, "log lines for successful sign-ins");

        // The profile.
        async Task<string> Profile(string done)
        {
            var answer = await admin.Get("/settings/profile" + done);
            return answer.Body;
        }
        Check((await admin.Submit("/settings/profile/email", "/settings/profile/email", ("email", "not an address"))).Status == HttpStatusCode.BadRequest &&
            (await admin.Submit("/settings/profile/email", "/settings/profile/email", ("email", "ops@example.com"))).Location == "/settings/profile?done=email" &&
            (await Profile("?done=email")).Contains("ops@example.com"), "email address changed");
        Check((await admin.Get("/settings/profile/app/remove")).Status == HttpStatusCode.Conflict &&
            (await admin.Submit("/settings/profile/email", "/settings/profile/app/remove")).Status == HttpStatusCode.Conflict &&
            accounts.Find("collector")!.HasSecondStep, "the only second step stays");
        codes = DashboardBrowser.RecoveryCodes((await admin.Get("/settings/profile/recovery")).Body);
        Check(accounts.Find("collector")!.Recovery!.Digests.Length == 9 &&
            (await admin.Submit("/settings/profile/recovery", "/settings/profile/recovery", ("saved", "yes"))).Location == "/settings/profile?done=recovery" &&
            accounts.Find("collector")!.Recovery!.Digests.Length == 10 && accounts.UseRecoveryCode("collector", codes[1]) == 9, "new recovery codes");
        string sessions = await Profile("");
        Check(Regex.Matches(sessions, "signed in ").Count == 2 && (await admin.Submit("/settings/profile", "/settings/profile/sessions")).Location ==
            "/settings/profile?done=sessions" && (await second.Get("/")).Location == "/login" && (await admin.Get("/")).Status == HttpStatusCode.OK,
            "other sessions signed out");
        await second.SignIn("collector", DashboardBrowser.Password);
        await second.Submit("/login/recovery", "/login/recovery", ("code", codes[2]));
        const string changed = "amber-window-ferry-19";
        Check((await admin.Submit("/settings/profile/password", "/settings/profile/password", ("new-password", changed), ("repeat-password", changed))).Location ==
            "/settings/profile?done=password" && (await admin.Get("/")).Status == HttpStatusCode.OK && (await second.Get("/")).Location == "/login",
            "password change signs out the other sessions");

        // A sensitive change needs a recent sign-in.
        site.Clock.UtcNow += TimeSpan.FromMinutes(20);
        Check((await admin.Get("/settings/profile/password")).Location == "/confirm?next=%2Fsettings%2Fprofile%2Fpassword" &&
            (await admin.Submit("/settings/profile", "/settings/profile/email", ("email", "x@example.com"))).Location == "/confirm?next=%2Fsettings%2Fprofile%2Femail" &&
            (await admin.Submit("/settings/profile", "/settings/users/change", ("user", "alice"), ("do", "remove"))).Location ==
                "/confirm?next=%2Fsettings%2Fusers%2Fchange%3Fuser%3Dalice%26do%3Dremove" &&
            accounts.Find("collector")!.Email == "ops@example.com", "old sign-in must be confirmed");
        Check((await admin.Submit("/confirm", "/confirm", ("password", DashboardBrowser.Password), ("next", "/settings/users"))).Status == HttpStatusCode.Forbidden &&
            (await admin.Submit("/confirm", "/confirm", ("password", changed), ("next", "//evil.example"))).Location == "/" &&
            (await admin.Get("/settings/profile/password")).Status == HttpStatusCode.OK, "confirmed with the password");

        // Users.
        page = await admin.Submit("/settings/users/add", "/settings/users/add", ("username", "Not Valid"), ("role", "viewer"));
        Check(page.Status == HttpStatusCode.BadRequest && page.Body.Contains("Use a username of"), "invalid username");
        page = await admin.Submit("/settings/users/add", "/settings/users/add", ("username", "alice"), ("role", "viewer"), ("email", "alice@example.com"));
        string setup = Regex.Match(page.Body, ">([A-Za-z0-9_-]{43})<").Groups[1].Value;
        Check(page.Status == HttpStatusCode.OK && accounts.IsSetupPassword(accounts.Find("alice")!, setup), "user added with a setup password");
        using var viewer = site.Browser();
        var (viewerSecret, _) = await viewer.SetUp("alice", setup, site.Clock);
        page = await viewer.Get("/");
        Check(page.Status == HttpStatusCode.OK && page.Body.Contains("alice") && (await viewer.Get("/hosts")).Status == HttpStatusCode.OK &&
            (await viewer.Get("/settings")).Location == "/settings/profile", "viewer pages");
        site.Store.SetDashboardActions(true);
        string id = site.Store.IssueKey("Kept").Split('.')[2];
        foreach (string path in new[] { "/settings/users", "/settings/users/add", "/settings/users/change?user=collector&do=remove", "/pair", "/revoke?client=" + id })
            Check((await viewer.Get(path)).Status == HttpStatusCode.Forbidden, "administrators only: " + path);
        foreach (string path in new[] { "/settings/users/add", "/settings/users/change", "/pair", "/revoke", "/label", "/cancel", "/renew" })
            Check((await viewer.Submit("/settings/profile", path, ("client", id), ("label", "Changed"), ("username", "mallory"), ("user", "alice"),
                ("do", "role"))).Status == HttpStatusCode.Forbidden, "administrators only: post " + path);
        Check(site.Store.Host(id)?.Label == "Kept" && accounts.List().Count == 2 && accounts.Find("alice")!.Role == Account.ViewerRole &&
            !(await viewer.Get("/hosts")).Body.Contains("/pair") && (await admin.Get("/hosts")).Body.Contains("/pair"), "viewers change nothing");

        async Task<Answer> Change(string user, string action) => await admin.Submit("/settings/users/change?user=alice&do=reset", "/settings/users/change",
            ("user", user), ("do", action));
        Check((await admin.Get("/settings/users")).Body.Contains("alice@example.com") && (await Change("collector", "disable")).Status == HttpStatusCode.Conflict &&
            (await Change("nobody", "disable")).Status == HttpStatusCode.NotFound && (await Change("alice", "other")).Status == HttpStatusCode.NotFound,
            "refused user changes");
        // The form carries the wanted role, so sending it twice does not undo the change.
        async Task<Answer> Role(params (string, string)[] role) => await admin.Submit("/settings/users/change?user=alice&do=role",
            "/settings/users/change", [("user", "alice"), ("do", "role"), .. role]);
        Check((await admin.Get("/settings/users/change?user=alice&do=role")).Body.Contains("name=role value=\"administrator\"") &&
            (await Role()).Status == HttpStatusCode.Conflict && (await Role(("role", "owner"))).Status == HttpStatusCode.Conflict &&
            !accounts.Find("alice")!.Administrator, "role change needs the wanted role");
        for (int i = 0; i < 2; ++i)
            Check((await Role(("role", "administrator"))).Location == "/settings/users?done=role" && accounts.Find("alice")!.Administrator &&
                (await viewer.Get("/")).Location == "/login", "role change signs the user out");
        site.Clock.UtcNow += TimeSpan.FromSeconds(60);
        async Task<Answer> Alice()
        {
            await viewer.SignIn("alice", DashboardBrowser.Password);
            var answer = await viewer.Submit("/login/code", "/login/code", ("code", OneTimeCode.Generate(viewerSecret, site.Clock.UtcNow)));
            site.Clock.UtcNow += TimeSpan.FromSeconds(30);
            return answer;
        }
        Check((await Alice()).Location == "/" && (await viewer.Get("/settings/users")).Status == HttpStatusCode.OK, "new administrator");
        Check((await Change("alice", "sign-out")).Location == "/settings/users?done=signed-out" && (await viewer.Get("/")).Location == "/login", "user signed out");
        await Alice();
        Check((await Change("alice", "disable")).Location == "/settings/users?done=disabled" && (await viewer.Get("/")).Location == "/login" &&
            (await viewer.SignIn("alice", DashboardBrowser.Password)).Status == HttpStatusCode.Forbidden, "disabled user");
        Check((await Change("alice", "enable")).Location == "/settings/users?done=enabled" && (await Alice()).Location == "/", "enabled user");
        page = await Change("alice", "reset");
        setup = Regex.Match(page.Body, ">([A-Za-z0-9_-]{43})<").Groups[1].Value;
        Check((await viewer.Get("/")).Location == "/login" && (await viewer.SignIn("alice", DashboardBrowser.Password)).Status == HttpStatusCode.Forbidden &&
            (await viewer.SignIn("alice", setup)).Location == "/setup", "reset user starts over");
        Check((await Change("alice", "remove")).Location == "/settings/users?done=removed" && accounts.List().Count == 1 &&
            (await viewer.Get("/setup")).Location is "/login" or "/login?next=%2Fsetup", "removed user");
        Check(site.Lines("auth: change ").Contains("auth: change client=127.0.0.1 user=collector event=user-removed target=alice") &&
            site.Lines("auth: change ").Contains("auth: change client=127.0.0.1 user=collector event=password-changed"), "log lines for changes");
        lock (site.Log)
            Check(!site.Log.Any(line => line.Contains(DashboardBrowser.Password) || line.Contains(changed) || line.Contains(setup) ||
                line.Contains(site.Setup) || codes.Any(line.Contains)), "log lines carry no secrets");

        // Another instance stands for the command line. It ends sessions at once.
        new CollectorStore(directory).Accounts.SignOut("collector");
        Check((await admin.Get("/")).Location == "/login", "command line signs out");

        // Pages that password managers look for.
        Check((await admin.Get("/.well-known/change-password")).Location == "/settings/profile/password" &&
            (await admin.Get("/.well-known/passkey-endpoints")).Status == HttpStatusCode.NotFound, "well-known pages");
        page = await admin.Get("/assets/sign-in.js");
        Check(page.Status == HttpStatusCode.OK && page.Response.Content.Headers.ContentType?.MediaType == "text/javascript", "script");
    }

    // The parts of a page that do not change between requests.
    private static string Plain(string html) => Regex.Replace(html, "name=csrf value=\"[^\"]*\"", "");

    private static async Task Pauses(string directory)
    {
        await using (var site = await new Site(directory).Start())
        {
            using var user = site.Browser();
            var (secret, codes) = await user.SetUp("collector", site.Setup, site.Clock);

            // Five wrong codes end the sign-in. The address pauses at the same time.
            site.Clock.UtcNow += TimeSpan.FromMinutes(1);
            using var guesser = site.Browser();
            await guesser.SignIn("collector", DashboardBrowser.Password);
            for (int i = 0; i < 4; ++i)
                Check((await guesser.Submit("/login/code", "/login/code", ("code", "000000"))).Status == HttpStatusCode.Forbidden, "wrong code " + i);
            Check((await guesser.Submit("/login/code", "/login/code", ("code", "000000"))).Location == "/login?ended=codes" &&
                (await guesser.Get("/login?ended=codes")).Body.Contains("Too many wrong codes") && (await guesser.Get("/login/code")).Location == "/login",
                "wrong codes end the sign-in");
            var paused = await guesser.SignIn("collector", DashboardBrowser.Password);
            Check(paused.Status == HttpStatusCode.TooManyRequests && paused.Response.Headers.RetryAfter?.Delta == TimeSpan.FromMinutes(1) &&
                paused.Body.Contains("Too many attempts. Try again in 60 seconds."), "paused address");
            Check(site.Lines("auth: failure client=127.0.0.1 reason=code user=collector").Length == 5 &&
                site.Lines("auth: failure client=127.0.0.1 reason=throttled user=collector").Length == 1, "log lines while paused");
            Check((await user.Get("/")).Status == HttpStatusCode.OK, "a pause does not affect signed-in users");
            site.Clock.UtcNow += TimeSpan.FromMinutes(1);
            await guesser.SignIn("collector", DashboardBrowser.Password);
            Check((await guesser.Submit("/login/code", "/login/code", ("code", OneTimeCode.Generate(secret, site.Clock.UtcNow)))).Location == "/", "pause ends");

            // The automatic refresh of an open page does not keep a session alive.
            for (int i = 0; i < 2; ++i)
            {
                site.Clock.UtcNow += TimeSpan.FromMinutes(25);
                Check((await user.Get("/?refresh=1")).Status == HttpStatusCode.OK && (await guesser.Get("/")).Status == HttpStatusCode.OK, "open page refreshes");
            }
            site.Clock.UtcNow += TimeSpan.FromMinutes(25);
            Check((await user.Get("/?refresh=1")).Location == "/login?next=%2F%3Frefresh%3D1" && (await guesser.Get("/")).Status == HttpStatusCode.OK,
                "idle session ends");
        }

        // Behind the trusted proxy the forwarded address counts, and only its last entry.
        await using (var site = await new Site(directory).Start(IPAddress.Loopback))
        {
            async Task<Answer> Attempt(string? forwarded, IPAddress? source = null)
            {
                using var client = site.Browser(source: source);
                if (forwarded != null)
                    client.Headers.TryAddWithoutValidation("X-Forwarded-For", forwarded);
                return await client.SignIn("nobody" + forwarded?.Length, "wrong");
            }
            for (int i = 0; i < 5; ++i)
                await Attempt($"203.0.113.{i}, 198.51.100.7");
            Check((await Attempt("198.51.100.7")).Status == HttpStatusCode.TooManyRequests && (await Attempt("198.51.100.8")).Status == HttpStatusCode.Forbidden,
                "client address from the trusted proxy");
            await Attempt("2001:db8::7");
            await Attempt("::ffff:198.51.100.9");
            await Attempt("not an address");
            await Attempt(null);
            if (OperatingSystem.IsLinux())
                await Attempt("198.51.100.10", IPAddress.Parse("127.0.0.2"));
            string[] clients = [.. site.Lines("auth: failure").Select(line => line.Split(' ')[2])];
            Check(clients.Count(client => client == "client=198.51.100.7") == 6 && clients.Contains("client=2001:db8::7") &&
                clients.Contains("client=198.51.100.9") && clients.Count(client => client == "client=127.0.0.1") == 2 &&
                !clients.Any(client => client.Contains("203.0.113") || client.Contains("198.51.100.10")), "addresses in the log");
            Check(site.Lines("auth: failure").All(line => Regex.IsMatch(line, FailureLine)), "log lines behind a proxy");
        }
    }

    private static async Task Passkeys(string directory)
    {
        await using var site = await new Site(directory).Start();
        const string host = "collector.example.net";
        using var browser = site.Browser(host);
        string origin = browser.Origin;
        site.Store.SetDashboardOrigin(origin);
        Check((await browser.Get("/.well-known/passkey-endpoints")).Body == $"{{\"enroll\":\"{origin}/settings/profile/passkey\",\"manage\":\"{origin}/settings/profile\"}}",
            "passkey pages for password managers");
        async Task<(JsonElement Options, string State, HttpStatusCode Status)> Ask(DashboardBrowser client, string page, string action)
        {
            var answer = await client.Submit(page, action + "/options");
            var json = JsonSerializer.Deserialize<JsonElement>(answer.Body);
            return answer.Status == HttpStatusCode.OK ? (json.GetProperty("options"), json.GetProperty("state").GetString()!, answer.Status)
                : (default, "", answer.Status);
        }
        async Task<Answer> Create(DashboardBrowser client, string page, string action, SoftwarePasskey passkey)
        {
            var (options, state, _) = await Ask(client, page, action);
            return await client.Submit(page, action, ("credential", passkey.Create(options)), ("state", state), ("name", "Laptop"));
        }

        // The first sign-in with a passkey as the second step.
        await browser.SignIn("collector", site.Setup);
        await browser.Submit("/setup/password", "/setup/password", ("new-password", DashboardBrowser.Password), ("repeat-password", DashboardBrowser.Password));
        Check((await browser.Get("/setup/second-step")).Body.Contains("data-passkey=create"), "passkey offered first");
        var (creation, _, _) = await Ask(browser, "/setup/second-step", "/setup/passkey");
        var selection = creation.GetProperty("authenticatorSelection");
        Check(creation.GetProperty("rp").GetProperty("id").GetString() == host && creation.GetProperty("attestation").GetString() == "none" &&
            selection.GetProperty("residentKey").GetString() == "required" && selection.GetProperty("userVerification").GetString() == "required" &&
            creation.GetProperty("pubKeyCredParams").EnumerateArray().Select(entry => entry.GetProperty("alg").GetInt32()).Order().SequenceEqual([-257, -7]),
            "registration options");
        using var laptop = new SoftwarePasskey(origin);
        foreach (var (name, change) in new (string, Action<SoftwarePasskey>)[]
        {
            ("another origin", key => key.Origin = "https://evil.example"), ("another port", key => key.Origin = $"https://{host}:1"),
            ("another domain", key => key.Domain = "example.net"), ("no user verification", key => key.Verified = false),
            ("an embedding page", key => key.CrossOrigin = true)
        })
        {
            using var wrong = new SoftwarePasskey(origin);
            change(wrong);
            Check((await Create(browser, "/setup/second-step", "/setup/passkey", wrong)).Status == HttpStatusCode.BadRequest &&
                !site.Accounts.Find("collector")!.HasSecondStep, "registration refused: " + name);
        }
        string stale = laptop.Create(creation);
        Check((await browser.Submit("/setup/second-step", "/setup/passkey", ("credential", stale), ("state", "session"))).Status == HttpStatusCode.BadRequest,
            "registration for an earlier challenge");
        using var parallel = site.Browser(host);
        Check((await parallel.SignIn("collector", DashboardBrowser.Password)).Location == "/setup" &&
            (await parallel.Get("/setup")).Location == "/setup/second-step", "second browser in the setup");
        Check((await Create(browser, "/setup/second-step", "/setup/passkey", laptop)).Location == "/setup/recovery" &&
            site.Accounts.Find("collector")!.Passkeys.Single() is { Name: "Laptop", Synced: true, BackedUp: true } stored && stored.Key == laptop.Key,
            "passkey registered");
        Check((await parallel.Get("/")).Location == "/login" && (await browser.Get("/")).Location == "/setup/recovery",
            "the first passkey ends the other sessions");
        string[] codes = DashboardBrowser.RecoveryCodes((await browser.Get("/setup/recovery")).Body);
        await browser.Submit("/setup/recovery", "/setup/recovery", ("saved", "yes"));

        // Signing in with only the passkey.
        using var visitor = site.Browser(host);
        async Task<Answer> SignIn(DashboardBrowser client, SoftwarePasskey passkey, Action<byte[]>? change = null, string page = "/login")
        {
            var (options, state, _) = await Ask(client, "/login", "/login/passkey");
            return await client.Submit("/login", "/login/passkey", ("credential", passkey.Get(options, change)), ("state", state), ("next", "/hosts"));
        }
        Check((await visitor.Get("/login")).Body is var login && login.Contains("autocomplete=\"username webauthn\"") && login.Contains("data-passkey=get data-autofill"),
            "passkeys on the sign-in page");
        var (request, _, _) = await Ask(visitor, "/login", "/login/passkey");
        Check(request.GetProperty("rpId").GetString() == host && request.GetProperty("userVerification").GetString() == "required" &&
            request.GetProperty("allowCredentials").GetArrayLength() == 0, "sign-in options name no account");
        laptop.Counter = 5;
        Check((await SignIn(visitor, laptop)).Location == "/hosts" && (await visitor.Get("/hosts")).Status == HttpStatusCode.OK &&
            site.Accounts.Find("collector")!.Passkeys.Single() is { SignCount: 5, LastUsedAt: not null } &&
            site.Lines("auth: success client=127.0.0.1 method=passkey user=collector").Length == 1, "passkey is a complete sign-in");
        await visitor.Submit("/hosts", "/logout");

        // Refused answers. Time passes between them, so that no pause hides the reason.
        int attempt = 0;
        async Task Refused(string name, Action<SoftwarePasskey> change, Action<byte[]>? damage = null)
        {
            var (saved, domain, counter) = (laptop.Origin, laptop.Domain, laptop.Counter);
            change(laptop);
            using var client = site.Browser(host);
            var answer = await SignIn(client, laptop, damage);
            Check(answer.Status == HttpStatusCode.Forbidden && answer.Body.Contains("The passkey was not accepted.") &&
                (await client.Get("/")).Location == "/login", "passkey refused: " + name);
            (laptop.Origin, laptop.Domain, laptop.Counter, laptop.Verified, laptop.CrossOrigin, laptop.UserHandle) = (saved, domain, counter, true, false, null);
            site.Clock.UtcNow += TimeSpan.FromMinutes(3);
            ++attempt;
        }
        laptop.Counter = 6;
        await Refused("another origin", key => key.Origin = "https://evil.example");
        await Refused("another domain", key => key.Domain = "example.net");
        await Refused("no user verification", key => key.Verified = false);
        await Refused("an embedding page", key => key.CrossOrigin = true);
        await Refused("earlier counter", key => key.Counter = 4);
        await Refused("changed data", _ => { }, data => data[^1] ^= 1);
        await Refused("another user", key => key.UserHandle = "AAAA");
        Check(site.Lines("auth: failure client=127.0.0.1 reason=passkey user=-").Length == attempt, "log lines for refused passkeys");

        // A challenge works once, for five minutes and only in the browser that asked for it.
        var (options, sealedState, _) = await Ask(visitor, "/login", "/login/passkey");
        string answerOnce = laptop.Get(options);
        async Task<Answer> Send(DashboardBrowser client, string state) =>
            await client.Submit("/login", "/login/passkey", ("credential", answerOnce), ("state", state));
        using (var other = site.Browser(host))
        {
            await other.Get("/login");
            Check((await Send(other, sealedState)).Status == HttpStatusCode.BadRequest, "challenge of another browser");
        }
        Check((await Send(visitor, sealedState[..^1] + (sealedState[^1] == 'A' ? 'Q' : 'A'))).Status == HttpStatusCode.BadRequest &&
            (await Send(visitor, "")).Status == HttpStatusCode.BadRequest && (await Send(visitor, ".")).Status == HttpStatusCode.BadRequest, "altered challenge");
        Check((await Send(visitor, sealedState)).Location == "/", "answer accepted once");
        await visitor.Submit("/hosts", "/logout");
        Check((await Send(visitor, sealedState)).Status == HttpStatusCode.BadRequest, "answer replayed");
        (options, sealedState, _) = await Ask(visitor, "/login", "/login/passkey");
        (laptop.Counter, answerOnce) = (7, laptop.Get(options));
        site.Clock.UtcNow += TimeSpan.FromMinutes(6);
        Check((await Send(visitor, sealedState)).Status == HttpStatusCode.BadRequest, "expired challenge");
        (options, sealedState, _) = await Ask(visitor, "/login", "/login/passkey");
        answerOnce = "{}";
        Check((await Send(visitor, sealedState)).Status == HttpStatusCode.Forbidden, "refused answer");
        answerOnce = laptop.Get(options);
        Check((await Send(visitor, sealedState)).Status == HttpStatusCode.BadRequest, "challenge after a refused answer");

        // An unknown passkey is reported to the browser, which can stop offering it.
        using var unknown = new SoftwarePasskey(origin) { UserHandle = "AAAA" };
        var refused = await SignIn(visitor, unknown);
        Check(refused.Status == HttpStatusCode.Forbidden && refused.Body.Contains($"data-unknown-passkey=\"{unknown.Key}\"") &&
            refused.Body.Contains("does not belong to an account here"), "unknown passkey");

        // Malformed answers are refused without an error page.
        var random = new Random(1);
        string[] malformed = ["", "null", "[]", "{}", "{\"id\":5}", "{\"id\":\"AA\",\"rawId\":\"AA\",\"type\":\"public-key\",\"response\":{}}", new string('[', 5000)];
        for (int n = 0; n < malformed.Length + 150; ++n)
        {
            site.Clock.UtcNow += TimeSpan.FromMinutes(3);
            (options, sealedState, _) = await Ask(visitor, "/login", "/login/passkey");
            string valid = laptop.Get(options);
            char[] text = valid.ToCharArray();
            for (int i = random.Next(1, 4); i > 0; --i)
                text[random.Next(text.Length)] = (char)random.Next(' ', 127);
            string credential = n < malformed.Length ? malformed[n] : new string(text);
            if (credential == valid)
                continue;
            var answer = await visitor.Submit("/login", "/login/passkey", ("credential", credential), ("state", sealedState));
            // A change of an unused member leaves the answer valid.
            if (answer.Status == HttpStatusCode.SeeOther)
            {
                await visitor.Submit("/hosts", "/logout");
                ++laptop.Counter;
                continue;
            }
            if (answer.Status != HttpStatusCode.Forbidden)
                Check(false, $"malformed passkey answer gave {answer.Status}: {credential[..Math.Min(200, credential.Length)]}");
        }

        // Refused passkeys pause sign-in with a passkey from the address. Wrong passwords do not.
        site.Clock.UtcNow += TimeSpan.FromHours(2);
        for (int i = 0; i < 5; ++i)
            Check((await visitor.SignIn("collector", "wrong")).Status == HttpStatusCode.Forbidden, "wrong password");
        Check((await visitor.SignIn("collector", DashboardBrowser.Password)).Status == HttpStatusCode.TooManyRequests, "passwords paused");
        ++laptop.Counter;
        Check((await SignIn(visitor, laptop)).Location == "/hosts", "passkey during a pause for passwords");
        await visitor.Submit("/hosts", "/logout");
        site.Clock.UtcNow += TimeSpan.FromHours(2);
        ++laptop.Counter;
        (options, sealedState, _) = await Ask(visitor, "/login", "/login/passkey");
        answerOnce = laptop.Get(options);
        for (int i = 0; i < 5; ++i)
            refused = await SignIn(visitor, unknown);
        Check(refused.Status == HttpStatusCode.Forbidden && refused.Body.Contains("Too many attempts. Try again in 60 seconds."), "fifth refused passkey");
        int lines = site.Lines("reason=passkey").Length;
        Check((await Send(visitor, sealedState)).Status == HttpStatusCode.TooManyRequests && site.Lines("reason=passkey").Length == lines &&
            (await visitor.Get("/")).Location == "/login", "passkeys paused");
        var asked = await visitor.Submit("/login", "/login/passkey/options");
        Check(asked.Status == HttpStatusCode.TooManyRequests && asked.Body.Contains("Too many attempts. Try again in 60 seconds."), "passkey options paused");
        site.Clock.UtcNow += TimeSpan.FromMinutes(1);
        Check((await Send(visitor, sealedState)).Location == "/", "passkey after the pause");
        await visitor.Submit("/hosts", "/logout");

        // With a passkey the second step offers it after the password. At another address it does not work.
        using (var elsewhere = site.Browser("other.example.net"))
        {
            Check(!(await elsewhere.Get("/login")).Body.Contains("data-passkey") && (await Ask(elsewhere, "/login", "/login/passkey")).Status == HttpStatusCode.BadRequest,
                "no passkeys at another address");
            site.Clock.UtcNow += TimeSpan.FromHours(2);
            await elsewhere.SignIn("collector", DashboardBrowser.Password);
            var page = await elsewhere.Get("/login/code");
            Check(page.Body.Contains("works only at") && page.Body.Contains(origin) && (await elsewhere.Get("/login/recovery")).Status == HttpStatusCode.OK &&
                (await elsewhere.Submit("/login/recovery", "/login/recovery", ("code", codes[0]))).Location == "/", "recovery code where passkeys do not work");
        }
        await visitor.SignIn("collector", DashboardBrowser.Password);
        Check((await visitor.Get("/login/code")).Body.Contains("Use your passkey to finish signing in."), "passkey after the password");
        ++laptop.Counter;
        Check((await SignIn(visitor, laptop)).Location == "/hosts", "passkey completes the sign-in");

        // Passkeys in the profile, and confirmation with a passkey.
        site.Clock.UtcNow += TimeSpan.FromMinutes(20);
        Check((await visitor.Get("/settings/profile/passkey")).Location == "/confirm?next=%2Fsettings%2Fprofile%2Fpasskey" &&
            (await visitor.Submit("/settings/profile", "/settings/profile/passkey/options")).Status == HttpStatusCode.Forbidden, "adding a passkey needs a recent sign-in");
        (options, _, _) = await Ask(visitor, "/confirm", "/confirm/passkey");
        Check(options.GetProperty("allowCredentials").EnumerateArray().Single().GetProperty("id").GetString() == laptop.Key, "confirmation asks for a known passkey");
        ++laptop.Counter;
        Check((await visitor.Submit("/confirm", "/confirm/passkey", ("credential", laptop.Get(options)), ("next", "/settings/profile/passkey"))).Location ==
            "/settings/profile/passkey", "confirmed with a passkey");
        Check((await visitor.Get("/settings/profile/passkey/remove?id=" + laptop.Key)).Status == HttpStatusCode.Conflict &&
            (await visitor.Submit("/settings/profile", "/settings/profile/passkey/remove", ("id", laptop.Key))).Status == HttpStatusCode.Conflict, "the only passkey stays");
        using var phone = new SoftwarePasskey(origin);
        var (more, _, _) = await Ask(visitor, "/settings/profile/passkey", "/settings/profile/passkey");
        Check(more.GetProperty("excludeCredentials").EnumerateArray().Single().GetProperty("id").GetString() == laptop.Key, "known passkeys are excluded");
        string epoch = site.Accounts.Find("collector")!.Epoch;
        Check((await Create(visitor, "/settings/profile/passkey", "/settings/profile/passkey", phone)).Location == "/settings/profile?done=passkey" &&
            (await visitor.Submit("/settings/profile", "/settings/profile/passkey/rename", ("id", phone.Key), ("name", "Phone <1>"))).Location ==
                "/settings/profile?done=passkey-renamed" && (await visitor.Get("/settings/profile")).Body.Contains("Phone &lt;1&gt;"), "second passkey added and renamed");
        Check((await Create(visitor, "/settings/profile/passkey", "/settings/profile/passkey", phone)).Status == HttpStatusCode.BadRequest &&
            site.Accounts.Find("collector")! is { Passkeys.Length: 2 } both && both.Epoch == epoch, "passkey registered once, and other sessions stay");
        Check((await visitor.Submit("/settings/profile", "/settings/profile/passkey/remove", ("id", laptop.Key))).Location == "/settings/profile?done=passkey-removed" &&
            site.Accounts.Find("collector")!.Passkeys.Single().Key == phone.Key, "passkey removed");
        using (var client = site.Browser(host))
        {
            ++laptop.Counter;
            Check((await SignIn(client, laptop)).Status == HttpStatusCode.Forbidden && (await SignIn(client, phone)).Location == "/hosts", "removed passkey no longer signs in");
        }
        site.Accounts.Add("backup", Account.AdministratorRole, null);
        AccountTests.FinishSetup(site.Accounts, "backup", site.Clock.UtcNow);
        site.Accounts.SetDisabled("collector", true);
        using (var client = site.Browser(host))
            Check((await SignIn(client, phone)).Status == HttpStatusCode.Forbidden, "passkey of a disabled user");
    }

    private static void Check(bool passed, string name) => Test.Check(passed, name);
}
