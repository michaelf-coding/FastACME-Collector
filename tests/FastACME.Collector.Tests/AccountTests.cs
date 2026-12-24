using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FastACME.Collector;

// Accounts without a web server: the store, passwords, one-time codes, the QR code, pauses and sessions.
internal static class AccountTests
{
    public static async Task Run(string data)
    {
        Codes();
        Qr();
        Rules();
        await Verifier();
        Throttle();
        Sessions();
        Log();
        Arguments();
        Store(Path.Combine(data, "store"));
        Migration(Path.Combine(data, "migration"));
        SetupLinks(Path.Combine(data, "links"));
    }

    private static void Codes()
    {
        // The SHA-1 test vectors of RFC 6238, appendix B, shortened to 6 digits.
        byte[] secret = "12345678901234567890"u8.ToArray();
        foreach (var (seconds, code) in new[]
        {
            (59L, "287082"), (1111111109, "081804"), (1111111111, "050471"), (1234567890, "005924"),
            (2000000000, "279037"), (20000000000, "353130")
        })
            Check(OneTimeCode.Generate(secret, DateTimeOffset.FromUnixTimeSeconds(seconds)) == code, $"RFC 6238 code at {seconds}");
        Check(OneTimeCode.Encode(secret) == "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" && OneTimeCode.Encode("f"u8.ToArray()) == "MY" &&
            OneTimeCode.Encode("foob"u8.ToArray()) == "MZXW6YQ" && OneTimeCode.NewSecret().Length == 20, "secret in Base32");

        var now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
        long step = 1_800_000_000 / 30;
        string At(int offset) => OneTimeCode.Generate(secret, now.AddSeconds(30 * offset));
        Check(OneTimeCode.Match(secret, At(0), now, 0) == step && OneTimeCode.Match(secret, At(-1), now, 0) == step - 1 &&
            OneTimeCode.Match(secret, At(1), now, 0) == step + 1, "one step of clock difference");
        Check(OneTimeCode.Match(secret, At(-2), now, 0) == null && OneTimeCode.Match(secret, At(2), now, 0) == null,
            "two steps of clock difference");
        Check(OneTimeCode.Match(secret, At(0), now, step) == null && OneTimeCode.Match(secret, At(-1), now, step) == null &&
            OneTimeCode.Match(secret, At(1), now, step) == step + 1, "code works once and earlier codes stop working");
        Check(OneTimeCode.Match(secret, $" {At(0)[..3]} {At(0)[3..]}\t", now, 0) == step, "spaces in a code");
        foreach (string malformed in new[] { "", "12345", "1234567", "12345a", "١٢٣٤٥٦", "-12345", new string('1', 5000) })
            Check(OneTimeCode.Match(secret, malformed, now, 0) == null, "malformed code");
        Check(OneTimeCode.Uri(secret, "admin", "collector.example.net") == "otpauth://totp/FastACME%20Collector:admin%40collector.example.net" +
            "?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=FastACME%20Collector&algorithm=SHA1&digits=6&period=30", "key URI");

        string[] codes = OneTimeCode.NewRecoveryCodes();
        Check(codes.Length == 10 && codes.Distinct().Count() == 10 && codes.All(code => code.Length == 14 &&
            code[4] == '-' && code[9] == '-' && !code.Any(c => "ILOU01".Contains(c))), "recovery codes");
        byte[] digest = OneTimeCode.RecoveryDigest(codes[0])!;
        Check(digest.AsSpan().SequenceEqual(OneTimeCode.RecoveryDigest($" {codes[0].ToLowerInvariant().Replace('-', ' ')} ")) &&
            digest.AsSpan().SequenceEqual(OneTimeCode.RecoveryDigest(codes[0].Replace("-", ""))) &&
            !digest.AsSpan().SequenceEqual(OneTimeCode.RecoveryDigest(codes[1])), "recovery code in any notation");
        Check(OneTimeCode.RecoveryDigest("") == null && OneTimeCode.RecoveryDigest("AAAA-AAAA-AAA") == null &&
            OneTimeCode.RecoveryDigest("AAAA-AAAA-AAA1") == null, "malformed recovery code");
    }

    // The digests are those of symbols that an independent decoder read back correctly.
    private static void Qr()
    {
        foreach (var (length, size, digest) in new (int, int, string)[]
        {
            (1, 21, "F81CC9A1E45706DA"), (14, 21, "A50F777ABE420524"), (15, 25, "DF34935E90C69657"), (62, 33, "A12099B3B7D8E03B"), (152, 49, "E181089F940B0372"), (213, 57, "B75983E1B6042D80"), (331, 69, "1D3B3B0A5E3837DE")
        })
        {
            var symbol = QrCode.Encode(QrText(length));
            Check(symbol.GetLength(0) == size && symbol.GetLength(1) == size, $"QR code size for {length} bytes");
            Check(Fingerprint(symbol) == digest, $"QR code for {length} bytes ({Fingerprint(symbol)})");
        }
        Reject<Exception>(() => QrCode.Encode(new string('a', 332)), "text too long for a QR code");
        string svg = QrCode.Svg("text", "A <label>");
        Check(svg.StartsWith("<svg ", StringComparison.Ordinal) && !svg.Contains("<label>"), "QR code as an image");
    }

    internal static string QrText(int length) =>
        string.Concat(Enumerable.Range(0, length).Select(i => "otpauth://totp/A%20b:c?secret=Z2&d=9"[i % 36]));

    private static string Fingerprint(bool[,] symbol)
    {
        var text = new StringBuilder();
        foreach (bool dark in symbol)
            text.Append(dark ? '1' : '0');
        return Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(text.ToString())))[..16];
    }

    private static void Rules()
    {
        static bool Accepted(string password, string name = "alice", string host = "collector.example.net") =>
            PasswordRules.Problem(password, name, host) == null;
        foreach (string good in new[]
        {
            DashboardBrowser.Password, "velvet otter lantern", "Tr4nsit-meadow", "日本語のとても長い秘密の言葉です", new string('x', 60) + "ab9Q" + new string('y', 64)
        })
            Check(Accepted(good), "password accepted: " + good);
        foreach (string bad in new[]
        {
            "", "short-one-1", "aaaaaaaaaaaa", "abcabcabcabc", "abcdefghijkl", "zyxwvutsrqpo", "password1234", "Password!!!!2024",
            "CorrectHorseBatteryStaple", "123456789012", "alicealice12", "collector-2024", "alice-collector", "tab\tinside-the-text",
            new string('q', 100) + "w9" + new string('e', 27), "\ud800unpaired-surrogate"
        })
            Check(!Accepted(bad), "password refused: " + bad);
        Check(Accepted("alice-orbit-violet") && !Accepted("example-1234"), "account and host names inside a password");
        // Full-width letters become ASCII, and "é" matches in both of its forms.
        var hash = PasswordHash.Create("cafe\u0301-orbit-violet", DateTimeOffset.UnixEpoch, 1000);
        Check(hash.Verify("caf\u00e9-orbit-violet") && !hash.Verify("cafe-orbit-violet") && !hash.Verify(""), "Unicode forms of a password");
        Check(!Accepted("\uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff441234"), "common password in full-width letters");
        Check(!(hash with { Iterations = 0 }).Verify("caf\u00e9-orbit-violet") && !(hash with { Iterations = int.MaxValue }).Verify("x") &&
            !(hash with { Hash = [] }).Verify("x"), "hash with invalid parameters");
        Check(PasswordHash.Create("x", DateTimeOffset.UnixEpoch).Iterations == 600_000, "iterations");
    }

    private static async Task Verifier()
    {
        var verifier = new PasswordVerifier();
        var hash = PasswordHash.Create("violet", DateTimeOffset.UnixEpoch, 1000);
        Check(await verifier.Verify(hash, "violet", default) == true && await verifier.Verify(hash, "other", default) == false &&
            await verifier.Verify(null, "violet", default) == false, "password verification");
        using var release = new ManualResetEventSlim();
        var running = Enumerable.Range(0, 18).Select(_ => verifier.Run(release.Wait, default)).ToList();
        Check(await verifier.Verify(hash, "violet", default) == null, "too many waiting checks");
        release.Set();
        Check((await Task.WhenAll(running)).All(done => done) && await verifier.Verify(hash, "violet", default) == true,
            "checks continue after the queue empties");
    }

    private static void Throttle()
    {
        var clock = new TestClock();
        var throttle = new SignInThrottle(clock);
        TimeSpan Minutes(double minutes) => TimeSpan.FromMinutes(minutes);
        for (int i = 0; i < 4; ++i)
            throttle.PasswordFailed("192.0.2.1", "alice");
        Check(throttle.PasswordPause("192.0.2.1", "alice") == null, "four failures");
        throttle.PasswordFailed("192.0.2.1", "bob");
        Check(throttle.PasswordPause("192.0.2.1", "carol") == Minutes(1) && throttle.PasskeyPause("192.0.2.1") == null &&
            throttle.CodePause("192.0.2.1", "carol") == Minutes(1) && throttle.PasswordPause("192.0.2.2", "alice") == null,
            "address paused for every name");
        clock.UtcNow += Minutes(1);
        Check(throttle.PasswordPause("192.0.2.1", "carol") == null, "pause ends");
        for (int pause = 2; pause <= 32; pause *= 2)
        {
            for (int i = 0; i < 5; ++i)
                throttle.PasskeyFailed("192.0.2.1");
            Check(throttle.PasswordPause("192.0.2.1", "carol") == Minutes(Math.Min(pause, 15)) &&
                throttle.PasskeyPause("192.0.2.1") == Minutes(Math.Min(pause / 2, 15)), $"pause {pause}");
            clock.UtcNow += Minutes(15);
        }
        clock.UtcNow += Minutes(60);
        for (int i = 0; i < 5; ++i)
            throttle.PasskeyFailed("192.0.2.1");
        Check(throttle.PasswordPause("192.0.2.1", "carol") == Minutes(1) && throttle.PasskeyPause("192.0.2.1") == Minutes(1),
            "pauses are short again after a quiet time");

        // Failures for one account from many addresses.
        throttle = new SignInThrottle(clock);
        for (int i = 0; i < 10; ++i)
            throttle.PasswordFailed($"198.51.100.{i}", "alice");
        Check(throttle.PasswordPause("203.0.113.1", "alice") == Minutes(15) && throttle.PasswordPause("203.0.113.1", "bob") == null &&
            throttle.CodePause("203.0.113.1", "alice") == null, "account paused for every address");
        throttle.SignedIn("alice");
        Check(throttle.PasswordPause("203.0.113.1", "alice") == null, "sign-in clears the account");
        for (int i = 0; i < 10; ++i)
            throttle.CodeFailed($"198.51.101.{i}", "alice");
        Check(throttle.CodePause("203.0.113.1", "alice") == Minutes(15) && throttle.PasswordPause("203.0.113.1", "alice") == null,
            "codes are counted apart from passwords");

        Check(SignInThrottle.Network("2001:db8:1:2:3:4:5:6") == SignInThrottle.Network("2001:db8:1:2::9") &&
            SignInThrottle.Network("2001:db8:1:2::1") != SignInThrottle.Network("2001:db8:1:3::1") &&
            SignInThrottle.Network("192.0.2.1") == "192.0.2.1", "IPv6 clients are counted by network");

        // A flood of other addresses does not end a pause.
        throttle = new SignInThrottle(clock);
        for (int i = 0; i < 5; ++i)
            throttle.PasskeyFailed("192.0.2.1");
        for (int i = 0; i < 20_000; ++i)
            throttle.PasskeyFailed(new IPAddress([10, 0, (byte)(i >> 8), (byte)i]).ToString());
        Check(throttle.PasswordPause("192.0.2.1", "alice") != null && throttle.PasskeyPause("192.0.2.1") != null, "pause survives a flood");
    }

    private static void Sessions()
    {
        var clock = new TestClock();
        var table = new SessionTable(clock);
        var account = new Account("alice", "id-1", Account.ViewerRole, "epoch", clock.UtcNow);
        Session New(SessionStage stage = SessionStage.Full) => new(account, clock.UtcNow, "192.0.2.1", null) { Stage = stage };
        var session = New();
        string token = table.Start(session);
        Check(token.Length == 43 && table.Find(token, true) == session && table.Find(null, true) == null &&
            table.Find("", true) == null && table.Find(new string('A', 43), true) == null, "session by token");
        string rotated = table.Rotate(session);
        Check(table.Find(token, true) == null && table.Find(rotated, true) == session, "new token replaces the earlier one");

        clock.UtcNow += TimeSpan.FromMinutes(14);
        Check(table.RecentlyConfirmed(session), "recent confirmation");
        clock.UtcNow += TimeSpan.FromMinutes(1);
        Check(!table.RecentlyConfirmed(session), "confirmation expires");
        table.Find(rotated, false);
        clock.UtcNow += TimeSpan.FromMinutes(46);
        Check(table.Find(rotated, false) == null, "idle session ends, although an open page refreshes itself");

        token = table.Start(session = New());
        for (int i = 0; i < 24; ++i)
        {
            Check(table.Find(token, true) != null, "active session");
            clock.UtcNow += TimeSpan.FromMinutes(30);
        }
        clock.UtcNow += TimeSpan.FromSeconds(1);
        Check(table.Find(token, true) == null, "session ends after 12 hours");

        token = table.Start(New(SessionStage.SecondStep));
        clock.UtcNow += TimeSpan.FromMinutes(11);
        Check(table.Find(token, true) == null, "second step must follow within 10 minutes");

        string first = table.Start(New());
        for (int i = 0; i < 20; ++i)
        {
            clock.UtcNow += TimeSpan.FromSeconds(1);
            table.Start(New());
        }
        Check(table.Find(first, true) == null && table.Of(account).Count == 20 &&
            table.Of(account with { Epoch = "other" }).Count == 0, "sessions per account");
        for (int i = 0; i < 40; ++i)
            table.Start(New(SessionStage.SecondStep));
        Check(table.Of(account).Count == 19, "unfinished sign-ins do not end complete sessions");

        Check(Browser.Describe("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 " +
                "Safari/537.36 Edg/143.0.0.0") == "Edge on Windows" &&
            Browser.Describe("Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) " +
                "Version/19.0 Mobile/15E148 Safari/604.1") == "Safari on iPhone" &&
            Browser.Describe("<script>") == null && Browser.Describe("") == null, "browser names come from a fixed list");
    }

    // Sign-in entries keep their own budget when other entries fill the log.
    private static void Log()
    {
        long now = 0;
        var lines = new List<string>();
        var budget = new LogBudget(lines.Add, () => now, linesPerMinute: 600);
        for (int client = 0; client < 100; ++client)
            for (int i = 0; i < 25; ++i)
                budget.Write($"{client}", $"at {client}");
        Check(lines.Count == 600 && lines.Count(line => line == "0") == 20, "sign-in log budget");
        now = 60_000;
        budget.Write("later", "at 0");
        Check(lines[^1] == "later", "sign-in log continues in the next minute");
    }

    private static void Arguments()
    {
        var add = Options.Parse(["dashboard-user", "add", "alice", "--role", "administrator", "--email", "alice@example.com"]);
        Check(add is { Command: "dashboard-user", Action: "add", Role: "administrator", Email: "alice@example.com" } &&
            add.Arguments.SequenceEqual(["alice"]), "add arguments");
        Check(Options.Parse(["dashboard-user", "list"]).Action == "list" &&
            Options.Parse(["dashboard-user", "sign-out", "--all"]) is { All: true, Arguments.Length: 0 } &&
            Options.Parse(["dashboard-user", "sign-out", "alice"]).Arguments.SequenceEqual(["alice"]) &&
            Options.Parse(["dashboard-origin", "https://collector.example.net"]).Arguments.Length == 1 &&
            Options.Parse(["dashboard-origin", "--clear"]).Clear &&
            Options.Parse(["setup"]) is { Command: "setup", Check: false } && Options.Parse(["setup", "--check"]).Check &&
            Options.Parse(["service-access", "--management", "on"]).Management == "on" && Options.Parse(["service-access"]).Management == null &&
            Options.Parse(["serve", "--trusted-proxy", "::ffff:192.0.2.1"]).TrustedProxy!.ToString() == "192.0.2.1", "arguments");
        foreach (string[] invalid in new string[][]
        {
            ["dashboard-user"], ["dashboard-user", "alice"], ["dashboard-user", "add"], ["dashboard-user", "add", "a", "b"],
            ["dashboard-user", "list", "alice"], ["dashboard-user", "add", "alice", "--role", "owner"],
            ["dashboard-user", "reset", "alice", "--role", "viewer"], ["dashboard-user", "remove", "--all"],
            ["dashboard-user", "sign-out"], ["dashboard-user", "sign-out", "alice", "--all"], ["dashboard-user", "add", "alice", "--email"],
            ["dashboard-user", "add", "alice", "--ttl", "5"], ["dashboard-user", "add", "alice", "--force"],
            ["dashboard-origin"], ["dashboard-origin", "https://a.example", "--clear"], ["serve", "--role", "viewer"],
            ["serve", "--trusted-proxy", "proxy"], ["status", "--trusted-proxy", "192.0.2.1"], ["dashboard-key", "alice"],
            ["setup", "alice"], ["status", "--check"], ["service-access", "--management"], ["service-access", "--management", "maybe"],
            ["status", "--management", "on"]
        })
            Reject(() => Options.Parse(invalid), "arguments " + string.Join(' ', invalid));
    }

    // Gives an account a password, a second step and recovery codes.
    internal static void FinishSetup(AccountStore accounts, string name, DateTimeOffset now) => accounts.Change(name, account => account with
    {
        Setup = null, Password = PasswordHash.Create("indigo", now, 1000),
        Authenticator = new(OneTimeCode.NewSecret(), now, 0), Recovery = new([], now)
    });

    private static void Store(string directory)
    {
        var clock = new TestClock();
        var store = new CollectorStore(directory, clock);
        store.Initialize(0);
        var accounts = store.Accounts;
        Check(accounts.List().Count == 0 && !accounts.HasAdministrator() && accounts.Describe().Contains("Run setup"), "no accounts");

        // Setup passwords.
        string password = accounts.ResetFirst();
        var first = accounts.Find("collector")!;
        Check(first is { Administrator: true, Complete: false, Password: null } && password.Length == 43 &&
            accounts.IsSetupPassword(first, password) && !accounts.IsSetupPassword(first, password[..^1]) &&
            !accounts.IsSetupPassword(first, ""), "first administrator");
        string file = Path.Combine(directory, "accounts", "user-collector.json");
        Check(File.Exists(file) && !File.ReadAllText(file).Contains(password), "setup password is stored as a digest");
        if (!OperatingSystem.IsWindows())
            Check(File.GetUnixFileMode(file) == (UnixFileMode.UserRead | UnixFileMode.UserWrite) &&
                File.GetUnixFileMode(Path.GetDirectoryName(file)!) == (UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute),
                "account files are private");
        clock.UtcNow += TimeSpan.FromDays(7);
        Check(!accounts.IsSetupPassword(first, password) && accounts.Describe().Contains("setup password expired"), "setup password expires");
        password = accounts.ResetFirst();
        Check(accounts.IsSetupPassword(accounts.Find("collector")!, password) && accounts.List().Count == 1, "administrator reset");

        // Names, roles and email addresses.
        foreach (string name in new[] { "", "Alice", "a b", "-a", ".a", "a/b", "..", "é", new string('a', 33), "a\n" })
            Reject(() => accounts.Add(name, Account.ViewerRole, null), "username " + name);
        Reject(() => accounts.Add("alice", "owner", null), "unknown role");
        foreach (string email in new[] { "a", "a@", "@a.example", "a@b@c.example", "a b@c.example", "a@[192.0.2.1]", "<a@b.example>", "a@b.example\r\nx: y" })
            Check(!AccountStore.IsEmail(email), "email address " + email);
        Check(AccountStore.IsEmail("first.last+tag@mail.example.com"), "email address");
        Reject(() => accounts.Add("alice", Account.ViewerRole, "alice"), "account with an invalid email address");
        accounts.Add("alice", Account.ViewerRole, "alice@example.com");
        Reject(() => accounts.Add("alice", Account.ViewerRole, null), "duplicate username");
        Check(accounts.Find("Alice") == null && accounts.Find("../state/identity") == null &&
            accounts.Find("alice") is { Administrator: false, Email: "alice@example.com" }, "account by name");
        Check(accounts.Describe().Contains("alice  viewer, setup pending, second step: none, alice@example.com"), "account list");

        // One active administrator always remains.
        Reject(() => accounts.SetRole("collector", Account.ViewerRole), "role of the last administrator");
        Reject(() => accounts.SetDisabled("collector", true), "last administrator disabled");
        Reject(() => accounts.Remove("collector"), "last administrator removed");
        string epoch = accounts.Find("alice")!.Epoch;
        accounts.SetRole("alice", Account.AdministratorRole);
        Check(accounts.Find("alice")!.Epoch != epoch, "role change ends sessions");
        accounts.SetDisabled("collector", true);
        Reject(() => accounts.SetRole("alice", Account.ViewerRole), "role of the last active administrator");
        Check(accounts.HasAdministrator() && accounts.Describe().Contains("collector  administrator, disabled"), "disabled administrator");
        accounts.ResetFirst();
        Check(accounts.Find("collector") is { Disabled: false, Administrator: true }, "reset of the first administrator enables it");
        accounts.SetRole("alice", Account.ViewerRole);

        // An administrator who has not finished the setup does not replace one who has.
        accounts.Add("bob", Account.AdministratorRole, null);
        FinishSetup(accounts, "collector", clock.UtcNow);
        Reject(() => accounts.SetRole("collector", Account.ViewerRole), "role of the last administrator who can sign in");
        Reject(() => accounts.SetDisabled("collector", true), "last administrator who can sign in disabled");
        Reject(() => accounts.Remove("collector"), "last administrator who can sign in removed");
        accounts.SetRole("bob", Account.ViewerRole);
        accounts.SetRole("bob", Account.AdministratorRole);
        FinishSetup(accounts, "bob", clock.UtcNow);
        accounts.SetRole("collector", Account.ViewerRole);
        accounts.SetRole("collector", Account.AdministratorRole);
        accounts.Remove("bob");
        accounts.ResetFirst();

        // Second steps.
        byte[] secret = OneTimeCode.NewSecret();
        string[] codes = OneTimeCode.NewRecoveryCodes();
        accounts.Change("alice", account => account with
        {
            Setup = null, Password = PasswordHash.Create("violet", clock.UtcNow, 1000), Authenticator = new(secret, clock.UtcNow, 0),
            Recovery = new([.. codes.Select(code => OneTimeCode.RecoveryDigest(code)!)], clock.UtcNow)
        });
        string code = OneTimeCode.Generate(secret, clock.UtcNow);
        var together = new bool[4];
        Parallel.For(0, together.Length, i => together[i] = accounts.UseCode("alice", code));
        Check(accounts.Find("alice")!.Complete && together.Count(used => used) == 1 && !accounts.UseCode("alice", code) &&
            !accounts.UseCode("bob", code), "code works once");
        Check(accounts.UseRecoveryCode("alice", codes[3]) == 9 && accounts.UseRecoveryCode("alice", codes[3]) == null &&
            accounts.UseRecoveryCode("alice", "AAAA-AAAA-AAAA") == null && accounts.UseRecoveryCode("collector", codes[0]) == null,
            "recovery code works once");
        string stored = File.ReadAllText(Path.Combine(directory, "accounts", "user-alice.json"));
        Check(!codes.Any(value => stored.Contains(value) || stored.Contains(value.Replace("-", ""))), "recovery codes are stored as digests");
        Check(accounts.Describe().Contains("alice  viewer, active, second step: authenticator app"), "active account");

        // Activity.
        for (int i = 0; i < 5; ++i)
            accounts.Note("alice", "failure", "192.0.2.1");
        accounts.Note("alice", "failure", "192.0.2.2");
        var activity = accounts.Find("alice")!.Activity;
        Check(activity.Length == 2 && activity[1].Count == 5 && activity[0].Client == "192.0.2.2", "repeated failures share an entry");
        for (int i = 0; i < 30; ++i)
            accounts.Note("alice", "email-changed", "192.0.2.1");
        Check(accounts.Find("alice")!.Activity is { Length: 22 } limited && limited.Count(entry => entry.Kind == "email-changed") == 20,
            "security changes are limited");
        clock.UtcNow += TimeSpan.FromSeconds(1);
        accounts.Note("alice", "password-changed", "192.0.2.1");
        for (int i = 0; i < 30; ++i)
        {
            clock.UtcNow += TimeSpan.FromSeconds(1);
            accounts.Note("alice", "sign-in", "192.0.2.1");
        }
        activity = accounts.Find("alice")!.Activity;
        Check(activity.Length == 40 && activity.Count(entry => entry.Kind == "sign-in") == 20 &&
            activity[20].Kind == "password-changed" && activity.Select(entry => entry.At).SequenceEqual(activity.Select(entry => entry.At).OrderDescending()),
            "other activity does not displace security changes");

        // Finding a passkey reads no account file that is unchanged, except the one of its owner.
        string folder = Path.Combine(directory, "accounts");
        Passkey Key(byte id) => new([id, 1, 2, 3], [], 0, [], false, false, "Key", clock.UtcNow);
        accounts.Change("alice", account => account with { Passkeys = [Key(1), Key(2)] });
        accounts.Change("collector", account => account with { Passkeys = [Key(3)] });
        foreach (string account in Directory.GetFiles(folder, "user-*.json"))
            File.SetLastWriteTimeUtc(account, DateTime.UtcNow.AddMinutes(-1));
        Check(accounts.FindByPasskey(Key(2).Id)?.Name == "alice" && accounts.FindByPasskey(Key(3).Id)?.Name == "collector" &&
            accounts.FindByPasskey(Key(4).Id) == null, "account by passkey");
        var open = Directory.GetFiles(folder, "user-*.json").Select(name => new FileStream(name, FileMode.Open, FileAccess.Read, FileShare.None)).ToList();
        try
        {
            Check(accounts.FindByPasskey(Key(4).Id) == null, "unknown passkey without reading an account");
        }
        finally
        {
            open.ForEach(stream => stream.Dispose());
        }
        new AccountStore(new StateFiles(directory), new StateFiles(directory, StateFiles.Accounts), clock)
            .Change("alice", account => account with { Passkeys = [Key(2), Key(4)] });
        Check(accounts.FindByPasskey(Key(1).Id) == null && accounts.FindByPasskey(Key(4).Id)?.Name == "alice", "passkeys changed by another process");
        accounts.Change("collector", account => account with { Passkeys = [] });

        // A passkey challenge is valid for one attempt, also after many others were used.
        var passkeys = new PasskeyService(accounts, clock);
        string used = passkeys.Seal("first\nstate", "cookie"), unused = passkeys.Seal("second", "cookie");
        Check(passkeys.Open(used, "other") == null && passkeys.Open(used, "cookie") == "first\nstate" && passkeys.Open(used, "cookie") == null,
            "passkey challenge used once");
        for (int i = 1; i < PasskeyService.MaxUsed; ++i)
            passkeys.Open(passkeys.Seal($"other {i}", "cookie"), "cookie");
        Check(passkeys.Open(used, "cookie") == null && passkeys.Open(unused, "cookie") == null &&
            passkeys.Open(passkeys.Seal("third", "cookie"), "cookie") == "third", "many passkey challenges");

        string reset = accounts.Reset("alice");
        var alice = accounts.Find("alice")!;
        Check(alice is { Password: null, Authenticator: null, Recovery: null, Complete: false, Email: not null, Role: Account.ViewerRole } &&
            accounts.IsSetupPassword(alice, reset), "account reset");

        // A damaged file closes one account only.
        string path = Path.Combine(directory, "accounts", "user-alice.json");
        File.WriteAllText(path, "{\"Name\":\"alice\"");
        Reject(() => accounts.Find("alice"), "damaged account file");
        Check(accounts.List().Single().Name == "collector" && accounts.Describe().Contains("alice  invalid account file"), "damaged account listed");
        File.WriteAllText(path, JsonSerializer.Serialize(accounts.Find("collector")));
        Reject(() => accounts.Find("alice"), "account file of another user");
        accounts.Remove("alice");
        Check(!File.Exists(path), "damaged account removed");
        Reject(() => accounts.Remove("alice"), "unknown user removed");
        Reject(() => accounts.Reset("alice"), "unknown user reset");

        // The address for passkeys.
        Check(store.SetDashboardOrigin("https://Collector.Example.net:9443/") == "https://collector.example.net:9443" &&
            store.Origin == "https://collector.example.net:9443" &&
            store.SetDashboardOrigin("https://collector.example.net:443") == "https://collector.example.net", "dashboard address");
        foreach (string address in new[]
        {
            "collector.example.net", "http://collector.example.net", "https://192.0.2.1", "https://[2001:db8::1]:9443",
            "https://collector.example.net/path", "https://collector.example.net?x", "https://user@collector.example.net", ""
        })
            Reject(() => store.SetDashboardOrigin(address), "dashboard address " + address);
        store.SetDashboardAuth("password");
        Check(store.Status().Contains("Dashboard address for passkeys: https://collector.example.net") && store.Status().Contains("Dashboard users: 1"),
            "status");
        store.SetDashboardAuth("local");
        Check(store.Origin == "https://collector.example.net" && store.SetDashboardOrigin(null) == null && store.Origin == null, "address cleared");
        Reject(() => CollectorServer.CheckListener(new Options("serve", directory, null, IPAddress.Loopback, 0, IPAddress.Loopback, 0, false,
            TrustedProxy: IPAddress.Loopback), store), "trusted proxy in local mode");
    }

    // The password of a version without accounts opens the first sign-in once.
    private static void Migration(string directory)
    {
        var store = new CollectorStore(directory);
        store.Initialize(0);
        Directory.Delete(Path.Combine(directory, "accounts"));
        const string password = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG";
        string legacy = Path.Combine(directory, "state", "dashboard.sha256");
        new StateFiles(directory).Write("dashboard.sha256", SHA256.HashData(Encoding.UTF8.GetBytes("collector:" + password)));
        var upgraded = new CollectorStore(directory);
        upgraded.Upgrade(moveManagementKey: false);
        var account = upgraded.Accounts.Find("collector")!;
        Check(account is { Administrator: true, Complete: false, Setup.ExpiresAt: null } &&
            upgraded.Accounts.IsSetupPassword(account, password) && File.Exists(legacy), "earlier password becomes the setup password");
        upgraded.Upgrade(moveManagementKey: false);
        Check(upgraded.Accounts.Find("collector")!.Id == account.Id, "second upgrade changes nothing");
        upgraded.Accounts.Change("collector", stored => stored with
        {
            Setup = null, Password = PasswordHash.Create("violet", DateTimeOffset.UtcNow, 1000)
        });
        Check(!File.Exists(legacy), "earlier password file removed with the first change");
        upgraded.Upgrade(moveManagementKey: false);
        Check(!upgraded.Accounts.IsSetupPassword(upgraded.Accounts.Find("collector")!, password), "earlier password no longer works");
    }

    // The link of the setup command: who it is for, how long it works and what ends it.
    private static void SetupLinks(string directory)
    {
        var clock = new TestClock();
        var store = new CollectorStore(directory, clock);
        store.Initialize(0);
        var accounts = store.Accounts;
        Check(accounts.NeedsSetup() && store.ModeUndecided && accounts.FindBySetupLink("") == null, "setup needed");

        string Key(string address) => address.Split("?key=")[1];
        var (address, user) = store.SetUpDashboard();
        string first = Key(address);
        Check(user == "collector" && address == "https://127.0.0.1:9443/setup/start?key=" + first && first.Length == 43 &&
            store is { PasswordMode: true, ActionsMode: true, ModeUndecided: false }, "setup turns on the sign-in and dashboard actions");
        var account = accounts.FindBySetupLink(first);
        Check(account is { Name: "collector", Administrator: true, Complete: false, Setup: null, Password: null } && accounts.NeedsSetup() &&
            accounts.FindBySetupLink(first[..^1]) == null && accounts.FindBySetupLink(first + "A") == null, "setup link");
        string file = Path.Combine(directory, "accounts", "setup-link.json");
        Check(!File.ReadAllText(file).Contains(first) && accounts.List().Count == 1 && !accounts.Describe().Contains("invalid"),
            "setup link is stored as a digest and is not an account");

        // The address of the running dashboard, then the address for passkeys.
        store.ReportRunning("1.5.0", "https://10.0.0.5:8443");
        string second = Key(store.SetUpDashboard().Address);
        Check(store.SetUpDashboard().Address.StartsWith("https://10.0.0.5:8443/setup/start?key=") &&
            accounts.FindBySetupLink(first) == null && accounts.FindBySetupLink(second) == null, "a new link ends the earlier one");
        store.SetDashboardOrigin("https://collector.example.net:9443");
        address = store.SetUpDashboard().Address;
        Check(address.StartsWith("https://collector.example.net:9443/setup/start?key=") && accounts.List().Single().Id == account!.Id,
            "setup link at the dashboard address");

        clock.UtcNow += TimeSpan.FromMinutes(15);
        Check(accounts.FindBySetupLink(Key(address)) == null, "setup link expires");
        string key = accounts.NewSetupLink().Key;
        string password = accounts.ResetFirst();
        Check(accounts.FindBySetupLink(key) == null, "a reset ends the setup link");
        key = accounts.NewSetupLink().Key;
        Check(accounts.FindBySetupLink(key) != null && accounts.IsSetupPassword(accounts.Find("collector")!, password),
            "a setup link keeps the setup password");
        File.WriteAllText(file, "{");
        Check(accounts.FindBySetupLink(key) == null, "damaged setup link");

        // With an administrator, the command only turns on the sign-in.
        key = accounts.NewSetupLink().Key;
        accounts.Change("collector", stored => stored with
        {
            Setup = null, Password = PasswordHash.Create("violet", clock.UtcNow, 1000),
            Authenticator = new(OneTimeCode.NewSecret(), clock.UtcNow, 0), Recovery = new([], clock.UtcNow)
        });
        store.SetDashboardActions(false);
        store.SetDashboardAuth("local");
        Check(!accounts.NeedsSetup() && accounts.FindBySetupLink(key) == null, "a complete account ends the setup link");
        Reject(() => accounts.NewSetupLink(), "setup link with an administrator");
        Check(store.SetUpDashboard() == ("https://collector.example.net:9443/", null) &&
            store is { PasswordMode: true, ActionsMode: false }, "setup with an administrator");

        // An administrator that is not complete is used before the first account is created.
        var other = new CollectorStore(directory + "-other");
        other.Initialize(0);
        other.Accounts.Add("alice", Account.AdministratorRole, null);
        other.Accounts.Add("bob", Account.ViewerRole, null);
        Check(other.SetUpDashboard().User == "alice" && other.Accounts.List().Count == 2, "setup link for a waiting administrator");
        File.WriteAllText(Path.Combine(directory + "-other", "accounts", "user-alice.json"), "{");
        Check(!other.Accounts.NeedsSetup(), "a damaged account is not replaced");
        other.SetDashboardActions(false);
        other.SetDashboardAuth("local");
        Check(!other.ModeUndecided, "local mode as a choice");
    }

    private static void Check(bool passed, string name) => Test.Check(passed, name);

    private static void Reject(Action operation, string name) => Test.Reject(operation, name);

    private static void Reject<T>(Action operation, string name) where T : Exception => Test.Reject<T>(operation, name);
}
