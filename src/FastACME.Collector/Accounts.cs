using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using FastACME.Collector.Alerts;

namespace FastACME.Collector;

// A generated password that only opens the first sign-in. Hash is SHA-256 over "name:password".
internal sealed record SetupPassword(byte[] Hash, DateTimeOffset? ExpiresAt);

// The digest of the link that starts the first sign-in without a setup password. A password change or a
// reset replaces the epoch of the account, which ends the link.
internal sealed record SetupLink(string User, string Epoch, byte[] Hash, DateTimeOffset ExpiresAt);

internal sealed record AuthenticatorApp(byte[] Secret, DateTimeOffset AddedAt, long LastStep);

internal sealed record Passkey(byte[] Id, byte[] PublicKey, uint SignCount, string[] Transports, bool Synced,
    bool BackedUp, string Name, DateTimeOffset AddedAt, DateTimeOffset? LastUsedAt = null)
{
    [JsonIgnore] public string Key => Base64Url.EncodeToString(Id);
}

// SHA-256 digests of the unused recovery codes.
internal sealed record RecoveryCodes(byte[][] Digests, DateTimeOffset CreatedAt);

// One line of the recent activity list. Consecutive failures from one address share an entry.
internal sealed record AccountEvent(DateTimeOffset At, string Kind, string Client, string? Agent = null,
    string? Detail = null, int Count = 1);

// The digest of the code that confirms the email address.
internal sealed record EmailCode(byte[] Hash, DateTimeOffset ExpiresAt);

// The alerts that a user receives at the confirmed address of the account. Null Hosts means every host.
internal sealed record PersonalAlerts(Dictionary<string, Delivery> Events, string[]? Hosts = null);

// Epoch changes whenever existing sessions must end. A session is valid only for the epoch it started in.
internal sealed record Account(string Name, string Id, string Role, string Epoch, DateTimeOffset CreatedAt)
{
    public const string AdministratorRole = "administrator";
    public const string ViewerRole = "viewer";

    public bool Disabled { get; init; }
    public string? Email { get; init; }
    public bool EmailConfirmed { get; init; }
    public EmailCode? EmailCode { get; init; }
    public PersonalAlerts? Alerts { get; init; }
    public SetupPassword? Setup { get; init; }
    public PasswordHash? Password { get; init; }
    public AuthenticatorApp? Authenticator { get; init; }
    public Passkey[] Passkeys { get; init; } = [];
    public RecoveryCodes? Recovery { get; init; }
    public DateTimeOffset? LastSignIn { get; init; }
    public AccountEvent[] Activity { get; init; } = [];

    [JsonIgnore] public bool Administrator => Role == AdministratorRole;
    [JsonIgnore] public string? ConfirmedEmail => EmailConfirmed ? Email : null;
    [JsonIgnore] public bool HasSecondStep => Authenticator != null || Passkeys.Length > 0;
    public bool OwnsPasskey(byte[] id) => Passkeys.Any(passkey => passkey.Id.AsSpan().SequenceEqual(id));
    // A new account is complete after it has a password of its own, a second step and recovery codes.
    [JsonIgnore] public bool Complete => Password != null && HasSecondStep && Recovery != null;
}

// The people who can sign in to the dashboard, one private file for each account.
internal sealed class AccountStore(StateFiles state, StateFiles files, TimeProvider time)
{
    public const string FirstAccount = "collector";
    public const int MaxAccounts = 200;
    public const int MaxPasskeys = 10;
    public const int MaxEmail = 254;
    // The limit for security changes and, apart from it, for all other activity.
    private const int MaxActivity = 20;
    // Changes that are mailed to the user. Other activity does not displace them from the list.
    private static readonly HashSet<string> SecurityChanges =
    [
        "password-changed", "email-changed", "app-added", "app-removed", "passkey-added", "passkey-removed",
        "recovery-created", "recovery-used", "user-reset", "user-disabled", "user-enabled", "role-changed"
    ];
    // The password file of versions without accounts. Its content is the setup hash of the first account.
    private const string LegacyPasswordFile = "dashboard.sha256";
    // Kept apart from the account, so that an earlier version can still read the account file.
    private const string SetupLinkFile = "setup-link.json";
    public static readonly TimeSpan SetupLifetime = TimeSpan.FromDays(7);
    public static readonly TimeSpan SetupLinkLifetime = TimeSpan.FromMinutes(15);

    // The passkeys in each account file. A file is read again after a change, also by another process.
    private readonly Dictionary<string, ((DateTime Modified, long Length) Stamp, HashSet<string> Passkeys)> passkeyIndex =
        new(StringComparer.Ordinal);

    public static bool IsSecurityChange(string kind) => SecurityChanges.Contains(kind);

    public static bool IsName(string? name) => name is { Length: >= 1 and <= 32 } &&
        name.AsSpan().IndexOfAnyExcept("abcdefghijklmnopqrstuvwxyz0123456789._-") < 0 && name[0] is not ('.' or '-');

    // A deliberately small check. Only a delivered message proves an address.
    public static bool IsEmail(string? email)
    {
        if (email is not { Length: >= 3 and <= MaxEmail } || email.Any(c => c is <= ' ' or > '~' or '"' or '<' or '>' or ',' or ';' or '\\'))
            return false;
        int at = email.IndexOf('@');
        return at is > 0 and <= 64 && at == email.LastIndexOf('@') && at < email.Length - 1 &&
            Uri.CheckHostName(email[(at + 1)..]) == UriHostNameType.Dns && AlertStore.NormalizeAddress(email) != null;
    }

    // Creates the folder and turns the password of an earlier version into the setup password of the first account.
    public void Upgrade()
    {
        files.Create();
        if (!state.Exists(LegacyPasswordFile))
            return;
        using var guard = files.Lock();
        if (Names().Any())
            return;
        byte[] hash = state.Read(LegacyPasswordFile);
        if (hash.Length == SHA256.HashSizeInBytes)
            Save(New(FirstAccount, Account.AdministratorRole) with { Setup = new(hash, null) });
    }

    // All accounts by name. An account with a damaged file cannot sign in and is left out.
    public IReadOnlyList<Account> List()
    {
        var accounts = new List<Account>();
        foreach (var name in Names().Order(StringComparer.Ordinal))
        {
            if (Readable(name) is { } account)
                accounts.Add(account);
        }
        return accounts;
    }

    // The account, or null when its file is missing or damaged. Describe reports a damaged file.
    private Account? Readable(string name)
    {
        try
        {
            return Read(name);
        }
        catch (CollectorException)
        {
            return null;
        }
    }

    public Account? Find(string? name) => IsName(name) ? Read(name!) : null;

    public Account? FindById(string id) => List().FirstOrDefault(account => account.Id == id);

    // Reads only the account that owns the passkey, or none when no account does.
    public Account? FindByPasskey(byte[] id)
    {
        string key = Base64Url.EncodeToString(id);
        string? owner = null;
        lock (passkeyIndex)
        {
            var names = Names().ToHashSet(StringComparer.Ordinal);
            foreach (string removed in passkeyIndex.Keys.Except(names).ToList())
                passkeyIndex.Remove(removed);
            foreach (string name in names)
            {
                var stamp = files.Stamp(FileName(name));
                if (!passkeyIndex.TryGetValue(name, out var entry) || entry.Stamp != stamp)
                {
                    var known = Readable(name)?.Passkeys.Select(passkey => passkey.Key).ToHashSet(StringComparer.Ordinal) ?? [];
                    passkeyIndex[name] = entry = (files.StableStamp(FileName(name), stamp), known);
                }
                if (entry.Passkeys.Contains(key))
                    owner = name;
            }
        }
        return owner != null && Readable(owner) is { } account && account.OwnsPasskey(id) ? account : null;
    }

    // Password mode needs at least one account that can administer the dashboard.
    public bool HasAdministrator() => List().Any(account => account is { Administrator: true, Disabled: false });

    // True until an administrator has completed the first sign-in. A damaged account file counts as an
    // account, because it can be restored from a backup.
    public bool NeedsSetup()
    {
        var accounts = List();
        return !accounts.Any(account => account is { Administrator: true, Disabled: false, Complete: true }) &&
            accounts.Count == Names().Count();
    }

    // Creates the first administrator if there is none and returns its name and the key of a new setup
    // link. An earlier link stops working, and an unused setup password stays valid.
    public (string User, string Key) NewSetupLink()
    {
        files.Create();
        using var guard = files.Lock();
        if (!NeedsSetup())
            throw new CollectorException("An administrator account already exists. Run dashboard-key to reset the account " +
                $"{FirstAccount} if nobody can sign in.");
        var account = List().Where(account => account is { Administrator: true, Disabled: false })
            .OrderByDescending(account => account.Name == FirstAccount).FirstOrDefault();
        if (account == null)
        {
            if (files.Exists(FileName(FirstAccount)))
                throw new CollectorException($"The account {FirstAccount} is not an active administrator. Run dashboard-key to reset it.");
            account = New(FirstAccount, Account.AdministratorRole);
            Save(account);
        }
        string key = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        files.Write(SetupLinkFile, JsonSerializer.SerializeToUtf8Bytes(
            new SetupLink(account.Name, account.Epoch, SetupHash(account.Name, key), time.GetUtcNow() + SetupLinkLifetime)));
        return (account.Name, key);
    }

    // The account that a setup link opens, or null when the link has expired or was used.
    public Account? FindBySetupLink(string key)
    {
        try
        {
            return files.Exists(SetupLinkFile) &&
                JsonSerializer.Deserialize<SetupLink>(files.Read(SetupLinkFile), JsonSerializerOptions.Strict) is { } link &&
                link.ExpiresAt > time.GetUtcNow() &&
                CryptographicOperations.FixedTimeEquals(link.Hash, SetupHash(link.User, key)) &&
                Find(link.User) is { Administrator: true, Disabled: false, Complete: false } account && account.Epoch == link.Epoch
                    ? account : null;
        }
        catch (Exception e) when (e is JsonException or IOException or CollectorException)
        {
            return null;
        }
    }

    // Adds an account and returns its setup password.
    public string Add(string name, string role, string? email)
    {
        CheckName(name);
        CheckRole(role);
        if (email != null && !IsEmail(email))
            throw new CollectorException("Enter an email address such as name@example.com.");
        files.Create();
        using var guard = files.Lock();
        if (files.Exists(FileName(name)))
            throw new CollectorException($"User {name} already exists.");
        if (Names().Count() >= MaxAccounts)
            throw new CollectorException($"The dashboard has the maximum of {MaxAccounts} users.");
        var (setup, password) = NewSetup(name);
        Save(New(name, role) with { Email = email, Setup = setup });
        return password;
    }

    // Clears the password, second step and recovery codes, ends every session and returns a new setup
    // password. The account keeps its role, email address and activity.
    public string Reset(string name)
    {
        var (setup, password) = NewSetup(name);
        Change(name, account => account with
        {
            Setup = setup, Password = null, Authenticator = null, Passkeys = [], Recovery = null, Epoch = NewEpoch()
        });
        return password;
    }

    // Resets the first account or creates it. It always becomes an enabled administrator, so this
    // command recovers access when nobody can sign in.
    public string ResetFirst()
    {
        files.Create();
        using var guard = files.Lock();
        var (setup, password) = NewSetup(FirstAccount);
        var account = Read(FirstAccount) ?? New(FirstAccount, Account.AdministratorRole);
        Save(account with
        {
            Role = Account.AdministratorRole, Disabled = false, Setup = setup, Password = null,
            Authenticator = null, Passkeys = [], Recovery = null, Epoch = NewEpoch()
        });
        return password;
    }

    public void SetRole(string name, string role)
    {
        CheckRole(role);
        using var guard = Locked();
        var account = Existing(name);
        if (account.Role == role)
            return;
        if (role != Account.AdministratorRole)
            KeepAdministrator(account);
        Save(account with { Role = role, Epoch = NewEpoch() });
    }

    public void SetDisabled(string name, bool disabled)
    {
        using var guard = Locked();
        var account = Existing(name);
        if (account.Disabled == disabled)
            return;
        if (disabled)
            KeepAdministrator(account);
        Save(account with { Disabled = disabled, Epoch = NewEpoch() });
    }

    // Also removes an account whose file is damaged.
    public void Remove(string name)
    {
        CheckName(name);
        using var guard = Locked();
        if (!files.Exists(FileName(name)))
            throw new CollectorException($"Unknown user: {name}");
        if (List().FirstOrDefault(account => account.Name == name) is { } account)
            KeepAdministrator(account);
        if (name == FirstAccount)
            state.Delete(LegacyPasswordFile);
        files.Delete(FileName(name));
    }

    public void SignOut(string name) => Change(name, account => account with { Epoch = NewEpoch() });

    // Applies a change to the stored account under the lock and returns the result. The change may
    // raise CollectorException to leave the account as it is.
    public Account Change(string name, Func<Account, Account> change)
    {
        using var guard = Locked();
        var account = change(Existing(name));
        Save(account);
        return account;
    }

    // Applies a change unless it returns null. Returns null when the account is missing or unchanged.
    public Account? TryChange(string name, Func<Account, Account?> change)
    {
        using var guard = Locked();
        if (Read(name) is not { } account || change(account) is not { } changed)
            return null;
        Save(changed);
        return changed;
    }

    // True when the password is the current setup password of the account.
    public bool IsSetupPassword(Account account, string password) =>
        account.Setup is { } setup && !(setup.ExpiresAt <= time.GetUtcNow()) &&
        CryptographicOperations.FixedTimeEquals(setup.Hash, SetupHash(account.Name, password));

    // Accepts a code of the authenticator app once.
    public bool UseCode(string name, string code) => TryChange(name, account =>
        account.Authenticator is { } app && OneTimeCode.Match(app.Secret, code, time.GetUtcNow(), app.LastStep) is { } step
            ? account with { Authenticator = app with { LastStep = step } } : null) != null;

    // Accepts a recovery code once and returns the number of codes left, or null for a wrong code.
    public int? UseRecoveryCode(string name, string code)
    {
        if (OneTimeCode.RecoveryDigest(code) is not { } digest)
            return null;
        return TryChange(name, account =>
        {
            var left = account.Recovery?.Digests.Where(known => !CryptographicOperations.FixedTimeEquals(known, digest)).ToArray();
            return left == null || left.Length == account.Recovery!.Digests.Length ? null
                : account with { Recovery = account.Recovery with { Digests = left } };
        })?.Recovery!.Digests.Length;
    }

    public static string NewEpoch() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(12));

    // Adds an entry to the recent activity. Repeated failures from one address raise a counter.
    public Account Record(Account account, string kind, string client, string? agent = null, string? detail = null)
    {
        var now = time.GetUtcNow();
        var latest = account.Activity.FirstOrDefault();
        AccountEvent[] activity = kind == "failure" && latest is { Kind: "failure" } && latest.Client == client &&
            now - latest.At < TimeSpan.FromHours(1)
                ? [latest with { At = now, Count = latest.Count + 1 }, .. account.Activity.Skip(1)]
                : [new(now, kind, client, agent, detail), .. account.Activity];
        int changes = 0, others = 0;
        return account with
        {
            Activity = [.. activity.Where(entry => (IsSecurityChange(entry.Kind) ? ++changes : ++others) <= MaxActivity)]
        };
    }

    // Adds an entry to the recent activity of a stored account.
    public void Note(string name, string kind, string client, string? agent = null, string? detail = null) =>
        TryChange(name, account => Record(account, kind, client, agent, detail));

    // The account summary of the dashboard-user list command.
    public string Describe()
    {
        var text = new StringBuilder();
        foreach (var account in List())
        {
            var status = account.Disabled ? "disabled" : account.Complete ? "active"
                : account.Setup?.ExpiresAt <= time.GetUtcNow() ? "setup password expired" : "setup pending";
            text.Append(CultureInfo.InvariantCulture, $"{account.Name}  {account.Role}, {status}, second step: {SecondStep(account)}");
            if (account.LastSignIn is { } last)
                text.Append(CultureInfo.InvariantCulture, $", last sign-in {last.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}");
            if (account.Email != null)
                text.Append(", ").Append(account.Email);
            text.AppendLine();
        }
        foreach (var name in Names().Order(StringComparer.Ordinal).Except(List().Select(account => account.Name)))
            text.AppendLine($"{name}  invalid account file, restore it from backup or remove the user");
        return text.Length == 0 ? "No users. Run setup to create the first administrator." + Environment.NewLine
            : text.ToString();
    }

    public static string SecondStep(Account account) => (account.Passkeys.Length, account.Authenticator) switch
    {
        (0, null) => "none",
        (0, _) => "authenticator app",
        (1, null) => "passkey",
        (var count, null) => $"{count} passkeys",
        (1, _) => "passkey, authenticator app",
        (var count, _) => $"{count} passkeys, authenticator app"
    };

    private Account New(string name, string role) => new(name, Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32)),
        role, NewEpoch(), time.GetUtcNow());

    private (SetupPassword Setup, string Password) NewSetup(string name)
    {
        string password = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        return (new(SetupHash(name, password), time.GetUtcNow() + SetupLifetime), password);
    }

    private static byte[] SetupHash(string name, string password) =>
        SHA256.HashData(Encoding.UTF8.GetBytes($"{name}:{password}"));

    // Someone must always be able to administer the dashboard. An administrator who has not finished the
    // setup cannot replace one who has.
    private void KeepAdministrator(Account account)
    {
        if (account is { Administrator: true, Disabled: false } && !List().Any(other => other.Name != account.Name &&
            other is { Administrator: true, Disabled: false } && (other.Complete || !account.Complete)))
            throw new CollectorException($"{account.Name} is the only administrator who can sign in. Add or enable another " +
                "one first and let them finish the setup.");
    }

    private FileStream Locked()
    {
        files.Check();
        return files.Lock();
    }

    private Account Existing(string name) => Find(name) ?? throw new CollectorException($"Unknown user: {Protocol.Printable(name)}");

    private static void CheckName(string name)
    {
        if (!IsName(name))
            throw new CollectorException("Use a username of 1 to 32 characters: a-z, 0-9, dot, hyphen and underscore. " +
                "It cannot start with a dot or a hyphen.");
    }

    private static void CheckRole(string role)
    {
        if (role is not (Account.AdministratorRole or Account.ViewerRole))
            throw new CollectorException("Use the role administrator or viewer.");
    }

    private static string FileName(string name) => $"user-{name}.json";

    private IEnumerable<string> Names() => !Directory.Exists(files.FolderPath) ? [] :
        Directory.EnumerateFiles(files.FolderPath, "user-*.json").Select(path => Path.GetFileName(path)[5..^5]).Where(IsName);

    private Account? Read(string name)
    {
        try
        {
            var account = JsonSerializer.Deserialize<Account>(files.Read(FileName(name)), JsonSerializerOptions.Strict);
            // On Windows a file name matches in any case. The stored name decides.
            return account != null && account.Name == name ? account : throw new JsonException();
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
        catch (JsonException)
        {
            throw new CollectorException($"Invalid account file for user {name}. Restore it from backup, or remove " +
                "the user and add it again.");
        }
    }

    private void Save(Account account)
    {
        files.Write(FileName(account.Name), JsonSerializer.SerializeToUtf8Bytes(account));
        // The first account has moved on from the password of an earlier version.
        if (account.Name == FirstAccount && state.Exists(LegacyPasswordFile) &&
            (account.Setup == null || !account.Setup.Hash.AsSpan().SequenceEqual(state.Read(LegacyPasswordFile))))
            state.Delete(LegacyPasswordFile);
    }
}
