using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using MimeKit;

namespace FastACME.Collector.Alerts;

internal enum SmtpSecurity { StartTls, Tls, None }

// Outgoing mail relay. The password is stored separately in smtp.password and never shown.
// PinnedCertificate is the SHA-256 fingerprint of a relay certificate to accept instead of
// validating the chain, for internal relays with a private certificate.
internal sealed record SmtpSettings(string Host, int Port, SmtpSecurity Security, string From,
    string? User = null, string? PinnedCertificate = null);

// A confirmed recipient receives alerts. Until then it holds the hash of the confirmation code.
// Hosts limits alerts about hosts to the listed client IDs; null means every host.
internal sealed record Recipient(string Address, bool Confirmed, Dictionary<string, Delivery> Events,
    string[]? Hosts = null, byte[]? CodeHash = null, DateTimeOffset? CodeExpires = null);

internal sealed record AlertSettings(bool Enabled, SmtpSettings? Smtp, int[] DueDays, int DigestHour,
    bool HideWebsites, string? DashboardUrl, Recipient[] Recipients,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] Guid ResetId = default)
{
    public static readonly int[] DefaultDueDays = [30, 14, 7, 3, 1];
    public const int MaxRecipients = 64;

    public static AlertSettings Default => new(false, null, DefaultDueDays, 8, false, null, []);
}

// The alerts folder holds settings, the relay password and the runtime state of serve. The read
// API never needs it, so its unit hides the folder.
internal sealed class AlertStore(string data)
{
    public const string Folder = StateFiles.Alerts;
    private const string SettingsFile = "settings.json";
    private const string PasswordFile = "smtp.password";
    private static readonly TimeSpan CodeLifetime = TimeSpan.FromHours(24);

    internal static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Strict)
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.KebabCaseLower, allowIntegerValues: false) },
        WriteIndented = true
    };

    private readonly StateFiles files = new(data, Folder);
    public StateFiles Files => files;

    public AlertSettings Load()
    {
        if (!Directory.Exists(files.FolderPath) || !files.Exists(SettingsFile))
            return AlertSettings.Default;
        files.Check();
        try
        {
            var settings = JsonSerializer.Deserialize<AlertSettings>(CompatibleState.Read(files, SettingsFile), Json);
            if (settings != null && Valid(settings))
                return settings;
        }
        catch (JsonException)
        {
        }
        throw new CollectorException("Invalid alert settings. Restore alerts/settings.json from backup.");
    }

    // Applies a change under the alerts lock and saves the result.
    public AlertSettings Update(Func<AlertSettings, AlertSettings> change)
    {
        files.Create();
        files.Check();
        using var guard = files.Lock();
        var settings = Load();
        var updated = ResetOnDisable(settings, change(settings));
        if (!Valid(updated))
            throw new CollectorException("The alert settings are not valid.");
        Save(settings, updated);
        return updated;
    }

    private void Save(AlertSettings previous, AlertSettings updated)
    {
        // A rollback can happen before the next evaluation. Older workers cannot
        // see the reset ID, so remove their queue under the same lock as a disable.
        if (previous.Enabled && !updated.Enabled)
            CompatibleState.Delete(files, AlertService.RuntimeFile);
        CompatibleState.Write(files, SettingsFile, LegacyAlerts.Settings(updated),
            JsonSerializer.SerializeToUtf8Bytes(updated, Json));
    }

    // Save the reset with the settings, even if serve misses the entire disabled interval.
    // Files written before this marker was introduced share the default (empty) ID.
    private static AlertSettings ResetOnDisable(AlertSettings previous, AlertSettings updated) =>
        previous.Enabled && !updated.Enabled ? updated with { ResetId = Guid.NewGuid() } : updated;

    public string? Password()
    {
        if (!Directory.Exists(files.FolderPath) || !files.Exists(PasswordFile))
            return null;
        return Encoding.UTF8.GetString(files.Read(PasswordFile));
    }

    // Replaces or removes the relay together with its password. Removing it turns alerts off. The
    // old password is deleted before a new relay is stored, so it is never sent to that relay.
    public void SetRelay(SmtpSettings? relay, string? password)
    {
        files.Create();
        files.Check();
        using var guard = files.Lock();
        var settings = Load();
        bool keep = relay?.User != null && password == null && settings.Smtp is { } current &&
            relay with { From = current.From } == current && files.Exists(PasswordFile);
        if (relay?.User != null && string.IsNullOrEmpty(password) && !keep)
            throw new AlertInputException("Enter the relay password. It is required again when the server, port, " +
                "security, user name or certificate fingerprint changes.");
        var updated = ResetOnDisable(settings, settings with { Smtp = relay, Enabled = relay != null && settings.Enabled });
        if (!Valid(updated))
            throw new CollectorException("The alert settings are not valid.");
        if (!keep && files.Exists(PasswordFile))
            files.Delete(PasswordFile);
        Save(settings, updated);
        if (!keep && relay?.User != null)
            files.Write(PasswordFile, Encoding.UTF8.GetBytes(password!));
    }

    // Creates a confirmation code for an address. Only its hash is stored.
    public static (byte[] Hash, DateTimeOffset Expires, string Code) NewCode(string address, DateTimeOffset now)
    {
        string code = RandomNumberGenerator.GetString("ABCDEFGHJKLMNPQRSTUVWXYZ23456789", 10);
        return (Hash(address, code), now + CodeLifetime, code);
    }

    public static (Recipient Recipient, string Code) WithCode(Recipient recipient, DateTimeOffset now)
    {
        var (hash, expires, code) = NewCode(recipient.Address, now);
        return (recipient with { CodeHash = hash, CodeExpires = expires }, code);
    }

    public static bool Matches(string address, byte[]? hash, DateTimeOffset? expires, string code, DateTimeOffset now) =>
        hash != null && expires > now &&
        CryptographicOperations.FixedTimeEquals(hash, Hash(address, code.Trim().ToUpperInvariant()));

    public static bool Matches(Recipient recipient, string code, DateTimeOffset now) =>
        Matches(recipient.Address, recipient.CodeHash, recipient.CodeExpires, code, now);

    private static byte[] Hash(string address, string code) =>
        SHA256.HashData(Encoding.UTF8.GetBytes($"{address.ToLowerInvariant()}\n{code}"));

    // A single mailbox without a display name, such as alerts@example.net.
    public static string? NormalizeAddress(string text)
    {
        if (text.Length > 254 || !Protocol.IsValid(text, 254) ||
            !MailboxAddress.TryParse(ParserOptions.Default, text, out var mailbox) ||
            mailbox.Address != text || !string.IsNullOrEmpty(mailbox.Name) ||
            mailbox.Route.Count > 0 || !mailbox.Address.Contains('@') || mailbox.Address.Any(char.IsWhiteSpace))
            return null;
        return mailbox.Address;
    }

    // Accepts "Name <address>" or a bare address for the sender.
    public static bool ValidSender(string text) =>
        text.Length <= 320 && Protocol.IsValid(text, 320) &&
        MailboxAddress.TryParse(ParserOptions.Default, text, out var mailbox) &&
        NormalizeAddress(mailbox.Address) != null;

    public static bool ValidHost(string host) =>
        host.Length <= 253 && (Protocol.IsWebsite(host) && !host.StartsWith("*.", StringComparison.Ordinal));

    internal static bool Valid(AlertSettings s) =>
        s.DueDays is { Length: > 0 and <= 8 } && s.DueDays.All(d => d is >= 1 and <= 365) &&
        s.DueDays.Distinct().Count() == s.DueDays.Length &&
        s.DigestHour is >= 0 and <= 23 &&
        (s.DashboardUrl == null || ValidDashboardUrl(s.DashboardUrl)) &&
        (s.Smtp == null || ValidSmtp(s.Smtp)) &&
        s.Recipients is { Length: <= AlertSettings.MaxRecipients } &&
        s.Recipients.Select(r => r.Address.ToLowerInvariant()).Distinct().Count() == s.Recipients.Length &&
        s.Recipients.All(r => r != null && NormalizeAddress(r.Address) == r.Address &&
            r.Events.Keys.All(id => AlertCatalog.Find(id) != null) && r.Events.Values.All(Enum.IsDefined) &&
            (r.Hosts == null || (r.Hosts.Length <= 4096 && r.Hosts.All(h => Protocol.Decode(h, 16) != null))) &&
            (r.Confirmed ? r.CodeHash == null : r.CodeHash?.Length == 32));

    private static bool ValidSmtp(SmtpSettings smtp) =>
        ValidHost(smtp.Host) && smtp.Port is > 0 and <= 65535 && Enum.IsDefined(smtp.Security) &&
        ValidSender(smtp.From) && (smtp.User == null || Protocol.IsValid(smtp.User, 254)) &&
        (smtp.PinnedCertificate == null || (smtp.PinnedCertificate.Length == 64 &&
            smtp.PinnedCertificate.All(Uri.IsHexDigit))) &&
        (smtp.Security != SmtpSecurity.None || smtp.Host == "localhost" || IsLoopback(smtp.Host));

    internal static bool IsLoopback(string host) =>
        System.Net.IPAddress.TryParse(host, out var address) && System.Net.IPAddress.IsLoopback(address);

    internal static bool ValidDashboardUrl(string url) =>
        url.Length <= 200 && Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps &&
        string.IsNullOrEmpty(uri.UserInfo) && string.IsNullOrEmpty(uri.Query) && string.IsNullOrEmpty(uri.Fragment) &&
        Protocol.IsValid(url, 200);
}
