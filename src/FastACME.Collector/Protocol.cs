using System.Buffers;
using System.Globalization;
using System.Text;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace FastACME.Collector;

internal sealed record DashboardRow(string Website, DateTimeOffset ExpiresAt, DateTimeOffset LastUpdated,
    string CertificateType, string ChallengeType, string FastAcmeVersion, string ClientId, string? ClientLabel = null,
    [property: JsonIgnore] TimeSpan? Lifetime = null);

internal sealed record Report(string ClientId, DateTimeOffset ReportedAt, string Nonce,
    string FastAcmeVersion, CertificateRow[] Certificates);

internal sealed record CertificateRow(string Website, DateTimeOffset ExpiresAt,
    string CertificateType, string ChallengeType, string? RenewalId = null, string? ChallengeProfile = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] LastRenewal? LastRenewal = null);

// Outcome of the latest renewal attempt the host made for the row's renewal. Failures counts the
// consecutive failed attempts that end with the latest one, and is 0 after a success.
internal sealed record LastRenewal(DateTimeOffset At, string Status, int Failures);

// A v2 poll updates the installed version without refreshing certificates or their report time.
internal sealed record ManagedReport(int Protocol, string Kind, string ClientId, DateTimeOffset ReportedAt,
    string Nonce, string FastAcmeVersion, string ReplyKey, ulong LastSequence = 0, string[]? Capabilities = null,
    CommandResult[]? CommandResults = null, string[]? ChallengeProfiles = null,
    PendingRequest[]? PendingRequests = null, CertificateRow[]? Certificates = null);

internal sealed record CommandResult(ulong Sequence, string Status, string? Reason = null, string? Message = null);

internal sealed record PendingRequest(string RenewalId, string Csr);

// Signed management command. Null members are omitted from the payload. An update or a rollback names a
// version, every other action a renewal.
internal sealed record Command(int V, string ClientId, ulong Sequence, DateTimeOffset IssuedAt,
    DateTimeOffset ExpiresAt, string Action, string? RenewalId = null, bool? Force = null, string? Profile = null,
    string? CertificateChain = null, string? Version = null);

internal sealed record SignedCommand(string Payload, string Signature);

// Reply body of version 2. Reason is set when the request was refused. ReportingKey announces the
// current collector reporting key to a client that used the previous one.
internal sealed record ReplyBody(string Status, SignedCommand[] Commands, string? Reason = null,
    string? ReportingKey = null);

// Accepted version 2 request: the reporter's reply key and the cleartext reply body.
internal sealed record Reply(byte[] ReplyKey, byte[] Body);

// Body of the version 1 status datagram.
internal sealed record StatusBody(string Status, string? Reason = null, string? ReportingKey = null);

// A request whose envelope decrypted. Timed is true when the transfer ID carried a transfer time
// within the accepted window. ReportingKey is the fingerprint of the collector key that decrypted it.
internal sealed record SignedRequest(string ClientId, int Version, byte[] PublicKey, byte[] Signature,
    byte[] Body, bool Timed = false, string? ReportingKey = null);

// What the listener sends for a request. Version 1: Status is the cleartext of an optional status
// datagram and Accepted selects the acknowledgement. Version 2: Status is the reply body, sent to
// ReplyKey. A null outcome sends nothing.
internal sealed record Outcome(bool Accepted, byte[]? Status, byte[]? ReplyKey = null);

internal static class Protocol
{
    public const int MaxBodyBytes = 1_048_576;
    public const ulong MaxSequence = 9_007_199_254_740_991; // Exact in every JSON implementation.
    public const int MaxChainChars = 16_384;
    public static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan MaxCommandLifetime = TimeSpan.FromDays(30);
    public static readonly string[] Actions = ["renew", "setChallengeProfile", "requestCsr", "installCertificate",
        "update", "rollback"];
    public static readonly string[] Outcomes = ["applied", "failed", "rejected"];
    public static readonly string[] RenewalOutcomes = ["succeeded", "failed"];
    public const int MaxRenewalFailures = 10_000;

    // Reason codes of a refused request. They are sent only to a sender that holds the client secret.
    public const string Signature = "signature", Invalid = "invalid", Clock = "clock", Stale = "stale",
        Duplicate = "duplicate", Expired = "expired", NoReport = "no-report";

    // The capability a host must enable locally before it accepts an action.
    public static string Capability(string action) => action switch
    {
        "renew" => "renew",
        "setChallengeProfile" => "challenge-profile",
        "update" or "rollback" => "update",
        _ => "certificate"
    };

    // Extends the update capability to releases with a higher major version.
    public const string UpdateMajor = "update-major";

    // True for the actions that replace the FastACME program instead of working on a renewal.
    public static bool ChangesProgram(string action) => action is "update" or "rollback";

    private static readonly JsonSerializerOptions Wire = new(JsonSerializerDefaults.Strict)
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        MaxDepth = 5,
        Converters = { new TimestampConverter() }
    };

    // Extension rule of both versions: properties unknown to this collector are ignored.
    // Duplicate properties, missing required properties and wrong types still fail.
    private static readonly JsonSerializerOptions Lenient = new(Wire)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Skip
    };

    private static readonly JsonSerializerOptions Outbound = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public static byte[] Encode<T>(T value) => JsonSerializer.SerializeToUtf8Bytes(value, Outbound);

    public static byte[]? Decode(string? input, int size)
    {
        if (input?.Length != Base64Url.GetEncodedLength(size))
            return null;
        var value = new byte[size];
        // The TryDecodeFromChars overload can throw on malformed input in .NET 10.
        var status = Base64Url.DecodeFromChars(input, value, out int consumed, out int written);
        return status == OperationStatus.Done && consumed == input.Length && written == size &&
            Base64Url.EncodeToString(value) == input ? value : null;
    }

    public static bool Verify(byte[] publicKey, byte[] signature, ReadOnlySpan<byte> body)
    {
        try
        {
            using var signingKey = ECDsa.Create();
            signingKey.ImportSubjectPublicKeyInfo(publicKey, out int read);
            return read == publicKey.Length &&
                signingKey.ExportParameters(false).Curve.Oid.Value == ECCurve.NamedCurves.nistP256.Oid.Value &&
                signingKey.VerifyData(body, signature, HashAlgorithmName.SHA256,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException or NotSupportedException)
        {
            return false;
        }
    }

    public static Report? Parse(string id, ReadOnlySpan<byte> body)
    {
        try
        {
            var report = JsonSerializer.Deserialize<Report>(body, Lenient);
            // Version 1 rows never carry management fields. They may carry lastRenewal.
            return report != null && ValidReport(id, report) &&
                report.Certificates.All(c => c.RenewalId == null && c.ChallengeProfile == null) ? report : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public static ManagedReport? ParseManaged(string id, ReadOnlySpan<byte> body)
    {
        try
        {
            var report = JsonSerializer.Deserialize<ManagedReport>(body, Lenient);
            return report != null && ValidManaged(id, report) ? report : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    // The reply key of a version 2 body that failed validation, so that the refusal can be answered.
    public static byte[]? ReplyKey(ReadOnlySpan<byte> body)
    {
        try
        {
            var reader = new Utf8JsonReader(body, new JsonReaderOptions { MaxDepth = 5 });
            using var document = JsonDocument.ParseValue(ref reader);
            return document.RootElement.ValueKind == JsonValueKind.Object &&
                document.RootElement.TryGetProperty("replyKey", out var value) &&
                value.ValueKind == JsonValueKind.String && Decode(value.GetString(), 65) is { } key &&
                FastACME.Reporting.P256.OnCurve(key) ? key : null;
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException)
        {
            return null;
        }
    }

    internal static bool ValidReport(string id, Report report) =>
        ValidReport(id, report, IsWebsite);

    // Collector 1.1.1 and earlier stored nonblank website text without control characters.
    // This compatibility rule applies only to the saved snapshot, never to an incoming report.
    internal static bool ValidStoredReport(string id, Report report) =>
        ValidReport(id, report, static text =>
            !string.IsNullOrWhiteSpace(text) && text.Length <= 253 && !text.Any(char.IsControl));

    private static bool ValidReport(string id, Report report, Func<string, bool> validWebsite) =>
        report.ClientId == id && report.ReportedAt.Offset == TimeSpan.Zero &&
        Decode(report.Nonce, 16) != null && IsValid(report.FastAcmeVersion, 48) &&
        report.Certificates is { Length: <= 4096 } && report.Certificates.All(c => c != null &&
            validWebsite(c.Website) && IsValid(c.CertificateType, 80) && IsValid(c.ChallengeType, 40) &&
            (c.RenewalId == null || IsValid(c.RenewalId, 128)) &&
            (c.ChallengeProfile == null || IsValid(c.ChallengeProfile, 64)) &&
            (c.LastRenewal == null || ValidLastRenewal(c.LastRenewal)));

    private static bool ValidLastRenewal(LastRenewal renewal) =>
        renewal.At.Offset == TimeSpan.Zero && RenewalOutcomes.Contains(renewal.Status) &&
        (renewal.Status == "succeeded" ? renewal.Failures == 0 : renewal.Failures is > 0 and <= MaxRenewalFailures);

    private static bool ValidManaged(string id, ManagedReport report) =>
        report.Protocol == 2 && report.Kind is ("report" or "poll") &&
        (report.Kind == "report") == (report.Certificates != null) &&
        ValidReport(id, new(report.ClientId, report.ReportedAt, report.Nonce, report.FastAcmeVersion,
            report.Certificates ?? [])) &&
        Decode(report.ReplyKey, 65) is { } replyKey && FastACME.Reporting.P256.OnCurve(replyKey) &&
        report.LastSequence <= MaxSequence &&
        (report.Capabilities ?? []) is { Length: <= 16 } capabilities && capabilities.All(c => IsValid(c, 40)) &&
        (report.ChallengeProfiles ?? []) is { Length: <= 64 } profiles && profiles.All(p => IsValid(p, 64)) &&
        (report.PendingRequests ?? []) is { Length: <= 16 } requests && requests.All(r => r != null &&
            IsValid(r.RenewalId, 128) && ValidPem(r.Csr, 8192)) &&
        (report.CommandResults ?? []) is { Length: <= 64 } results && results.All(r => r != null &&
            r.Sequence is > 0 and <= MaxSequence && Outcomes.Contains(r.Status) &&
            (r.Reason == null || IsValid(r.Reason, 40)) && (r.Message == null || IsValid(r.Message, 200)));

    // Host rules 4 and 5 for command times. Hosts apply the same rule.
    internal static bool ValidCommandTimes(DateTimeOffset issued, DateTimeOffset expires, DateTimeOffset now) =>
        issued - now <= ClockSkew && expires > issued && expires - issued <= MaxCommandLifetime &&
        now - expires <= ClockSkew;

    // Text fields: not blank, within the limit, and only printable characters (see Printable).
    internal static bool IsValid(string? text, int limit) =>
        !string.IsNullOrWhiteSpace(text) && text.Length <= limit && text.EnumerateRunes().All(Printable);

    // A DNS name of ASCII labels with an optional leading "*.", or an IP address in canonical form.
    internal static bool IsWebsite(string? text)
    {
        if (string.IsNullOrEmpty(text) || text.Length > 253)
            return false;
        if (System.Net.IPAddress.TryParse(text, out var address))
            return address.ToString() == text;
        string name = text.StartsWith("*.", StringComparison.Ordinal) ? text[2..] : text;
        return name.Length > 0 && name[0] != '-' && name.Split('.').All(label =>
            label.Length is > 0 and <= 63 && label.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'));
    }

    // Rejects control, format, separator, private use and unassigned characters and U+FFFD,
    // which also stands for ill-formed UTF-16. Zero-width non-joiner and joiner are allowed.
    internal static bool Printable(Rune rune)
    {
        if (rune.Value is 0x200C or 0x200D)
            return true;
        if (rune == Rune.ReplacementChar)
            return false;
        return Rune.GetUnicodeCategory(rune) is not (UnicodeCategory.Control or UnicodeCategory.Format or
            UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator or UnicodeCategory.PrivateUse or
            UnicodeCategory.OtherNotAssigned);
    }

    // Text for terminal output. Characters that fail the text rule are shown as "?".
    internal static string Printable(string? text) =>
        text == null ? "" : string.Concat(text.EnumerateRunes().Select(r => Printable(r) ? r.ToString() : "?"));

    // PEM text: printable ASCII and line breaks only.
    internal static bool ValidPem(string text, int limit) =>
        !string.IsNullOrWhiteSpace(text) && text.Length <= limit &&
        text.All(c => c is >= ' ' and <= '~' or '\n' or '\r');

    // An absent zone would silently use the collector's local time zone.
    private sealed class TimestampConverter : JsonConverter<DateTimeOffset>
    {
        public override DateTimeOffset Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options)
        {
            if (reader.TokenType != JsonTokenType.String || !reader.TryGetDateTimeOffset(out var value))
                throw new JsonException();
            string text = reader.GetString()!;
            if (text.Length < 20 || text[16] != ':' ||
                !(text.EndsWith('Z') || text[^6] is '+' or '-' && text[^3] == ':'))
                throw new JsonException();
            return value;
        }

        public override void Write(Utf8JsonWriter writer, DateTimeOffset value, JsonSerializerOptions options) =>
            writer.WriteStringValue(value);
    }
}
