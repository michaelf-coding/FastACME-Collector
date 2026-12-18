using System.Buffers;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace FastACME.Collector;

public sealed record DashboardRow(string Website, DateTimeOffset ExpiresAt, DateTimeOffset LastUpdated,
    string CertificateType, string ChallengeType, string FastAcmeVersion);

internal sealed record Report(string ClientId, DateTimeOffset ReportedAt, string Nonce,
    string FastAcmeVersion, CertificateRow[] Certificates);

internal sealed record CertificateRow(string Website, DateTimeOffset ExpiresAt,
    string CertificateType, string ChallengeType);

internal static class Protocol
{
    public const int MaxBodyBytes = 1_048_576;
    public static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(5);

    private static readonly JsonSerializerOptions Wire = new(JsonSerializerDefaults.Strict)
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        MaxDepth = 5,
        Converters = { new TimestampConverter() }
    };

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
            var report = JsonSerializer.Deserialize<Report>(body, Wire);
            return report != null && ValidReport(id, report) ? report : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    internal static bool ValidReport(string id, Report report) =>
        report.ClientId == id && report.ReportedAt.Offset == TimeSpan.Zero &&
        Decode(report.Nonce, 16) != null && IsValid(report.FastAcmeVersion, 48) &&
        report.Certificates is { Length: <= 4096 } && report.Certificates.All(c => c != null &&
            IsValid(c.Website, 253) && IsValid(c.CertificateType, 80) && IsValid(c.ChallengeType, 40));

    private static bool IsValid(string text, int limit) =>
        !string.IsNullOrWhiteSpace(text) && text.Length <= limit && !text.Any(char.IsControl);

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
