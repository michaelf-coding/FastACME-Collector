using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace FastACME.Collector;

// Codes for the second step: time-based codes of an authenticator app (RFC 6238 with SHA-1, 6 digits
// and 30 seconds, the only settings that every app supports) and single-use recovery codes.
internal static class OneTimeCode
{
    public const string Issuer = "FastACME Collector";
    public const int RecoveryCount = 10;
    private const int Period = 30;
    private const int SecretBytes = 20;
    private const string Base32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    // Without characters that look alike: I, L, O, U, 0 and 1.
    private const string RecoveryAlphabet = "23456789ABCDEFGHJKMNPQRSTVWXYZ";

    public static byte[] NewSecret() => RandomNumberGenerator.GetBytes(SecretBytes);

    public static string Generate(byte[] secret, DateTimeOffset time) => Generate(secret, Step(time));

    private static string Generate(byte[] secret, long step)
    {
        Span<byte> counter = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(counter, step);
        byte[] hash = HMACSHA1.HashData(secret, counter);
        int offset = hash[^1] & 15;
        int value = (BinaryPrimitives.ReadInt32BigEndian(hash.AsSpan(offset)) & int.MaxValue) % 1_000_000;
        return value.ToString("D6", CultureInfo.InvariantCulture);
    }

    // Returns the time step of a valid code. One step of clock difference is allowed in both directions.
    // A step at or before the last used one is refused, so a code works once.
    public static long? Match(byte[] secret, string code, DateTimeOffset time, long lastStep)
    {
        string digits = string.Concat(code.Where(c => !char.IsWhiteSpace(c)));
        if (digits.Length != 6 || !digits.All(char.IsAsciiDigit))
            return null;
        long current = Step(time);
        long? matched = null;
        for (long step = current - 1; step <= current + 1; ++step)
            if (CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(Generate(secret, step)),
                    Encoding.ASCII.GetBytes(digits)) && step > lastStep)
                matched = step;
        return matched;
    }

    private static long Step(DateTimeOffset time) => time.ToUnixTimeSeconds() / Period;

    // The secret in the form that authenticator apps accept by hand.
    public static string Encode(byte[] secret)
    {
        var text = new StringBuilder();
        int buffer = 0, bits = 0;
        foreach (byte value in secret)
        {
            buffer = (buffer << 8 | value) & 0xFFFF;
            for (bits += 8; bits >= 5; bits -= 5)
                text.Append(Base32[buffer >> (bits - 5) & 31]);
        }
        if (bits > 0)
            text.Append(Base32[buffer << (5 - bits) & 31]);
        return text.ToString();
    }

    // The content of the QR code. A long host name is left out to keep the code easy to scan.
    public static string Uri(byte[] secret, string user, string host)
    {
        string account = host.Length is 0 or > 100 ? user : $"{user}@{host}";
        string issuer = System.Uri.EscapeDataString(Issuer);
        return $"otpauth://totp/{issuer}:{System.Uri.EscapeDataString(account)}?secret={Encode(secret)}&issuer={issuer}" +
            $"&algorithm=SHA1&digits=6&period={Period}";
    }

    public static string[] NewRecoveryCodes()
    {
        var codes = new string[RecoveryCount];
        for (int i = 0; i < codes.Length; ++i)
        {
            string code = RandomNumberGenerator.GetString(RecoveryAlphabet, 12);
            codes[i] = $"{code[..4]}-{code[4..8]}-{code[8..]}";
        }
        return codes;
    }

    // Digest of a typed recovery code, or null when it cannot be one. Case, spaces and hyphens do not matter.
    // The account file also holds the secret of the authenticator app, so a slow digest would add nothing.
    public static byte[]? RecoveryDigest(string code)
    {
        string normal = string.Concat(code.Where(c => c != '-' && !char.IsWhiteSpace(c))).ToUpperInvariant();
        return normal.Length == 12 && normal.All(c => RecoveryAlphabet.Contains(c))
            ? SHA256.HashData(Encoding.ASCII.GetBytes("recovery:" + normal)) : null;
    }
}
