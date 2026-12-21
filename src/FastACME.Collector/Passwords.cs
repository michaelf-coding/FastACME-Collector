using System.Security.Cryptography;
using System.Text;

namespace FastACME.Collector;

// A PBKDF2-HMAC-SHA256 password hash with the parameters it was created with.
internal sealed record PasswordHash(int Iterations, byte[] Salt, byte[] Hash, DateTimeOffset ChangedAt)
{
    public const int CurrentIterations = 600_000;
    private const int MaxIterations = 10_000_000;

    public static PasswordHash Create(string password, DateTimeOffset now, int iterations = CurrentIterations)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        return new(iterations, salt, Derive(password, salt, iterations), now);
    }

    public bool Verify(string password) => Iterations is > 0 and <= MaxIterations && Hash.Length == 32 &&
        CryptographicOperations.FixedTimeEquals(Hash, Derive(password, Salt, Iterations));

    // The same characters can arrive in different Unicode forms, depending on the keyboard and platform.
    private static byte[] Derive(string password, byte[] salt, int iterations) => Rfc2898DeriveBytes.Pbkdf2(
        Encoding.UTF8.GetBytes(password.Normalize(NormalizationForm.FormKC)), salt, iterations, HashAlgorithmName.SHA256, 32);
}

// Rules for passwords that people choose. Length matters, composition does not.
internal static class PasswordRules
{
    public const int MinLength = 12;
    public const int MaxLength = 128;

    // Frequent passwords of 12 or more characters, compared without case, digits at the end and
    // punctuation. Shorter ones are refused by their length.
    private static readonly HashSet<string> Common = new(StringComparer.Ordinal)
    {
        "administrator", "adminadmin", "adminadminadmin", "adminpassword", "changemenow", "changeme", "changemeplease",
        "correcthorsebatterystaple", "defaultpassword", "iloveyou", "iloveyouforever", "letmein", "letmeinnow", "letmeinplease",
        "mypassword", "mypasswordis", "newpassword", "nopassword", "passphrase", "password", "passwordpassword",
        "passwort", "p4ssw0rd", "p4ssword", "passw0rd", "pa55w0rd", "pa55word", "qwerty", "qwertyqwerty", "qwertyuiop",
        "qwertyuiopasdfghjkl", "qwertyuiopasdfghjklzxcvbnm", "asdfghjkl", "asdfghjklzxcvbnm", "zxcvbnm", "qazwsxedc",
        "qazwsxedcrfv", "qazwsxedcrfvtgb", "1q2w3e4r5t6y", "1q2w3e4r5t6y7u8i9o0p", "1qaz2wsx3edc", "1qaz2wsx3edc4rfv",
        "rootroot", "rootpassword", "secret", "secretpassword", "supersecret", "superuser", "testpassword", "testtest",
        "testtesttest", "thisisapassword", "thisismypassword", "trustno1", "welcome", "welcomehome", "whatever",
        "zaq12wsxcde3", "fastacme", "fastacmecollector", "collector", "certificate", "certificates"
    };

    // Returns why a password is refused, or null when it is acceptable.
    public static string? Problem(string password, string name, string host)
    {
        // Compatibility characters can expand, so the length is checked in the form that is hashed.
        try
        {
            password = password.Length > MaxLength ? password : password.Normalize(NormalizationForm.FormKC);
        }
        catch (ArgumentException)
        {
            return "The password contains characters that cannot be processed.";
        }
        if (password.EnumerateRunes().Count() < MinLength)
            return $"Use at least {MinLength} characters.";
        if (password.Length > MaxLength)
            return $"Use at most {MaxLength} characters.";
        if (password.EnumerateRunes().Any(rune => Rune.IsControl(rune)))
            return "Control characters cannot be used in a password.";
        const string guessable = "This password is easy to guess. Choose another one, or let a password manager generate it.";
        string lower = password.ToLowerInvariant();
        string letters = string.Concat(lower.Where(char.IsLetterOrDigit));
        string stem = letters.TrimEnd("0123456789".ToCharArray());
        if (Common.Contains(letters) || Common.Contains(stem) || (stem.Length == 0 && lower.Length < 16))
            return guessable;
        // Without the account and host names, enough of the password must remain.
        string rest = lower.Replace(name, "", StringComparison.Ordinal);
        foreach (var label in host.ToLowerInvariant().Split('.').Where(label => label.Length >= 4))
            rest = rest.Replace(label, "", StringComparison.Ordinal);
        if (rest.Length < 8 || Repeats(lower))
            return guessable;
        return null;
    }

    // True for a short pattern that repeats, such as "abcabcabcabc", and for a run such as "abcdefghijkl".
    private static bool Repeats(string text)
    {
        for (int period = 1; period <= 4; ++period)
            if (Enumerable.Range(period, text.Length - period).All(i => text[i] == text[i - period]))
                return true;
        return Enumerable.Range(1, text.Length - 1).All(i => text[i] - text[i - 1] == 1) ||
            Enumerable.Range(1, text.Length - 1).All(i => text[i] - text[i - 1] == -1);
    }
}

// Runs at most two password derivations at a time, because each one is slow by design. A caller that
// finds too many others waiting is turned away.
internal sealed class PasswordVerifier
{
    private const int MaxWaiting = 16;
    // Checked for unknown accounts, so an answer takes the same time as for a known one.
    private readonly PasswordHash decoy =
        PasswordHash.Create(Convert.ToHexString(RandomNumberGenerator.GetBytes(16)), DateTimeOffset.UnixEpoch);
    private readonly SemaphoreSlim slots = new(2, 2);
    private int waiting;

    // Returns null when too many checks are waiting.
    public async Task<bool?> Verify(PasswordHash? hash, string password, CancellationToken cancellationToken)
    {
        bool matched = false;
        return await Run(() => matched = (hash ?? decoy).Verify(password), cancellationToken) ? matched && hash != null : null;
    }

    // Returns false without running the work when too many callers are waiting.
    public async Task<bool> Run(Action work, CancellationToken cancellationToken)
    {
        if (Interlocked.Increment(ref waiting) > MaxWaiting)
        {
            Interlocked.Decrement(ref waiting);
            return false;
        }
        try
        {
            await slots.WaitAsync(cancellationToken);
        }
        finally
        {
            Interlocked.Decrement(ref waiting);
        }
        try
        {
            await Task.Run(work, CancellationToken.None);
            return true;
        }
        finally
        {
            slots.Release();
        }
    }
}
