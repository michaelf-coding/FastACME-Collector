using System.Net;
using System.Net.Sockets;

namespace FastACME.Collector;

// Slows down guessing. Failures are counted for each client address and for each username, known or
// not, so the answers do not show which accounts exist. A pause doubles while failures continue.
internal sealed class SignInThrottle(TimeProvider time)
{
    private readonly FailureCounter addresses = new(time, 5, TimeSpan.FromMinutes(10), TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(15));
    private readonly FailureCounter passwords = new(time, 10, TimeSpan.FromHours(1), TimeSpan.FromMinutes(15), TimeSpan.FromHours(1));
    private readonly FailureCounter codes = new(time, 10, TimeSpan.FromHours(1), TimeSpan.FromMinutes(15), TimeSpan.FromHours(1));
    // Counted apart from the address, so that a passkey still signs in while passwords from there are paused.
    private readonly FailureCounter passkeys = new(time, 5, TimeSpan.FromMinutes(10), TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(15));

    // The remaining pause before the next password from this address or for this username, or null.
    public TimeSpan? PasswordPause(string client, string name) => Longer(addresses.Pause(Network(client)), passwords.Pause(name));

    // The remaining pause before the next second-step code for this account, or null.
    public TimeSpan? CodePause(string client, string account) => Longer(addresses.Pause(Network(client)), codes.Pause(account));

    // The remaining pause before the next passkey from this address, or null.
    public TimeSpan? PasskeyPause(string client) => passkeys.Pause(Network(client));

    public void PasswordFailed(string client, string name)
    {
        addresses.Failed(Network(client));
        passwords.Failed(name);
    }

    public void CodeFailed(string client, string account)
    {
        addresses.Failed(Network(client));
        codes.Failed(account);
    }

    public void PasskeyFailed(string client)
    {
        addresses.Failed(Network(client));
        passkeys.Failed(Network(client));
    }

    // A complete sign-in clears the counters of the account. The address keeps its count, so one valid
    // account does not help to guess another.
    public void SignedIn(string account)
    {
        passwords.Clear(account);
        codes.Clear(account);
    }

    // One IPv6 subscriber usually controls a whole /64 network.
    internal static string Network(string client)
    {
        if (!IPAddress.TryParse(client, out var address) || address.AddressFamily != AddressFamily.InterNetworkV6)
            return client;
        byte[] bytes = address.GetAddressBytes();
        bytes.AsSpan(8).Clear();
        return new IPAddress(bytes) + "/64";
    }

    private static TimeSpan? Longer(TimeSpan? first, TimeSpan? second) =>
        first > second || second == null ? first : second;
}

// Counts failures by key within a time window. Reaching the limit starts a pause and a new count.
internal sealed class FailureCounter(TimeProvider time, int limit, TimeSpan window, TimeSpan firstPause, TimeSpan longestPause)
{
    private const int MaxKeys = 4096;

    private sealed class Entry
    {
        public DateTimeOffset Start;
        public DateTimeOffset Latest;
        public DateTimeOffset PausedUntil;
        public int Failures;
        public int Pauses;
    }

    private readonly object gate = new();
    private readonly Dictionary<string, Entry> entries = new(StringComparer.Ordinal);
    // A key is forgotten, with the length of its next pause, after this time without failures.
    private readonly TimeSpan memory = window + 2 * longestPause;

    public TimeSpan? Pause(string key)
    {
        lock (gate)
        {
            var now = time.GetUtcNow();
            return entries.TryGetValue(key, out var entry) && entry.PausedUntil > now ? entry.PausedUntil - now : null;
        }
    }

    public void Failed(string key)
    {
        lock (gate)
        {
            var now = time.GetUtcNow();
            if (entries.TryGetValue(key, out var entry) && now - entry.Latest > memory)
            {
                entries.Remove(key);
                entry = null;
            }
            if (entry == null)
            {
                MakeRoom(now);
                entries[key] = entry = new Entry { Start = now };
            }
            if (now - entry.Start > window)
                (entry.Start, entry.Failures) = (now, 0);
            entry.Latest = now;
            if (++entry.Failures < limit)
                return;
            var pause = firstPause * Math.Pow(2, Math.Min(entry.Pauses, 16));
            entry.PausedUntil = now + (pause < longestPause ? pause : longestPause);
            ++entry.Pauses;
            (entry.Start, entry.Failures) = (now, 0);
        }
    }

    public void Clear(string key)
    {
        lock (gate) entries.Remove(key);
    }

    // The table stays small when many addresses or names are tried. Keys that are not paused and
    // have few failures go first, so a flood of new keys does not end a pause.
    private void MakeRoom(DateTimeOffset now)
    {
        if (entries.Count < MaxKeys)
            return;
        foreach (var (key, _) in entries.Where(pair => now - pair.Value.Latest > memory).ToList())
            entries.Remove(key);
        if (entries.Count < MaxKeys)
            return;
        foreach (var (key, _) in entries.OrderBy(pair => pair.Value.PausedUntil > now).ThenBy(pair => pair.Value.Pauses)
                     .ThenBy(pair => pair.Value.Failures).ThenBy(pair => pair.Value.Latest).Take(MaxKeys / 8).ToList())
            entries.Remove(key);
    }
}
