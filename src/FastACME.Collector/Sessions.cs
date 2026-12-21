using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace FastACME.Collector;

// SecondStep: the password was correct and a code or passkey is still needed. Setup: signed in, but the
// account needs a password of its own, a second step or recovery codes first. Full: signed in.
internal enum SessionStage { SecondStep, Setup, Full }

// One signed-in browser. Sessions live in memory, so a restart of the collector ends them.
internal sealed class Session(Account account, DateTimeOffset now, string client, string? agent)
{
    // Names the session on the profile page. It does not grant access.
    public string Id { get; } = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(9));
    // Ties form tokens to this session.
    public string FormKey { get; } = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));
    public string User { get; } = account.Name;
    public string AccountId { get; } = account.Id;
    public string Epoch { get; set; } = account.Epoch;
    public DateTimeOffset CreatedAt { get; } = now;
    public string Client { get; } = client;
    public string? Agent { get; } = agent;

    public byte[] Digest { get; set; } = [];
    public SessionStage Stage { get; set; }
    public DateTimeOffset LastSeen { get; set; } = now;
    // The latest time the user proved who they are. Sensitive changes need a recent one.
    public DateTimeOffset ConfirmedAt { get; set; } = now;
    // How the user signed in, for the session list, such as "password and code".
    public string Method { get; set; } = "";
    // The page to open after signing in.
    public string? Next { get; set; }
    public int WrongCodes { get; set; }

    // Values shown once and saved only when the user confirms them.
    public byte[]? NewSecret { get; set; }
    public string[]? NewRecoveryCodes { get; set; }
    // State of a passkey registration or confirmation in progress. Each is used once.
    public string? PasskeyState { get; set; }
    public DateTimeOffset PasskeyStateAt { get; set; }
}

internal sealed class SessionTable(TimeProvider time)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromHours(12);
    public static readonly TimeSpan IdleLimit = TimeSpan.FromMinutes(60);
    public static readonly TimeSpan SecondStepLimit = TimeSpan.FromMinutes(10);
    public static readonly TimeSpan ConfirmationLimit = TimeSpan.FromMinutes(15);
    private const int MaxPerAccount = 20;

    private readonly object gate = new();
    private readonly Dictionary<string, Session> sessions = new(StringComparer.Ordinal);

    // Starts a session and returns the token for its cookie. Only a digest of the token is kept.
    public string Start(Session session)
    {
        lock (gate)
        {
            RemoveExpired();
            var same = sessions.Where(pair => pair.Value.AccountId == session.AccountId)
                .OrderBy(pair => pair.Value.Stage == SessionStage.Full)
                .ThenBy(pair => pair.Value.LastSeen).ToList();
            foreach (var (key, _) in same.Take(same.Count - MaxPerAccount + 1))
                sessions.Remove(key);
            return Issue(session);
        }
    }

    // Replaces the token when the session gains access, so an earlier token is worthless.
    public string Rotate(Session session)
    {
        lock (gate)
        {
            sessions.Remove(Key(session.Digest));
            return Issue(session);
        }
    }

    // The session of a cookie. Active is false for the automatic refresh of an open page, which must
    // not keep a session alive.
    public Session? Find(string? token, bool active)
    {
        if (Protocol.Decode(token, 32) is not { } value)
            return null;
        lock (gate)
        {
            string key = Key(SHA256.HashData(value));
            if (!sessions.TryGetValue(key, out var session))
                return null;
            if (Expired(session))
            {
                sessions.Remove(key);
                return null;
            }
            if (active)
                session.LastSeen = time.GetUtcNow();
            return session;
        }
    }

    public void End(Session session)
    {
        lock (gate) sessions.Remove(Key(session.Digest));
    }

    // The sessions of an account, most recently used first.
    public IReadOnlyList<Session> Of(Account account)
    {
        lock (gate)
        {
            RemoveExpired();
            return [.. sessions.Values.Where(session => session.AccountId == account.Id && session.Epoch == account.Epoch &&
                session.Stage == SessionStage.Full).OrderByDescending(session => session.LastSeen)];
        }
    }

    // True while a sensitive change needs no new confirmation.
    public bool RecentlyConfirmed(Session session) => time.GetUtcNow() - session.ConfirmedAt < ConfirmationLimit;

    private string Issue(Session session)
    {
        byte[] token = RandomNumberGenerator.GetBytes(32);
        session.Digest = SHA256.HashData(token);
        sessions[Key(session.Digest)] = session;
        return Base64Url.EncodeToString(token);
    }

    private bool Expired(Session session)
    {
        var now = time.GetUtcNow();
        return now - session.CreatedAt > Lifetime || now - session.LastSeen > IdleLimit ||
            (session.Stage == SessionStage.SecondStep && now - session.CreatedAt > SecondStepLimit);
    }

    private void RemoveExpired()
    {
        foreach (var (key, _) in sessions.Where(pair => Expired(pair.Value)).ToList())
            sessions.Remove(key);
    }

    private static string Key(byte[] digest) => Convert.ToHexString(digest);
}

// A short, readable name for a browser. It is shown to the owner of a session and never used for a decision.
internal static class Browser
{
    public static string? Describe(string agent)
    {
        string? browser = First(agent, ("Edg", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"), ("FxiOS/", "Firefox"),
            ("CriOS/", "Chrome"), ("Chrome/", "Chrome"), ("Safari/", "Safari"), ("curl/", "curl"));
        string? system = First(agent, ("iPhone", "iPhone"), ("iPad", "iPad"), ("Android", "Android"), ("Windows", "Windows"),
            ("Mac OS X", "macOS"), ("CrOS", "ChromeOS"), ("Linux", "Linux"));
        return browser == null ? system : system == null ? browser : $"{browser} on {system}";
    }

    private static string? First(string agent, params (string Mark, string Name)[] known) =>
        known.FirstOrDefault(entry => agent.Contains(entry.Mark, StringComparison.Ordinal)).Name;
}
