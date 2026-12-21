namespace FastACME.Collector;

// Timestamped operational log on standard error. At most 120 lines per minute are written in
// total and at most 20 per minute for any one client, so an authorized but misbehaving reporter
// can neither fill the journal nor hide the entries of other clients.
internal static class EventLog
{
    // A Windows service has no standard error. Its log file stamps every line itself.
    internal static bool Timestamps { get; set; } = true;

    private static readonly LogBudget Shared = new(Print, () => Environment.TickCount64);

    // Sign-in events have a budget of their own, so other entries cannot hide an attack from tools
    // that read the log, such as fail2ban.
    private static readonly LogBudget SignIns = new(Print, () => Environment.TickCount64, linesPerMinute: 600);

    // One entry is one line. Tools that read the log rely on it.
    private static void Print(string line)
    {
        line = line.ReplaceLineEndings(" ");
        Console.Error.WriteLine(Timestamps ? $"{DateTimeOffset.UtcNow:yyyy-MM-ddTHH:mm:ssZ} {line}" : line);
    }

    // Writes a sign-in event for one client address.
    public static void SignIn(string message, string client) => SignIns.Write(message, "at " + client);

    public static void Write(string message) => Shared.Write(message);

    public static void Write(string message, string? client) => Shared.Write(message, client);
}

internal sealed class LogBudget(Action<string> output, Func<long> clock, int linesPerMinute = 120,
    int linesPerClient = 20)
{
    private const long Window = 60_000;
    private const int MaxTrackedClients = 4096;

    private sealed class Budget(long start)
    {
        public long Start = start;
        public int Written;
        public int Suppressed;
    }

    private readonly object gate = new();
    private readonly Budget total = new(clock());
    private readonly Dictionary<string, Budget> clients = new();

    public void Write(string message, string? client = null)
    {
        lock (gate)
        {
            long now = clock();
            if (client != null)
            {
                if (!clients.TryGetValue(client, out var budget))
                {
                    if (clients.Count >= MaxTrackedClients)
                        foreach (var key in clients.Where(pair => now - pair.Value.Start >= Window &&
                            pair.Value.Suppressed == 0).Select(pair => pair.Key).ToList())
                            clients.Remove(key);
                    clients[client] = budget = new Budget(now);
                }
                if (now - budget.Start >= Window)
                {
                    if (budget.Suppressed > 0)
                        Emit($"{budget.Suppressed} log entries for client {client} suppressed.", now);
                    budget.Start = now;
                    budget.Written = budget.Suppressed = 0;
                }
                if (budget.Written >= linesPerClient)
                {
                    ++budget.Suppressed;
                    return;
                }
                ++budget.Written;
            }
            Emit(message, now);
        }
    }

    private void Emit(string message, long now)
    {
        if (now - total.Start >= Window)
        {
            if (total.Suppressed > 0)
                output($"{total.Suppressed} log entries suppressed.");
            total.Start = now;
            total.Written = total.Suppressed = 0;
        }
        if (total.Written >= linesPerMinute)
        {
            ++total.Suppressed;
            return;
        }
        ++total.Written;
        output(message);
    }
}
