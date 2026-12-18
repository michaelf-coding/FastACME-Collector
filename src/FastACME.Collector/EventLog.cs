namespace FastACME.Collector;

// Timestamped operational log on standard error. At most 120 lines per minute are written,
// so an authorized but misbehaving reporter cannot fill the journal.
internal static class EventLog
{
    private const int LinesPerMinute = 120;
    private static readonly object Gate = new();
    private static long windowStart = Environment.TickCount64;
    private static int written;
    private static int suppressed;

    public static void Write(string message)
    {
        lock (Gate)
        {
            long now = Environment.TickCount64;
            if (now - windowStart >= 60_000)
            {
                if (suppressed > 0)
                    Console.Error.WriteLine($"{Stamp()} {suppressed} log entries suppressed.");
                windowStart = now;
                written = suppressed = 0;
            }
            if (written >= LinesPerMinute)
            {
                ++suppressed;
                return;
            }
            ++written;
            Console.Error.WriteLine($"{Stamp()} {message}");
        }
    }

    private static string Stamp() => DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ");
}
