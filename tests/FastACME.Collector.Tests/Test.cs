using System.Diagnostics;
using FastACME.Collector;

// Minimal test harness. A failed check is recorded and the run continues, so one run reports
// every failure. An unexpected exception ends only the section that raised it.
internal static class Test
{
    private static readonly object Gate = new();
    private static readonly List<string> Failures = [];
    private static int checks;
    private static string section = "";

    public static string? Filter { get; set; }

    public static void Collector(ProcessStartInfo info)
    {
        if (OperatingSystem.IsWindows())
        {
            info.ArgumentList.Add(typeof(Test).Assembly.Location);
            info.ArgumentList.Add("--fixture-cli");
        }
        else info.ArgumentList.Add(typeof(CollectorStore).Assembly.Location);
    }

    public static int FailureCount
    {
        get { lock (Gate) return Failures.Count; }
    }

    public static void Check(bool passed, string name)
    {
        lock (Gate)
        {
            ++checks;
            if (passed)
                return;
            Failures.Add($"{section}: {name}");
            Console.Error.WriteLine($"FAIL [{section}] {name}");
        }
    }

    public static void Reject(Action operation, string name) => Reject<CollectorException>(operation, name);

    public static void Reject<T>(Action operation, string name) where T : Exception
    {
        try
        {
            operation();
        }
        catch (T)
        {
            Check(true, name);
            return;
        }
        catch (Exception e)
        {
            Check(false, $"{name} (unexpected {e.GetType().Name})");
            return;
        }
        Check(false, $"{name} (expected rejection)");
    }

    // Runs one named section unless the filter excludes it.
    public static async Task Section(string name, Func<Task> body)
    {
        if (Filter != null && !name.Contains(Filter, StringComparison.OrdinalIgnoreCase))
            return;
        int before = FailureCount;
        lock (Gate) section = name;
        var timer = Stopwatch.StartNew();
        try
        {
            await body();
        }
        catch (Exception e)
        {
            lock (Gate)
            {
                Failures.Add($"{name}: unexpected {e.GetType().Name}: {e.Message}");
                Console.Error.WriteLine($"FAIL [{name}] unexpected {e}");
            }
        }
        int failed = FailureCount - before;
        Console.WriteLine($"{(failed == 0 ? "PASS" : "FAIL")} {name} ({timer.Elapsed.TotalSeconds:0.0} s)");
    }

    public static Task Section(string name, Action body) => Section(name, () =>
    {
        body();
        return Task.CompletedTask;
    });

    // Prints the summary and returns the process exit code.
    public static int Summary()
    {
        lock (Gate)
        {
            Console.WriteLine($"{checks} checks, {Failures.Count} failed.");
            foreach (var failure in Failures)
                Console.WriteLine($"  {failure}");
            return Failures.Count == 0 ? 0 : 1;
        }
    }
}
