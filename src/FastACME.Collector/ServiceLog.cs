using System.Text;

namespace FastACME.Collector;

// Log file of a Windows service, which has no console and no journal. Every line written to
// standard output or standard error is appended to collector.log with a UTC timestamp. A file that
// reaches the size limit replaces collector.1.log, so the folder holds at most twice the limit.
internal sealed class ServiceLog(string folder, long limit = ServiceLog.DefaultLimit, TimeProvider? clock = null,
    string name = "collector") : TextWriter
{
    public const string FileName = "collector.log";
    public const string PreviousFileName = "collector.1.log";
    public const long DefaultLimit = 4 * 1024 * 1024;

    private readonly TimeProvider time = clock ?? TimeProvider.System;
    private readonly StringBuilder line = new();
    private readonly object gate = new();

    public override Encoding Encoding => Encoding.UTF8;

    // Every other overload of the base class reaches this method.
    public override void Write(char value)
    {
        lock (gate)
        {
            if (value == '\n')
            {
                Append(line.ToString());
                line.Clear();
            }
            else if (value != '\r')
            {
                line.Append(value);
            }
        }
    }

    public override void Write(string? value)
    {
        lock (gate)
        {
            foreach (char character in value ?? "")
                Write(character);
        }
    }

    // A line from one thread is never mixed with a line from another.
    public override void WriteLine(string? value)
    {
        lock (gate)
        {
            Write(value);
            Write('\n');
        }
    }

    // The file is opened for each line, so that an administrator can read, copy or remove it at any time.
    private void Append(string text)
    {
        try
        {
            string path = Path.Combine(folder, name + ".log");
            var file = new FileInfo(path);
            if (file.Exists && file.Length >= limit)
                File.Move(path, Path.Combine(folder, name + ".1.log"), overwrite: true);
            using var stream = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
            stream.Write(Encoding.UTF8.GetBytes($"{time.GetUtcNow():yyyy-MM-ddTHH:mm:ssZ} {text}{Environment.NewLine}"));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // Logging never stops the collector.
        }
    }
}
