using System.Text;
using FastACME.Collector;

// Atomic replacement, cleanup after interrupted writes and folder checks of the state files.
internal static class FileTests
{
    public static async Task Run(string data)
    {
        var files = new StateFiles(data);
        files.Create();
        string path = Path.Combine(files.FolderPath, "client-00.json");
        files.Write("client-00.json", "one"u8.ToArray());

        // A reader that holds the file briefly delays a replacement but does not make it fail.
        var reader = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        var release = Task.Run(async () =>
        {
            await Task.Delay(200);
            reader.Dispose();
        });
        files.Write("client-00.json", "two"u8.ToArray());
        await release;
        Check(File.ReadAllText(path) == "two", "replacement while a reader holds the file");
        Check(Encoding.ASCII.GetString(files.Read("client-00.json")) == "two", "read after replacement");

        // Temporary files left by an interrupted write are removed once they are old enough.
        var old = DateTime.UtcNow.AddHours(-1);
        string abandoned = Path.Combine(files.FolderPath, ".tmp-abandoned.x1y");
        string legacy = Path.Combine(files.FolderPath, "abcd0123.efg");
        string recent = Path.Combine(files.FolderPath, ".tmp-recent.x1y");
        string unrelated = Path.Combine(files.FolderPath, "notes-2026.txt");
        foreach (var file in new[] { abandoned, legacy, recent, unrelated })
            File.WriteAllText(file, "secret");
        foreach (var file in new[] { abandoned, legacy, unrelated })
            File.SetLastWriteTimeUtc(file, old);
        new StateFiles(data).Check();
        Check(!File.Exists(abandoned) && !File.Exists(legacy), "abandoned temporary files removed");
        Check(File.Exists(recent) && File.Exists(unrelated) && File.Exists(path), "other files kept");
        Check(!Directory.EnumerateFiles(files.FolderPath, ".tmp-*").Any(f => f != recent), "no temporary file after writes");
    }

    private static void Check(bool passed, string name) => Test.Check(passed, name);
}
