using System.Buffers.Text;
using System.Text;
using System.Text.Json;
using FastACME.Collector;

// Atomic replacement, cleanup after interrupted writes and folder checks of the state files.
internal static class FileTests
{
    public static async Task Run(string data)
    {
        var files = new StateFiles(data);
        files.Create();
        CompatibleCopies(files);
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
        string recovery = Path.Combine(files.FolderPath, "recovery.txt");
        string recent = Path.Combine(files.FolderPath, ".tmp-recent.x1y");
        string unrelated = Path.Combine(files.FolderPath, "notes-2026.txt");
        foreach (var file in new[] { abandoned, legacy, recovery, recent, unrelated })
            File.WriteAllText(file, "secret");
        foreach (var file in new[] { abandoned, legacy, recovery, unrelated })
            File.SetLastWriteTimeUtc(file, old);
        new StateFiles(data).Check();
        Check(!File.Exists(abandoned), "abandoned temporary file removed");
        Check(File.Exists(legacy) && File.Exists(recovery), "ambiguous unprefixed files preserved");
        Check(File.Exists(recent) && File.Exists(unrelated) && File.Exists(path), "other files kept");
        Check(!Directory.EnumerateFiles(files.FolderPath, ".tmp-*").Any(f => f != recent), "no temporary file after writes");
    }

    private static void CompatibleCopies(StateFiles files)
    {
        const string name = "compatibility.json";
        byte[] first = "{\"id\":1}"u8.ToArray(), second = "{\"id\":2}"u8.ToArray();
        byte[] rich = "{\"id\":1,\"count\":7}"u8.ToArray(), newer = "{\"id\":2,\"count\":8}"u8.ToArray();
        CompatibleState.Write(files, name, first, rich);
        byte[] visible = files.Read(name);
        Check(CompatibleState.Read(files, name).SequenceEqual(rich), "read the additional state");
        Check(JsonDocument.Parse(visible).RootElement.EnumerateObject().Count() == 1, "legacy JSON omits new fields");

        // Retain both snapshots, as if the process stopped just before publishing the second one.
        byte[] previous = files.Read(name + ".details");
        CompatibleState.Write(files, name, second, newer);
        byte[] next = files.Read(name);
        files.Write(name + ".details", previous);
        files.Write(name, visible);
        Check(CompatibleState.Read(files, name).SequenceEqual(rich), "uncommitted companion ignored");
        files.Write(name, next);
        Check(CompatibleState.Read(files, name).SequenceEqual(newer), "committed snapshot survives interrupted cleanup");
        files.Write(name, second);
        Check(CompatibleState.Read(files, name).SequenceEqual(second), "older writer can replace the same JSON fields");
        CompatibleState.Write(files, name, first, rich);
        CompatibleState.Write(files, name, second, second);
        Check(CompatibleState.Read(files, name).SequenceEqual(second), "no extension needed for an ordinary record");
        CompatibleState.Write(files, name, first, rich);
        CompatibleState.Delete(files, name);
        Check(!Directory.EnumerateFiles(files.FolderPath, name + "*").Any(), "remove both formats");
    }

    public static async Task Rotation(string data)
    {
        var issuer = new CollectorStore(data);
        Test.Reject(() => issuer.IssueKey(), "issuing before initialization");
        Test.Reject(() => issuer.RotateReportingKey(), "rotation before initialization");
        issuer.Initialize(51877);
        var previous = issuer.ReportingKeys().Keys[0].Fingerprint;
        string oldId = issuer.IssueKey().Split('.')[2];

        // The rotator samples its clock under the state lock, just before committing the rotation.
        Task<string>? pending = null;
        var rotator = new CollectorStore(data, new RotationClock(() => pending = Waiting(() => issuer.IssueKey())));
        rotator.RotateReportingKey();
        var pairing = (await pending!).Split('.');
        var current = rotator.ReportingKeys().Keys[0].Fingerprint;
        Check(current != previous && CollectorStore.Fingerprint(Base64Url.DecodeFromChars(pairing[1])) == current,
            "waiting issuance uses the committed reporting key");
        var name = $"client-{Convert.ToHexString(Base64Url.DecodeFromChars(pairing[2]))}.json";
        using var saved = JsonDocument.Parse(new StateFiles(data, StateFiles.Clients).Read(name));
        Check(saved.RootElement.GetProperty("ReportingKey").GetString() == current, "pending marker matches rotation");
        Test.Reject(() => issuer.RetireReportingKey(force: false), "retirement checks the live key despite a cached key");
        issuer.Revoke(oldId);
        Check(issuer.RetireReportingKey(force: false).Contains("retired"), "new pending key survives retirement");

        // Simulate another rotation and retirement completing while this rotation waits for the lock.
        string other = Path.Combine(data, "other");
        var replacement = new CollectorStore(other);
        replacement.Initialize(51877);
        var files = new StateFiles(data);
        Task<string> rotating;
        using (files.Lock())
        {
            rotating = Waiting(issuer.RotateReportingKey);
            files.Write("identity.json", new StateFiles(other).Read("identity.json"));
        }
        await rotating;
        Check(issuer.ReportingKeys().Keys[1].Fingerprint == replacement.ReportingKeys().Keys[0].Fingerprint,
            "waiting rotation keeps the latest identity as its previous key");
    }

    // Start a writer and hold the state lock until it is sleeping in the lock retry loop.
    private static Task<string> Waiting(Func<string> write)
    {
        var started = new TaskCompletionSource<Thread>();
        var pending = Task.Factory.StartNew(() =>
        {
            started.SetResult(Thread.CurrentThread);
            return write();
        }, TaskCreationOptions.LongRunning);
        var worker = started.Task.GetAwaiter().GetResult();
        Check(SpinWait.SpinUntil(() => worker.ThreadState.HasFlag(ThreadState.WaitSleepJoin),
            TimeSpan.FromSeconds(3)), "concurrent writer waiting for the state lock");
        return pending;
    }

    private sealed class RotationClock(Action beforeWrite) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow()
        {
            beforeWrite();
            return DateTimeOffset.UtcNow;
        }
    }

    private static void Check(bool passed, string name) => Test.Check(passed, name);
}
