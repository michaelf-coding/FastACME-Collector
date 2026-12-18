using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using FastACME.Collector;

// Admission limits of the report listener, driven without sockets and with a test clock.
internal static class ListenerTests
{
    // Limits for socket tests that send many requests from one client within a minute.
    internal static readonly ListenerLimits Relaxed = new(2, 1000, TimeSpan.FromMinutes(1), 32);

    public static void Run(string data)
    {
        var store = new CollectorStore(data);
        store.Initialize(0);
        var pairing = store.IssueKey().Split('.');
        var peer = new IPEndPoint(IPAddress.Loopback, 40000);
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var server = ECDiffieHellman.Create();
        server.ImportPkcs8PrivateKey(store.Settings().ServerPkcs8, out _);
        long now = 1_000_000;
        int accepted = 0;
        var receiver = new ReportListener.Receiver(server, store.GetKey, (_, _, _, _) => ++accepted > 0,
            clock: () => now);
        var rows = Enumerable.Range(0, 40).Select(n =>
            new CertificateRow($"site{n}.example", DateTimeOffset.UtcNow.AddDays(30), "ECDSA P-256", "dns-01")).ToArray();
        UdpTests.Request Request(int count = 1) => UdpTests.Pack(pairing, signing, new Report(pairing[2],
            DateTimeOffset.UtcNow, Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16)), "2.6.1", rows[..count]));
        byte[][]? Send(byte[][] fragments)
        {
            byte[][]? reply = null;
            foreach (var fragment in fragments)
                reply = receiver.Process(fragment, peer) ?? reply;
            return reply;
        }

        var first = Request();
        Check(Send(first.Fragments) is [var ack] && ack.SequenceEqual(first.ExpectedAck) && accepted == 1,
            "complete request accepted");
        Check(Send(first.Fragments) == null && accepted == 1, "repeated transfer ID ignored");

        var one = Request(40);
        var two = Request(40);
        var three = Request(40);
        Check(one.Fragments.Length >= 3, "multiple fragments");
        Check(receiver.Process(one.Fragments[0], peer) == null && receiver.Process(two.Fragments[0], peer) == null &&
            receiver.Process(three.Fragments[0], peer) == null, "fragments buffered");
        Check(Send(three.Fragments[1..]) == null && accepted == 1, "third parallel transfer refused");
        Check(Send(one.Fragments[1..]) != null && Send(two.Fragments[1..]) != null && accepted == 3,
            "two parallel transfers complete");

        // Three envelopes were decrypted at the current time. Three more fit the budget.
        for (int i = 0; i < 3; ++i)
            Check(Send(Request().Fragments) != null, "envelope within the budget");
        Check(Send(Request().Fragments) == null && accepted == 6, "seventh envelope in a minute dropped");
        now += 10_000;
        Check(Send(Request().Fragments) != null && accepted == 7, "envelope accepted after refill");
        Check(Send(Request().Fragments) == null && accepted == 7, "budget spent again");

        // An incomplete transfer expires after five seconds and cannot be resumed.
        now += 60_000;
        var stalled = Request(40);
        receiver.Process(stalled.Fragments[0], peer);
        now += 5_001;
        Check(Send(stalled.Fragments[1..]) == null && Send(stalled.Fragments) == null && accepted == 7,
            "expired transfer not resumed");

        var lines = new List<string>();
        long logTime = 0;
        var log = new LogBudget(lines.Add, () => logTime);
        for (int i = 0; i < 30; ++i) log.Write($"a {i}", "client-a");
        for (int i = 0; i < 5; ++i) log.Write($"b {i}", "client-b");
        log.Write("general");
        Check(lines.Count(l => l.StartsWith("a ")) == 20 && lines.Count(l => l.StartsWith("b ")) == 5 &&
            lines.Contains("general"), "per-client log budget");
        logTime += 60_000;
        log.Write("a again", "client-a");
        Check(lines.Contains("10 log entries for client client-a suppressed.") && lines[^1] == "a again",
            "suppressed lines reported once per minute");
        lines.Clear();
        logTime += 60_000;
        for (int i = 0; i < 200; ++i) log.Write($"c {i}", $"client-{i}");
        Check(lines.Count == 120, "global log budget");

        Console.WriteLine("Listener admission, transfer history, envelope budget and log budget tests passed.");
    }

    private static void Check(bool passed, string name)
    {
        if (!passed) throw new Exception($"Listener check failed: {name}");
    }
}
