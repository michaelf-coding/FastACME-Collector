using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using FastACME.Collector;
using FastACME.Reporting;

// Uses the store for keys and a test function for decisions.
internal sealed class TestHandler(CollectorStore store, Func<SignedRequest, Outcome?> handle) : IReportHandler
{
    public (byte[] Secret, bool TimeRequired)? Lookup(string id) => store.Lookup(id);
    public ReportingKeys ReportingKeys() => store.ReportingKeys();
    public Outcome? Handle(SignedRequest request) => handle(request);
}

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
        long now = 1_000_000;
        int accepted = 0;
        var receiver = new ReportListener.Receiver(new TestHandler(store, _ => new(++accepted > 0, null)),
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

        // A sweep just before expiry must not leave a stale transfer occupying the last slot.
        var older = Request(40);
        var newer = Request(40);
        receiver.Process(older.Fragments[0], peer);
        now += 2_500;
        receiver.Process(newer.Fragments[0], peer);
        now += 2_000;
        Check(Send(Request().Fragments) == null, "both transfers still in progress at 4500 ms");
        now += 501;
        var retry = Request();
        Check(Send(retry.Fragments) is [var retryAck] && retryAck.SequenceEqual(retry.ExpectedAck),
            "retry admitted at 5001 ms before the next periodic sweep");
        Check(Send(older.Fragments) == null && Send(newer.Fragments[1..]) != null,
            "expired transfer stays closed and younger transfer can finish");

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

        Timed(Path.Combine(data, "timed"));
        Rotation(Path.Combine(data, "rotation"));
    }

    private static string Nonce() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));

    private static byte[][]? Send(ReportListener.Receiver receiver, byte[][] fragments)
    {
        var peer = new IPEndPoint(IPAddress.Loopback, 40000);
        byte[][]? reply = null;
        foreach (var fragment in fragments)
            reply = receiver.Process(fragment, peer) ?? reply;
        return reply;
    }

    // A client that sends a timed transfer ID must send timed IDs from then on, and a timed ID is
    // accepted once within the clock window.
    private static void Timed(string data)
    {
        var clock = new TestClock();
        var store = new CollectorStore(data, clock);
        store.Initialize(0);
        var pairing = store.IssueKey().Split('.');
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        long ticks = 1_000_000;
        var receiver = new ReportListener.Receiver(store, Relaxed, () => ticks, clock);
        int seconds = 0;
        UdpTests.Request Request(long? sentAt) => UdpTests.Pack(pairing, signing, new Report(pairing[2],
            clock.UtcNow.AddSeconds(++seconds), Nonce(), "2.7.0", []), sentAt: sentAt);
        long Now() => clock.UtcNow.ToUnixTimeSeconds();

        var untimed = Request(null);
        Check(Send(receiver, untimed.Fragments) is [var ack] && ack.SequenceEqual(untimed.ExpectedAck) &&
            store.Lookup(pairing[2]) is { TimeRequired: false }, "untimed transfer accepted");
        Check(Send(receiver, Request(Now() - 301).Fragments) is not null, "time outside the window ignored before the first timed transfer");
        var first = Request(Now());
        Check(Send(receiver, first.Fragments) is [var timedAck] && timedAck.SequenceEqual(first.ExpectedAck) &&
            store.Lookup(pairing[2]) is { TimeRequired: true }, "timed transfer accepted and required from then on");
        Check(Send(receiver, Request(null).Fragments) == null, "untimed transfer refused after a timed one");
        Check(Send(receiver, Request(Now() - 301).Fragments) == null, "transfer time too old");
        Check(Send(receiver, Request(Now() + 301).Fragments) == null, "transfer time too far ahead");
        Check(Send(receiver, Request(Now() - 299).Fragments) != null, "transfer time within the window");
        for (int i = 0; i < 40; ++i)
            Send(receiver, Request(Now()).Fragments);
        Check(Send(receiver, first.Fragments) == null, "timed transfer ID remembered beyond the untimed history");
        Check(new CollectorStore(data, clock).Lookup(pairing[2]) is { TimeRequired: true }, "requirement persisted");
        clock.UtcNow = clock.UtcNow.AddMinutes(10);
        ticks += 600_000;
        Check(Send(receiver, first.Fragments) == null, "old timed transfer refused after the window");
        Check(Send(receiver, Request(Now()).Fragments) != null, "fresh timed transfer after the window");
    }

    // A rotation keeps both keys until the previous key is retired, and tells clients that use the
    // previous key which key to use.
    private static void Rotation(string data)
    {
        var store = new CollectorStore(data);
        store.Initialize(0);
        var old = store.IssueKey().Split('.');
        var bystander = store.IssueKey().Split('.');
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var receiver = new ReportListener.Receiver(store, Relaxed);
        int seconds = 0;
        UdpTests.Request Request(string[] pairing) => UdpTests.Pack(pairing, signing, new Report(pairing[2],
            DateTimeOffset.UtcNow.AddSeconds(++seconds), Nonce(), "2.7.0", []));

        var before = Request(old);
        Check(Send(receiver, before.Fragments) is [var ack] && ack.SequenceEqual(before.ExpectedAck), "report before rotation");
        string oldKey = old[1];
        store.RotateReportingKey();
        Reject(() => store.RotateReportingKey(), "second rotation before retirement");
        var fresh = store.IssueKey().Split('.');
        string newKey = fresh[1];
        Check(newKey != oldKey, "new pairing keys use the new reporting key");
        var during = Request(old);
        var reply = Send(receiver, during.Fragments);
        Check(reply is [var notice, var duringAck] && duringAck.SequenceEqual(during.ExpectedAck) &&
            during.Status(notice) is { Status: "ok", Reason: null } body && body.ReportingKey == newKey,
            "previous key accepted with the new key announced");
        var status = store.Status();
        Check(status.Contains("Previous reporting key SHA256") &&
            status.Split('\n').Single(line => line.StartsWith(old[2])).Contains("previous reporting key"),
            "status lists clients on the previous key");
        Reject(() => store.RetireReportingKey(force: false), "retirement while clients use the previous key");
        var moved = (string[])old.Clone();
        moved[1] = newKey;
        var after = Request(moved);
        Check(Send(receiver, after.Fragments) is [var movedAck] && movedAck.SequenceEqual(after.ExpectedAck),
            "client moved to the new key");
        Check(store.Handle(new SignedRequest(old[2], 2, [], [], [], ReportingKey: "0")) == null,
            "no answer to a version 2 request without a reply key");
        Reject(() => store.RetireReportingKey(force: false), "pending client paired with the previous key");
        store.Revoke(bystander[2]);
        Check(store.RetireReportingKey(force: false).Contains("retired"), "retirement after every client moved");
        Check(Send(receiver, Request(old).Fragments) == null, "previous key refused after retirement");
        Check(Send(receiver, Request(moved).Fragments) is [_], "current key still accepted");
        Reject(() => store.RetireReportingKey(force: true), "retirement without a rotation");
    }

    private static void Reject(Action operation, string name) => Test.Reject(operation, name);

    private static void Check(bool passed, string name) => Test.Check(passed, name);
}
