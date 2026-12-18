using System.Buffers.Binary;
using System.Buffers.Text;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FastACME.Collector;
using FastACME.Reporting;

internal static class UdpTests
{
    // Status opens a version 1 status datagram of this request, or returns null.
    internal sealed record Request(byte[][] Fragments, byte[] ExpectedAck, Func<byte[], StatusBody?> Status);

    public static async Task Run(string data)
    {
        var store = new CollectorStore(data);
        var endpoint = new IPEndPoint(IPAddress.Loopback, store.Initialize(0));
        var pairing = store.IssueKey().Split('.');
        var probe = new SilenceProbe(store.IssueKey().Split('.'));
        using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        client.Connect(endpoint);
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var cancel = new CancellationTokenSource();
        var listener = ReportListener.RunAsync(endpoint, store, cancel.Token, limits: ListenerTests.Relaxed);
        try
        {
            if (listener.IsCompleted) await listener;
            var now = DateTimeOffset.UtcNow;
            var rows = Enumerable.Range(0, 40).Select(n =>
                new CertificateRow($"site{n}.example", now.AddDays(30), "ECDSA P-256", "dns-01")).ToArray();
            Report Snapshot(string id, int seconds, int count = 1) => new(id, now.AddSeconds(seconds),
                Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16)), "2.5.0", rows[..count]);
            var report = Snapshot(pairing[2], 0);

            await probe.Silent(client, ["FAC1"u8.ToArray(), new byte[4096]], "malformed or oversized");
            var unknown = (string[])pairing.Clone();
            unknown[2] = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));
            await probe.Silent(client, Pack(unknown, signing, report with { ClientId = unknown[2] }).Fragments, "unknown id");
            var wrongKey = (string[])pairing.Clone();
            wrongKey[3] = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
            await probe.Silent(client, Pack(wrongKey, signing, report).Fragments, "wrong admission key");
            await probe.Silent(client, Pack(pairing, signing, report, alterPayload: true).Fragments, "modified ciphertext");
            await Refused(client, Pack(pairing, signing, report, alterSignature: true), Protocol.Signature, "invalid signature");
            await Refused(client, Pack(pairing, signing, report with { Nonce = new string('A', 21) + "B" }),
                Protocol.Invalid, "noncanonical nonce trailing bits");
            await Refused(client, Pack(pairing, signing, report with { Nonce = null! }), Protocol.Invalid, "null nonce");
            await Refused(client, Pack(pairing, signing, report with { ReportedAt = now.AddMinutes(-10) }),
                Protocol.Clock, "clock difference");
            Check(store.Rows().Count == 0, "rejected requests did not bind");

            var first = Pack(pairing, signing, report);
            var firstAck = await Send(client, first);
            Check(store.Rows().Count == 1, "initial bind");
            await probe.Silent(client, first.Fragments, "captured replay");
            await Refused(client, Pack(pairing, signing, report), Protocol.Stale, "re-encrypted replay");
            await Refused(client, Pack(pairing, signing, report with { ReportedAt = now.AddSeconds(1) }),
                Protocol.Duplicate, "reused nonce");
            var retry = Snapshot(pairing[2], 2);
            await Refused(client, Pack(pairing, other, retry), Protocol.Signature, "signing key replacement");
            var retryAck = await Send(client, Pack(pairing, signing, retry));
            Check(!firstAck.SequenceEqual(retryAck), "fresh acknowledgement after retry");

            // Version 1 bodies may carry properties this collector does not know.
            var extended = Pack(pairing, signing, Snapshot(pairing[2], 3), edit: body =>
                Encoding.UTF8.GetBytes("{\"futureField\":{\"nested\":[1,2]}," + Encoding.UTF8.GetString(body)[1..]));
            await Send(client, extended);
            Check(store.Rows().Count == 1, "unknown version 1 property ignored");

            var renewal = Pack(pairing, signing, Snapshot(pairing[2], 4, 40));
            Check(renewal.Fragments.Length >= 3, "multiple fragments");
            Array.Reverse(renewal.Fragments);
            await client.SendAsync(renewal.Fragments[0]);
            await Send(client, renewal);
            Check(store.Rows().Count == 40, "duplicate and out-of-order fragments");

            var interrupted = Pack(pairing, signing, Snapshot(pairing[2], 5, 20));
            await client.SendAsync(interrupted.Fragments[0]);
            new CollectorStore(data).Revoke(pairing[2]);
            await probe.Silent(client, interrupted.Fragments[1..], "revoked during reassembly");
            await probe.Silent(client, Pack(pairing, signing, Snapshot(pairing[2], 6)).Fragments, "revoked id");
            Check(store.Rows().Count == 0, "revocation purged snapshot");
            var replacement = store.IssueKey().Split('.');
            await Send(client, Pack(replacement, other, Snapshot(replacement[2], 7)));
            Check(store.Rows().Count == 1, "new client after revocation");

            // Holding the state lock delays storage only. The reply follows once the lock is free.
            var held = new StateFiles(data).Lock();
            var delayed = Pack(replacement, other, Snapshot(replacement[2], 8));
            foreach (var part in delayed.Fragments) await client.SendAsync(part);
            await Task.Delay(300);
            held.Dispose();
            using (var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10)))
                Check((await client.ReceiveAsync(timeout.Token)).Buffer.SequenceEqual(delayed.ExpectedAck),
                    "report stored after a lock wait");
        }
        finally
        {
            cancel.Cancel();
            try { await listener; }
            catch (OperationCanceledException) when (cancel.IsCancellationRequested) { }
        }
    }

    // A version 1 request. sentAt sets the transfer time in the first 8 bytes of the transfer ID.
    internal static Request Pack(string[] pairing, ECDsa signing, Report report,
        bool alterPayload = false, bool alterSignature = false, long? sentAt = null, Func<byte[], byte[]>? edit = null)
    {
        using var server = ECDiffieHellman.Create();
        server.ImportSubjectPublicKeyInfo(Base64Url.DecodeFromChars(pairing[1]), out _);
        using var ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var id = Base64Url.DecodeFromChars(pairing[2]);
        var secret = SHA256.HashData(Base64Url.DecodeFromChars(pairing[3]));
        var admission = ReportFrame.AdmissionKey(secret);
        var body = JsonSerializer.SerializeToUtf8Bytes(report, JsonSerializerOptions.Web);
        if (edit != null) body = edit(body);
        var signature = signing.SignData(body, HashAlgorithmName.SHA256);
        if (alterSignature) signature[0] ^= 1;
        byte[] clear = [.. signing.ExportSubjectPublicKeyInfo(), .. signature, .. body];
        var header = ReportFrame.HeaderFor(id, body.Length + ReportFrame.Overhead);
        if (sentAt is { } time) BinaryPrimitives.WriteInt64BigEndian(header.AsSpan(20), time);
        using var cipher = ReportCipher.Create(ephemeral, server, true, secret, id, header);
        byte[] payload = [.. ReportCipher.Point(ephemeral), .. cipher.Seal(clear, header)];
        if (alterPayload) payload[^1] ^= 1;
        var parts = payload.Chunk(ReportFrame.Chunk).Select((part, index) =>
            ReportFrame.Pack(header, index, part, admission)).ToArray();
        byte[] material = cipher.Export("FastACME/v1/status"u8, 28);
        return new(parts, cipher.Acknowledge(header), datagram => OpenStatus(material, header, datagram));
    }

    private static StatusBody? OpenStatus(byte[] material, byte[] header, byte[] datagram)
    {
        if (datagram.Length < 16) return null;
        try
        {
            using var aead = new AesGcm(material.AsSpan(0, 16), 16);
            var body = new byte[datagram.Length - 16];
            aead.Decrypt(material.AsSpan(16), datagram.AsSpan(0, body.Length), datagram.AsSpan(body.Length), body, header);
            return JsonSerializer.Deserialize<StatusBody>(body, JsonSerializerOptions.Web);
        }
        catch (Exception e) when (e is CryptographicException or JsonException)
        {
            return null;
        }
    }

    internal static async Task<byte[]> Send(UdpClient client, Request request)
    {
        foreach (var part in request.Fragments) await client.SendAsync(part);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var ack = (await client.ReceiveAsync(timeout.Token)).Buffer;
        Check(ack.Length == 18 && ack.SequenceEqual(request.ExpectedAck), "encrypted ok");
        return ack;
    }

    // Expects exactly one status datagram that refuses the request with the reason code.
    internal static async Task Refused(UdpClient client, Request request, string reason, string name)
    {
        foreach (var part in request.Fragments) await client.SendAsync(part);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            var datagram = (await client.ReceiveAsync(timeout.Token)).Buffer;
            Check(!datagram.SequenceEqual(request.ExpectedAck) &&
                request.Status(datagram) is { Status: "rejected" } status && status.Reason == reason, name);
        }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested)
        {
            Check(false, $"{name}: no status datagram");
        }
    }

    private static void Check(bool passed, string name) => Test.Check(passed, name);
}

// Proves that the listener sent nothing for earlier datagrams without waiting for a timeout. The
// listener handles datagrams in arrival order and answers each complete envelope before the next,
// so the probe's refusal is the first datagram to arrive unless an earlier one was answered.
internal sealed class SilenceProbe(string[] pairing) : IDisposable
{
    private readonly ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public async Task Silent(UdpClient client, byte[][] fragments, string name)
    {
        foreach (var part in fragments) await client.SendAsync(part);
        // A pending client whose clock is an hour behind is refused without a change of state.
        var probe = UdpTests.Pack(pairing, key, new Report(pairing[2], DateTimeOffset.UtcNow.AddHours(-1),
            Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16)), "2.6.0", []));
        foreach (var part in probe.Fragments) await client.SendAsync(part);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            var datagram = (await client.ReceiveAsync(timeout.Token)).Buffer;
            Test.Check(probe.Status(datagram) is { Status: "rejected", Reason: Protocol.Clock }, $"no reply for {name}");
        }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested)
        {
            Test.Check(false, $"{name}: probe unanswered");
        }
    }

    public void Dispose() => key.Dispose();
}
