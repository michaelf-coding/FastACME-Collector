using System.Buffers.Text;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using FastACME.Collector;
using FastACME.Reporting;

internal static class UdpTests
{
    internal sealed record Request(byte[][] Fragments, byte[] ExpectedAck);

    public static async Task Run(string data)
    {
        var store = new CollectorStore(data);
        var endpoint = new IPEndPoint(IPAddress.Loopback, store.Initialize(0));
        var pairing = store.IssueKey().Split('.');
        using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        client.Connect(endpoint);
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var cancel = new CancellationTokenSource();
        var listener = ReportListener.RunAsync(endpoint, store.Settings().ServerPkcs8,
            store.GetKey, store.Accept, cancel.Token, limits: ListenerTests.Relaxed);
        try
        {
            if (listener.IsCompleted) await listener;
            var now = DateTimeOffset.UtcNow;
            var rows = Enumerable.Range(0, 40).Select(n =>
                new CertificateRow($"site{n}.example", now.AddDays(30), "ECDSA P-256", "dns-01")).ToArray();
            Report Snapshot(string id, int seconds, int count = 1) => new(id, now.AddSeconds(seconds),
                Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16)), "2.5.0", rows[..count]);
            var report = Snapshot(pairing[2], 0);

            await Silent(client, ["FAC1"u8.ToArray(), new byte[4096]], "malformed or oversized");
            var unknown = (string[])pairing.Clone();
            unknown[2] = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));
            await Silent(client, Pack(unknown, signing, report with { ClientId = unknown[2] }).Fragments, "unknown id");
            var wrongKey = (string[])pairing.Clone();
            wrongKey[3] = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
            await Silent(client, Pack(wrongKey, signing, report).Fragments, "wrong admission key");
            await Silent(client, Pack(pairing, signing, report, alterPayload: true).Fragments, "modified ciphertext");
            await Silent(client, Pack(pairing, signing, report, alterSignature: true).Fragments, "invalid signature");
            await Silent(client, Pack(pairing, signing, report with { Nonce = new string('A', 21) + "B" }).Fragments,
                "noncanonical nonce trailing bits");
            await Silent(client, Pack(pairing, signing, report with { Nonce = null! }).Fragments, "null nonce");
            Check(store.Rows().Count == 0, "rejected requests did not bind");

            var first = Pack(pairing, signing, report);
            var firstAck = await Send(client, first);
            Check(store.Rows().Count == 1, "initial bind");
            await Silent(client, first.Fragments, "captured replay");
            await Silent(client, Pack(pairing, signing, report).Fragments, "re-encrypted replay");
            var retry = Snapshot(pairing[2], 1);
            await Silent(client, Pack(pairing, other, retry).Fragments, "signing key replacement");
            var retryAck = await Send(client, Pack(pairing, signing, retry));
            Check(!firstAck.SequenceEqual(retryAck), "fresh acknowledgement after retry");

            var renewal = Pack(pairing, signing, Snapshot(pairing[2], 2, 40));
            Check(renewal.Fragments.Length >= 3, "multiple fragments");
            Array.Reverse(renewal.Fragments);
            await client.SendAsync(renewal.Fragments[0]);
            await Send(client, renewal);
            Check(store.Rows().Count == 40, "duplicate and out-of-order fragments");

            var interrupted = Pack(pairing, signing, Snapshot(pairing[2], 3, 20));
            await client.SendAsync(interrupted.Fragments[0]);
            new CollectorStore(data).Revoke(pairing[2]);
            await Silent(client, interrupted.Fragments[1..], "revoked during reassembly");
            await Silent(client, Pack(pairing, signing, Snapshot(pairing[2], 4)).Fragments, "revoked id");
            Check(store.Rows().Count == 0, "revocation purged snapshot");
            var replacement = store.IssueKey().Split('.');
            await Send(client, Pack(replacement, other, Snapshot(replacement[2], 5)));
            Check(store.Rows().Count == 1, "new client after revocation");
            Console.WriteLine("UDP silence, acknowledgement, retry, replay, fragmentation and revocation tests passed.");
        }
        finally
        {
            cancel.Cancel();
            try { await listener; }
            catch (OperationCanceledException) when (cancel.IsCancellationRequested) { }
        }
    }

    internal static Request Pack(string[] pairing, ECDsa signing, Report report,
        bool alterPayload = false, bool alterSignature = false)
    {
        using var server = ECDiffieHellman.Create();
        server.ImportSubjectPublicKeyInfo(Base64Url.DecodeFromChars(pairing[1]), out _);
        using var ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var id = Base64Url.DecodeFromChars(pairing[2]);
        var secret = SHA256.HashData(Base64Url.DecodeFromChars(pairing[3]));
        var admission = ReportFrame.AdmissionKey(secret);
        var body = JsonSerializer.SerializeToUtf8Bytes(report, JsonSerializerOptions.Web);
        var signature = signing.SignData(body, HashAlgorithmName.SHA256);
        if (alterSignature) signature[0] ^= 1;
        byte[] clear = [.. signing.ExportSubjectPublicKeyInfo(), .. signature, .. body];
        var header = ReportFrame.HeaderFor(id, body.Length + ReportFrame.Overhead);
        using var cipher = ReportCipher.Create(ephemeral, server, true, secret, id, header);
        byte[] payload = [.. ReportCipher.Point(ephemeral), .. cipher.Seal(clear, header)];
        if (alterPayload) payload[^1] ^= 1;
        var parts = payload.Chunk(ReportFrame.Chunk).Select((part, index) =>
            ReportFrame.Pack(header, index, part, admission)).ToArray();
        return new(parts, cipher.Acknowledge(header));
    }

    internal static async Task<byte[]> Send(UdpClient client, Request request)
    {
        foreach (var part in request.Fragments) await client.SendAsync(part);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var ack = (await client.ReceiveAsync(timeout.Token)).Buffer;
        Check(ack.Length == 18 && ack.SequenceEqual(request.ExpectedAck), "encrypted ok");
        return ack;
    }

    private static async Task Silent(UdpClient client, byte[][] fragments, string name)
    {
        foreach (var part in fragments) await client.SendAsync(part);
        using var timeout = new CancellationTokenSource(TimeSpan.FromMilliseconds(150));
        try
        {
            await client.ReceiveAsync(timeout.Token);
            throw new Exception($"Unexpected UDP response for {name}.");
        }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested)
        {
        }
    }

    private static void Check(bool passed, string name)
    {
        if (!passed) throw new Exception($"UDP check failed: {name}");
    }
}
