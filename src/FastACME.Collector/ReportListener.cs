using System.Buffers.Binary;
using System.Buffers.Text;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using FastACME.Reporting;

namespace FastACME.Collector;

internal static class ReportListener
{
    // acceptManaged handles version 2 requests. Without it, version 2 frames are dropped.
    public static async Task RunAsync(IPEndPoint endpoint, byte[] serverPkcs8, Func<string, byte[]?> getKey,
        Func<string, byte[], byte[], byte[], bool> accept, CancellationToken cancellationToken,
        Func<string, byte[], byte[], byte[], Reply?>? acceptManaged = null, Action<string>? log = null)
    {
        using var server = ECDiffieHellman.Create();
        server.ImportPkcs8PrivateKey(serverPkcs8, out int consumed);
        if (consumed != serverPkcs8.Length) throw new CryptographicException();
        ReportCipher.Point(server);
        using var socket = new Socket(endpoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        if (endpoint.Address.Equals(IPAddress.IPv6Any)) socket.DualMode = true;
        socket.ReceiveBufferSize = 4 * 1024 * 1024;
        socket.Bind(endpoint);
        EndPoint source = new IPEndPoint(endpoint.AddressFamily == AddressFamily.InterNetwork
            ? IPAddress.Any : IPAddress.IPv6Any, 0);
        // One additional byte lets platforms truncating UDP reject oversized frames too.
        byte[] bytes = new byte[ReportFrame.Prefix + ReportFrame.Chunk + ReportFrame.Mac + 1];
        var receiver = new Receiver(server, getKey, accept, acceptManaged);
        int failures = 0;
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                var read = await socket.ReceiveFromAsync(bytes, SocketFlags.None, source, cancellationToken);
                byte[][]? response = receiver.Process(bytes.AsSpan(0, read.ReceivedBytes), read.RemoteEndPoint);
                foreach (var datagram in response ?? [])
                    await socket.SendToAsync(datagram, SocketFlags.None, read.RemoteEndPoint, cancellationToken);
                failures = 0;
            }
            catch (SocketException e) when (e.SocketErrorCode is SocketError.MessageSize or
                SocketError.ConnectionReset or SocketError.ConnectionRefused or SocketError.HostUnreachable or
                SocketError.NetworkUnreachable or SocketError.NoBufferSpaceAvailable)
            {
                // A malformed datagram or unreachable peer is never a reason to answer.
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or CollectorException)
            {
                receiver.Warn();
            }
            catch (Exception e) when (e is not OperationCanceledException && ++failures < 100)
            {
                // One request must not stop the listener. A persistent fault still ends it.
                log?.Invoke($"Unexpected {e.GetType().Name} while handling a datagram.");
                await Task.Delay(50, cancellationToken);
            }
        }
    }

    private sealed class Transfer(byte[] header, EndPoint peer, int length)
    {
        public readonly byte[] Header = header;
        public readonly EndPoint Peer = peer;
        public readonly long Deadline = Environment.TickCount64 + 5000;
        public readonly byte[] Body = new byte[length];
        public readonly bool[] Received = new bool[(length + ReportFrame.Chunk - 1) / ReportFrame.Chunk];
        public int Count;
    }

    internal sealed class Receiver(ECDiffieHellman server, Func<string, byte[]?> getKey,
        Func<string, byte[], byte[], byte[], bool> accept,
        Func<string, byte[], byte[], byte[], Reply?>? acceptManaged = null)
    {
        // Entries are allocated only after the full frame MAC passes. One transfer per
        // enrolled identity, with an additional global cap on in-flight memory.
        private readonly Dictionary<string, Transfer> pending = new();
        private long lastWarning = -60_000;
        private long nextSweep;

        internal void Warn()
        {
            if (Environment.TickCount64 - lastWarning < 60_000) return;
            lastWarning = Environment.TickCount64;
            Console.Error.WriteLine("Unable to read or persist report state. Check storage permissions and free space.");
        }

        internal byte[][]? Process(ReadOnlySpan<byte> bytes, EndPoint peer)
        {
            const int prefix = ReportFrame.Prefix;
            const int mac = ReportFrame.Mac;
            const int chunk = ReportFrame.Chunk;
            var now = Environment.TickCount64;
            if (now >= nextSweep)
            {
                nextSweep = now + 1000;
                foreach (var pair in pending)
                    if (pair.Value.Deadline <= now) pending.Remove(pair.Key);
            }
            int version = ReportFrame.Version(bytes);
            if (bytes.Length <= prefix + mac || bytes.Length > prefix + chunk + mac ||
                version == 0 || (version == 2 && acceptManaged == null)) return null;
            int length = BinaryPrimitives.ReadInt32BigEndian(bytes[36..]);
            if (length <= ReportFrame.Overhead || length > ReportFrame.MaxBody + ReportFrame.Overhead)
                return null;
            int index = BinaryPrimitives.ReadUInt16BigEndian(bytes[ReportFrame.Header..]);
            int offset = index * chunk;
            var part = bytes[prefix..^mac];
            if (offset >= length || part.Length != Math.Min(length - offset, chunk)) return null;
            var rawId = bytes.Slice(4, 16);
            string id = Base64Url.EncodeToString(rawId);
            var secret = getKey(id);
            if (secret is not { Length: 32 }) return null;
            try
            {
                var admission = ReportFrame.AdmissionKey(secret, version);
                Span<byte> digest = stackalloc byte[mac];
                HMACSHA256.HashData(admission, bytes[..^mac], digest);
                CryptographicOperations.ZeroMemory(admission);
                if (!CryptographicOperations.FixedTimeEquals(digest, bytes[^mac..])) return null;
                var header = bytes[..ReportFrame.Header];
                if (!pending.TryGetValue(id, out var transfer) || !header.SequenceEqual(transfer.Header) ||
                    transfer.Deadline <= now)
                {
                    if (transfer == null && pending.Count >= 64) return null;
                    transfer = pending[id] = new Transfer(header.ToArray(), peer, length);
                }
                if (!transfer.Peer.Equals(peer) || transfer.Received[index]) return null;
                part.CopyTo(transfer.Body.AsSpan(offset));
                transfer.Received[index] = true;
                if (++transfer.Count < transfer.Received.Length) return null;
                pending.Remove(id);
                var envelope = transfer.Body;
                if (!P256.OnCurve(envelope.AsSpan(0, 65))) return null;
                using var ephemeral = P256.Import(envelope.AsSpan(0, 65));
                using var cipher = ReportCipher.Create(server, ephemeral, false, secret, rawId.ToArray(), transfer.Header);
                byte[] clear = cipher.Open(envelope.AsSpan(65), transfer.Header);
                if (version == 1)
                    return accept(id, clear[..91], clear[91..155], clear[155..])
                        ? [cipher.Acknowledge(transfer.Header)] : null;
                // The reply is sent only after the request passed every acceptance check.
                return acceptManaged!(id, clear[..91], clear[91..155], clear[155..]) is { } reply
                    ? ReportReply.Seal(cipher, transfer.Header, reply.ReplyKey, secret, reply.Body) : null;
            }
            catch (Exception e) when (e is CryptographicException or ArgumentException or NotSupportedException)
            {
                return null;
            }
            finally { CryptographicOperations.ZeroMemory(secret); }
        }
    }
}
