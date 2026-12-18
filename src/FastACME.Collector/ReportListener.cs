using System.Buffers.Binary;
using System.Buffers.Text;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using FastACME.Reporting;

namespace FastACME.Collector;

// Per-client admission limits. Transfers: transfers in progress per client. Envelopes: complete
// envelopes per client that are decrypted per refill period. History: finished transfer IDs per
// client whose fragments are dropped.
internal sealed record ListenerLimits(int Transfers, int Envelopes, TimeSpan RefillPeriod, int History)
{
    public static readonly ListenerLimits Default = new(2, 6, TimeSpan.FromMinutes(1), 32);
}

internal static class ReportListener
{
    // acceptManaged handles version 2 requests. Without it, version 2 frames are dropped.
    public static async Task RunAsync(IPEndPoint endpoint, byte[] serverPkcs8, Func<string, byte[]?> getKey,
        Func<string, byte[], byte[], byte[], bool> accept, CancellationToken cancellationToken,
        Func<string, byte[], byte[], byte[], Reply?>? acceptManaged = null, Action<string>? log = null,
        ListenerLimits? limits = null)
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
        var receiver = new Receiver(server, getKey, accept, acceptManaged, limits);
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

    private sealed class Transfer(byte[] header, EndPoint peer, int length, long deadline)
    {
        public readonly byte[] Header = header;
        public readonly EndPoint Peer = peer;
        public readonly long Deadline = deadline;
        public readonly byte[] Body = new byte[length];
        public readonly bool[] Received = new bool[(length + ReportFrame.Chunk - 1) / ReportFrame.Chunk];
        public int Count;
        public UInt128 Id => BinaryPrimitives.ReadUInt128BigEndian(Header.AsSpan(20, 16));
    }

    // Admission state of one enrolled client: transfers in progress, recently finished
    // transfer IDs and the envelope budget.
    private sealed class ClientState(int capacity, long now)
    {
        public readonly List<Transfer> Transfers = new(2);
        private readonly Queue<UInt128> recent = new();
        private readonly HashSet<UInt128> recentSet = new();
        private double tokens = capacity;
        private long refilled = now;

        public bool Finished(UInt128 id) => recentSet.Contains(id);

        public void Finish(Transfer transfer, int history)
        {
            Transfers.Remove(transfer);
            if (!recentSet.Add(transfer.Id))
                return;
            recent.Enqueue(transfer.Id);
            while (recent.Count > history)
                recentSet.Remove(recent.Dequeue());
        }

        public bool TakeToken(ListenerLimits limits, long now)
        {
            tokens = Math.Min(limits.Envelopes,
                tokens + (now - refilled) * limits.Envelopes / limits.RefillPeriod.TotalMilliseconds);
            refilled = now;
            if (tokens < 1)
                return false;
            tokens -= 1;
            return true;
        }
    }

    internal sealed class Receiver(ECDiffieHellman server, Func<string, byte[]?> getKey,
        Func<string, byte[], byte[], byte[], bool> accept,
        Func<string, byte[], byte[], byte[], Reply?>? acceptManaged = null, ListenerLimits? limits = null,
        Func<long>? clock = null)
    {
        // Client state is allocated only after the full frame MAC passes. Each enrolled client may
        // have a bounded number of transfers in progress, with a global cap on in-flight memory.
        private const int MaxTransfers = 64;
        private readonly ListenerLimits limits = limits ?? ListenerLimits.Default;
        private readonly Func<long> clock = clock ?? (() => Environment.TickCount64);
        private readonly Dictionary<string, ClientState> clients = new();
        private int inFlight;
        private long lastWarning = -60_000;
        private long nextSweep;

        internal void Warn()
        {
            if (Environment.TickCount64 - lastWarning < 60_000) return;
            lastWarning = Environment.TickCount64;
            Console.Error.WriteLine("Unable to read or persist report state. Check storage permissions and free space.");
        }

        // Moves transfers that passed their deadline into the finished history.
        private void Sweep(long now)
        {
            foreach (var state in clients.Values)
                foreach (var transfer in state.Transfers.Where(t => t.Deadline <= now).ToList())
                {
                    state.Finish(transfer, limits.History);
                    --inFlight;
                }
        }

        internal byte[][]? Process(ReadOnlySpan<byte> bytes, EndPoint peer)
        {
            const int prefix = ReportFrame.Prefix;
            const int mac = ReportFrame.Mac;
            const int chunk = ReportFrame.Chunk;
            var now = clock();
            if (now >= nextSweep)
            {
                nextSweep = now + 1000;
                Sweep(now);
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
                var transferId = BinaryPrimitives.ReadUInt128BigEndian(header[20..36]);
                if (!clients.TryGetValue(id, out var state))
                    clients[id] = state = new ClientState(limits.Envelopes, now);
                if (state.Finished(transferId)) return null;
                var transfer = state.Transfers.FirstOrDefault(t => t.Id == transferId);
                if (transfer != null && (!header.SequenceEqual(transfer.Header) || transfer.Deadline <= now))
                {
                    if (transfer.Deadline <= now)
                    {
                        state.Finish(transfer, limits.History);
                        --inFlight;
                    }
                    return null;
                }
                if (transfer == null)
                {
                    // A new transfer never replaces one in progress.
                    if (state.Transfers.Count >= limits.Transfers || inFlight >= MaxTransfers) return null;
                    transfer = new Transfer(header.ToArray(), peer, length, now + 5000);
                    state.Transfers.Add(transfer);
                    ++inFlight;
                }
                if (!transfer.Peer.Equals(peer) || transfer.Received[index]) return null;
                part.CopyTo(transfer.Body.AsSpan(offset));
                transfer.Received[index] = true;
                if (++transfer.Count < transfer.Received.Length) return null;
                state.Finish(transfer, limits.History);
                --inFlight;
                if (!state.TakeToken(limits, now)) return null;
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
