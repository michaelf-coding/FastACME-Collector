using System.Buffers.Binary;
using System.Buffers.Text;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading.Channels;
using FastACME.Reporting;

namespace FastACME.Collector;

// Per-client admission limits. Transfers: transfers in progress per client. Envelopes: complete
// envelopes per client that are decrypted per refill period. History: finished untimed transfer IDs
// per client whose fragments are dropped.
internal sealed record ListenerLimits(int Transfers, int Envelopes, TimeSpan RefillPeriod, int History)
{
    public static readonly ListenerLimits Default = new(2, 6, TimeSpan.FromMinutes(1), 32);
}

// The state the listener needs from the collector store.
internal interface IReportHandler
{
    // Shared secret of an enrolled client and whether the client must send timed transfer IDs.
    (byte[] Secret, bool TimeRequired)? Lookup(string id);

    // Collector reporting keys that may decrypt a request, current key first.
    ReportingKeys ReportingKeys();

    // Decides a request whose envelope decrypted. Null sends nothing.
    Outcome? Handle(SignedRequest request);
}

// Collector reporting private keys with their fingerprints, current key first.
internal sealed class ReportingKeys(IReadOnlyList<(ECDiffieHellman Key, string Fingerprint)> keys)
{
    public IReadOnlyList<(ECDiffieHellman Key, string Fingerprint)> Keys { get; } = keys;
}

internal static class ReportListener
{
    // Complete envelopes waiting for decryption and storage.
    private const int QueueCapacity = 64;
    private const int RequestedBuffer = 4 * 1024 * 1024;

    public static async Task RunAsync(IPEndPoint endpoint, IReportHandler handler, CancellationToken cancellationToken,
        Action<string, string?>? log = null, ListenerLimits? limits = null, TimeProvider? time = null)
    {
        using var socket = new Socket(endpoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        if (endpoint.Address.Equals(IPAddress.IPv6Any)) socket.DualMode = true;
        socket.ReceiveBufferSize = RequestedBuffer;
        // Linux reports twice the granted size and caps the request at net.core.rmem_max.
        if (OperatingSystem.IsLinux() && socket.ReceiveBufferSize < RequestedBuffer)
            log?.Invoke($"The UDP receive buffer is limited to {socket.ReceiveBufferSize / 2} bytes. Large reports " +
                "can be lost. Raise net.core.rmem_max as described in docs/deployment.md.", null);
        socket.Bind(endpoint);
        EndPoint source = new IPEndPoint(endpoint.AddressFamily == AddressFamily.InterNetwork
            ? IPAddress.Any : IPAddress.IPv6Any, 0);
        // One additional byte lets platforms truncating UDP reject oversized frames too.
        byte[] bytes = new byte[ReportFrame.Prefix + ReportFrame.Chunk + ReportFrame.Mac + 1];
        var receiver = new Receiver(handler, limits, time: time, log: log);
        var queue = Channel.CreateBounded<Envelope>(new BoundedChannelOptions(QueueCapacity)
        {
            SingleReader = true,
            SingleWriter = true,
            FullMode = BoundedChannelFullMode.Wait
        });
        using var stopping = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var worker = Task.Run(() => WorkAsync(socket, receiver, queue.Reader, log, stopping.Token), CancellationToken.None);
        int failures = 0;
        try
        {
            while (!cancellationToken.IsCancellationRequested && !worker.IsCompleted)
            {
                try
                {
                    var read = await socket.ReceiveFromAsync(bytes, SocketFlags.None, source, cancellationToken);
                    if (receiver.Admit(bytes.AsSpan(0, read.ReceivedBytes), read.RemoteEndPoint) is { } envelope &&
                        !queue.Writer.TryWrite(envelope))
                    {
                        envelope.Dispose();
                        receiver.Busy();
                    }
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
                    // One datagram must not stop the listener. A persistent fault still ends it.
                    log?.Invoke($"Unexpected {e.GetType().Name} while receiving a datagram.", null);
                    await Task.Delay(50, cancellationToken);
                }
            }
        }
        finally
        {
            queue.Writer.TryComplete();
            stopping.Cancel();
            try { await worker; }
            catch (OperationCanceledException) { }
            while (queue.Reader.TryRead(out var pending))
                pending.Dispose();
        }
    }

    // Decrypts, stores and answers complete envelopes, one at a time and in arrival order, so that
    // storage and lock waits never delay the receive loop.
    private static async Task WorkAsync(Socket socket, Receiver receiver, ChannelReader<Envelope> queue,
        Action<string, string?>? log, CancellationToken cancellationToken)
    {
        await foreach (var envelope in queue.ReadAllAsync(cancellationToken))
        {
            try
            {
                foreach (var datagram in receiver.Handle(envelope) ?? [])
                    await socket.SendToAsync(datagram, SocketFlags.None, envelope.Peer, cancellationToken);
            }
            catch (SocketException)
            {
                // An unreachable peer or a send refused by a local rule affects only this reply.
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or CollectorException)
            {
                receiver.Warn();
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                log?.Invoke($"Unexpected {e.GetType().Name} while handling a report from {envelope.Id}.", envelope.Id);
            }
            finally
            {
                envelope.Dispose();
            }
        }
    }

    // Transfer time: the first 8 bytes of the transfer ID, Unix seconds, big-endian.
    internal static long TransferTime(ReadOnlySpan<byte> header) => BinaryPrimitives.ReadInt64BigEndian(header[20..28]);

    // A reassembled envelope with the client secret that authenticated its fragments.
    internal sealed class Envelope(string id, int version, byte[] header, byte[] body, byte[] secret, bool timed,
        EndPoint peer) : IDisposable
    {
        public string Id { get; } = id;
        public int Version { get; } = version;
        public byte[] Header { get; } = header;
        public byte[] Body { get; } = body;
        public byte[] Secret { get; } = secret;
        public bool Timed { get; } = timed;
        public EndPoint Peer { get; } = peer;

        public void Dispose() => CryptographicOperations.ZeroMemory(Secret);
    }

    private sealed class Transfer(byte[] header, EndPoint peer, int length, long deadline, bool timed)
    {
        public readonly byte[] Header = header;
        public readonly EndPoint Peer = peer;
        public readonly long Deadline = deadline;
        public readonly bool Timed = timed;
        public readonly byte[] Body = new byte[length];
        public readonly bool[] Received = new bool[(length + ReportFrame.Chunk - 1) / ReportFrame.Chunk];
        public int Count;
        public UInt128 Id => BinaryPrimitives.ReadUInt128BigEndian(Header.AsSpan(20, 16));
    }

    // Admission state of one enrolled client: transfers in progress, recently finished
    // transfer IDs and the envelope budget.
    private sealed class ClientState(int capacity, long now)
    {
        // Timed transfer IDs stay listed until their transfer time leaves the accepted window.
        private const int MaxTimed = 4096;
        public readonly List<Transfer> Transfers = new(2);
        private readonly Queue<UInt128> recent = new();
        private readonly HashSet<UInt128> recentSet = new();
        private readonly Queue<(UInt128 Id, long Until)> timed = new();
        private readonly HashSet<UInt128> timedSet = new();
        private double tokens = capacity;
        private long refilled = now;

        public bool Finished(UInt128 id) => recentSet.Contains(id) || timedSet.Contains(id);

        public void Finish(Transfer transfer, int history)
        {
            Transfers.Remove(transfer);
            if (transfer.Timed)
            {
                if (!timedSet.Add(transfer.Id))
                    return;
                timed.Enqueue((transfer.Id, TransferTime(transfer.Header) + (long)Protocol.ClockSkew.TotalSeconds + 1));
                while (timed.Count > MaxTimed)
                    timedSet.Remove(timed.Dequeue().Id);
                return;
            }
            if (!recentSet.Add(transfer.Id))
                return;
            recent.Enqueue(transfer.Id);
            while (recent.Count > history)
                recentSet.Remove(recent.Dequeue());
        }

        // Forgets timed transfer IDs that can no longer pass the time check. Entries leave in
        // arrival order, so a later entry with an earlier deadline waits for the ones before it.
        public void Forget(long unixSeconds)
        {
            while (timed.Count > 0 && timed.Peek().Until < unixSeconds)
                timedSet.Remove(timed.Dequeue().Id);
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

    internal sealed class Receiver(IReportHandler handler, ListenerLimits? limits = null, Func<long>? clock = null,
        TimeProvider? time = null, Action<string, string?>? log = null)
    {
        // Client state is allocated only after the full frame MAC passes. Each enrolled client may
        // have a bounded number of transfers in progress, with global caps on their number and memory.
        internal const int MaxTransfers = 512;
        internal const long MaxTransferBytes = 64L * 1024 * 1024;
        private readonly ListenerLimits limits = limits ?? ListenerLimits.Default;
        private readonly Func<long> clock = clock ?? (() => Environment.TickCount64);
        private readonly TimeProvider time = time ?? TimeProvider.System;
        private readonly Dictionary<string, ClientState> clients = new();
        private readonly object warning = new();
        private int inFlight;
        private long inFlightBytes;
        private long lastWarning = -60_000;
        private long lastBusy = -60_000;
        private long nextSweep;
        private long nextExpiry = long.MaxValue;

        internal void Warn()
        {
            lock (warning)
            {
                if (Environment.TickCount64 - lastWarning < 60_000) return;
                lastWarning = Environment.TickCount64;
            }
            Console.Error.WriteLine("Unable to read or persist report state. Check storage permissions and free space.");
        }

        // Called when complete envelopes arrive faster than they can be stored.
        internal void Busy()
        {
            if (Environment.TickCount64 - lastBusy < 60_000) return;
            lastBusy = Environment.TickCount64;
            log?.Invoke("Reports arrive faster than they can be stored. Some were dropped.", null);
        }

        // Moves transfers that passed their deadline into the finished history.
        private void Sweep(long now, long unixSeconds)
        {
            nextExpiry = long.MaxValue;
            foreach (var state in clients.Values)
            {
                // All transfers have the same lifetime, so the oldest has the first deadline.
                while (state.Transfers.Count > 0 && state.Transfers[0].Deadline <= now)
                    Finish(state, state.Transfers[0]);
                if (state.Transfers.Count > 0)
                    nextExpiry = Math.Min(nextExpiry, state.Transfers[0].Deadline);
                state.Forget(unixSeconds);
            }
        }

        private bool AtCapacity(ClientState state, int length) =>
            state.Transfers.Count >= limits.Transfers || inFlight >= MaxTransfers || inFlightBytes + length > MaxTransferBytes;

        private void Finish(ClientState state, Transfer transfer)
        {
            state.Finish(transfer, limits.History);
            --inFlight;
            inFlightBytes -= transfer.Body.Length;
        }

        // Synchronous admission and handling, for tests.
        internal byte[][]? Process(ReadOnlySpan<byte> bytes, EndPoint peer)
        {
            using var envelope = Admit(bytes, peer);
            return envelope == null ? null : Handle(envelope);
        }

        // Authenticates one datagram and adds it to its transfer. Returns the envelope once complete.
        internal Envelope? Admit(ReadOnlySpan<byte> bytes, EndPoint peer)
        {
            const int prefix = ReportFrame.Prefix;
            const int mac = ReportFrame.Mac;
            const int chunk = ReportFrame.Chunk;
            var now = clock();
            long unixSeconds = time.GetUtcNow().ToUnixTimeSeconds();
            if (now >= nextSweep)
            {
                nextSweep = now + 1000;
                Sweep(now, unixSeconds);
            }
            int version = ReportFrame.Version(bytes);
            if (bytes.Length <= prefix + mac || bytes.Length > prefix + chunk + mac || version == 0) return null;
            int length = BinaryPrimitives.ReadInt32BigEndian(bytes[36..]);
            if (length <= ReportFrame.Overhead || length > ReportFrame.MaxBody + ReportFrame.Overhead)
                return null;
            int index = BinaryPrimitives.ReadUInt16BigEndian(bytes[ReportFrame.Header..]);
            int offset = index * chunk;
            var part = bytes[prefix..^mac];
            if (offset >= length || part.Length != Math.Min(length - offset, chunk)) return null;
            string id = Base64Url.EncodeToString(bytes.Slice(4, 16));
            if (handler.Lookup(id) is not { } found) return null;
            var (secret, timeRequired) = found;
            if (secret.Length != 32)
            {
                CryptographicOperations.ZeroMemory(secret);
                return null;
            }
            bool keep = false;
            try
            {
                var admission = ReportFrame.AdmissionKey(secret, version);
                Span<byte> digest = stackalloc byte[mac];
                HMACSHA256.HashData(admission, bytes[..^mac], digest);
                CryptographicOperations.ZeroMemory(admission);
                if (!CryptographicOperations.FixedTimeEquals(digest, bytes[^mac..])) return null;
                var header = bytes[..ReportFrame.Header];
                long sent = TransferTime(header);
                long skew = (long)Protocol.ClockSkew.TotalSeconds;
                bool timed = sent >= unixSeconds - skew && sent <= unixSeconds + skew;
                if (!timed && timeRequired)
                {
                    if (index == 0)
                        log?.Invoke($"Request dropped from {id}: transfer time outside the accepted window.", id);
                    return null;
                }
                var transferId = BinaryPrimitives.ReadUInt128BigEndian(header[20..36]);
                if (!clients.TryGetValue(id, out var state))
                    clients[id] = state = new ClientState(limits.Envelopes, now);
                if (state.Finished(transferId)) return null;
                var transfer = state.Transfers.FirstOrDefault(t => t.Id == transferId);
                if (transfer != null && (!header.SequenceEqual(transfer.Header) || transfer.Deadline <= now))
                {
                    if (transfer.Deadline <= now)
                        Finish(state, transfer);
                    return null;
                }
                if (transfer == null)
                {
                    // Reclaim expired slots and bytes between periodic sweeps. Repeated refusals
                    // need no further scan until another transfer could have expired.
                    if (AtCapacity(state, length))
                    {
                        if (now < nextExpiry) return null;
                        Sweep(now, unixSeconds);
                        if (AtCapacity(state, length)) return null;
                    }
                    transfer = new Transfer(header.ToArray(), peer, length, now + 5000, timed);
                    state.Transfers.Add(transfer);
                    nextExpiry = Math.Min(nextExpiry, transfer.Deadline);
                    ++inFlight;
                    inFlightBytes += length;
                }
                if (!transfer.Peer.Equals(peer) || transfer.Received[index]) return null;
                part.CopyTo(transfer.Body.AsSpan(offset));
                transfer.Received[index] = true;
                if (++transfer.Count < transfer.Received.Length) return null;
                Finish(state, transfer);
                if (!state.TakeToken(limits, now)) return null;
                keep = true;
                return new Envelope(id, version, transfer.Header, transfer.Body, secret, transfer.Timed, transfer.Peer);
            }
            finally
            {
                if (!keep) CryptographicOperations.ZeroMemory(secret);
            }
        }

        // Decrypts an envelope with the current or the previous reporting key and builds the answer.
        internal byte[][]? Handle(Envelope envelope)
        {
            var header = envelope.Header;
            var body = envelope.Body;
            if (!P256.OnCurve(body.AsSpan(0, 65))) return null;
            try
            {
                using var ephemeral = P256.Import(body.AsSpan(0, 65));
                byte[] rawId = header[4..20];
                ReportCipher? cipher = null;
                byte[]? clear = null;
                string? fingerprint = null;
                foreach (var (key, name) in handler.ReportingKeys().Keys)
                {
                    var candidate = ReportCipher.Create(key, ephemeral, false, envelope.Secret, rawId, header);
                    try
                    {
                        clear = candidate.Open(body.AsSpan(65), header);
                        (cipher, fingerprint) = (candidate, name);
                        break;
                    }
                    catch (CryptographicException)
                    {
                        candidate.Dispose();
                    }
                }
                if (cipher == null || clear == null) return null;
                using (cipher)
                {
                    if (clear.Length <= 155) return null;
                    var outcome = handler.Handle(new SignedRequest(envelope.Id, envelope.Version, clear[..91],
                        clear[91..155], clear[155..], envelope.Timed, fingerprint));
                    if (outcome?.Status is not { } status)
                        return outcome is { Accepted: true } && envelope.Version == 1 ? [cipher.Acknowledge(header)] : null;
                    if (envelope.Version == 1)
                        return outcome.Accepted
                            ? [ReportStatus.Seal(cipher, header, status), cipher.Acknowledge(header)]
                            : [ReportStatus.Seal(cipher, header, status)];
                    // A version 2 reply is sent only to a reply key from the request body.
                    return outcome.ReplyKey is { } replyKey
                        ? ReportReply.Seal(cipher, header, replyKey, envelope.Secret, status) : null;
                }
            }
            catch (Exception e) when (e is CryptographicException or ArgumentException or NotSupportedException)
            {
                return null;
            }
        }
    }
}

// Version 1 status datagram: one AES-128-GCM message with the request header as associated data.
// The key and nonce are the first 28 bytes of the HPKE secret export with context
// "FastACME/v1/status", independent of the acknowledgement. A reporter that does not know the
// datagram ignores it, because it differs from the expected acknowledgement.
internal static class ReportStatus
{
    internal const int MaxBody = 512;

    internal static byte[] Seal(ReportCipher cipher, byte[] header, ReadOnlySpan<byte> body)
    {
        if (body.Length > MaxBody) throw new ArgumentException("Status too large.");
        byte[] material = cipher.Export("FastACME/v1/status"u8, 28);
        try
        {
            using var aead = new AesGcm(material.AsSpan(0, 16), 16);
            var sealedBody = new byte[body.Length + 16];
            aead.Encrypt(material.AsSpan(16), body, sealedBody.AsSpan(0, body.Length),
                sealedBody.AsSpan(body.Length), header);
            return sealedBody;
        }
        finally { CryptographicOperations.ZeroMemory(material); }
    }

    internal static byte[] Open(ReportCipher cipher, byte[] header, ReadOnlySpan<byte> datagram)
    {
        if (datagram.Length < 16 || datagram.Length > MaxBody + 16) throw new CryptographicException();
        byte[] material = cipher.Export("FastACME/v1/status"u8, 28);
        try
        {
            using var aead = new AesGcm(material.AsSpan(0, 16), 16);
            var body = new byte[datagram.Length - 16];
            aead.Decrypt(material.AsSpan(16), datagram[..^16], datagram[^16..], body, header);
            return body;
        }
        finally { CryptographicOperations.ZeroMemory(material); }
    }
}
