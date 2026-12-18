using System.Buffers.Text;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using FastACME.Reporting;

namespace FastACME.Collector;

// Management state a client reported in its latest version 2 request.
internal sealed record Managed(DateTimeOffset SeenAt, ulong LastSequence, string[] Capabilities,
    string[] ChallengeProfiles, PendingRequest[] PendingRequests);

// Outcome statuses "applied", "failed" and "rejected" come from the host. The collector
// sets "cancelled", "expired" and "lost", and a later host result replaces them.
internal sealed record CommandOutcome(string Status, string? Reason, string? Message, DateTimeOffset At);

internal sealed record QueuedCommand(ulong Sequence, string Action, string RenewalId, DateTimeOffset IssuedAt,
    DateTimeOffset ExpiresAt, byte[] Payload, byte[] Signature, string? Detail = null, int Deliveries = 0,
    CommandOutcome? Outcome = null);

// Signed management commands. The management private key is encrypted with a passphrase
// that only the command line receives. The listener relays stored commands and cannot
// create them.
internal sealed partial class CollectorStore
{
    private sealed record CommandQueue(ulong NextSequence, QueuedCommand[] Commands)
    {
        // Evaluate expiry even when a client is offline. Readers need no write lock.
        public CommandQueue CloseExpired(DateTimeOffset now) => this with
        {
            Commands = Commands.Select(c => c.Outcome == null && c.ExpiresAt <= now
                ? c with { Outcome = new("expired", null, null, now) } : c).ToArray()
        };
    }

    private const string ManagementKeyFile = "management.key";
    private const string ManagementPublicFile = "management.pub";
    private const int MaxOpenCommands = 16;
    private const int FinishedHistory = 32;
    private static readonly TimeSpan DefaultLifetime = TimeSpan.FromHours(48);
    private static readonly string[] HostOutcomes = Protocol.Outcomes;

    public bool HasManagementKey => management.Exists(ManagementKeyFile) && management.Exists(ManagementPublicFile);

    public string CreateManagementKey(ReadOnlySpan<char> passphrase)
    {
        ReadIdentity();
        management.Check();
        if (passphrase.Length < 12)
            throw new CollectorException("Use a management passphrase of at least 12 characters.");
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string pem = key.ExportEncryptedPkcs8PrivateKeyPem(passphrase,
            new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 600_000));
        using var guard = files.Lock();
        if (management.Exists(ManagementKeyFile) || files.Exists(ManagementKeyFile))
            throw new CollectorException("A management key already exists. Hosts have pinned it.");
        byte[] publicKey = key.ExportSubjectPublicKeyInfo();
        management.Write(ManagementPublicFile, publicKey);
        management.Write(ManagementKeyFile, Encoding.ASCII.GetBytes(pem));
        return ManagementKeyText(publicKey);
    }

    // Text for the host administrator: the key string to enter and the fingerprint to compare.
    // Both are derived from the decrypted private key.
    public string ManagementKey(ReadOnlySpan<char> passphrase)
    {
        using var signer = LoadManagementKey(passphrase);
        return ManagementKeyText(signer.ExportSubjectPublicKeyInfo());
    }

    private static string ManagementKeyText(byte[] publicKey) =>
        $"Management key: fam1.{Base64Url.EncodeToString(publicKey)}{Environment.NewLine}" +
        $"Management key SHA256: {Convert.ToHexString(SHA256.HashData(publicKey))}";

    // Key derivation is slow by design. Callers complete it before taking the state lock.
    private ECDsa LoadManagementKey(ReadOnlySpan<char> passphrase)
    {
        ReadIdentity();
        management.Check();
        if (!HasManagementKey)
            throw new CollectorException("Run manage-key first.");
        var signer = ECDsa.Create();
        try
        {
            signer.ImportFromEncryptedPem(Encoding.ASCII.GetString(management.Read(ManagementKeyFile)), passphrase);
            if (!signer.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(management.Read(ManagementPublicFile)))
                throw new CollectorException("Management key files do not match. Restore them from backup.");
            return signer;
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException)
        {
            signer.Dispose();
            throw new CollectorException("Incorrect management passphrase.");
        }
        catch
        {
            signer.Dispose();
            throw;
        }
    }

    public QueuedCommand QueueCommand(string id, string action, string renewalId, ReadOnlySpan<char> passphrase,
        bool force = false, string? profile = null, string? certificateChain = null, TimeSpan? lifetime = null)
    {
        ReadIdentity();
        if (!HasManagementKey)
            throw new CollectorException("Run manage-key first.");
        if (!Protocol.Actions.Contains(action) || !Protocol.IsValid(renewalId, 128))
            throw new CollectorException("Invalid command.");
        using var signer = LoadManagementKey(passphrase);

        using var guard = files.Lock();
        var now = time.GetUtcNow();
        var client = clients.Exists(FileName(id)) ? ReadClient(FileName(id)) : null;
        if (client == null)
            throw new CollectorException("Unknown client ID.");
        if (client.Managed is not { } managed)
            throw new CollectorException("This client has not enabled management.");
        if (!client.LastContactWasV2())
            throw new CollectorException("Capabilities are unconfirmed after a v1 report. Wait for a v2 report.");
        string capability = Protocol.Capability(action);
        if (!managed.Capabilities.Contains(capability))
            throw new CollectorException($"This client has not enabled the {capability} capability.");
        if (!client.Snapshot!.Certificates.Any(c => c.RenewalId == renewalId))
            throw new CollectorException("Unknown renewal ID for this client.");

        string? detail = null;
        switch (action)
        {
            case "renew":
                detail = force ? "forced" : null;
                break;
            case "setChallengeProfile":
                if (profile == null || !managed.ChallengeProfiles.Contains(profile))
                    throw new CollectorException("Unknown challenge profile for this client.");
                detail = profile;
                break;
            case "installCertificate":
                var request = managed.PendingRequests.FirstOrDefault(r => r.RenewalId == renewalId) ??
                    throw new CollectorException("This renewal has no pending signing request.");
                certificateChain = CheckedChain(certificateChain ?? "", request.Csr, now, out detail);
                break;
        }
        if (action != "renew") force = false;
        if (action != "setChallengeProfile") profile = null;
        if (action != "installCertificate") certificateChain = null;

        var queue = ReadQueue(id).CloseExpired(now);
        if (queue.Commands.Count(c => c.Outcome == null) >= MaxOpenCommands)
            throw new CollectorException("Too many open commands for this client. Cancel one or wait for results.");
        ulong sequence = Math.Max(Math.Max(queue.NextSequence, managed.LastSequence + 1), 1);
        if (sequence >= Protocol.MaxSequence)
            throw new CollectorException("Command sequence exhausted for this client.");
        var issued = new DateTimeOffset(now.UtcTicks - now.UtcTicks % TimeSpan.TicksPerSecond, TimeSpan.Zero);
        var expires = issued + (lifetime ?? DefaultLifetime);
        byte[] payload = Protocol.Encode(new Command(1, id, sequence, issued, expires, action, renewalId,
            force ? true : null, profile, certificateChain));
        var queued = new QueuedCommand(sequence, action, renewalId, issued, expires, payload,
            ReportCommand.Sign(signer, payload), detail);
        WriteQueue(id, new(sequence + 1, [.. queue.Commands, queued]));
        return queued;
    }

    // Returns false when the command is already closed.
    public bool CancelCommand(string id, ulong sequence, out bool delivered)
    {
        ReadIdentity();
        using var guard = files.Lock();
        var now = time.GetUtcNow();
        var queue = ReadQueue(id).CloseExpired(now);
        var command = queue.Commands.FirstOrDefault(c => c.Sequence == sequence) ??
            throw new CollectorException("Unknown command for this client.");
        delivered = command.Deliveries > 0;
        if (command.Outcome != null)
            return false;
        WriteQueue(id, queue with
        {
            Commands = queue.Commands.Select(c => c.Sequence == sequence
                ? c with { Outcome = new("cancelled", null, null, now) } : c).ToArray()
        });
        return true;
    }

    public string PendingRequest(string id, string renewalId)
    {
        ReadIdentity();
        var client = clients.Exists(FileName(id)) ? ReadClient(FileName(id)) : null;
        if (client == null)
            throw new CollectorException("Unknown client ID.");
        return client.Managed?.PendingRequests.FirstOrDefault(r => r.RenewalId == renewalId)?.Csr.Trim() ??
            throw new CollectorException("This renewal has no pending signing request.");
    }

    // Renewals, management state and commands of one client.
    public string Describe(string id)
    {
        ReadIdentity();
        var client = clients.Exists(FileName(id)) ? ReadClient(FileName(id)) : null;
        if (client == null)
            throw new CollectorException("Unknown client ID.");
        var text = new StringBuilder().AppendLine($"Client: {client.Id}");
        if (client.Snapshot is not { } snapshot)
            return text.AppendLine("Pairing is pending.").ToString();
        bool current = client.LastContactWasV2();
        text.AppendLine($"FastACME version: {snapshot.FastAcmeVersion}")
            .AppendLine($"Last report: {client.ReceivedAt:O}")
            .AppendLine($"Last contact: {(current ? client.Managed?.SeenAt : client.ReceivedAt):O}");
        if (client.Managed is { } managed)
        {
            string capabilities = List(managed.Capabilities);
            if (!current)
                capabilities = $"unconfirmed after v1 report (last v2: {capabilities})";
            text.AppendLine($"Last v2 contact: {managed.SeenAt:O}")
                .AppendLine($"Capabilities: {capabilities}")
                .AppendLine($"Challenge profiles: {List(managed.ChallengeProfiles)}")
                .AppendLine($"Last consumed sequence: {managed.LastSequence}");
        }
        else
        {
            text.AppendLine("Management: no v2 request received");
        }
        text.AppendLine("Certificates:");
        foreach (var row in snapshot.Certificates)
        {
            text.Append($"  {row.Website}  expires {row.ExpiresAt:O}  {row.ChallengeType}");
            if (row.RenewalId != null) text.Append($"  renewal {row.RenewalId}");
            if (row.ChallengeProfile != null) text.Append($"  profile {row.ChallengeProfile}");
            if (client.Managed?.PendingRequests.Any(r => r.RenewalId == row.RenewalId) == true)
                text.Append("  signing request pending");
            text.AppendLine();
        }
        var queue = ReadQueue(id).CloseExpired(time.GetUtcNow());
        if (queue.Commands.Length > 0)
        {
            text.AppendLine("Commands:");
            foreach (var command in queue.Commands.OrderBy(c => c.Sequence))
                text.AppendLine("  " + Describe(command));
        }
        return text.ToString();
    }

    // Open commands of every client.
    public string OpenCommands()
    {
        ReadIdentity();
        var text = new StringBuilder();
        var now = time.GetUtcNow();
        foreach (var name in clients.ClientFiles().Order(StringComparer.Ordinal))
            foreach (var command in ReadQueue(ClientId(name)).CloseExpired(now).Commands.Where(c => c.Outcome == null))
                text.AppendLine($"{ClientId(name)}  {Describe(command)}");
        return text.Length == 0 ? "No open commands." + Environment.NewLine : text.ToString();
    }

    private static string Describe(QueuedCommand command)
    {
        string status = command.Outcome is { } outcome
            ? outcome.Status + (outcome.Reason == null ? "" : $" ({outcome.Reason})") +
              (outcome.Message == null ? "" : $": {outcome.Message}")
            : command.Deliveries == 0 ? $"queued, expires {command.ExpiresAt:O}"
            : $"delivered {command.Deliveries} times, expires {command.ExpiresAt:O}";
        return $"#{command.Sequence}  {command.Action}  {command.RenewalId}" +
            (command.Detail == null ? "" : $"  {command.Detail}") + $"  {status}";
    }

    private static string List(string[] values) => values.Length == 0 ? "none" : string.Join(", ", values);

    // Accepts a version 2 request. The reply carries the open commands of that client.
    public Reply? AcceptManaged(string id, byte[] publicKey, byte[] signature, byte[] body)
    {
        if (!Signed(id, publicKey, signature, body))
        {
            Rejected(id, "invalid signature");
            return null;
        }
        if (Protocol.ParseManaged(id, body) is not { } report)
        {
            Rejected(id, "invalid request");
            return null;
        }

        using var guard = files.Lock();
        var now = time.GetUtcNow();
        var client = ReadClient(FileName(id));
        string? reason = Refusal(client, publicKey, report.ReportedAt, report.Nonce, now);
        if (reason == null && report.Certificates == null && client!.Snapshot == null)
            reason = "poll before the first report";
        if (reason != null)
        {
            Rejected(id, reason);
            return null;
        }

        var queue = ReadQueue(id);
        var commands = Settle(id, queue.CloseExpired(now).Commands, report, now, out var deliver);
        if (!commands.SequenceEqual(queue.Commands))
            WriteQueue(id, queue with { Commands = commands });
        Save(client! with
        {
            Access = client.Access with { PendingUntil = null },
            PublicKey = publicKey,
            Snapshot = report.Certificates == null ? client.Snapshot : new(report.ClientId, report.ReportedAt,
                report.Nonce, report.FastAcmeVersion, report.Certificates),
            ReceivedAt = report.Certificates == null ? client.ReceivedAt : now,
            Watermark = report.ReportedAt,
            Nonces = client.Nonces.Append(report.Nonce).TakeLast(64).ToArray(),
            Managed = new(now, report.LastSequence, report.Capabilities ?? [], report.ChallengeProfiles ?? [],
                report.PendingRequests ?? [])
        });
        if (report.Certificates != null)
        {
            Publish(id);
            Log?.Invoke($"Report accepted from {id}: {report.Certificates.Length} certificates.");
        }
        foreach (var command in deliver)
            Log?.Invoke($"Command {command.Sequence} ({command.Action}) sent to {id}.");
        return new(Protocol.Decode(report.ReplyKey, 65)!, Protocol.Encode(new ReplyBody("ok", deliver.Select(c =>
            new SignedCommand(Base64Url.EncodeToString(c.Payload), Base64Url.EncodeToString(c.Signature))).ToArray())));
    }

    // Records results, closes commands that can no longer run and selects the commands to send.
    private QueuedCommand[] Settle(string id, QueuedCommand[] commands, ManagedReport report, DateTimeOffset now,
        out List<QueuedCommand> deliver)
    {
        var results = new Dictionary<ulong, CommandResult>();
        foreach (var result in report.CommandResults ?? [])
            results.TryAdd(result.Sequence, result);

        var updated = new List<QueuedCommand>(commands.Length);
        deliver = [];
        int size = Protocol.Encode(new ReplyBody("ok", [])).Length;
        bool full = false;
        foreach (var command in commands.OrderBy(c => c.Sequence))
        {
            var current = command;
            bool reported = current.Outcome != null && HostOutcomes.Contains(current.Outcome.Status);
            if (!reported && results.TryGetValue(current.Sequence, out var result))
            {
                current = current with { Outcome = new(result.Status, result.Reason, result.Message, now) };
                Log?.Invoke($"Command {current.Sequence} ({current.Action}) for {id}: {result.Status}" +
                    (result.Reason == null ? "." : $" ({result.Reason})."));
            }
            else if (current.Outcome == null && current.Sequence <= report.LastSequence)
            {
                current = current with { Outcome = new("lost", "no result reported", null, now) };
            }
            else if (current.Outcome == null && !full)
            {
                // Base64url text, two property names and JSON punctuation per command.
                int cost = Base64Url.GetEncodedLength(current.Payload.Length) +
                    Base64Url.GetEncodedLength(current.Signature.Length) + 32;
                if (size + cost > ReportFrame.MaxReply - 65 - 16)
                {
                    full = true; // Later commands wait, so the host receives them in sequence order.
                }
                else
                {
                    size += cost;
                    current = current with { Deliveries = current.Deliveries + 1 };
                    deliver.Add(current);
                }
            }
            updated.Add(current);
        }

        return updated.ToArray();
    }

    // Returns the chain as normalized PEM after checking it against the host's signing request.
    private static string CheckedChain(string pem, string request, DateTimeOffset now, out string detail)
    {
        var chain = new X509Certificate2Collection();
        try
        {
            try
            {
                chain.ImportFromPem(pem);
            }
            catch (CryptographicException)
            {
                throw new CollectorException("The certificate file is not valid PEM.");
            }
            if (chain.Count is 0 or > 8)
                throw new CollectorException("Provide the leaf certificate followed by at most 7 intermediates.");
            var leaf = chain[0];
            if (now < leaf.NotBefore.ToUniversalTime() || now >= leaf.NotAfter.ToUniversalTime())
                throw new CollectorException("The leaf certificate is not valid at the current time.");
            byte[] requested;
            try
            {
                requested = CertificateRequest.LoadSigningRequestPem(request, HashAlgorithmName.SHA256)
                    .PublicKey.ExportSubjectPublicKeyInfo();
            }
            catch (Exception e) when (e is CryptographicException or ArgumentException)
            {
                throw new CollectorException("The pending signing request is not valid.");
            }
            if (!requested.AsSpan().SequenceEqual(leaf.PublicKey.ExportSubjectPublicKeyInfo()))
                throw new CollectorException("The leaf certificate does not match the pending signing request.");
            string text = string.Concat(chain.Select(c => c.ExportCertificatePem() + "\n"));
            if (text.Length > Protocol.MaxChainChars)
                throw new CollectorException("The certificate chain is too large.");
            detail = $"leaf SHA256 {leaf.GetCertHashString(HashAlgorithmName.SHA256)}";
            return text;
        }
        finally
        {
            foreach (var certificate in chain) certificate.Dispose();
        }
    }

    private static string QueueName(string id) =>
        $"commands-{Convert.ToHexString(Base64Url.DecodeFromChars(id))}.json";

    private CommandQueue ReadQueue(string id)
    {
        string name = QueueName(id);
        if (!files.Exists(name))
            return new(1, []);
        try
        {
            var queue = JsonSerializer.Deserialize<CommandQueue>(files.Read(name), JsonSerializerOptions.Strict);
            if (queue != null && queue.Commands.All(c => c != null && c.Signature.Length == 64))
                return queue;
        }
        catch (JsonException)
        {
        }
        catch (FileNotFoundException)
        {
            return new(1, []); // Concurrent revoke.
        }
        throw new CollectorException("Invalid command queue. Restore it from backup or revoke the client.");
    }

    // Bound history on every write, including repeated enqueues while the host is offline.
    private void WriteQueue(string id, CommandQueue queue)
    {
        var finished = queue.Commands.Where(c => c.Outcome != null).OrderByDescending(c => c.Sequence)
            .Take(FinishedHistory).Select(c => c.Sequence).ToHashSet();
        var retained = queue.Commands.Where(c => c.Outcome == null || finished.Contains(c.Sequence)).ToArray();
        files.Write(QueueName(id), JsonSerializer.SerializeToUtf8Bytes(queue with { Commands = retained }));
    }
}
