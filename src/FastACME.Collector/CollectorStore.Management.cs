using System.Buffers.Text;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using FastACME.Reporting;
using FastACME.Updates;

namespace FastACME.Collector;

// Management state a client reported in its latest version 2 request.
internal sealed record Managed(DateTimeOffset SeenAt, ulong LastSequence, string[] Capabilities,
    string[] ChallengeProfiles, PendingRequest[] PendingRequests);

// Outcome statuses "applied", "failed" and "rejected" come from the host. The collector
// sets "cancelled", "expired" and "lost", and a later host result replaces them.
internal sealed record CommandOutcome(string Status, string? Reason, string? Message, DateTimeOffset At);

// An exported, unsigned command. Payload is the exact payload in base64url.
internal sealed record CommandRequest(string Format, string ClientId, string Payload)
{
    public const string Version = "fastacme-command-request-1";

    [JsonIgnore]
    public byte[] Bytes => Base64Url.DecodeFromChars(Payload);

    public static CommandRequest Parse(string json)
    {
        try
        {
            var request = JsonSerializer.Deserialize<CommandRequest>(json, JsonSerializerOptions.Web);
            if (request is { Format: Version, Payload.Length: > 0 and <= 65_536 } &&
                Protocol.Decode(request.ClientId, 16) != null && Base64Url.IsValid(request.Payload, out int size) && size > 0)
                return request;
        }
        catch (JsonException)
        {
        }
        throw new CollectorException("The command request file is not valid.");
    }
}

// An update or a rollback has an empty renewal ID and its version as the detail. PreviousVersion is the version
// that the host ran when an update was queued, refreshed on first delivery.
internal sealed record QueuedCommand(ulong Sequence, string Action, string RenewalId, DateTimeOffset IssuedAt,
    DateTimeOffset ExpiresAt, byte[] Payload, byte[] Signature, string? Detail = null, int Deliveries = 0,
    CommandOutcome? Outcome = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? PreviousVersion = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] bool? RollbackSafe = null);

// Signed management commands. The management private key is encrypted with a passphrase
// that only the command line receives. The listener relays stored commands and cannot
// create them.
internal sealed partial class CollectorStore
{
    internal sealed record ProgramChange(ulong Sequence, string? Version, string? PreviousVersion, bool? RollbackSafe);

    internal sealed record CommandQueue(ulong NextSequence, QueuedCommand[] Commands,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] ProgramChange? LastProgramChange = null)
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

    // Only the public key is present: commands are signed on another machine with sign-command.
    public bool SignsOffline => !management.Exists(ManagementKeyFile) && management.Exists(ManagementPublicFile);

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
        if (management.Exists(ManagementKeyFile) || management.Exists(ManagementPublicFile) ||
            files.Exists(ManagementKeyFile))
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
        var signer = DecryptManagementKey(Encoding.ASCII.GetString(management.Read(ManagementKeyFile)), passphrase);
        if (!signer.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(management.Read(ManagementPublicFile)))
        {
            signer.Dispose();
            throw new CollectorException("Management key files do not match. Restore them from backup.");
        }
        return signer;
    }

    private static ECDsa DecryptManagementKey(string pem, ReadOnlySpan<char> passphrase)
    {
        var signer = ECDsa.Create();
        try
        {
            signer.ImportFromEncryptedPem(pem, passphrase);
            if (signer.KeySize != 256)
                throw new CryptographicException();
            return signer;
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException)
        {
            signer.Dispose();
            throw new PassphraseException();
        }
    }

    // Offline signing, step 2, on the machine that holds the key file. Without a request, returns the
    // key text that hosts pin. With a request, returns the signature in base64url.
    public static string SignOffline(string keyPem, ReadOnlySpan<char> passphrase, string? requestJson)
    {
        using var signer = DecryptManagementKey(keyPem, passphrase);
        if (requestJson == null)
            return ManagementKeyText(signer.ExportSubjectPublicKeyInfo());
        return Base64Url.EncodeToString(ReportCommand.Sign(signer, CommandRequest.Parse(requestJson).Bytes));
    }

    // The exact command an exported request asks to sign, for review before signing.
    public static string DescribeRequest(string requestJson) =>
        "Command: " + Protocol.Printable(Encoding.UTF8.GetString(CommandRequest.Parse(requestJson).Bytes)) +
        Environment.NewLine;

    internal const string RenewalAlreadyOpen =
        "A renewal request for this certificate is already open. Cancel it or wait for its result.";

    internal static QueuedCommand? OpenRenewal(IReadOnlyList<QueuedCommand>? commands, string? renewalId) =>
        renewalId == null ? null : commands?.FirstOrDefault(c =>
            c is { Outcome: null, Action: "renew" } && c.RenewalId == renewalId);

    public QueuedCommand QueueCommand(string id, string action, string renewalId, ReadOnlySpan<char> passphrase,
        bool force = false, string? profile = null, string? certificateChain = null, TimeSpan? lifetime = null,
        bool singleRenewal = false, string? confirmedVersion = null)
    {
        CheckRequest(action, renewalId, lifetime);
        if (!HasManagementKey)
            throw new CollectorException("Run manage-key first.");
        using var signer = LoadManagementKey(passphrase);
        using var guard = files.Lock();
        var (queue, draft) = Draft(id, action, renewalId, force, profile, certificateChain, lifetime, null);
        // Two dashboard submissions can both pass the page check before either takes the lock.
        if (singleRenewal && action == "renew" && OpenRenewal(queue.Commands, renewalId) != null)
            throw new CollectorException(RenewalAlreadyOpen);
        if (confirmedVersion != null && draft.Detail != confirmedVersion)
            throw new CollectorException("The rollback version has changed. Review it and confirm again.");
        return Enqueue(id, queue, draft with { Signature = ReportCommand.Sign(signer, draft.Payload) });
    }

    // Offline signing, step 1: the unsigned payload of a command, for sign-command on another machine.
    // Nothing is queued. The sequence is checked again when the signature is imported.
    public string ExportCommand(string id, string action, string renewalId, bool force = false,
        string? profile = null, string? certificateChain = null, TimeSpan? lifetime = null)
    {
        CheckRequest(action, renewalId, lifetime);
        ManagementPublicKey();
        using var guard = files.Lock();
        var (_, draft) = Draft(id, action, renewalId, force, profile, certificateChain, lifetime, null);
        return JsonSerializer.Serialize(new CommandRequest(CommandRequest.Version, id,
            Base64Url.EncodeToString(draft.Payload)), JsonSerializerOptions.Web);
    }

    // Offline signing, step 3: queues an exported command with a signature made by sign-command.
    public QueuedCommand ImportSignature(string requestJson, string signatureText)
    {
        ReadIdentity();
        var request = CommandRequest.Parse(requestJson);
        byte[] payload = request.Bytes;
        byte[] signature = Protocol.Decode(signatureText.Trim(), 64) ??
            throw new CollectorException("The signature file is not valid.");
        if (!ReportCommand.Verify(ManagementPublicKey(), payload, signature))
            throw new CollectorException("The signature does not match the management key and this command.");
        Command command;
        try
        {
            command = JsonSerializer.Deserialize<Command>(payload, JsonSerializerOptions.Web) ??
                throw new JsonException();
        }
        catch (JsonException)
        {
            throw new CollectorException("The command request is not valid.");
        }
        if (command.ClientId != request.ClientId)
            throw new CollectorException("The command request is not valid.");
        CheckRequest(command.Action, command.RenewalId ?? "", command.ExpiresAt - command.IssuedAt);
        using var guard = files.Lock();
        var (queue, draft) = Draft(command.ClientId, command.Action, command.RenewalId ?? "", command.Force == true,
            command.Profile, command.CertificateChain, null, command);
        if (!draft.Payload.AsSpan().SequenceEqual(payload))
            throw new CollectorException("The command request is not valid.");
        return Enqueue(command.ClientId, queue, draft with { Signature = signature });
    }

    private static void CheckRequest(string action, string renewalId, TimeSpan? lifetime)
    {
        if (!Protocol.Actions.Contains(action) ||
            (Protocol.ChangesProgram(action) ? renewalId.Length > 0 : !Protocol.IsValid(renewalId, 128)))
            throw new CollectorException("Invalid command.");
        if (lifetime is { } requested && (requested <= TimeSpan.Zero || requested > Protocol.MaxCommandLifetime))
            throw new CollectorException("A command must expire after its issue time and within 30 days.");
    }

    // The management public key, for verifying imported signatures.
    private byte[] ManagementPublicKey()
    {
        ReadIdentity();
        management.Check();
        if (!management.Exists(ManagementPublicFile))
            throw new CollectorException("Run manage-key first.");
        return management.Read(ManagementPublicFile);
    }

    // Validates a command against the client's latest state and builds its payload. With an imported
    // command, its sequence and times are kept if they are still acceptable. Callers hold the state lock.
    private (CommandQueue Queue, QueuedCommand Draft) Draft(string id, string action, string renewalId, bool force,
        string? profile, string? certificateChain, TimeSpan? lifetime, Command? imported, UpdateState? updates = null)
    {
        var now = time.GetUtcNow();
        var client = Protocol.Decode(id, 16) != null && clients.Exists(FileName(id)) ? ReadClient(FileName(id)) : null;
        if (client == null)
            throw new CollectorException("Unknown client ID.");
        if (client.Managed is not { } managed)
            throw new CollectorException("This client has not enabled management.");
        if (!client.LastContactWasV2())
            throw new CollectorException("Capabilities are unconfirmed after a v1 report. Wait for a v2 report.");
        string capability = Protocol.Capability(action);
        if (!managed.Capabilities.Contains(capability))
            throw new CollectorException($"This client has not enabled the {capability} capability.");
        bool program = Protocol.ChangesProgram(action);
        if (!program && !client.CompatibleCertificates().Any(c => c.RenewalId == renewalId))
            throw new CollectorException("Unknown renewal ID for this client.");

        var queue = ReadQueue(id).CloseExpired(now);
        string? detail = null, version = null, previous = null;
        bool? rollbackSafe = null;
        switch (action)
        {
            case "update":
                updates ??= Updates();
                version = UpdateTarget(View(client), updates, queue.Commands, out string? blocked)?.ToString() ??
                    throw new CollectorException(blocked!);
                previous = PreviousVersion(client.Snapshot!.FastAcmeVersion, version);
                rollbackSafe = updates.FastAcme!.Rules!.RollbackSafe;
                break;
            case "rollback":
                version = RollbackTarget(View(client), Updates(), queue) ??
                    throw new CollectorException(NoRollback);
                break;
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
                var (requestKey, requestNames) = CheckedRequest(request.Csr, Websites(client, renewalId));
                certificateChain = CheckedChain(certificateChain ?? "", requestKey, requestNames, now, out detail);
                break;
        }
        if (action != "renew") force = false;
        if (action != "setChallengeProfile") profile = null;
        if (action != "installCertificate") certificateChain = null;
        if (program)
        {
            if (imported != null && imported.Version != version)
                throw new CollectorException("The exported command names another version. Export the command again.");
            detail = version;
        }

        if (queue.Commands.Count(c => c.Outcome == null) >= MaxOpenCommands)
            throw new CollectorException("Too many open commands for this client. Cancel one or wait for results.");
        ulong sequence = Math.Max(Math.Max(queue.NextSequence, managed.LastSequence + 1), 1);
        var issued = new DateTimeOffset(now.UtcTicks - now.UtcTicks % TimeSpan.TicksPerSecond, TimeSpan.Zero);
        var expires = issued + (lifetime ?? DefaultLifetime);
        if (imported != null)
        {
            if (imported.Sequence < sequence)
                throw new CollectorException("Another command was queued after the export. Export the command again.");
            if (!Protocol.ValidCommandTimes(imported.IssuedAt, imported.ExpiresAt, now) || imported.ExpiresAt <= now)
                throw new CollectorException("The exported command has expired. Export the command again.");
            (sequence, issued, expires) = (imported.Sequence, imported.IssuedAt, imported.ExpiresAt);
        }
        if (sequence >= Protocol.MaxSequence)
            throw new CollectorException("Command sequence exhausted for this client.");
        byte[] payload = Protocol.Encode(new Command(1, id, sequence, issued, expires, action, program ? null : renewalId,
            force ? true : null, profile, certificateChain, version));
        return (queue, new QueuedCommand(sequence, action, renewalId, issued, expires, payload, [], detail,
            PreviousVersion: previous, RollbackSafe: rollbackSafe));
    }

    private QueuedCommand Enqueue(string id, CommandQueue queue, QueuedCommand command)
    {
        WriteQueue(id, queue with { NextSequence = command.Sequence + 1, Commands = [.. queue.Commands, command] });
        return command;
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

    // The signing request a host created, with a summary of its subject, names and key.
    public (string Summary, string Pem) PendingRequest(string id, string renewalId)
    {
        ReadIdentity();
        var client = clients.Exists(FileName(id)) ? ReadClient(FileName(id)) : null;
        if (client == null)
            throw new CollectorException("Unknown client ID.");
        string csr = client.Managed?.PendingRequests.FirstOrDefault(r => r.RenewalId == renewalId)?.Csr.Trim() ??
            throw new CollectorException("This renewal has no pending signing request.");
        var (publicKey, names) = CheckedRequest(csr, Websites(client, renewalId), out string subject);
        return (new StringBuilder()
            .AppendLine($"Subject: {Protocol.Printable(subject)}")
            .AppendLine($"Names: {string.Join(", ", names.Select(Protocol.Printable))}")
            .AppendLine($"Public key SHA256: {Convert.ToHexString(SHA256.HashData(publicKey))}")
            .ToString(), csr);
    }

    // Websites of one renewal in the client's latest report.
    private static string[] Websites(Client client, string renewalId) =>
        client.CompatibleCertificates().Where(c => c.RenewalId == renewalId).Select(c => c.Website).ToArray();

    private static (byte[] PublicKey, string[] Names) CheckedRequest(string pem, string[] websites) =>
        CheckedRequest(pem, websites, out _);

    // Loads a signing request with its signature checked and returns its public key and names.
    // Every name must be a website of the renewal in the host's latest report.
    private static (byte[] PublicKey, string[] Names) CheckedRequest(string pem, string[] websites, out string subject)
    {
        CertificateRequest request;
        try
        {
            // Extensions are loaded only to read the requested names. Nothing is issued from them.
            request = CertificateRequest.LoadSigningRequestPem(pem, HashAlgorithmName.SHA256,
                CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException)
        {
            throw new CollectorException("The pending signing request is not valid.");
        }
        subject = request.SubjectName.Name;
        var san = request.CertificateExtensions.FirstOrDefault(e => e.Oid?.Value == SubjectAlternativeName);
        var names = Names(request.SubjectName, san == null ? null : new X509SubjectAlternativeNameExtension(san.RawData));
        if (names.Length == 0)
            throw new CollectorException("The pending signing request contains no names.");
        var unknown = names.Where(n => !websites.Contains(n, StringComparer.OrdinalIgnoreCase)).ToArray();
        if (unknown.Length > 0)
            throw new CollectorException("The pending signing request contains names that the renewal does not " +
                $"report: {string.Join(", ", unknown.Select(Protocol.Printable))}");
        return (request.PublicKey.ExportSubjectPublicKeyInfo(), names);
    }

    private const string SubjectAlternativeName = "2.5.29.17";

    // DNS names and IP addresses from the subject alternative names and the common name.
    private static string[] Names(X500DistinguishedName subject, X509SubjectAlternativeNameExtension? san)
    {
        var names = new List<string>();
        try
        {
            if (san != null)
            {
                names.AddRange(san.EnumerateDnsNames());
                names.AddRange(san.EnumerateIPAddresses().Select(ip => ip.ToString()));
            }
            foreach (var part in subject.EnumerateRelativeDistinguishedNames())
            {
                if (part.HasMultipleElements)
                    throw new CollectorException("Certificate names with multi-valued components are not supported.");
                if (part.GetSingleElementType().Value == "2.5.4.3" && part.GetSingleElementValue() is { } common)
                    names.Add(common);
            }
        }
        catch (CryptographicException)
        {
            throw new CollectorException("The certificate names cannot be read.");
        }
        return names.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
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
        text.AppendLine($"FastACME version: {Protocol.Printable(snapshot.FastAcmeVersion)}")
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
            text.Append($"  {Protocol.Printable(row.Website)}  expires {row.ExpiresAt:O}  {Protocol.Printable(row.ChallengeType)}");
            if (!Protocol.IsWebsite(row.Website)) text.Append("  legacy website (hidden)");
            if (row.RenewalId != null) text.Append($"  renewal {Protocol.Printable(row.RenewalId)}");
            if (row.ChallengeProfile != null) text.Append($"  profile {Protocol.Printable(row.ChallengeProfile)}");
            if (client.Managed?.PendingRequests.Any(r => r.RenewalId == row.RenewalId) == true)
                text.Append("  signing request pending");
            text.AppendLine();
        }
        var queue = ReadableQueue(id)?.CloseExpired(time.GetUtcNow());
        if (queue == null)
            text.AppendLine($"Commands: {InvalidQueue}");
        else if (queue.Commands.Length > 0)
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
        foreach (var id in clients.ClientFiles().Order(StringComparer.Ordinal).Select(ClientId))
        {
            if (ReadableQueue(id) is not { } queue)
            {
                text.AppendLine($"{id}  {InvalidQueue}");
                continue;
            }
            foreach (var command in queue.CloseExpired(now).Commands.Where(c => c.Outcome == null))
                text.AppendLine($"{id}  {Describe(command)}");
        }
        return text.Length == 0 ? "No open commands." + Environment.NewLine : text.ToString();
    }

    private static string Describe(QueuedCommand command)
    {
        string status = command.Outcome is { } outcome
            ? Protocol.Printable(outcome.Status) +
              (outcome.Reason == null ? "" : $" ({Protocol.Printable(outcome.Reason)})") +
              (outcome.Message == null ? "" : $": {Protocol.Printable(outcome.Message)}")
            : command.Deliveries == 0 ? $"queued, expires {command.ExpiresAt:O}"
            : $"delivered {command.Deliveries} times, expires {command.ExpiresAt:O}";
        return $"#{command.Sequence}  {command.Action}" +
            (command.RenewalId.Length == 0 ? "" : $"  {Protocol.Printable(command.RenewalId)}") +
            (command.Detail == null ? "" : $"  {Protocol.Printable(command.Detail)}") + $"  {status}";
    }

    private static string List(string[] values) =>
        values.Length == 0 ? "none" : string.Join(", ", values.Select(Protocol.Printable));

    // Accepts a version 2 request. The reply carries the open commands of that client.
    // Version 2 entry point without transfer details, for callers that already decrypted a request.
    public Reply? AcceptManaged(string id, byte[] publicKey, byte[] signature, byte[] body) =>
        AcceptManaged(new SignedRequest(id, 2, publicKey, signature, body)) is { Accepted: true } outcome
            ? new(outcome.ReplyKey!, outcome.Status!) : null;

    private Outcome? AcceptManaged(SignedRequest request)
    {
        string id = request.ClientId;
        if (!Signed(id, request.PublicKey, request.Signature, request.Body))
            return Refused(request, Protocol.Signature, "invalid signature");
        if (Protocol.ParseManaged(id, request.Body) is not { } report)
            return Refused(request, Protocol.Invalid, "invalid request");

        using var guard = files.Lock();
        var now = time.GetUtcNow();
        var client = ReadClient(FileName(id));
        var refusal = Refusal(client, request.PublicKey, report.ReportedAt, report.Nonce, now);
        if (refusal == null && report.Certificates == null && client!.Snapshot == null)
            refusal = (Protocol.NoReport, "poll before the first report");
        if (refusal is { } refused)
            return Refused(request, refused.Code, refused.Text);

        // A damaged queue holds back only the commands of this client, never its reports.
        List<QueuedCommand> deliver = [];
        if (ReadableQueue(id) is { } queue)
        {
            var commands = Settle(id, queue.CloseExpired(now).Commands, report, now, out deliver);
            if (!commands.SequenceEqual(queue.Commands))
                WriteQueue(id, queue with { Commands = commands });
        }
        else
            Log?.Invoke($"Commands for {id} were skipped. {InvalidQueue}", id);
        Save(Accepted(client!, request) with
        {
            Snapshot = report.Certificates == null
                ? client!.Snapshot! with { FastAcmeVersion = report.FastAcmeVersion }
                : new(report.ClientId, report.ReportedAt, report.Nonce, report.FastAcmeVersion, report.Certificates),
            ReceivedAt = report.Certificates == null ? client!.ReceivedAt : now,
            Watermark = report.ReportedAt,
            Nonces = client!.Nonces.Append(report.Nonce).TakeLast(64).ToArray(),
            Managed = new(now, report.LastSequence, report.Capabilities ?? [], report.ChallengeProfiles ?? [],
                report.PendingRequests ?? [])
        });
        if (report.Certificates != null || report.FastAcmeVersion != client!.Snapshot!.FastAcmeVersion)
            TryPublish(id);
        if (report.Certificates != null)
            Log?.Invoke($"Report accepted from {id}: {report.Certificates.Length} certificates.", id);
        foreach (var command in deliver)
            Log?.Invoke($"Command {command.Sequence} ({command.Action}) sent to {id}.", id);
        return new(true, Protocol.Encode(new ReplyBody("ok", deliver.Select(c =>
                new SignedCommand(Base64Url.EncodeToString(c.Payload), Base64Url.EncodeToString(c.Signature))).ToArray(),
                ReportingKey: NewReportingKey(request))),
            Protocol.Decode(report.ReplyKey, 65)!);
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
        // Leaves room for a reporting key announcement of 122 base64url characters.
        int size = Protocol.Encode(new ReplyBody("ok", [], ReportingKey: new string('A', 122))).Length;
        bool full = false;
        foreach (var command in commands.OrderBy(c => c.Sequence))
        {
            var current = command;
            bool reported = current.Outcome != null && HostOutcomes.Contains(current.Outcome.Status);
            if (!reported && results.TryGetValue(current.Sequence, out var result))
            {
                current = current with { Outcome = new(result.Status, result.Reason, result.Message, now) };
                Log?.Invoke($"Command {current.Sequence} ({current.Action}) for {id}: {Protocol.Printable(result.Status)}" +
                    (result.Reason == null ? "." : $" ({Protocol.Printable(result.Reason)})."), id);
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
                    // A 1.4 rewrite can leave only the absence of a predecessor to prohibit rollback.
                    if (current is { Action: "update", Deliveries: 0 } &&
                        (current.PreviousVersion != null || current.RollbackSafe != null))
                        current = current with { PreviousVersion = PreviousVersion(report.FastAcmeVersion, current.Detail) };
                    current = current with { Deliveries = current.Deliveries + 1 };
                    deliver.Add(current);
                }
            }
            updated.Add(current);
        }

        return updated.ToArray();
    }

    // Returns the chain as normalized PEM after checking it against the host's signing request:
    // the leaf holds the requested key, only requested names and is currently valid, and each
    // certificate is signed by the next one.
    private static string CheckedChain(string pem, byte[] requestKey, string[] requestNames, DateTimeOffset now,
        out string detail)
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
            if (chain.Count is 0 or > MaxChainCertificates)
                throw new CollectorException($"Provide the leaf certificate followed by at most {MaxChainCertificates - 1} intermediates.");
            var leaf = chain[0];
            if (now < leaf.NotBefore.ToUniversalTime() || now >= leaf.NotAfter.ToUniversalTime())
                throw new CollectorException("The leaf certificate is not valid at the current time.");
            if (!requestKey.AsSpan().SequenceEqual(leaf.PublicKey.ExportSubjectPublicKeyInfo()))
                throw new CollectorException("The leaf certificate does not match the pending signing request.");
            var san = leaf.Extensions.OfType<X509SubjectAlternativeNameExtension>().FirstOrDefault();
            var extra = Names(leaf.SubjectName, san)
                .Where(n => !requestNames.Contains(n, StringComparer.OrdinalIgnoreCase)).ToArray();
            if (extra.Length > 0)
                throw new CollectorException("The leaf certificate contains names that were not requested: " +
                    string.Join(", ", extra.Select(Protocol.Printable)));
            for (int i = 0; i + 1 < chain.Count; ++i)
                if (!CertificateSignature.IssuedBy(chain[i], chain[i + 1]))
                    throw new CollectorException($"Certificate {i + 1} of the chain is not issued by the certificate after it.");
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

    private const int MaxChainCertificates = 5;
    private const string InvalidQueue = "Invalid command queue. Restore it from backup or revoke the client.";

    private static string QueueName(string id) =>
        $"commands-{Convert.ToHexString(Base64Url.DecodeFromChars(id))}.json";

    private CommandQueue ReadQueue(string id)
    {
        string name = QueueName(id);
        if (!files.Exists(name))
            return new(1, []);
        try
        {
            var queue = JsonSerializer.Deserialize<CommandQueue>(CompatibleState.Read(files, name), JsonSerializerOptions.Strict);
            if (queue?.Commands != null && queue.Commands.All(c => c is { Signature.Length: 64 }))
                return queue.LastProgramChange == null ? RememberProgramChange(queue) : queue;
        }
        catch (JsonException)
        {
        }
        catch (FileNotFoundException)
        {
            return new(1, []); // Concurrent revoke.
        }
        throw new CollectorException(InvalidQueue);
    }

    // Null when the queue file is damaged.
    private CommandQueue? ReadableQueue(string id)
    {
        try
        {
            return ReadQueue(id);
        }
        catch (CollectorException)
        {
            return null;
        }
    }

    // Older queues only have command history. Recover the latest applied change before it can be trimmed.
    // A rollback supersedes its update, even if an older result arrives out of order.
    private CommandQueue RememberProgramChange(CommandQueue queue)
    {
        var last = queue.Commands.Where(c => Protocol.ChangesProgram(c.Action) && c.Outcome?.Status == "applied")
            .MaxBy(c => c.Sequence);
        if (last == null || queue.LastProgramChange?.Sequence >= last.Sequence)
            return queue;
        bool? safe = last.RollbackSafe;
        if (last.Action == "update" && Updates().FastAcme is { Rules: { } rules } release && release.Latest == last.Detail)
            safe = safe != false && rules.RollbackSafe;
        return queue with
        {
            LastProgramChange = new(last.Sequence, last.Detail, last.Action == "update" ? last.PreviousVersion : null, safe)
        };
    }

    // Bound history on every write, including repeated enqueues while the host is offline.
    private void WriteQueue(string id, CommandQueue queue)
    {
        queue = RememberProgramChange(queue);
        var finished = queue.Commands.Where(c => c.Outcome != null).OrderByDescending(c => c.Sequence)
            .Take(FinishedHistory).Select(c => c.Sequence).ToHashSet();
        var retained = queue.Commands.Where(c => c.Outcome == null || finished.Contains(c.Sequence)).ToArray();
        byte[] current = JsonSerializer.SerializeToUtf8Bytes(queue with { Commands = retained });
        byte[] legacy = current;
        if (queue.LastProgramChange != null || retained.Any(c => c.RollbackSafe != null))
        {
            // 1.4 offers rollback from PreviousVersion alone once a newer release is known.
            // Honor a refusal recorded either at signing or when the host reported success.
            ulong? blocked = queue.LastProgramChange is { RollbackSafe: false } last ? last.Sequence : null;
            var commands = retained.Select(c => c with
            {
                RollbackSafe = null,
                PreviousVersion = c.RollbackSafe == false || c.Sequence == blocked ? null : c.PreviousVersion
            }).ToArray();
            legacy = JsonSerializer.SerializeToUtf8Bytes(new CommandQueue(queue.NextSequence, commands));
        }
        CompatibleState.Write(files, QueueName(id), legacy, current);
    }
}
