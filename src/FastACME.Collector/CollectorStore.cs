using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace FastACME.Collector;

internal sealed partial class CollectorStore(string data, TimeProvider? clock = null) : IReportHandler
{
    private sealed record Identity(int Port, byte[] ServerPkcs8);
    // The reporting key before the latest rotation. It decrypts requests until it is retired.
    private sealed record PreviousIdentity(byte[] ServerPkcs8, DateTimeOffset RotatedAt);
    // Timed: the client has sent a timed transfer ID, so untimed transfers are refused.
    private sealed record Access(byte[] Secret, DateTimeOffset? PendingUntil, bool Timed = false);

    // Watermark is the signed timestamp of the latest accepted v2 report or poll. ReportingKey is the
    // fingerprint of the collector key of the pairing key or of the latest accepted request.
    private sealed record Client(string Id, Access Access, byte[]? PublicKey, Report? Snapshot,
        DateTimeOffset? ReceivedAt, string[] Nonces, DateTimeOffset? Watermark = null, Managed? Managed = null,
        string? ReportingKey = null, string? Label = null)
    {
        // Accepted timestamps strictly increase, even when local receipt times coincide.
        public bool LastContactWasV2() => Managed != null && Watermark >= Snapshot?.ReportedAt;

        // Retain older snapshots intact, but only use current website names for publication and commands.
        public IEnumerable<CertificateRow> CompatibleCertificates() =>
            Snapshot?.Certificates.Where(c => Protocol.IsWebsite(c.Website)) ?? [];
    }

    private readonly StateFiles files = new(data);
    private readonly StateFiles management = new(data, StateFiles.Management);
    private readonly StateFiles clients = new(data, StateFiles.Clients);
    private readonly StateFiles published = new(data, StateFiles.Published);
    private readonly StateFiles accountFiles = new(data, StateFiles.Accounts);
    private readonly StateFiles alerts = new(data, StateFiles.Alerts);
    private readonly TimeProvider time = clock ?? TimeProvider.System;
    private readonly object cacheLock = new();

    // Idle polls are quiet. Reports, rejections and command events are logged.
    public Action<string, string?>? Log { get; set; }

    // Called with the client ID and reason code when a known client's request is refused.
    public Action<string, string>? RequestRefused { get; set; }
    private Dictionary<string, Access> keys = new();
    private long nextRefresh;
    private readonly object keyLock = new();
    private ReportingKeys? reportingKeys;
    private ((DateTime, long), (DateTime, long)) reportingStamps;
    private long nextKeyCheck;
    private readonly object rowLock = new();
    private readonly Dictionary<string, ((DateTime, long) Stamp, DashboardRow[] Rows)> rowCache = new();
    private readonly Dictionary<string, ((DateTime, long) Stamp, DashboardRow[] Rows)> publishedCache = new();
    private readonly ConcurrentDictionary<string, byte> pendingPublications = new();
    private const string IdentityFile = "identity.json";
    private const string PreviousIdentityFile = "identity-previous.json";
    private const string CertificateFile = "dashboard.pfx";

    // The people who can sign in to the dashboard.
    public AccountStore Accounts => field ??= new(files, accountFiles, time);

    // A legacy password would become a pending administrator. Inspecting it needs no migration.
    public bool CheckSetup()
    {
        if (Directory.Exists(files.FolderPath))
            files.CheckAccess();
        if (Directory.Exists(accountFiles.FolderPath))
            accountFiles.CheckAccess();
        return Accounts.NeedsSetup();
    }

    public int Initialize(int port, int days = DefaultDays, string[]? names = null)
    {
        files.Create();
        management.Create();
        clients.Create();
        published.Create();
        accountFiles.Create();
        alerts.Create();
        using var guard = files.Lock();
        if (files.Exists(IdentityFile) || files.ClientFiles().Any() || clients.ClientFiles().Any())
            throw new CollectorException("Already initialized. Existing server keys have been preserved.");
        if (port == 0)
        {
            using var socket = new UdpClient(new IPEndPoint(IPAddress.Any, 0));
            port = ((IPEndPoint)socket.Client.LocalEndPoint!).Port;
        }

        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        files.Write(CertificateFile, SelfSigned(time.GetUtcNow(), days, names ?? []));
        files.Write(IdentityFile, JsonSerializer.SerializeToUtf8Bytes(new Identity(port, ecdh.ExportPkcs8PrivateKey())));
        return port;
    }

    private Identity ReadIdentity()
    {
        files.Check();
        return ReadIdentityFile();
    }

    // Callers that change the reporting identity or issue a key check the folder, then lock before reading.
    private Identity ReadIdentityFile()
    {
        if (!files.Exists(IdentityFile))
            throw new CollectorException("Run init first.");
        var identity = JsonSerializer.Deserialize<Identity>(files.Read(IdentityFile), JsonSerializerOptions.Strict);
        return identity is { Port: > 0 and <= 65535 } ? identity :
            throw new CollectorException("Invalid collector identity. Restore it from backup.");
    }

    public (int Port, byte[] ServerPkcs8) Settings()
    {
        var identity = ReadIdentity();
        return (identity.Port, identity.ServerPkcs8);
    }

    // The active leaf certificate with its private key.
    public X509Certificate2 LoadCertificate()
    {
        var identity = LoadIdentity();
        foreach (var certificate in identity.Skip(1)) certificate.Dispose();
        return identity[0];
    }

    public string IssueKey(string? label = null)
    {
        if (label != null && !Protocol.IsValid(label, MaxLabel))
            throw new CollectorException($"Use a label of at most {MaxLabel} printable characters.");
        files.Check();
        using var guard = files.Lock();
        using var ecdh = ECDiffieHellman.Create();
        ecdh.ImportPkcs8PrivateKey(ReadIdentityFile().ServerPkcs8, out _);
        var now = time.GetUtcNow();
        foreach (var client in Clients())
            if (client.Access.PendingUntil <= now)
                clients.Delete(FileName(client.Id));

        var id = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));
        byte[] token = RandomNumberGenerator.GetBytes(32);
        var access = new Access(SHA256.HashData(token), now.AddMinutes(15));
        byte[] spki = ecdh.ExportSubjectPublicKeyInfo();
        Save(new(id, access, null, null, null, [], ReportingKey: Fingerprint(spki), Label: label));
        return $"fac1.{Base64Url.EncodeToString(spki)}.{id}.{Base64Url.EncodeToString(token)}";
    }

    public const int MaxLabel = 64;

    // Sets or clears the label shown with the rows of a client.
    public void SetLabel(string id, string? label)
    {
        if (label != null && !Protocol.IsValid(label, MaxLabel))
            throw new CollectorException($"Use a label of at most {MaxLabel} printable characters.");
        ReadIdentity();
        using var guard = files.Lock();
        if (ReadClient(FileName(id)) is not { } client)
            throw new CollectorException("Unknown client ID.");
        Save(client with { Label = label });
        Publish(id);
    }

    public void Revoke(string id) => TryRevoke(id, expectedPaired: null);

    // Dashboard confirmations apply only to the pairing state shown to the operator.
    // The CLI can also finish a partial deletion after the client record is gone.
    public bool TryRevoke(string id, bool? expectedPaired)
    {
        ReadIdentity();
        using var guard = files.Lock();
        string name = FileName(id);
        string queue = QueueName(id);
        if (expectedPaired is bool paired &&
            (ReadClient(name) is not { } client || (client.Access.PendingUntil == null) != paired))
            return false;
        // A previous attempt may have removed access before a row or queue deletion failed.
        if (!clients.Exists(name) && !published.Exists(name) && !files.Exists(queue))
            throw new CollectorException("Unknown client ID.");
        clients.Delete(name);
        lock (cacheLock) keys.Remove(id);
        published.Delete(name);
        CompatibleState.Delete(files, queue);
        return true;
    }

    public string Status()
    {
        var text = new StringBuilder().AppendLine($"UDP port: {ReadIdentity().Port}");
        var keyring = ReportingKeys().Keys;
        string current = keyring[0].Fingerprint;
        text.AppendLine($"Reporting key SHA256: {current}");
        if (keyring.Count > 1)
            text.AppendLine($"Previous reporting key SHA256: {keyring[1].Fingerprint} (accepted until retired)");
        text.AppendLine($"Dashboard auth mode: {DashboardAuth()}");
        text.AppendLine($"Dashboard actions: {(DashboardActions() ? "on" : "off")}");
        text.AppendLine($"Dashboard address for passkeys: {ReadPreferences().DashboardOrigin ?? "not set"}");
        text.AppendLine($"Dashboard users: {Accounts.List().Count}");
        text.Append(DescribeUpdates(Updates(), FastACME.Updates.UpdateState.InstalledCollector));
        text.Append(CertificateStatus());
        if (HasManagementKey)
            text.AppendLine("Management key: present (run manage-key to show it)");
        else if (SignsOffline)
            text.AppendLine("Management key: public key only, commands are signed offline");
        foreach (var name in clients.ClientFiles().Order(StringComparer.Ordinal))
        {
            if (ReadClient(name) is not { } client)
            {
                text.AppendLine($"{ClientId(name)}  missing or invalid client state");
                continue;
            }
            var status = client.Access.PendingUntil is { } until
                ? (until <= time.GetUtcNow() ? "expired" : $"pending until {until:O}")
                : $"paired, {client.Snapshot!.Certificates.Length} certificates, last updated {client.ReceivedAt:O}";
            if (client.Snapshot is { } snapshot)
            {
                int hidden = snapshot.Certificates.Length - client.CompatibleCertificates().Count();
                if (hidden > 0)
                    status += $", {hidden} hidden due to legacy website names (run show {client.Id})";
            }
            if (client.Label != null)
                status = $"\"{Protocol.Printable(client.Label)}\", {status}";
            if (keyring.Count > 1 && client.ReportingKey != current)
                status += ", previous reporting key";
            if (client.Managed is { } managed)
            {
                status += $", last v2 contact {managed.SeenAt:O}";
                if (!client.LastContactWasV2())
                    status += ", capabilities unconfirmed after v1 report";
                else if (managed.Capabilities.Length > 0)
                    status += $", managed ({List(managed.Capabilities)})";
            }
            if (ReadableQueue(client.Id) == null)
                status += $", invalid command queue (run show {client.Id})";
            text.AppendLine($"{client.Id}  {status}");
        }
        return text.ToString();
    }

    // Random UDP packets never cause a file lookup using a caller-supplied path.
    // Cache only access keys. Reload new IDs periodically to see separate CLI processes.
    public byte[]? GetKey(string id)
    {
        lock (cacheLock)
        {
            if (Stopwatch.GetTimestamp() >= nextRefresh)
            {
                nextRefresh = Stopwatch.GetTimestamp() + Stopwatch.Frequency;
                var refreshed = new Dictionary<string, Access>();
                foreach (var name in clients.ClientFiles())
                {
                    string clientId = ClientId(name);
                    if (keys.TryGetValue(clientId, out var access) && access.PendingUntil == null)
                        refreshed.Add(clientId, access);
                    else if (ReadClient(name) is { } client)
                        refreshed.Add(client.Id, client.Access);
                }
                keys = refreshed;
            }
            if (!keys.TryGetValue(id, out var key) || key.PendingUntil <= time.GetUtcNow())
                return null;
            return (byte[])key.Secret.Clone();
        }
    }

    // Shared secret of an enrolled client and its transfer time requirement. The caller zeroes the secret.
    public (byte[] Secret, bool TimeRequired)? Lookup(string id)
    {
        lock (cacheLock)
        {
            return GetKey(id) is { } secret ? (secret, keys[id].Timed) : null;
        }
    }

    // Reporting keys, current first. Reloaded at most once per second when the identity files change.
    public ReportingKeys ReportingKeys() => ReportingKeys(refresh: false);

    private ReportingKeys ReportingKeys(bool refresh)
    {
        lock (keyLock)
        {
            if (!refresh && reportingKeys != null && Stopwatch.GetTimestamp() < nextKeyCheck)
                return reportingKeys;
            nextKeyCheck = Stopwatch.GetTimestamp() + Stopwatch.Frequency;
            var stamps = (files.Stamp(IdentityFile), files.Stamp(PreviousIdentityFile));
            if (!refresh && reportingKeys != null && stamps == reportingStamps)
                return reportingKeys;
            var list = new List<(ECDiffieHellman, string)> { Key(ReadIdentity().ServerPkcs8) };
            if (ReadPrevious() is { } previous)
                list.Add(Key(previous.ServerPkcs8));
            (reportingKeys, reportingStamps) = (new ReportingKeys(list), stamps);
            return reportingKeys;
        }

        static (ECDiffieHellman, string) Key(byte[] pkcs8)
        {
            var key = ECDiffieHellman.Create();
            key.ImportPkcs8PrivateKey(pkcs8, out int read);
            if (read != pkcs8.Length) throw new CollectorException("Invalid collector identity. Restore it from backup.");
            FastACME.Reporting.ReportCipher.Point(key); // P-256 only.
            return (key, Fingerprint(key.ExportSubjectPublicKeyInfo()));
        }
    }

    private PreviousIdentity? ReadPrevious()
    {
        try
        {
            return JsonSerializer.Deserialize<PreviousIdentity>(files.Read(PreviousIdentityFile),
                JsonSerializerOptions.Strict) ?? throw new CollectorException("Invalid previous reporting key.");
        }
        catch (FileNotFoundException)
        {
            return null;
        }
        catch (JsonException)
        {
            throw new CollectorException("Invalid previous reporting key. Restore it from backup.");
        }
    }

    internal static string Fingerprint(byte[] spki) => Convert.ToHexString(SHA256.HashData(spki));

    // Starts a reporting key rotation. Both keys decrypt requests until the previous key is retired.
    public string RotateReportingKey()
    {
        files.Check();
        using var guard = files.Lock();
        var identity = ReadIdentityFile();
        if (files.Exists(PreviousIdentityFile))
            throw new CollectorException("The previous reporting key is still accepted. Move the remaining " +
                "clients, then run rotate-reporting-key --retire before the next rotation.");
        using var replacement = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var old = ECDiffieHellman.Create();
        old.ImportPkcs8PrivateKey(identity.ServerPkcs8, out _);
        files.Write(PreviousIdentityFile, JsonSerializer.SerializeToUtf8Bytes(
            new PreviousIdentity(identity.ServerPkcs8, time.GetUtcNow())));
        files.Write(IdentityFile, JsonSerializer.SerializeToUtf8Bytes(
            identity with { ServerPkcs8 = replacement.ExportPkcs8PrivateKey() }));
        lock (keyLock) reportingKeys = null;
        return $"New reporting key SHA256: {Fingerprint(replacement.ExportSubjectPublicKeyInfo())}{Environment.NewLine}" +
            $"Previous reporting key SHA256: {Fingerprint(old.ExportSubjectPublicKeyInfo())}{Environment.NewLine}";
    }

    // Ends a rotation. Clients that have not used the current key since the rotation can no longer report.
    public string RetireReportingKey(bool force)
    {
        files.Check();
        using var guard = files.Lock();
        // A different process may have rotated since the last listener refresh.
        var active = ReportingKeys(refresh: true).Keys;
        if (active.Count < 2)
            throw new CollectorException("No reporting key rotation is in progress.");
        string current = active[0].Fingerprint;
        var now = time.GetUtcNow();
        var waiting = Clients().Where(c => c.ReportingKey != current && !(c.Access.PendingUntil <= now))
            .Select(c => c.Id).Order(StringComparer.Ordinal).ToList();
        if (waiting.Count > 0 && !force)
            throw new CollectorException($"{waiting.Count} client(s) have not used the new reporting key: " +
                $"{string.Join(", ", waiting)}. Pair them again or revoke them, or add --force.");
        files.Delete(PreviousIdentityFile);
        lock (keyLock) reportingKeys = null;
        return waiting.Count == 0 ? "Previous reporting key retired." + Environment.NewLine
            : $"Previous reporting key retired. {waiting.Count} client(s) must be paired again: " +
              string.Join(", ", waiting) + Environment.NewLine;
    }

    // The listener authenticates fragments with GetKey before reassembly. Recheck
    // authorization under the process-shared lock before publishing a snapshot.
    public Outcome? Handle(SignedRequest request) =>
        request.Version == 1 ? AcceptReport(request) : AcceptManaged(request);

    // Version 1 entry point without transfer details, for callers that already decrypted a request.
    public bool Accept(string id, byte[] publicKey, byte[] signature, byte[] body) =>
        AcceptReport(new SignedRequest(id, 1, publicKey, signature, body))?.Accepted == true;

    private Outcome? AcceptReport(SignedRequest request)
    {
        string id = request.ClientId;
        if (!Signed(id, request.PublicKey, request.Signature, request.Body))
            return Refused(request, Protocol.Signature, "invalid signature");
        if (Protocol.Parse(id, request.Body) is not { } report)
            return Refused(request, Protocol.Invalid, "invalid report");

        using var guard = files.Lock();
        var now = time.GetUtcNow();
        var client = ReadClient(FileName(id));
        if (Refusal(client, request.PublicKey, report.ReportedAt, report.Nonce, now) is { } refusal)
            return Refused(request, refusal.Code, refusal.Text);
        Save(Accepted(client!, request) with
        {
            Snapshot = report,
            ReceivedAt = now,
            Nonces = client!.Nonces.Append(report.Nonce).TakeLast(64).ToArray()
        });
        TryPublish(id);
        Log?.Invoke($"Report accepted from {id}: {report.Certificates.Length} certificates.", id);
        return new(true, NewReportingKey(request) is { } key
            ? Protocol.Encode(new StatusBody("ok", ReportingKey: key)) : null);
    }

    // Client state common to every accepted request of either version.
    private static Client Accepted(Client client, SignedRequest request) => client with
    {
        Access = client.Access with { PendingUntil = null, Timed = client.Access.Timed || request.Timed },
        PublicKey = request.PublicKey,
        ReportingKey = request.ReportingKey ?? client.ReportingKey
    };

    // The current reporting key in base64url when the request used the previous key, otherwise null.
    private string? NewReportingKey(SignedRequest request)
    {
        var current = ReportingKeys().Keys[0];
        return request.ReportingKey == null || request.ReportingKey == current.Fingerprint ? null
            : Base64Url.EncodeToString(current.Key.ExportSubjectPublicKeyInfo());
    }

    private static bool Signed(string id, byte[] publicKey, byte[] signature, byte[] body) =>
        body.Length <= Protocol.MaxBodyBytes && publicKey.Length == 91 && signature.Length == 64 &&
        Protocol.Decode(id, 16) != null && Protocol.Verify(publicKey, signature, body);

    // Returns the reason code and log text for a refused signed request, or null when it is acceptable.
    // An unknown client has no code, because nothing is sent to it.
    private static (string? Code, string Text)? Refusal(Client? client, byte[] publicKey, DateTimeOffset reportedAt,
        string nonce, DateTimeOffset now)
    {
        if (client == null) return (null, "unknown client");
        if (client.Access.PendingUntil <= now) return (Protocol.Expired, "pairing key expired");
        if (client.PublicKey != null && !client.PublicKey.AsSpan().SequenceEqual(publicKey))
            return (Protocol.Signature, "signing key mismatch");
        if ((reportedAt - now).Duration() > Protocol.ClockSkew)
            return (Protocol.Clock, "clock difference above five minutes");
        if (reportedAt <= client.Snapshot?.ReportedAt || reportedAt <= client.Watermark)
            return (Protocol.Stale, "timestamp not newer than the last accepted request");
        return client.Nonces.Contains(nonce) ? (Protocol.Duplicate, "repeated nonce") : null;
    }

    // Callers hold a valid client secret, so the sender may learn the reason code. A version 2
    // refusal is answered only when the body carries a valid reply key.
    private Outcome? Refused(SignedRequest request, string? code, string reason)
    {
        Log?.Invoke($"Request rejected from {request.ClientId}: {reason}.", request.ClientId);
        if (code != null)
            RequestRefused?.Invoke(request.ClientId, code);
        if (code == null)
            return null;
        if (request.Version == 1)
            return new(false, Protocol.Encode(new StatusBody("rejected", code)));
        return Protocol.ReplyKey(request.Body) is { } replyKey
            ? new(false, Protocol.Encode(new ReplyBody("rejected", [], code)), replyKey) : null;
    }

    // Rows of every client in a stable order. Client files are parsed again only when they change.
    public IReadOnlyList<DashboardRow> Rows()
    {
        lock (rowLock)
            return Cached(rowCache, clients, name => ReadClient(name) is { } client ? ClientRows(client).ToArray() : []);
    }

    private static IEnumerable<DashboardRow> ClientRows(Client client)
    {
        if (client.Snapshot is not { } snapshot || client.ReceivedAt is not { } updated)
            yield break;
        foreach (var cert in client.CompatibleCertificates())
            yield return new(cert.Website, cert.ExpiresAt.ToUniversalTime(), updated.ToUniversalTime(),
                cert.CertificateType, cert.ChallengeType, snapshot.FastAcmeVersion, client.Id, client.Label, cert.Lifetime());
    }

    // Rows published for the read API. They hold no key material, so the API process needs
    // no access to client secrets. A missing or invalid file contributes no rows.
    public IReadOnlyList<DashboardRow> PublishedRows()
    {
        if (!Directory.Exists(published.FolderPath))
            return [];
        published.Check();
        lock (rowLock)
            return Cached(publishedCache, published, name =>
            {
                try
                {
                    var file = JsonSerializer.Deserialize<DashboardRow[]>(published.Read(name), JsonSerializerOptions.Strict);
                    return file != null && file.All(row => row != null && row.ClientId == ClientId(name))
                        ? file.Select(row => row with
                        {
                            ExpiresAt = row.ExpiresAt.ToUniversalTime(),
                            LastUpdated = row.LastUpdated.ToUniversalTime()
                        }).ToArray() : [];
                }
                catch (Exception e) when (e is JsonException or FileNotFoundException)
                {
                    return []; // Skip a file that is being replaced or was removed with its client.
                }
            });
    }

    // Reads each client file of a folder through a cache keyed on modification time and size.
    // Callers hold rowLock.
    private static List<DashboardRow> Cached(Dictionary<string, ((DateTime, long) Stamp, DashboardRow[] Rows)> cache,
        StateFiles folder, Func<string, DashboardRow[]> read)
    {
        var rows = new List<DashboardRow>();
        var seen = new HashSet<string>();
        foreach (var name in folder.ClientFiles())
        {
            seen.Add(name);
            var stamp = folder.Stamp(name);
            if (!cache.TryGetValue(name, out var entry) || entry.Stamp != stamp)
            {
                var fresh = read(name);
                entry = (folder.StableStamp(name, stamp), fresh);
                cache[name] = entry;
            }
            rows.AddRange(entry.Rows);
        }
        foreach (var name in cache.Keys.Where(name => !seen.Contains(name)).ToList())
            cache.Remove(name);
        return rows.OrderBy(r => r.Website, StringComparer.OrdinalIgnoreCase)
            .ThenBy(r => r.Website, StringComparer.Ordinal)
            .ThenBy(r => r.ClientId, StringComparer.Ordinal)
            .ThenBy(r => r.ExpiresAt).ThenBy(r => r.CertificateType, StringComparer.Ordinal)
            .ThenBy(r => r.ChallengeType, StringComparer.Ordinal).ToList();
    }

    // Writes the published rows of one client. Callers hold the state lock.
    private void Publish(string id)
    {
        var client = ReadClient(FileName(id));
        if (client?.Snapshot == null)
            published.Delete(FileName(id));
        else
            published.Write(FileName(id), JsonSerializer.SerializeToUtf8Bytes(ClientRows(client).ToArray()));
    }

    // A saved report is authoritative even if the separate API copy cannot be written.
    // Remember only IDs. A retry rereads the latest state under the same lock as reports and revocations.
    private void TryPublish(string id)
    {
        try
        {
            Publish(id);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            if (pendingPublications.TryAdd(id, 0))
                Log?.Invoke($"Could not publish API rows for {id} ({e.GetType().Name}). Will retry.", id);
            return;
        }
        if (pendingPublications.TryRemove(id, out _))
            Log?.Invoke($"API rows synchronized for {id}.", id);
    }

    public async Task RetryPublicationsAsync(CancellationToken stopping)
    {
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30), time);
            while (await timer.WaitForNextTickAsync(stopping))
                RetryPublications(stopping);
        }
        catch (OperationCanceledException) when (stopping.IsCancellationRequested) { }
    }

    internal void RetryPublications(CancellationToken stopping)
    {
        foreach (string id in pendingPublications.Keys)
        {
            stopping.ThrowIfCancellationRequested();
            try
            {
                using var guard = files.Lock();
                if (pendingPublications.ContainsKey(id))
                    TryPublish(id);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                Log?.Invoke($"Could not lock the state to retry API publication ({e.GetType().Name}).", null);
                return;
            }
        }
    }

    // Moves files from the layout of earlier versions into their own folders. The command line
    // also moves the management key. The serve process leaves the management folder alone.
    public void Upgrade(bool moveManagementKey)
    {
        if (!Directory.Exists(files.FolderPath))
            return; // Not initialized. The command reports it.
        files.Check();
        clients.Create();
        published.Create();
        if (moveManagementKey)
        {
            management.Create();
            alerts.Create();
        }
        using var guard = files.Lock();
        foreach (var name in files.ClientFiles())
            files.MoveTo(name, clients);
        if (moveManagementKey)
        {
            files.MoveTo(ManagementPublicFile, management);
            files.MoveTo(ManagementKeyFile, management);
        }
        Accounts.Upgrade();
    }

    // Rewrites the published rows of every client and removes rows of removed clients.
    public void PublishAll()
    {
        files.Check();
        using var guard = files.Lock();
        var current = new HashSet<string>();
        foreach (var name in clients.ClientFiles())
        {
            current.Add(name);
            TryPublish(ClientId(name));
        }
        foreach (var name in published.ClientFiles().Where(name => !current.Contains(name)).ToList())
            published.Delete(name);
    }

    // Warnings for files that a network-facing process should not be able to read.
    public IEnumerable<string> ExposureWarnings(bool api)
    {
        if (files.CanRead(ManagementKeyFile))
            yield return "The management key is still in the state folder. Run any command-line command, " +
                "such as status, to move it, then restart the services. See docs/deployment.md.";
        if (management.CanRead(ManagementKeyFile))
            yield return !api && DashboardActions()
                ? "Dashboard actions are on and the management key is readable by this process, so " +
                  "users who know the management passphrase can queue renewals. See docs/dashboard-actions.md."
                : "The management key is readable by this process. See docs/deployment.md to restrict access.";
        else if (!api && DashboardActions())
            yield return "Dashboard actions are on. Administrators can pair, label and revoke hosts and cancel " +
                "commands. See docs/dashboard-actions.md.";
        if (api && clients.HasReadableClients())
            yield return "Client secrets are readable by the API process. See docs/deployment.md to restrict access.";
    }

    private IEnumerable<Client> Clients()
    {
        foreach (var name in clients.ClientFiles())
            if (ReadClient(name) is { } client)
                yield return client;
    }

    private Client? ReadClient(string name)
    {
        try
        {
            var client = JsonSerializer.Deserialize<Client>(clients.Read(name), JsonSerializerOptions.Strict);
            if (client == null || client.Id != ClientId(name) || client.Access.Secret.Length != 32 ||
                client.Nonces.Length > 64)
                return null;
            if (client.Access.PendingUntil != null)
                return client is { PublicKey: null, Snapshot: null, ReceivedAt: null } ? client : null;
            return client is { PublicKey.Length: 91, Snapshot: not null, ReceivedAt: not null } &&
                Protocol.ValidStoredReport(client.Id, client.Snapshot) ? client : null;
        }
        catch (JsonException)
        {
            return null; // Fail closed for the affected client without blocking other clients.
        }
        catch (FileNotFoundException)
        {
            return null; // Concurrent revoke.
        }
    }

    private static string ClientId(string name) => Base64Url.EncodeToString(Convert.FromHexString(name[7..^5]));
    private static string FileName(string id) => $"client-{Convert.ToHexString(Base64Url.DecodeFromChars(id))}.json";

    private void Save(Client client)
    {
        clients.Write(FileName(client.Id), JsonSerializer.SerializeToUtf8Bytes(client));
        lock (cacheLock) keys[client.Id] = client.Access;
    }
}
