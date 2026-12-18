using System.Buffers.Text;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace FastACME.Collector;

internal sealed partial class CollectorStore(string data, TimeProvider? clock = null)
{
    private sealed record Identity(int Port, byte[] ServerPkcs8);
    private sealed record Access(byte[] Secret, DateTimeOffset? PendingUntil);

    // Watermark is the signed timestamp of the latest accepted v2 report or poll.
    private sealed record Client(string Id, Access Access, byte[]? PublicKey, Report? Snapshot,
        DateTimeOffset? ReceivedAt, string[] Nonces, DateTimeOffset? Watermark = null, Managed? Managed = null)
    {
        // Accepted timestamps strictly increase, even when local receipt times coincide.
        public bool LastContactWasV2() => Managed != null && Watermark >= Snapshot?.ReportedAt;
    }

    private readonly StateFiles files = new(data);
    private readonly StateFiles management = new(data, StateFiles.Management);
    private readonly StateFiles clients = new(data, StateFiles.Clients);
    private readonly StateFiles published = new(data, StateFiles.Published);
    private readonly TimeProvider time = clock ?? TimeProvider.System;
    private readonly object cacheLock = new();

    // Idle polls are quiet. Reports, rejections and command events are logged.
    public Action<string, string?>? Log { get; set; }
    private Dictionary<string, Access> keys = new();
    private long nextRefresh;
    private const string IdentityFile = "identity.json";
    private const string CertificateFile = "dashboard.pfx";
    private const string PasswordFile = "dashboard.sha256";

    public int Initialize(int port, int days = DefaultDays, string[]? names = null)
    {
        files.Create();
        management.Create();
        clients.Create();
        published.Create();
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

    public X509Certificate2 LoadCertificate()
    {
        files.Check();
        return X509CertificateLoader.LoadPkcs12(files.Read(CertificateFile), null,
            OperatingSystem.IsWindows() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet);
    }

    public string IssueKey()
    {
        using var ecdh = ECDiffieHellman.Create();
        ecdh.ImportPkcs8PrivateKey(ReadIdentity().ServerPkcs8, out _);
        using var guard = files.Lock();
        var now = time.GetUtcNow();
        foreach (var client in Clients())
            if (client.Access.PendingUntil <= now)
                clients.Delete(FileName(client.Id));

        var id = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));
        byte[] token = RandomNumberGenerator.GetBytes(32);
        var access = new Access(SHA256.HashData(token), now.AddMinutes(15));
        Save(new(id, access, null, null, null, []));
        return $"fac1.{Base64Url.EncodeToString(ecdh.ExportSubjectPublicKeyInfo())}.{id}.{Base64Url.EncodeToString(token)}";
    }

    public void Revoke(string id)
    {
        ReadIdentity();
        using var guard = files.Lock();
        string name = FileName(id);
        if (!clients.Exists(name))
            throw new CollectorException("Unknown client ID.");
        clients.Delete(name);
        published.Delete(name);
        files.Delete(QueueName(id));
        lock (cacheLock) keys.Remove(id);
    }

    public string Status()
    {
        var text = new StringBuilder().AppendLine($"UDP port: {ReadIdentity().Port}");
        text.AppendLine($"Dashboard auth mode: {DashboardAuth()}");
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
            if (client.Managed is { } managed)
            {
                status += $", last v2 contact {managed.SeenAt:O}";
                if (!client.LastContactWasV2())
                    status += ", capabilities unconfirmed after v1 report";
                else if (managed.Capabilities.Length > 0)
                    status += $", managed ({List(managed.Capabilities)})";
            }
            text.AppendLine($"{client.Id}  {status}");
        }
        return text.ToString();
    }

    public string RotatePassword()
    {
        ReadIdentity();
        using var guard = files.Lock();
        var password = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        files.Write(PasswordFile, SHA256.HashData(Encoding.ASCII.GetBytes($"collector:{password}")));
        return password;
    }

    public bool HasPassword => files.Exists(PasswordFile);

    public bool Authenticate(string authorization)
    {
        if (!authorization.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
            return false;
        Span<byte> credentials = stackalloc byte[53]; // "collector:" plus a 43-character password
        try
        {
            return Convert.TryFromBase64String(authorization[6..], credentials, out int count) &&
                count == credentials.Length && CryptographicOperations.FixedTimeEquals(
                    SHA256.HashData(credentials), files.Read(PasswordFile));
        }
        catch (FileNotFoundException)
        {
            return false; // Password mode without a password admits nobody.
        }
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

    // The listener authenticates fragments with GetKey before reassembly. Recheck
    // authorization under the process-shared lock before publishing a snapshot.
    public bool Accept(string id, byte[] publicKey, byte[] signature, byte[] body)
    {
        if (!Signed(id, publicKey, signature, body))
            return Rejected(id, "invalid signature");
        if (Protocol.Parse(id, body) is not { } report)
            return Rejected(id, "invalid report");

        using var guard = files.Lock();
        var now = time.GetUtcNow();
        var client = ReadClient(FileName(id));
        if (Refusal(client, publicKey, report.ReportedAt, report.Nonce, now) is { } reason)
            return Rejected(id, reason);
        Save(client! with
        {
            Access = client.Access with { PendingUntil = null },
            PublicKey = publicKey,
            Snapshot = report,
            ReceivedAt = now,
            Nonces = client.Nonces.Append(report.Nonce).TakeLast(64).ToArray()
        });
        Publish(id);
        Log?.Invoke($"Report accepted from {id}: {report.Certificates.Length} certificates.", id);
        return true;
    }

    private static bool Signed(string id, byte[] publicKey, byte[] signature, byte[] body) =>
        body.Length <= Protocol.MaxBodyBytes && publicKey.Length == 91 && signature.Length == 64 &&
        Protocol.Decode(id, 16) != null && Protocol.Verify(publicKey, signature, body);

    // Returns the reason a signed request is refused, or null when it is acceptable.
    private static string? Refusal(Client? client, byte[] publicKey, DateTimeOffset reportedAt, string nonce,
        DateTimeOffset now)
    {
        if (client == null) return "unknown client";
        if (client.Access.PendingUntil <= now) return "pairing key expired";
        if (client.PublicKey != null && !client.PublicKey.AsSpan().SequenceEqual(publicKey))
            return "signing key mismatch";
        if ((reportedAt - now).Duration() > Protocol.ClockSkew) return "clock difference above five minutes";
        if (reportedAt <= client.Snapshot?.ReportedAt || reportedAt <= client.Watermark)
            return "timestamp not newer than the last accepted request";
        return client.Nonces.Contains(nonce) ? "repeated nonce" : null;
    }

    // Callers hold a valid client secret. The reason never reaches the sender.
    private bool Rejected(string id, string reason)
    {
        Log?.Invoke($"Request rejected from {id}: {reason}.", id);
        return false;
    }

    public IReadOnlyList<DashboardRow> Rows() => Clients().SelectMany(ClientRows).ToList();

    private static IEnumerable<DashboardRow> ClientRows(Client client)
    {
        if (client.Snapshot is not { } snapshot || client.ReceivedAt is not { } updated)
            yield break;
        foreach (var cert in snapshot.Certificates)
            yield return new(cert.Website, cert.ExpiresAt, updated, cert.CertificateType,
                cert.ChallengeType, snapshot.FastAcmeVersion, client.Id);
    }

    // Rows published for the read API. They hold no key material, so the API process needs
    // no access to client secrets. A missing or invalid file contributes no rows.
    public IReadOnlyList<DashboardRow> PublishedRows()
    {
        var rows = new List<DashboardRow>();
        if (!Directory.Exists(published.FolderPath))
            return rows;
        published.Check();
        foreach (var name in published.ClientFiles())
        {
            try
            {
                var file = JsonSerializer.Deserialize<DashboardRow[]>(published.Read(name), JsonSerializerOptions.Strict);
                if (file != null && file.All(row => row != null && row.ClientId == ClientId(name)))
                    rows.AddRange(file);
            }
            catch (Exception e) when (e is JsonException or FileNotFoundException)
            {
                // Skip a file that is being replaced or was removed with its client.
            }
        }
        return rows;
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
            management.Create();
        using var guard = files.Lock();
        foreach (var name in files.ClientFiles())
            files.MoveTo(name, clients);
        if (moveManagementKey)
        {
            files.MoveTo(ManagementPublicFile, management);
            files.MoveTo(ManagementKeyFile, management);
        }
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
            Publish(ClientId(name));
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
            yield return "The management key is readable by this process. See docs/deployment.md to restrict access.";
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
                Protocol.ValidReport(client.Id, client.Snapshot) ? client : null;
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
