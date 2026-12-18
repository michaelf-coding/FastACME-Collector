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

    // Watermark is the timestamp of the latest accepted poll. Managed is present once a
    // client has sent a version 2 request.
    private sealed record Client(string Id, Access Access, byte[]? PublicKey, Report? Snapshot,
        DateTimeOffset? ReceivedAt, string[] Nonces, DateTimeOffset? Watermark = null, Managed? Managed = null);

    private readonly StateFiles files = new(data);
    private readonly TimeProvider time = clock ?? TimeProvider.System;
    private readonly object cacheLock = new();

    // Receives one line per accepted or rejected request and per command event.
    public Action<string>? Log { get; set; }
    private Dictionary<string, Access> keys = new();
    private long nextRefresh;
    private const string IdentityFile = "identity.json";
    private const string CertificateFile = "dashboard.pfx";
    private const string PasswordFile = "dashboard.sha256";

    public int Initialize(int port)
    {
        files.Create();
        using var guard = files.Lock();
        if (files.Exists(IdentityFile) || files.ClientFiles().Any())
            throw new CollectorException("Already initialized. Existing server keys have been preserved.");
        if (port == 0)
        {
            using var socket = new UdpClient(new IPEndPoint(IPAddress.Any, 0));
            port = ((IPEndPoint)socket.Client.LocalEndPoint!).Port;
        }

        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection
        {
            new("1.3.6.1.5.5.7.3.1")
        }, false));
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        names.AddIpAddress(IPAddress.Loopback);
        names.AddIpAddress(IPAddress.IPv6Loopback);
        request.CertificateExtensions.Add(names.Build());
        var now = time.GetUtcNow();
        using var cert = request.CreateSelfSigned(now.AddDays(-1), now.AddYears(5));
        files.Write(CertificateFile, cert.Export(X509ContentType.Pfx));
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
                files.Delete(FileName(client.Id));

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
        if (!files.Exists(name))
            throw new CollectorException("Unknown client ID.");
        files.Delete(name);
        files.Delete(QueueName(id));
        lock (cacheLock) keys.Remove(id);
    }

    public string Status()
    {
        var text = new StringBuilder().AppendLine($"UDP port: {ReadIdentity().Port}");
        using var certificate = LoadCertificate();
        text.AppendLine($"Dashboard certificate SHA256: {certificate.GetCertHashString(HashAlgorithmName.SHA256)}");
        if (HasManagementKey)
            text.AppendLine(ManagementKey().Split(Environment.NewLine)[1]);
        foreach (var name in files.ClientFiles().Order(StringComparer.Ordinal))
        {
            if (ReadClient(name) is not { } client)
            {
                text.AppendLine($"{ClientId(name)}  missing or invalid client state");
                continue;
            }
            var status = client.Access.PendingUntil is { } until
                ? (until <= time.GetUtcNow() ? "expired" : $"pending until {until:O}")
                : $"paired, {client.Snapshot!.Certificates.Length} certificates, last updated {client.ReceivedAt:O}" +
                  (client.Managed is { Capabilities.Length: > 0 } managed
                      ? $", managed ({string.Join(", ", managed.Capabilities)})" : "");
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
        return Convert.TryFromBase64String(authorization[6..], credentials, out int count) &&
            count == credentials.Length && CryptographicOperations.FixedTimeEquals(
                SHA256.HashData(credentials), files.Read(PasswordFile));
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
                foreach (var name in files.ClientFiles())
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
        Log?.Invoke($"Report accepted from {id}: {report.Certificates.Length} certificates.");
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
        Log?.Invoke($"Request rejected from {id}: {reason}.");
        return false;
    }

    public IReadOnlyList<DashboardRow> Rows()
    {
        var rows = new List<DashboardRow>();
        foreach (var client in Clients())
        {
            if (client.Snapshot is not { } snapshot || client.ReceivedAt is not { } updated)
                continue;
            foreach (var cert in snapshot.Certificates)
                rows.Add(new(cert.Website, cert.ExpiresAt, updated, cert.CertificateType,
                    cert.ChallengeType, snapshot.FastAcmeVersion));
        }
        return rows;
    }

    private IEnumerable<Client> Clients()
    {
        foreach (var name in files.ClientFiles())
            if (ReadClient(name) is { } client)
                yield return client;
    }

    private Client? ReadClient(string name)
    {
        try
        {
            var client = JsonSerializer.Deserialize<Client>(files.Read(name), JsonSerializerOptions.Strict);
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
        files.Write(FileName(client.Id), JsonSerializer.SerializeToUtf8Bytes(client));
        lock (cacheLock) keys[client.Id] = client.Access;
    }
}
