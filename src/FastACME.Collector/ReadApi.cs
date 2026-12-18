using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;

namespace FastACME.Collector;

internal static class ReadApi
{
    public static async Task RunAsync(IPEndPoint endpoint, X509Certificate2 serverCertificate,
        string readersDirectory, Func<IReadOnlyList<DashboardRow>> getRows, CancellationToken cancellationToken,
        CertificateSource? source = null)
    {
        await using var app = Create(endpoint, serverCertificate, readersDirectory, getRows, source);
        await app.StartAsync(cancellationToken);
        Console.WriteLine($"Read API at https://{endpoint}/api/v1/certificates");
        await app.WaitForShutdownAsync(cancellationToken);
    }

    internal static WebApplication Create(IPEndPoint endpoint, X509Certificate2 serverCertificate,
        string readersDirectory, Func<IReadOnlyList<DashboardRow>> getRows, CertificateSource? source = null)
    {
        if (!PrivateAddress(endpoint.Address))
            throw new CollectorException("API requires an explicit loopback, private or tunnel address.");
        var readers = new ReaderTrust(readersDirectory);
        if (!readers.Available)
            throw new CollectorException("Provide a local, non-linked --readers directory.");
        if (!readers.FolderTrusted)
            throw new CollectorException("The readers directory must be owned by root or the collector account " +
                $"and must not be writable by other accounts: {readersDirectory}");
        var serverContext = SslStreamCertificateContext.Create(serverCertificate, null, offline: true);
        var builder = CollectorServer.Builder();
        builder.WebHost.ConfigureKestrel(server => server.Listen(endpoint, listen =>
        {
            listen.Protocols = HttpProtocols.Http1;
            listen.Use(next => connection =>
                connection.RemoteEndPoint is IPEndPoint peer && PrivateAddress(peer.Address)
                    ? next(connection) : Task.CompletedTask);
            listen.Use(CollectorServer.PerAddressLimit());
            listen.UseHttps(new TlsHandshakeCallbackOptions
            {
                OnConnection = _ => ValueTask.FromResult(new SslServerAuthenticationOptions
                {
                    ServerCertificateContext = source?.Current() ?? serverContext,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    AllowRenegotiation = false,
                    AllowTlsResume = false,
                    ClientCertificateRequired = true,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    CertificateChainPolicy = new X509ChainPolicy
                    {
                        DisableCertificateDownloads = true,
                        RevocationMode = X509RevocationMode.NoCheck,
                        TrustMode = X509ChainTrustMode.CustomRootTrust
                    },
                    // Trust exact operator-selected leaf certificates, never system CAs.
                    RemoteCertificateValidationCallback = (_, cert, _, _) =>
                        readers.Trusted(cert as X509Certificate2)
                })
            });
        }));

        var app = builder.Build();
        app.Run(async context =>
        {
            var request = context.Request;
            var response = context.Response;
            response.Headers.CacheControl = "no-store";
            response.Headers.XContentTypeOptions = "nosniff";
            // Re-evaluate on persistent connections after file removal or expiry.
            if (!readers.Trusted(context.Connection.ClientCertificate))
            {
                context.Abort();
                return;
            }
            if (!HttpMethods.IsGet(request.Method) ||
                !string.Equals(request.Path.Value, "/api/v1/certificates", StringComparison.Ordinal))
            {
                response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }

            string? website = null;
            if (request.QueryString.HasValue)
            {
                var values = request.Query["website"];
                if (request.Query.Count != 1 || values.Count != 1 || !ValidWebsite(values[0]))
                {
                    response.StatusCode = StatusCodes.Status400BadRequest;
                    return;
                }
                website = values[0];
            }
            var rows = getRows();
            await response.WriteAsJsonAsync(website == null ? rows : rows.Where(row =>
                row.Website.Equals(website, StringComparison.OrdinalIgnoreCase)),
                JsonSerializerOptions.Web, context.RequestAborted);
        });
        return app;
    }

    private static bool ValidWebsite(string? website)
    {
        if (string.IsNullOrWhiteSpace(website) || website.Length > 253 || website.Any(char.IsWhiteSpace))
            return false;
        if (website.StartsWith("*.", StringComparison.Ordinal))
            website = website[2..];
        return Uri.CheckHostName(website) != UriHostNameType.Unknown;
    }

    internal static bool PrivateAddress(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();
        if (IPAddress.IsLoopback(address))
            return true;
        byte[] bytes = address.GetAddressBytes();
        return bytes.Length == 16
            ? (bytes[0] & 0xfe) == 0xfc
            : bytes[0] == 10 || (bytes[0] == 172 && bytes[1] is >= 16 and <= 31) ||
              (bytes[0] == 192 && bytes[1] == 168) || (bytes[0] == 100 && bytes[1] is >= 64 and <= 127);
    }
}

// Reader certificates are trusted only from a folder and files that pass the FolderTrust rule.
internal sealed class ReaderTrust(string directory)
{
    private readonly ConcurrentDictionary<string, DateTime> verifiedOwners = new();
    // Certificate bytes of each reader file, keyed on modification time and size. Ownership and
    // permissions are still checked on every call.
    private readonly ConcurrentDictionary<string, (DateTime Modified, long Length, byte[]? Certificate)> parsed = new();

    public bool Available => Directory.Exists(directory) &&
        !File.GetAttributes(directory).HasFlag(FileAttributes.ReparsePoint);

    public bool FolderTrusted => FolderTrust.Trusted(new DirectoryInfo(directory), verifiedOwners);

    public bool Trusted(X509Certificate2? certificate)
    {
        try
        {
            if (certificate == null || !Available || !FolderTrusted)
                return false;
            var now = DateTime.UtcNow;
            if (now < certificate.NotBefore.ToUniversalTime() || now >= certificate.NotAfter.ToUniversalTime() ||
                certificate.Extensions.OfType<X509BasicConstraintsExtension>().Any(b => b.CertificateAuthority) ||
                !certificate.Extensions.OfType<X509KeyUsageExtension>().Any(k =>
                    k.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature)) ||
                !certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().Any(eku =>
                    eku.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == "1.3.6.1.5.5.7.3.2")))
                return false;

            var present = new HashSet<string>();
            bool found = false;
            foreach (string path in Directory.EnumerateFiles(directory, "*.crt"))
            {
                present.Add(path);
                var file = new FileInfo(path);
                if (found || file.Attributes.HasFlag(FileAttributes.ReparsePoint) || file.Length > 32_768 ||
                    !FolderTrust.Trusted(file, verifiedOwners))
                    continue;
                if (!parsed.TryGetValue(path, out var entry) || entry.Modified != file.LastWriteTimeUtc ||
                    entry.Length != file.Length)
                {
                    entry = (file.LastWriteTimeUtc, file.Length, Parse(File.ReadAllText(path)));
                    file.Refresh();
                    // A file replaced while it was read, or changed so recently that a second change
                    // could keep its time stamp, is parsed again on the next call.
                    parsed[path] = entry.Modified == file.LastWriteTimeUtc && entry.Length == file.Length &&
                        now - entry.Modified > TimeSpan.FromSeconds(2) ? entry : (default, -1, entry.Certificate);
                }
                found = entry.Certificate != null && entry.Certificate.AsSpan().SequenceEqual(certificate.RawDataMemory.Span);
            }
            foreach (var path in parsed.Keys.Where(path => !present.Contains(path)))
                parsed.TryRemove(path, out _);
            return found;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException or FormatException)
        {
            // Fail closed while trust files are absent or being replaced.
        }
        return false;
    }

    // DER bytes of a file that holds exactly one PEM certificate, otherwise null.
    private static byte[]? Parse(string text)
    {
        var pem = text.AsSpan().Trim();
        if (!PemEncoding.TryFind(pem, out var block) || pem[block.Location].Length != pem.Length ||
            !pem[block.Label].SequenceEqual("CERTIFICATE"))
            return null;
        try
        {
            return Convert.FromBase64String(pem[block.Base64Data].ToString());
        }
        catch (FormatException)
        {
            return null;
        }
    }
}
