using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using FastACME.Collector;

internal static class ApiTests
{
    public static async Task Run(CollectorStore store, DirectoryInfo data)
    {
        foreach (string ip in new[] { "::", "0.0.0.0", "8.8.8.8", "100.128.0.1", "172.32.1.2", "::ffff:192.0.2.1", "2001:db8::1" })
            Check(!ReadApi.PrivateAddress(IPAddress.Parse(ip)), "invalid address " + ip);
        foreach (string ip in new[] { "127.0.0.1", "::1", "10.0.0.1", "172.31.1.2", "192.168.2.1", "fd01::1", "::ffff:100.64.0.1" })
            Check(ReadApi.PrivateAddress(IPAddress.Parse(ip)), "private address " + ip);
        var directory = data.CreateSubdirectory("readers").FullName;
        using var server = store.LoadCertificate();
        using var reader = ReaderCertificate();
        using var unknown = ReaderCertificate();
        using var expired = ReaderCertificate(expired: true);
        using var wrongUsage = ReaderCertificate(wrongUsage: true);
        using var ca = ReaderCertificate(isCa: true);
        using var noSignature = ReaderCertificate(noSignature: true);
        var trust = new ReaderTrust(directory);
        foreach (var denied in new[] { expired, wrongUsage, ca, noSignature })
        {
            File.WriteAllText(Path.Combine(directory, "invalid.crt"), denied.ExportCertificatePem());
            Check(!trust.Trusted(denied), "reader constraints");
        }
        var path = Path.Combine(directory, "reader.crt");
        File.WriteAllText(path, reader.ExportCertificatePem());
        Check(trust.Trusted(reader) && !trust.Trusted(unknown) && !trust.Trusted(null), "exact trust");
        if (!OperatingSystem.IsWindows())
        {
            var mode = File.GetUnixFileMode(path);
            File.SetUnixFileMode(path, mode | UnixFileMode.GroupWrite);
            Check(!new ReaderTrust(directory).Trusted(reader), "group-writable reader file ignored");
            File.SetUnixFileMode(path, mode);
            var folderMode = File.GetUnixFileMode(directory);
            File.SetUnixFileMode(directory, folderMode | UnixFileMode.OtherWrite);
            Check(!new ReaderTrust(directory).FolderTrusted && !new ReaderTrust(directory).Trusted(reader),
                "writable readers folder refused");
            Reject(() => ReadApi.Create(new IPEndPoint(IPAddress.Loopback, 0), server, directory, () => []),
                "API start with a writable readers folder");
            File.SetUnixFileMode(directory, folderMode);
            var lookup = FolderTrust.OwnerLookup;
            try
            {
                FolderTrust.OwnerLookup = file => file == path ? 4_000_000_000u : lookup(file);
                Check(!new ReaderTrust(directory).Trusted(reader) && new ReaderTrust(directory).FolderTrusted,
                    "reader file with a foreign owner ignored");
                FolderTrust.OwnerLookup = file => 4_000_000_000u;
                Check(!new ReaderTrust(directory).FolderTrusted, "readers folder with a foreign owner refused");
                Reject(() => new CollectorStore(Directory.CreateTempSubdirectory("FastACME-Collector-owner-").FullName)
                    .Initialize(0), "state folder with a foreign owner refused");
                FolderTrust.OwnerLookup = file => 0u;
                Check(new ReaderTrust(directory).Trusted(reader), "root-owned reader file trusted");
            }
            finally
            {
                FolderTrust.OwnerLookup = lookup;
            }
            Check(new ReaderTrust(directory).Trusted(reader), "trusted again after restoring permissions");
        }

        var now = DateTimeOffset.UtcNow;
        var row = new DashboardRow("example.org", now.AddDays(31), now, "RSA 2048", "dns-01", "2.5.0", "client");
        DashboardRow[] rows = [row, row with { Website = "EXAMPLE.ORG", ClientId = "second" }, row with { Website = "other.org" }];
        await using var app = ReadApi.Create(new IPEndPoint(IPAddress.Loopback, 0), server, directory, () => rows);
        await app.StartAsync();
        var url = new Uri(new Uri(app.Urls.Single()), "/api/v1/certificates");
        using var valid = Client(url, server, reader);
        using (var all = await valid.GetAsync(""))
        {
            Check(all.IsSuccessStatusCode && all.Headers.CacheControl?.NoStore == true, "trusted all");
            using var result = JsonDocument.Parse(await all.Content.ReadAsByteArrayAsync());
            Check(result.RootElement.GetArrayLength() == 3, "all rows");
            Check(result.RootElement[0].EnumerateObject().Select(x => x.Name).SequenceEqual(
                ["website", "expiresAt", "lastUpdated", "certificateType", "challengeType", "fastAcmeVersion", "clientId",
                    "clientLabel"]), "eight fields");
        }

        using var selected = JsonDocument.Parse(await valid.GetStringAsync("?website=EXample.org"));
        Check(selected.RootElement.GetArrayLength() == 2, "case insensitive all matches");
        Check(selected.RootElement.EnumerateArray().Select(r => r.GetProperty("clientId").GetString()).ToHashSet()
            .SetEquals(["client", "second"]), "reporting client for each row");
        Check(await valid.GetStringAsync("?website=not-found.example") == "[]", "unknown site");
        using var stream = typeof(ApiTests).Assembly.GetManifestResourceStream("vectors.json")!;
        using var vectors = JsonDocument.Parse(stream);
        string[] Websites(string name) => vectors.RootElement.GetProperty(name).Deserialize<string[]>()!;
        var accepted = Websites("websiteAccept");
        rows = [.. accepted.Select(name => row with { Website = name }), row with { Website = "www.example.org" }];
        foreach (string website in accepted)
        {
            using var match = JsonDocument.Parse(await valid.GetStringAsync("?website=" + Uri.EscapeDataString(website)));
            Check(match.RootElement.GetArrayLength() == 1 && match.RootElement[0].GetProperty("website").GetString() == website,
                "exact website match " + website);
        }
        foreach (string website in Websites("websiteReject").Append("127.1"))
        {
            using var rejected = await valid.GetAsync("?website=" + Uri.EscapeDataString(website));
            Check(rejected.StatusCode == HttpStatusCode.BadRequest, "invalid website " + website);
        }
        foreach (var query in new[] { "?website=", "?website=x&website=y", "?website=%20", "?unexpected=x", "?website=x%2Fy", "?website=example.org&extra=x" })
            Check((await valid.GetAsync(query)).StatusCode == HttpStatusCode.BadRequest, "reject " + query);
        Check((await valid.GetAsync("/")).StatusCode == HttpStatusCode.NotFound, "no dashboard");
        Check((await valid.PostAsync("", null)).StatusCode == HttpStatusCode.NotFound, "no writes");

        using var anonymous = Client(url, server, null);
        using var untrusted = Client(url, server, unknown);
        await Denied(anonymous, "anonymous");
        await Denied(untrusted, "untrusted");
        File.Delete(path);
        await Denied(valid, "revocation on open connection");
        File.WriteAllText(path, unknown.ExportCertificatePem());
        using var rotated = Client(url, server, unknown);
        Check((await rotated.GetAsync("")).IsSuccessStatusCode, "hot reload");
        await app.StopAsync();
    }

    private static X509Certificate2 ReaderCertificate(bool expired = false, bool wrongUsage = false,
        bool isCa = false, bool noSignature = false)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest("CN=test-reader", key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(isCa, false, 0, true));
        if (!noSignature)
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection
        {
            new(wrongUsage ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.2")
        }, false));
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-5), DateTimeOffset.UtcNow.AddDays(expired ? -1 : 1));
        return X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pfx), null,
            OperatingSystem.IsWindows() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet);
    }

    private static HttpClient Client(Uri url, X509Certificate2 server, X509Certificate2? reader)
    {
        var handler = new HttpClientHandler
        {
            UseProxy = false,
            ServerCertificateCustomValidationCallback = (_, cert, _, _) =>
                cert != null && cert.RawDataMemory.Span.SequenceEqual(server.RawDataMemory.Span)
        };
        if (reader != null) handler.ClientCertificates.Add(reader);
        return new HttpClient(handler) { BaseAddress = url, Timeout = TimeSpan.FromSeconds(5) };
    }

    private static async Task Denied(HttpClient client, string name)
    {
        try
        {
            using var response = await client.GetAsync("");
            Check(false, $"{name}: expected no HTTP response, received {response.StatusCode}");
        }
        catch (HttpRequestException)
        {
        }
    }

    private static void Check(bool passed, string name) => Test.Check(passed, name);

    private static void Reject(Action operation, string name) => Test.Reject(operation, name);
}
