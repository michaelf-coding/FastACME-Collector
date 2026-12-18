using System.Net;
using System.Net.Sockets;
using FastACME.Collector;

// Protocol, header and per-address connection limits of the dashboard listener.
internal static class HttpLimitTests
{
    public static async Task Run(CollectorStore store, string directory)
    {
        using var cert = store.LoadCertificate();
        var options = new Options("serve", directory, null, IPAddress.Loopback, 0, IPAddress.Loopback, 0, false);
        await using var app = CollectorServer.Create(options, store, cert);
        await app.StartAsync();
        var url = new Uri(app.Urls.Single());
        HttpClient Client(IPAddress? source = null, Version? version = null)
        {
            var handler = new SocketsHttpHandler
            {
                UseProxy = false,
                SslOptions = { RemoteCertificateValidationCallback = (_, server, _, _) => cert.Equals(server) }
            };
            if (source != null)
                handler.ConnectCallback = async (context, token) =>
                {
                    var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
                    socket.Bind(new IPEndPoint(source, 0));
                    await socket.ConnectAsync(context.DnsEndPoint, token);
                    return new NetworkStream(socket, ownsSocket: true);
                };
            return new HttpClient(handler)
            {
                BaseAddress = url,
                DefaultRequestVersion = version ?? HttpVersion.Version11,
                DefaultVersionPolicy = version == null ? HttpVersionPolicy.RequestVersionOrLower
                    : HttpVersionPolicy.RequestVersionExact
            };
        }

        using (var client = Client())
        using (var response = await client.GetAsync("/"))
            Check(response.IsSuccessStatusCode &&
                response.Headers.TryGetValues("Strict-Transport-Security", out var hsts) &&
                hsts.Single() == "max-age=31536000", "transport security header");
        using (var http2 = Client(version: HttpVersion.Version20))
        {
            bool refused = false;
            try { (await http2.GetAsync("/")).Dispose(); }
            catch (HttpRequestException) { refused = true; }
            Check(refused, "HTTP/2-only client refused");
        }
        using (var client = Client())
        {
            var request = new HttpRequestMessage(HttpMethod.Get, "/");
            request.Headers.Add("X-Large", new string('a', 9000));
            using var response = await client.SendAsync(request);
            Check(response.StatusCode == HttpStatusCode.RequestHeaderFieldsTooLarge, "header size limit");
        }

        // Eight idle connections from one address fill its share. Another address still connects.
        var held = new List<TcpClient>();
        try
        {
            for (int i = 0; i < 8; ++i)
            {
                var tcp = new TcpClient();
                await tcp.ConnectAsync(url.Host, url.Port);
                held.Add(tcp);
            }
            await Task.Delay(200);
            using (var ninth = new TcpClient())
            {
                await ninth.ConnectAsync(url.Host, url.Port);
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                int read;
                try { read = await ninth.GetStream().ReadAsync(new byte[1], timeout.Token); }
                catch (IOException) { read = 0; } // Some platforms report the close as a reset.
                Check(read == 0, "ninth connection from one address closed");
            }
            using (var other = Client(IPAddress.Parse("127.0.0.2")))
            using (var response = await other.GetAsync("/"))
                Check(response.StatusCode == HttpStatusCode.NotFound || response.IsSuccessStatusCode,
                    "another address still connects");
        }
        finally
        {
            foreach (var tcp in held) tcp.Dispose();
        }
        await Task.Delay(200);
        using (var client = Client())
        using (var response = await client.GetAsync("/"))
            Check(response.IsSuccessStatusCode, "connections released");
        await app.StopAsync();
        Console.WriteLine("Dashboard protocol, header and connection limit tests passed.");
    }

    private static void Check(bool passed, string name)
    {
        if (!passed) throw new Exception($"HTTP limit check failed: {name}");
    }
}
