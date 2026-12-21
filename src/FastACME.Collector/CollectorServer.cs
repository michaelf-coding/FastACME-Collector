using System.Collections.Concurrent;
using System.Net;
using FastACME.Updates;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Server.Kestrel.Https;

namespace FastACME.Collector;

internal static class CollectorServer
{
    public static WebApplicationBuilder Builder()
    {
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions
        {
            Args = [],
            ContentRootPath = AppContext.BaseDirectory,
            EnvironmentName = Environments.Production
        });
        builder.Logging.ClearProviders();
        builder.Configuration.Sources.Clear();
        builder.WebHost.ConfigureKestrel(server =>
        {
            server.AddServerHeader = false;
            server.Limits.MaxRequestBodySize = 0;
            server.Limits.MaxConcurrentConnections = 64;
            server.Limits.KeepAliveTimeout = TimeSpan.FromSeconds(30);
            server.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(10);
            server.Limits.MaxRequestHeadersTotalSize = 8192;
        });
        return builder;
    }

    // Closes connections from an address that already holds the maximum number of open connections.
    // The trusted proxy carries the requests of many clients and is exempt.
    public static Func<ConnectionDelegate, ConnectionDelegate> PerAddressLimit(int limit = 8, IPAddress? trusted = null)
    {
        var open = new ConcurrentDictionary<IPAddress, int>();
        return next => async connection =>
        {
            if (connection.RemoteEndPoint is not IPEndPoint { Address: var address })
                return;
            if (address.IsIPv4MappedToIPv6)
                address = address.MapToIPv4();
            if (address.Equals(trusted))
            {
                await next(connection);
                return;
            }
            if (open.AddOrUpdate(address, 1, (_, count) => count + 1) > limit)
            {
                Release(open, address);
                return;
            }
            try
            {
                await next(connection);
            }
            finally
            {
                Release(open, address);
            }
        };
    }

    private static void Release(ConcurrentDictionary<IPAddress, int> open, IPAddress address)
    {
        while (true)
        {
            int count = open[address];
            if (count == 1 ? open.TryRemove(new(address, 1)) : open.TryUpdate(address, count - 1, count))
                return;
        }
    }

    // With a certificate source, a renewed or imported certificate is served without restart.
    // The log receives the changes that signed-in users make from the dashboard. The sign-in log
    // receives a message and the client address for every sign-in event.
    public static WebApplication Create(Options options, CollectorStore store, X509Certificate2 certificate,
        CertificateSource? source = null, Action<string, string?>? log = null, TimeProvider? clock = null,
        Action<string, string>? signIns = null, Alerts.IMailTransport? mail = null, UpdateChecker? updates = null, UpdateRequests? install = null)
    {
        var builder = Builder();
        var fixedContext = source == null ? SslStreamCertificateContext.Create(certificate, null, offline: true) : null;
        builder.WebHost.ConfigureKestrel(server => server.Listen(options.WebListen, options.WebPort, endpoint =>
        {
            endpoint.Protocols = HttpProtocols.Http1;
            endpoint.Use(PerAddressLimit(trusted: options.TrustedProxy));
            endpoint.UseHttps(new TlsHandshakeCallbackOptions
            {
                OnConnection = _ => ValueTask.FromResult(new SslServerAuthenticationOptions
                {
                    ServerCertificateContext = source?.Current() ?? fixedContext,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
                })
            });
        }));

        var app = builder.Build();
        app.Run(new DashboardSite(options, store, () => source?.Leaf ?? certificate, log, clock, signIns, mail, updates, install).Handle);
        return app;
    }

    // A listener that remote clients can reach must require a sign-in.
    public static void CheckListener(Options options, CollectorStore store)
    {
        bool password = options.RemoteDashboard || store.DashboardAuth() == "password";
        if (password && !store.Accounts.HasAdministrator())
            throw new CollectorException("Run dashboard-key to create the first administrator before requiring a sign-in.");
        if (!password && !IPAddress.IsLoopback(options.WebListen))
            throw new CollectorException(
                "Non-loopback --web-listen requires password mode. Run dashboard-auth password or add --remote-dashboard.");
        // In local mode every request of a proxy on this host would count as local.
        if (!password && options.TrustedProxy != null)
            throw new CollectorException(
                "--trusted-proxy requires password mode. Run dashboard-auth password or add --remote-dashboard.");
    }
}
