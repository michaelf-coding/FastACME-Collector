using System.Net;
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
        });
        return builder;
    }

    // With a certificate source, a renewed or imported certificate is served without restart.
    public static WebApplication Create(Options options, CollectorStore store, X509Certificate2 certificate,
        CertificateSource? source = null)
    {
        var builder = Builder();
        var fixedContext = source == null ? SslStreamCertificateContext.Create(certificate, null, offline: true) : null;
        builder.WebHost.ConfigureKestrel(server => server.Listen(options.WebListen, options.WebPort,
            endpoint => endpoint.UseHttps(new TlsHandshakeCallbackOptions
            {
                OnConnection = _ => ValueTask.FromResult(new SslServerAuthenticationOptions
                {
                    ServerCertificateContext = source?.Current() ?? fixedContext,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
                })
            })));

        var app = builder.Build();
        app.Run(async context =>
        {
            var response = context.Response;
            var request = context.Request;
            response.Headers.CacheControl = "no-store";
            response.Headers.Pragma = "no-cache";
            response.Headers.XContentTypeOptions = "nosniff";
            response.Headers.XFrameOptions = "DENY";
            response.Headers["Referrer-Policy"] = "no-referrer";
            response.Headers.ContentSecurityPolicy =
                "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";
            // The launch flag forces password mode. Otherwise the stored mode applies.
            bool password = options.RemoteDashboard || store.PasswordMode;
            if (!HttpMethods.IsGet(request.Method) || request.Path != "/" || (!password && !IsLocal(context)))
            {
                response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }
            if (password && !store.Authenticate(request.Headers.Authorization.ToString()))
            {
                response.Headers.WWWAuthenticate = "Basic realm=\"FastACME Collector\"";
                response.StatusCode = StatusCodes.Status401Unauthorized;
                return;
            }
            response.ContentType = "text/html; charset=utf-8";
            var expires = (source?.Leaf ?? certificate).NotAfter.ToUniversalTime();
            string? notice = expires < DateTime.UtcNow.AddDays(30)
                ? $"The collector's TLS certificate expires on {expires:MMM d, yyyy}. Renew it with renew-cert or import-cert."
                : null;
            await response.WriteAsync(Dashboard.Render(store.Rows(), DateTimeOffset.UtcNow, notice), context.RequestAborted);
        });
        return app;
    }

    // A listener that remote clients can reach must require the dashboard password.
    public static void CheckListener(Options options, CollectorStore store)
    {
        bool password = options.RemoteDashboard || store.DashboardAuth() == "password";
        if (password && !store.HasPassword)
            throw new CollectorException("Run dashboard-key before requiring a dashboard password.");
        if (!password && !IPAddress.IsLoopback(options.WebListen))
            throw new CollectorException(
                "Non-loopback --web-listen requires password mode. Run dashboard-auth password or add --remote-dashboard.");
    }

    private static bool IsLocal(HttpContext context)
    {
        var host = context.Request.Host.Host;
        return context.Connection.RemoteIpAddress is { } remote && IPAddress.IsLoopback(remote) &&
            (host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
             (IPAddress.TryParse(host, out var address) && IPAddress.IsLoopback(address)));
    }
}
