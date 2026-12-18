using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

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

    public static WebApplication Create(Options options, CollectorStore store, X509Certificate2 certificate)
    {
        var builder = Builder();
        builder.WebHost.ConfigureKestrel(server => server.Listen(options.WebListen, options.WebPort,
            endpoint => endpoint.UseHttps(tls =>
            {
                tls.ServerCertificate = certificate;
                tls.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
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
            if (!HttpMethods.IsGet(request.Method) || request.Path != "/" ||
                (!options.RemoteDashboard && !IsLocal(context)))
            {
                response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }
            if (options.RemoteDashboard && !store.Authenticate(request.Headers.Authorization.ToString()))
            {
                response.Headers.WWWAuthenticate = "Basic realm=\"FastACME Collector\"";
                response.StatusCode = StatusCodes.Status401Unauthorized;
                return;
            }
            response.ContentType = "text/html; charset=utf-8";
            await response.WriteAsync(Dashboard.Render(store.Rows()), context.RequestAborted);
        });
        return app;
    }

    private static bool IsLocal(HttpContext context)
    {
        var host = context.Request.Host.Host;
        return context.Connection.RemoteIpAddress is { } remote && IPAddress.IsLoopback(remote) &&
            (host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
             (IPAddress.TryParse(host, out var address) && IPAddress.IsLoopback(address)));
    }
}
