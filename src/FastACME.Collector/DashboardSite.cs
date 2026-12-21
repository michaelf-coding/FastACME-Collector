using System.Buffers.Text;
using System.Globalization;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.WebUtilities;

namespace FastACME.Collector;

// The request handler of the dashboard. By default it serves the certificate table at "/" and
// two icons, and nothing else. With dashboard actions on, signed-in users also get host and
// settings pages and forms that pair, label and revoke hosts, queue or cancel renewals and
// manage email alerts.
internal sealed partial class DashboardSite(Options options, CollectorStore store, Func<X509Certificate2> certificate,
    Action<string, string?>? log = null, TimeProvider? clock = null, Alerts.IMailTransport? mail = null)
{
    // The signed-in user of a request. Binding ties form tokens to this sign-in.
    private sealed record Visitor(string Name, bool Administrator, string Binding);

    private enum Route
    {
        Certificates, Hosts, Host, Settings, Renew, Revoke, Pair, Label, Cancel,
        Alerts, AlertSwitch, AlertRelay, AlertRelayRemove, AlertRules, AlertAdd, AlertRecipient, AlertConfirm,
        AlertResend, AlertTest, AlertRemove
    }

    private const int MaxFormBytes = 8192;
    private const int MaxPassphraseFailures = 5;
    private static readonly TimeSpan PassphrasePause = TimeSpan.FromMinutes(5);
    private static readonly byte[] IconFile = Asset("favicon.ico");
    private static readonly byte[] IconImage = Asset("favicon.svg");

    private static readonly Dictionary<string, string> Confirmations = new()
    {
        ["queued"] = "Renewal request queued. The host receives it with its next poll.",
        ["cancelled"] = "Request cancelled.",
        ["sent"] = "Request cancelled. It was already sent, so the host may still run it.",
        ["closed"] = "The request was already closed.",
        ["revoked"] = "Host revoked.",
        ["withdrawn"] = "Pairing key withdrawn.",
        ["labelled"] = "Label saved.",
        ["alerts-on"] = "Email alerts are on. The collector applies the change within a minute.",
        ["alerts-off"] = "Email alerts are off.",
        ["relay-saved"] = "Mail relay saved. Send a test message from a recipient's page to check it.",
        ["relay-removed"] = "Mail relay removed. Email alerts are off.",
        ["rules-saved"] = "Rules saved.",
        ["recipient-added"] = "Recipient added. Set a mail relay, then send the confirmation code.",
        ["code-sent"] = "Confirmation code sent. It is valid for 24 hours.",
        ["recipient-confirmed"] = "Address confirmed.",
        ["recipient-saved"] = "Choices saved.",
        ["recipient-removed"] = "Recipient removed.",
        ["test-sent"] = "The relay accepted the test message."
    };

    private readonly TimeProvider time = clock ?? TimeProvider.System;
    // Form tokens stay valid until the process ends.
    private readonly byte[] tokenKey = RandomNumberGenerator.GetBytes(32);
    // One key derivation runs at a time. Repeated wrong passphrases pause signing.
    private readonly SemaphoreSlim signing = new(1, 1);
    private readonly object gate = new();
    private int passphraseFailures;
    private DateTimeOffset signingPausedUntil;

    public async Task Handle(HttpContext context)
    {
        var request = context.Request;
        var response = context.Response;
        // The launch flag forces password mode. Otherwise the stored mode applies.
        bool password = options.RemoteDashboard || store.PasswordMode;
        bool actions = store.ActionsMode;
        response.Headers.CacheControl = "no-store";
        response.Headers.Pragma = "no-cache";
        response.Headers.XContentTypeOptions = "nosniff";
        response.Headers.XFrameOptions = "DENY";
        // Browsers omit the origin of a form post under "no-referrer". Forms need it for the origin check.
        response.Headers["Referrer-Policy"] = actions ? "same-origin" : "no-referrer";
        response.Headers.StrictTransportSecurity = "max-age=31536000";
        response.Headers.ContentSecurityPolicy = "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; " +
            $"base-uri 'none'; frame-ancestors 'none'; form-action {(actions ? "'self'" : "'none'")}";

        bool post = HttpMethods.IsPost(request.Method);
        string path = request.Path.Value ?? "";
        if ((!post && !HttpMethods.IsGet(request.Method)) || (!password && !IsLocal(context)))
        {
            response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }
        if (!post && path is "/favicon.ico" or "/favicon.svg")
        {
            byte[] icon = path == "/favicon.ico" ? IconFile : IconImage;
            response.ContentType = path == "/favicon.ico" ? "image/x-icon" : "image/svg+xml";
            response.ContentLength = icon.Length;
            response.Headers.CacheControl = "max-age=86400";
            response.Headers.Remove("Pragma");
            await response.Body.WriteAsync(icon, context.RequestAborted);
            return;
        }
        if (Find(path, post) is not { } route)
        {
            response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }
        // Every known path asks for the password, so the answer does not show whether actions are on.
        var visitor = password ? SignedIn(request) : new Visitor("local", false, "");
        if (visitor == null)
        {
            Challenge(response);
            return;
        }
        var now = time.GetUtcNow();
        if (!actions || !visitor.Administrator)
        {
            if (route != Route.Certificates)
                response.StatusCode = StatusCodes.Status404NotFound;
            else
                await Write(context, Dashboard.Render(store.Rows(), now, CertificateNotice(), options.StaleHours));
            return;
        }

        var notices = new List<Notice>();
        if (!post && Confirmations.TryGetValue(request.Query["done"].ToString(), out var confirmation))
            notices.Add(new(confirmation, "done"));
        if (CertificateNotice() is { } expiring)
            notices.Add(new(expiring));
        var view = new PageView(Token(visitor), now, TimeSpan.FromHours(options.StaleHours), notices);
        try
        {
            if (!post)
                await Get(route, context, view);
            else if (await ReadForm(context, view, route is Route.AlertAdd or Route.AlertRecipient
                ? MaxChoiceBytes : MaxFormBytes) is { } form)
                await Post(route, context, view, visitor, form);
        }
        catch (CollectorException e)
        {
            await Write(context, DashboardPages.Problem(view, "The collector could not complete this request",
                e.Message), StatusCodes.Status500InternalServerError);
        }
    }

    private static Route? Find(string path, bool post) => (path, post) switch
    {
        ("/", false) => Route.Certificates,
        ("/hosts", false) => Route.Hosts,
        ("/host", false) => Route.Host,
        ("/settings", false) => Route.Settings,
        ("/renew", _) => Route.Renew,
        ("/revoke", _) => Route.Revoke,
        ("/pair", _) => Route.Pair,
        ("/label", true) => Route.Label,
        ("/cancel", true) => Route.Cancel,
        ("/alerts", false) => Route.Alerts,
        ("/alerts/add", _) => Route.AlertAdd,
        ("/alerts/recipient", _) => Route.AlertRecipient,
        ("/alerts/switch", true) => Route.AlertSwitch,
        ("/alerts/relay", true) => Route.AlertRelay,
        ("/alerts/relay/remove", true) => Route.AlertRelayRemove,
        ("/alerts/rules", true) => Route.AlertRules,
        ("/alerts/confirm", true) => Route.AlertConfirm,
        ("/alerts/resend", true) => Route.AlertResend,
        ("/alerts/test", true) => Route.AlertTest,
        ("/alerts/remove", true) => Route.AlertRemove,
        _ => null
    };

    // The only place that decides who a request comes from. It returns null for a request that
    // is not signed in.
    private Visitor? SignedIn(HttpRequest request)
    {
        string authorization = request.Headers.Authorization.ToString();
        return store.Authenticate(authorization) ? new("collector", true, authorization) : null;
    }

    private static void Challenge(HttpResponse response)
    {
        response.Headers.WWWAuthenticate = "Basic realm=\"FastACME Collector\"";
        response.Headers.Connection = "close";
        response.StatusCode = StatusCodes.Status401Unauthorized;
    }

    private string Token(Visitor visitor) =>
        Base64Url.EncodeToString(HMACSHA256.HashData(tokenKey, Encoding.UTF8.GetBytes("form\n" + visitor.Binding)));

    private string? CertificateNotice()
    {
        var expires = certificate().NotAfter.ToUniversalTime();
        return expires < DateTime.UtcNow.AddDays(30)
            ? $"The collector's TLS certificate expires on {expires:MMM d, yyyy}. Renew it with renew-cert or import-cert."
            : null;
    }

    private Task Get(Route route, HttpContext context, PageView view)
    {
        if (IsAlertRoute(route))
            return GetAlerts(route, context, view);
        var query = context.Request.Query;
        switch (route)
        {
            case Route.Certificates:
            {
                var entries = Entries(store.Hosts());
                var rows = entries.Select(entry => entry.Row).ToList();
                var quiet = Dashboard.Notices(rows, view.Now, null, view.StaleAfter).Select(text => new Notice(text));
                return Write(context, DashboardPages.Certificates(view with { Notices = [.. view.Notices, .. quiet] }, entries));
            }
            case Route.Hosts:
                // Paired hosts by label, then pairing keys that no host has used yet.
                return Write(context, DashboardPages.Hosts(view, [.. store.Hosts().OrderBy(host => !host.Paired)
                    .ThenBy(host => host.Label == null).ThenBy(host => host.Label, StringComparer.OrdinalIgnoreCase)
                    .ThenBy(host => host.Id, StringComparer.Ordinal).Select(host => new HostEntry(host, OpenRequests(host)))]));
            case Route.Settings:
                return Write(context, DashboardPages.Settings(view, Settings(context.Request)));
            case Route.Pair:
                return Write(context, DashboardPages.Pair(view));
        }

        if (Host(query["client"]) is not { } host)
            return Missing(context, view);
        switch (route)
        {
            case Route.Host:
                return Write(context, DashboardPages.Host(view, host, Entries([host]), store.Commands(host.Id)));
            case Route.Revoke:
                return Write(context, DashboardPages.Revoke(view, host, OpenRequests(host)));
            default:
                string renewal = query["renewal"].ToString();
                var certificates = host.Certificates.Where(c => c.RenewalId == renewal).ToList();
                if (certificates.Count == 0)
                    return Write(context, DashboardPages.Problem(view, "Certificate not found",
                        "The host no longer reports this certificate."), StatusCodes.Status404NotFound);
                return Write(context, DashboardPages.Renew(view, host, renewal, certificates, query["force"] == "1",
                    48, query["from"] == "host", Blocked(host, renewal, KeyState(), store.Commands(host.Id))));
        }
    }

    private async Task Post(Route route, HttpContext context, PageView view, Visitor visitor,
        Dictionary<string, string> form)
    {
        string by = $"by {visitor.Name} from {Remote(context)}";
        if (IsAlertRoute(route))
        {
            await PostAlerts(route, context, view, form, by);
            return;
        }
        if (route == Route.Pair)
        {
            string? label = form.GetValueOrDefault("label")?.Trim() is { Length: > 0 } text ? text : null;
            if (label != null && !Protocol.IsValid(label, CollectorStore.MaxLabel))
            {
                await Write(context, DashboardPages.Pair(view, label,
                    $"Use a label of at most {CollectorStore.MaxLabel} printable characters."), StatusCodes.Status400BadRequest);
                return;
            }
            string key = store.IssueKey(label);
            string issued = key.Split('.')[2];
            log?.Invoke($"Dashboard: pairing key issued for {issued} {by}.", issued);
            await Write(context, DashboardPages.PairingKey(view, label, key, store.ReportingPort(), view.Now.AddMinutes(15)));
            return;
        }

        if (Host(form.GetValueOrDefault("client")) is not { } host)
        {
            await Missing(context, view);
            return;
        }
        string id = host.Id;
        string back = form.GetValueOrDefault("from") == "host" ? $"/host?client={id}&" : "/?";
        switch (route)
        {
            case Route.Label:
            {
                string? label = form.GetValueOrDefault("label")?.Trim() is { Length: > 0 } text ? text : null;
                if (label != null && !Protocol.IsValid(label, CollectorStore.MaxLabel))
                {
                    await Write(context, DashboardPages.Host(view, host, Entries([host]), store.Commands(id),
                        $"Use a label of at most {CollectorStore.MaxLabel} printable characters.", label),
                        StatusCodes.Status400BadRequest);
                    return;
                }
                store.SetLabel(id, label);
                log?.Invoke($"Dashboard: label {(label == null ? "cleared" : "set")} for {id} {by}.", id);
                Redirect(context, $"/host?client={id}&done=labelled");
                return;
            }
            case Route.Revoke:
                store.Revoke(id);
                log?.Invoke($"Dashboard: client {id} revoked {by}.", id);
                Redirect(context, $"/hosts?done={(host.Paired ? "revoked" : "withdrawn")}");
                return;
            case Route.Cancel:
            {
                if (!ulong.TryParse(form.GetValueOrDefault("sequence"), NumberStyles.None, CultureInfo.InvariantCulture,
                        out ulong sequence) || sequence == 0)
                {
                    await Refuse(context, view, StatusCodes.Status400BadRequest);
                    return;
                }
                if (store.Commands(id)?.Any(c => c.Sequence == sequence) != true)
                {
                    await Write(context, DashboardPages.Problem(view, "Request not found",
                        "This request is no longer in the host's queue.", "/hosts"), StatusCodes.Status404NotFound);
                    return;
                }
                bool cancelled = store.CancelCommand(id, sequence, out bool delivered);
                if (cancelled)
                    log?.Invoke($"Dashboard: command {sequence} for {id} cancelled {by}.", id);
                Redirect(context, back + "done=" + (!cancelled ? "closed" : delivered ? "sent" : "cancelled"));
                return;
            }
            default:
                await Renew(context, view, host, form, back, by);
                return;
        }
    }

    private async Task Renew(HttpContext context, PageView view, HostView host, Dictionary<string, string> form,
        string back, string by)
    {
        string id = host.Id;
        string renewal = form.GetValueOrDefault("renewal") ?? "";
        bool force = form.GetValueOrDefault("mode") == "force";
        bool fromHost = form.GetValueOrDefault("from") == "host";
        string passphrase = form.GetValueOrDefault("passphrase") ?? "";
        var certificates = host.Certificates.Where(c => c.RenewalId == renewal).ToList();
        if (certificates.Count == 0)
        {
            await Write(context, DashboardPages.Problem(view, "Certificate not found",
                "The host no longer reports this certificate."), StatusCodes.Status404NotFound);
            return;
        }
        bool validHours = int.TryParse(form.GetValueOrDefault("ttl"), NumberStyles.None, CultureInfo.InvariantCulture,
            out int hours) && hours is >= 1 and <= 720;
        Task Again(string? error, int status, string? blocked = null) => Write(context, DashboardPages.Renew(view, host,
            renewal, certificates, force, validHours ? hours : 48, fromHost, blocked, error), status);

        if (Blocked(host, renewal, KeyState(), store.Commands(id)) is { } blocked)
        {
            await Again(null, StatusCodes.Status409Conflict, blocked);
            return;
        }
        if (!validHours)
        {
            await Again("Enter a number of hours from 1 to 720.", StatusCodes.Status400BadRequest);
            return;
        }
        if (passphrase.Length == 0)
        {
            await Again("Enter the management passphrase.", StatusCodes.Status400BadRequest);
            return;
        }
        if (!await signing.WaitAsync(TimeSpan.FromSeconds(10), context.RequestAborted))
        {
            await Again("The collector is signing another request. Try again.", StatusCodes.Status503ServiceUnavailable);
            return;
        }
        QueuedCommand queued;
        try
        {
            bool paused;
            lock (gate) paused = signingPausedUntil > time.GetUtcNow();
            if (paused)
            {
                await Again("Too many wrong passphrases. Signing from the dashboard is paused for a few minutes. " +
                    "The command line still works.", StatusCodes.Status429TooManyRequests);
                return;
            }
            // Key derivation is slow by design, so it runs off the request thread.
            queued = await Task.Run(() => store.QueueCommand(id, "renew", renewal, passphrase, force,
                lifetime: TimeSpan.FromHours(hours)));
            lock (gate) passphraseFailures = 0;
        }
        catch (PassphraseException)
        {
            bool paused;
            lock (gate)
            {
                paused = ++passphraseFailures >= MaxPassphraseFailures;
                if (paused)
                    (passphraseFailures, signingPausedUntil) = (0, time.GetUtcNow() + PassphrasePause);
            }
            log?.Invoke($"Dashboard: wrong management passphrase {by}." +
                (paused ? $" Signing from the dashboard is paused for {PassphrasePause.TotalMinutes:0} minutes." : ""), null);
            await Again("The management passphrase is not correct.", StatusCodes.Status403Forbidden);
            return;
        }
        catch (CollectorException e)
        {
            await Again(e.Message, StatusCodes.Status409Conflict);
            return;
        }
        finally
        {
            signing.Release();
        }
        log?.Invoke($"Dashboard: command {queued.Sequence} (renew{(force ? ", forced" : "")}) queued for {id} {by}.", id);
        Redirect(context, back + "done=queued");
    }

    // Reads a form post after checking that it comes from a page of this dashboard. A refused
    // post is answered here and null is returned.
    private async Task<Dictionary<string, string>?> ReadForm(HttpContext context, PageView view, int maxBytes)
    {
        var request = context.Request;
        string origin = request.Headers.Origin.ToString();
        string site = request.Headers["Sec-Fetch-Site"].ToString();
        if (!string.Equals(origin, $"https://{request.Host.Value}", StringComparison.OrdinalIgnoreCase) ||
            (site.Length > 0 && site != "same-origin"))
        {
            log?.Invoke($"Dashboard: form post refused from {Remote(context)}: not sent by this dashboard.", null);
            await Refuse(context, view, StatusCodes.Status403Forbidden);
            return null;
        }
        if (request.ContentType?.Split(';')[0].Trim().Equals("application/x-www-form-urlencoded",
                StringComparison.OrdinalIgnoreCase) != true || request.ContentLength is not >= 0 ||
            request.ContentLength > maxBytes)
        {
            await Refuse(context, view, request.ContentLength > maxBytes
                ? StatusCodes.Status413PayloadTooLarge : StatusCodes.Status400BadRequest);
            return null;
        }
        // The listener accepts no request bodies. A form post raises the limit for itself.
        if (context.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit)
            limit.MaxRequestBodySize = maxBytes;
        byte[] body = new byte[(int)request.ContentLength.Value];
        try
        {
            await request.Body.ReadExactlyAsync(body, context.RequestAborted);
        }
        catch (Exception e) when (e is EndOfStreamException or BadHttpRequestException)
        {
            await Refuse(context, view, StatusCodes.Status400BadRequest);
            return null;
        }
        var form = new Dictionary<string, string>();
        foreach (var (name, values) in QueryHelpers.ParseQuery(Encoding.UTF8.GetString(body)))
            if (values.Count == 1)
                form[name] = values[0] ?? "";
        CryptographicOperations.ZeroMemory(body);
        byte[] expected = Encoding.ASCII.GetBytes(view.Token);
        if (!CryptographicOperations.FixedTimeEquals(expected, Encoding.UTF8.GetBytes(form.GetValueOrDefault("csrf") ?? "")))
        {
            log?.Invoke($"Dashboard: form post refused from {Remote(context)}: form token mismatch.", null);
            await Refuse(context, view, StatusCodes.Status403Forbidden);
            return null;
        }
        return form;
    }

    private static Task Refuse(HttpContext context, PageView view, int status) => Write(context,
        DashboardPages.Problem(view, "This form could not be accepted",
            "The page it was sent from has expired, or the request did not come from this dashboard. " +
            "Open the page again and retry."), status);

    private static Task Missing(HttpContext context, PageView view) => Write(context,
        DashboardPages.Problem(view, "Host not found", "This host is not paired with the collector. It may have " +
            "been revoked.", "/hosts"), StatusCodes.Status404NotFound);

    private HostView? Host(string? id) => Protocol.Decode(id, 16) != null ? store.Host(id!) : null;

    // "present" when this process can use the management key, "offline" when commands are
    // signed on another machine, otherwise "missing".
    private string KeyState() => store.HasManagementKey ? "present" : store.SignsOffline ? "offline" : "missing";

    // Why the dashboard cannot queue a renewal for this certificate, or null when it can.
    private static string? Blocked(HostView host, string? renewalId, string keyState,
        IReadOnlyList<QueuedCommand>? commands)
    {
        if (!host.Managed || renewalId == null)
            return "This host has not turned on remote management.";
        if (!host.Confirmed)
            return "The latest report did not confirm this host's management settings. Wait for its next report.";
        if (!host.Allows("renew"))
            return "This host has not allowed remote renewal.";
        if (keyState != "present")
            return keyState == "offline"
                ? "This collector signs requests offline. Use command renew --export and sign-command."
                : "The management key is not available to the dashboard. See Settings.";
        if (commands == null)
            return "The request queue of this host cannot be read.";
        return commands.Any(c => c is { Outcome: null, Action: "renew" } && c.RenewalId == renewalId)
            ? "A renewal request for this certificate is already open. Cancel it or wait for its result."
            : null;
    }

    // Certificate rows of the given hosts, soonest expiry first, with the state of each renewal.
    private List<CertificateEntry> Entries(IEnumerable<HostView> hosts)
    {
        string keyState = KeyState();
        var entries = new List<CertificateEntry>();
        foreach (var host in hosts)
        {
            if (host.ReceivedAt is not { } received)
                continue;
            IReadOnlyList<QueuedCommand>? commands = host.Managed ? store.Commands(host.Id) : [];
            foreach (var row in host.Certificates)
            {
                var open = row.RenewalId == null ? null : commands?.FirstOrDefault(c =>
                    c is { Outcome: null, Action: "renew" } && c.RenewalId == row.RenewalId);
                entries.Add(new(new(row.Website, row.ExpiresAt.ToUniversalTime(), received.ToUniversalTime(),
                        row.CertificateType, row.ChallengeType, host.FastAcmeVersion ?? "", host.Id, host.Label),
                    row.RenewalId, open, open != null ? null : Blocked(host, row.RenewalId, keyState, commands)));
            }
        }
        return [.. entries.OrderBy(e => e.Row.ExpiresAt).ThenBy(e => e.Row.Website, StringComparer.OrdinalIgnoreCase)
            .ThenBy(e => e.Row.Website, StringComparer.Ordinal).ThenBy(e => e.Row.ClientId, StringComparer.Ordinal)];
    }

    private int OpenRequests(HostView host) =>
        host.Managed ? store.Commands(host.Id)?.Count(c => c.Outcome == null) ?? 0 : 0;

    private SettingsView Settings(HttpRequest request)
    {
        var hosts = store.Hosts().Where(host => host.Paired).ToList();
        var (current, previous) = store.ReportingFingerprints();
        return new(new IPEndPoint(options.Listen, options.Port == 0 ? store.ReportingPort() : options.Port).ToString(),
            current, previous, hosts.Count, options.StaleHours, $"https://{request.Host.Value}",
            CollectorStore.Facts(certificate()), KeyState(), hosts.Count(host => host.Allows("renew")),
            hosts.Sum(OpenRequests), AlertSummary(), Assembly.GetExecutingAssembly().GetName().Version!.ToString(3));
    }

    private static Task Write(HttpContext context, string html, int status = StatusCodes.Status200OK)
    {
        context.Response.StatusCode = status;
        context.Response.ContentType = "text/html; charset=utf-8";
        return context.Response.WriteAsync(html, context.RequestAborted);
    }

    // Answers a completed form post. Reloading the target does not repeat the post.
    private static void Redirect(HttpContext context, string location)
    {
        context.Response.StatusCode = StatusCodes.Status303SeeOther;
        context.Response.Headers.Location = location;
    }

    private static string Remote(HttpContext context) =>
        context.Connection.RemoteIpAddress is { } address
            ? (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString() : "unknown";

    private static bool IsLocal(HttpContext context)
    {
        var host = context.Request.Host.Host;
        return context.Connection.RemoteIpAddress is { } remote && IPAddress.IsLoopback(remote) &&
            (host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
             (IPAddress.TryParse(host, out var address) && IPAddress.IsLoopback(address)));
    }

    private static byte[] Asset(string name)
    {
        using var stream = typeof(DashboardSite).Assembly.GetManifestResourceStream(name)!;
        byte[] content = new byte[stream.Length];
        stream.ReadExactly(content);
        return content;
    }
}
