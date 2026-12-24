using System.Buffers.Text;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using FastACME.Updates;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.WebUtilities;

namespace FastACME.Collector;

// The request handler of the dashboard. In local mode it serves the certificate table at "/" to
// this host and nothing else. In password mode people sign in with an account and get host,
// settings and profile pages. Administrators manage users and email alerts. With dashboard actions
// on, they can also pair, label and revoke hosts and queue or cancel renewals.
internal sealed partial class DashboardSite(Options options, CollectorStore store, Func<X509Certificate2> certificate,
    Action<string, string?>? log = null, TimeProvider? clock = null, Action<string, string>? signIns = null,
    Alerts.IMailTransport? mail = null, UpdateChecker? updates = null,
    UpdateRequests? install = null)
{
    // The signed-in user of a request.
    private sealed record Visitor(Account Account, Session Session)
    {
        public string Name => Account.Name;
        public bool Administrator => Account.Administrator;
    }

    private enum Route
    {
        Certificates, Hosts, Host, Settings, Renew, HostUpdates, Rollback, Revoke, Pair, Label, Cancel, Updates, Update,
        SignIn, Code, Recovery, PasskeyOptions, PasskeySignIn, SignOut, Confirm, ConfirmPasskeyOptions, ConfirmPasskey,
        SetupLink, Setup, SetupPassword, SetupSecondStep, SetupApp, SetupPasskeyOptions, SetupPasskey, SetupRecovery, SetupRecoveryFile,
        // The profile and user pages, handled by People.
        Profile, Email, ConfirmEmail, EmailCode, MyAlerts, Password, App, RemoveApp, AddPasskeyOptions, AddPasskey, RenamePasskey, RemovePasskey,
        RecoveryCodes, RecoveryFile, EndSessions, Users, AddUser, ChangeUser,
        // The email alert pages, handled by GetAlerts and PostAlerts.
        Alerts, AlertSwitch, AlertRelay, AlertRelayRemove, AlertRules, AlertAdd, AlertRecipient, AlertConfirm,
        AlertResend, AlertTest, AlertRemove
    }

    // Who may open a page. SignIn pages need no account and Setup pages one that is not complete yet.
    private enum Audience { SignIn, Setup, Everyone, Administrators, Actions }

    private sealed record Page(Route Route, Audience Audience, bool Get = true, bool Post = false);

    private static readonly Dictionary<string, Page> Pages = new(StringComparer.Ordinal)
    {
        ["/"] = new(Route.Certificates, Audience.Everyone),
        ["/hosts"] = new(Route.Hosts, Audience.Everyone),
        ["/host"] = new(Route.Host, Audience.Everyone),
        ["/renew"] = new(Route.Renew, Audience.Actions, Post: true),
        ["/update"] = new(Route.HostUpdates, Audience.Actions, Post: true),
        ["/rollback"] = new(Route.Rollback, Audience.Actions, Post: true),
        ["/revoke"] = new(Route.Revoke, Audience.Actions, Post: true),
        ["/pair"] = new(Route.Pair, Audience.Actions, Post: true),
        ["/label"] = new(Route.Label, Audience.Actions, Get: false, Post: true),
        ["/cancel"] = new(Route.Cancel, Audience.Actions, Get: false, Post: true),
        ["/login"] = new(Route.SignIn, Audience.SignIn, Post: true),
        ["/login/code"] = new(Route.Code, Audience.SignIn, Post: true),
        ["/login/recovery"] = new(Route.Recovery, Audience.SignIn, Post: true),
        ["/login/passkey/options"] = new(Route.PasskeyOptions, Audience.SignIn, Get: false, Post: true),
        ["/login/passkey"] = new(Route.PasskeySignIn, Audience.SignIn, Get: false, Post: true),
        ["/logout"] = new(Route.SignOut, Audience.SignIn, Get: false, Post: true),
        [SetupLinkPath] = new(Route.SetupLink, Audience.SignIn, Post: true),
        ["/setup"] = new(Route.Setup, Audience.Setup),
        ["/setup/password"] = new(Route.SetupPassword, Audience.Setup, Post: true),
        ["/setup/second-step"] = new(Route.SetupSecondStep, Audience.Setup),
        ["/setup/app"] = new(Route.SetupApp, Audience.Setup, Post: true),
        ["/setup/passkey/options"] = new(Route.SetupPasskeyOptions, Audience.Setup, Get: false, Post: true),
        ["/setup/passkey"] = new(Route.SetupPasskey, Audience.Setup, Get: false, Post: true),
        ["/setup/recovery"] = new(Route.SetupRecovery, Audience.Setup, Post: true),
        ["/setup/recovery-codes.txt"] = new(Route.SetupRecoveryFile, Audience.Setup),
        ["/confirm"] = new(Route.Confirm, Audience.Everyone, Post: true),
        ["/confirm/passkey/options"] = new(Route.ConfirmPasskeyOptions, Audience.Everyone, Get: false, Post: true),
        ["/confirm/passkey"] = new(Route.ConfirmPasskey, Audience.Everyone, Get: false, Post: true),
        ["/settings"] = new(Route.Settings, Audience.Everyone),
        ["/settings/updates"] = new(Route.Updates, Audience.Administrators, Get: false, Post: true),
        ["/settings/update"] = new(Route.Update, Audience.Administrators, Get: true, Post: true),
        ["/settings/users"] = new(Route.Users, Audience.Administrators),
        ["/settings/users/add"] = new(Route.AddUser, Audience.Administrators, Post: true),
        ["/settings/users/change"] = new(Route.ChangeUser, Audience.Administrators, Post: true),
        ["/settings/alerts"] = new(Route.Alerts, Audience.Administrators),
        ["/settings/alerts/add"] = new(Route.AlertAdd, Audience.Administrators, Post: true),
        ["/settings/alerts/recipient"] = new(Route.AlertRecipient, Audience.Administrators, Post: true),
        ["/settings/alerts/switch"] = new(Route.AlertSwitch, Audience.Administrators, Get: false, Post: true),
        ["/settings/alerts/relay"] = new(Route.AlertRelay, Audience.Administrators, Get: false, Post: true),
        ["/settings/alerts/relay/remove"] = new(Route.AlertRelayRemove, Audience.Administrators, Get: false, Post: true),
        ["/settings/alerts/rules"] = new(Route.AlertRules, Audience.Administrators, Get: false, Post: true),
        ["/settings/alerts/confirm"] = new(Route.AlertConfirm, Audience.Administrators, Get: false, Post: true),
        ["/settings/alerts/resend"] = new(Route.AlertResend, Audience.Administrators, Get: false, Post: true),
        ["/settings/alerts/test"] = new(Route.AlertTest, Audience.Administrators, Get: false, Post: true),
        ["/settings/alerts/remove"] = new(Route.AlertRemove, Audience.Administrators, Get: false, Post: true),
        ["/settings/profile"] = new(Route.Profile, Audience.Everyone),
        ["/settings/profile/email"] = new(Route.Email, Audience.Everyone, Post: true),
        ["/settings/profile/email/confirm"] = new(Route.ConfirmEmail, Audience.Everyone, Post: true),
        ["/settings/profile/email/code"] = new(Route.EmailCode, Audience.Everyone, Get: false, Post: true),
        ["/settings/profile/alerts"] = new(Route.MyAlerts, Audience.Everyone, Post: true),
        ["/settings/profile/password"] = new(Route.Password, Audience.Everyone, Post: true),
        ["/settings/profile/app"] = new(Route.App, Audience.Everyone, Post: true),
        ["/settings/profile/app/remove"] = new(Route.RemoveApp, Audience.Everyone, Post: true),
        ["/settings/profile/passkey/options"] = new(Route.AddPasskeyOptions, Audience.Everyone, Get: false, Post: true),
        ["/settings/profile/passkey"] = new(Route.AddPasskey, Audience.Everyone, Post: true),
        ["/settings/profile/passkey/rename"] = new(Route.RenamePasskey, Audience.Everyone, Post: true),
        ["/settings/profile/passkey/remove"] = new(Route.RemovePasskey, Audience.Everyone, Post: true),
        ["/settings/profile/recovery"] = new(Route.RecoveryCodes, Audience.Everyone, Post: true),
        ["/settings/profile/recovery-codes.txt"] = new(Route.RecoveryFile, Audience.Everyone),
        ["/settings/profile/sessions"] = new(Route.EndSessions, Audience.Everyone, Get: false, Post: true)
    };

    // The page that the link of the setup command opens.
    public const string SetupLinkPath = "/setup/start";

    private const int MaxFormBytes = 16_384;
    private const int MaxPassphraseFailures = 5;
    private static readonly TimeSpan PassphrasePause = TimeSpan.FromMinutes(5);

    private static readonly Dictionary<string, (byte[] Content, string Type)> Assets = new(StringComparer.Ordinal)
    {
        ["/favicon.ico"] = (Asset("favicon.ico"), "image/x-icon"),
        ["/favicon.svg"] = (Asset("favicon.svg"), "image/svg+xml"),
        ["/assets/sign-in.js"] = (Asset("sign-in.js"), "text/javascript; charset=utf-8")
    };

    private static readonly Dictionary<string, string> Confirmations = new()
    {
        ["queued"] = "Renewal request queued. The host receives it with its next poll.",
        ["update-queued"] = "Update request queued. Each host receives it with its next poll and reports the result after the update.",
        ["rollback-queued"] = "Request queued. The host receives it with its next poll and reports the result afterwards.",
        ["cancelled"] = "Request cancelled.",
        ["sent"] = "Request cancelled. It was already sent, so the host may still run it.",
        ["closed"] = "The request was already closed.",
        ["revoked"] = "Host revoked.",
        ["withdrawn"] = "Pairing key withdrawn.",
        ["labelled"] = "Label saved.",
        ["welcome"] = "Your account is ready.",
        ["email"] = "Email address saved.",
        ["email-confirmed"] = "Email address confirmed.",
        ["my-alerts"] = "Your alert choices are saved.",
        ["password"] = "Password changed. Your other sessions were signed out.",
        ["app"] = "Authenticator app turned on.",
        ["app-removed"] = "Authenticator app removed.",
        ["passkey"] = "Passkey added.",
        ["passkey-renamed"] = "Passkey renamed.",
        ["passkey-removed"] = "Passkey removed.",
        ["recovery"] = "New recovery codes saved. The earlier codes no longer work.",
        ["sessions"] = "Signed out.",
        ["role"] = "Role changed.",
        ["disabled"] = "User disabled and signed out.",
        ["enabled"] = "User enabled.",
        ["signed-out"] = "The user's sessions were signed out.",
        ["removed"] = "User removed.",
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
        ["test-sent"] = "The relay accepted the test message.",
        ["updates-on"] = "Daily update check turned on.",
        ["updates-off"] = "Daily update check turned off.",
        ["updates-checked"] = "Update check completed."
    };

    private readonly TimeProvider time = clock ?? TimeProvider.System;
    private readonly IPEndPoint reportingEndpoint = options.ReportingEndpoint(store.ReportingPort);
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
        // The setup command turns password mode on just before its link is opened.
        if (request.Path == SetupLinkPath)
            store.RefreshModes();
        bool password = options.RemoteDashboard || store.PasswordMode;
        response.Headers.CacheControl = "no-store";
        response.Headers.Pragma = "no-cache";
        response.Headers.XContentTypeOptions = "nosniff";
        response.Headers.XFrameOptions = "DENY";
        // Browsers omit the origin of a form post under "no-referrer". Forms need it for the origin check.
        response.Headers["Referrer-Policy"] = password ? "same-origin" : "no-referrer";
        response.Headers.StrictTransportSecurity = "max-age=31536000";
        response.Headers.ContentSecurityPolicy = Policy(password, script: false);

        bool post = HttpMethods.IsPost(request.Method);
        string path = request.Path.Value ?? "";
        if ((!post && !HttpMethods.IsGet(request.Method)) || (!password && !IsLocal(context)))
        {
            response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }
        if (!post && Assets.TryGetValue(path, out var asset))
        {
            response.ContentType = asset.Type;
            response.ContentLength = asset.Content.Length;
            response.Headers.CacheControl = path.EndsWith(".js", StringComparison.Ordinal) ? "no-cache" : "max-age=86400";
            response.Headers.Remove("Pragma");
            await response.Body.WriteAsync(asset.Content, context.RequestAborted);
            return;
        }
        var now = time.GetUtcNow();
        if (!password)
        {
            if (post || path != "/")
                response.StatusCode = StatusCodes.Status404NotFound;
            else
            {
                var hosts = store.Hosts();
                var rows = hosts.SelectMany(Rows).Select(entry => entry.Row).ToList();
                await Write(context, Dashboard.Render(rows, now, CertificateNotice(), options.StaleHours,
                    updates?.Current(), updates?.Current()?.For(UpdateManifest.Collector, updates.Installed),
                    store.ModeUndecided ? DashboardPages.SetupHint(PackageInstallation.Current?.Kind) : null, Reports(hosts)));
            }
            return;
        }
        if (!post && await WellKnown(context, path))
            return;
        if (!Pages.TryGetValue(path, out var page) || !(post ? page.Post : page.Get))
        {
            response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        var visitor = SignedIn(request);
        try
        {
            if (page.Audience == Audience.SignIn)
                await SignIn(page.Route, context, post, visitor);
            else if (visitor == null)
                await AskToSignIn(context, post);
            else if (visitor.Session.Stage == SessionStage.SecondStep)
                Redirect(context, "/login/code");
            else if (visitor.Session.Stage == SessionStage.Setup)
                await Setup(page.Audience == Audience.Setup ? page.Route : Route.Setup, context, post, visitor);
            else if (page.Audience == Audience.Setup)
                Redirect(context, "/");
            else
                await Open(page, context, post, visitor);
        }
        catch (CollectorException e)
        {
            await Write(context, DashboardPages.Problem(View(visitor), "The collector could not complete this request",
                e.Message), StatusCodes.Status500InternalServerError);
        }
    }

    // Serves a page to a user whose sign-in is complete.
    private async Task Open(Page page, HttpContext context, bool post, Visitor visitor)
    {
        var view = View(visitor);
        if (page.Audience is Audience.Administrators or Audience.Actions && !visitor.Administrator)
        {
            await Write(context, DashboardPages.Problem(view, "Administrators only",
                "Your account can view certificates and hosts. Ask an administrator for this change."),
                StatusCodes.Status403Forbidden);
            return;
        }
        if (page.Audience == Audience.Actions && !store.ActionsMode)
        {
            await Write(context, DashboardPages.Problem(view, "Dashboard actions are off",
                "Run dashboard-actions on to pair, label and revoke hosts and to queue or cancel renewals, FastACME updates and rollbacks on hosts."),
                StatusCodes.Status404NotFound);
            return;
        }
        var notices = new List<Notice>();
        if (!post && Confirmations.TryGetValue(context.Request.Query["done"].ToString(), out var confirmation))
            notices.Add(new(confirmation, "done"));
        if (visitor.Administrator && CertificateNotice() is { } expiring)
            notices.Add(new(expiring));
        // A manual check renders its own fresh results on failure. Avoid a notice from before the check.
        if (page.Route != Route.Updates && view.Updates?.For(UpdateManifest.Collector, updates!.Installed) is { } newer)
            notices.Add(Dashboard.UpdateNotice(newer) with
            {
                Action = visitor.Administrator && install?.Available == true && newer.InstallBlocked == null && page.Route != Route.Update
                    ? ("/settings/update", "Install") : null
            });
        view = view with { Notices = notices };

        var form = post ? await ReadForm(context, view.Token, status => Refuse(context, view, status),
            page.Route is Route.AlertAdd or Route.AlertRecipient or Route.MyAlerts or Route.HostUpdates ? MaxChoiceBytes : MaxFormBytes) : null;
        if (post && form == null)
            return;
        switch (page.Route)
        {
            case Route.Confirm or Route.ConfirmPasskeyOptions or Route.ConfirmPasskey:
                await Confirm(page.Route, context, view, visitor, form);
                return;
            // These pages change nothing that protects the account, or ask for the management passphrase instead.
            case Route.Certificates or Route.Hosts or Route.Host or Route.Settings or Route.Renew or Route.HostUpdates
                or Route.Rollback or Route.Profile
                or Route.Users or Route.EndSessions or Route.ConfirmEmail or Route.EmailCode or Route.MyAlerts:
            case Route.Updates when form!.GetValueOrDefault("action") == "check":
            case Route.Update when form == null:
                break;
            default:
                if (!sessions.RecentlyConfirmed(visitor.Session))
                {
                    await AskToConfirm(context, page.Route, form);
                    return;
                }
                break;
        }
        if (page.Route is >= Route.Profile and <= Route.ChangeUser ||
            (page.Route == Route.Settings && !visitor.Administrator))
            await People(page.Route, context, view, visitor, form);
        else if (page.Route is >= Route.Alerts and <= Route.AlertRemove)
            await (form == null ? GetAlerts(page.Route, context, view) : PostAlerts(page.Route, context, view, visitor, form));
        else if (form == null)
            await Get(page.Route, context, view);
        else
            await Post(page.Route, context, view, visitor, form);
    }

    // What a page needs to know about its reader. Without a visitor, only messages can be shown.
    private PageView View(Visitor? visitor, IReadOnlyList<Notice>? notices = null) => new(
        visitor == null ? "" : Token(visitor.Session), time.GetUtcNow(), TimeSpan.FromHours(options.StaleHours), notices ?? [],
        visitor?.Session.Stage == SessionStage.Full ? visitor.Name : null, visitor?.Administrator == true,
        visitor?.Administrator == true && store.ActionsMode, updates?.Current());

    private static string Policy(bool forms, bool script) => "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; " +
        (script ? "script-src 'self'; connect-src 'self'; " : "") +
        $"base-uri 'none'; frame-ancestors 'none'; form-action {(forms ? "'self'" : "'none'")}";

    private string Token(Session session) => Token("form", session.FormKey);

    private string Token(string purpose, string binding) =>
        Base64Url.EncodeToString(HMACSHA256.HashData(tokenKey, Encoding.UTF8.GetBytes($"{purpose}\n{binding}")));

    private string? CertificateNotice()
    {
        var current = certificate();
        var expires = current.NotAfter.ToUniversalTime();
        return TimeSpan.FromDays(30).Within(expires, time.GetUtcNow(), current.Lifetime())
            ? $"The collector's TLS certificate expires on {expires:MMM d, yyyy}. Renew it with renew-cert or import-cert."
            : null;
    }

    private Task Get(Route route, HttpContext context, PageView view)
    {
        var query = context.Request.Query;
        switch (route)
        {
            case Route.Certificates:
            {
                var hosts = store.Hosts();
                var entries = Entries(hosts.Select(host => (host, host.Managed ? store.Commands(host.Id) : null)));
                var quiet = Dashboard.Notices(Reports(hosts), view.Now, null, view.StaleAfter).Select(text => new Notice(text));
                return Write(context, DashboardPages.Certificates(view with { Notices = [.. view.Notices, .. quiet] }, entries));
            }
            case Route.Hosts:
                // Paired hosts by label, then pairing keys that no host has used yet.
                return Write(context, DashboardPages.Hosts(view, [.. store.Hosts().OrderBy(host => !host.Paired)
                    .ThenBy(host => host.Label == null).ThenBy(host => host.Label, StringComparer.OrdinalIgnoreCase)
                    .ThenBy(host => host.Id, StringComparer.Ordinal).Select(host => new HostEntry(host, OpenRequests(host)))]));
            case Route.HostUpdates:
                return Write(context, DashboardPages.HostUpdates(view, HostUpdates(query["client"]), 48, From(query["from"])));
            case Route.Settings:
                return Write(context, DashboardPages.Settings(view, Settings(context.Request)));
            case Route.Pair:
                return Write(context, DashboardPages.Pair(view));
            case Route.Update:
                var update = UpdatePage();
                return Write(context, DashboardPages.Update(view, update), script: update.Progress.Active);
        }

        if (Host(query["client"]) is not { } host)
            return Missing(context, view);
        switch (route)
        {
            case Route.Host:
                return Write(context, HostPage(view, host));
            case Route.Rollback:
                return Write(context, DashboardPages.Rollback(view, host,
                    store.RollbackTarget(host), KeyProblem(KeyState()), 48));
            case Route.Revoke:
                return Write(context, DashboardPages.Revoke(view, host, OpenRequests(host)));
            default:
                string renewal = query["renewal"].ToString();
                var certificates = host.Certificates.Where(c => c.RenewalId == renewal).ToList();
                if (certificates.Count == 0)
                    return Write(context, DashboardPages.Problem(view, "Certificate not found",
                        "The host no longer reports this certificate."), StatusCodes.Status404NotFound);
                return Write(context, DashboardPages.Renew(view, host, renewal, certificates, query["force"] == "1",
                    48, query["from"] == "host", Blocked(host, renewal, KeyState(), store.Commands(host.Id), out _)));
        }
    }

    private async Task Post(Route route, HttpContext context, PageView view, Visitor visitor,
        Dictionary<string, string> form)
    {
        string by = $"by {visitor.Name} from {Client(context)}";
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
            await Write(context, DashboardPages.PairingKey(view, label, key, reportingEndpoint.Port, view.Now.AddMinutes(15)));
            return;
        }

        if (route == Route.Update)
        {
            Update(context, form.GetValueOrDefault("version"), by);
            return;
        }
        if (route == Route.Updates)
        {
            await Updates(context, view, form.GetValueOrDefault("action"), by);
            return;
        }

        if (route == Route.HostUpdates)
        {
            await UpdateHosts(context, view, form, by);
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
                    await Write(context, HostPage(view, host, $"Use a label of at most {CollectorStore.MaxLabel} printable characters.",
                        label), StatusCodes.Status400BadRequest);
                    return;
                }
                store.SetLabel(id, label);
                log?.Invoke($"Dashboard: label {(label == null ? "cleared" : "set")} for {id} {by}.", id);
                Redirect(context, $"/host?client={id}&done=labelled");
                return;
            }
            case Route.Revoke:
            {
                string? action = form.GetValueOrDefault("action");
                if (action is not ("revoke" or "withdraw"))
                {
                    await Refuse(context, view, StatusCodes.Status400BadRequest);
                    return;
                }
                if (!store.TryRevoke(id, expectedPaired: action == "revoke"))
                {
                    if (Host(id) is not { } current)
                    {
                        await Missing(context, view);
                        return;
                    }
                    var notice = new Notice("The pairing status changed. Review the host and confirm again.");
                    await Write(context, DashboardPages.Revoke(view with { Notices = [.. view.Notices, notice] },
                        current, OpenRequests(current)), StatusCodes.Status409Conflict);
                    return;
                }
                string result = action == "revoke" ? "revoked" : "withdrawn";
                log?.Invoke($"Dashboard: client {id} {result} {by}.", id);
                Redirect(context, $"/hosts?done={result}");
                return;
            }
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
            case Route.Rollback:
                await Rollback(context, view, host, form, by);
                return;
            default:
                await Renew(context, view, host, form, back, by);
                return;
        }
    }

    // Changes the daily update check or runs it now.
    private async Task Updates(HttpContext context, PageView view, string? action, string by)
    {
        if (action is "on" or "off")
        {
            store.ChangeUpdates(state => state with { Enabled = action == "on" });
            log?.Invoke($"Dashboard: update check turned {action} {by}.", null);
            Redirect(context, $"/settings?done=updates-{action}");
            return;
        }
        if (action != "check" || updates == null)
        {
            await Refuse(context, view, StatusCodes.Status400BadRequest);
            return;
        }
        var (_, problems) = await updates.CheckAsync(context.RequestAborted);
        if (problems.Count == 0)
            Redirect(context, "/settings?done=updates-checked");
        else
            await Write(context, DashboardPages.Settings(view with { Notices =
                [.. view.Notices, .. problems.Select(problem => new Notice(problem, "failed"))] }, Settings(context.Request)));
    }

    // Asks the update service to install the release that the page showed.
    private void Update(HttpContext context, string? version, string by)
    {
        var update = UpdatePage();
        if (update.Available is { InstallBlocked: null } available &&
            version == available.Version.ToString() && !update.Progress.Active)
        {
            log?.Invoke($"Dashboard: update to {available.Version} requested {by}.", null);
            install!.Request(version, update.Installed);
        }
        Redirect(context, "/settings/update");
    }

    private UpdateView UpdatePage() => new(updates?.Installed ?? UpdateState.InstalledCollector,
        install?.Available == true ? store.Updates().For(UpdateManifest.Collector, updates?.Installed) : null,
        install?.Progress() ?? new(null, UpdateStage.None));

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
        int? hours = Hours(form);
        Task Again(string? error, int status, string? blocked = null) => Write(context, DashboardPages.Renew(view, host,
            renewal, certificates, force, hours ?? 48, fromHost, blocked, error), status);

        if (Blocked(host, renewal, KeyState(), store.Commands(id), out _) is { } blocked)
        {
            await Again(null, StatusCodes.Status409Conflict, blocked);
            return;
        }
        if (await Sign(context, hours, passphrase, by, Again, lifetime =>
                store.QueueCommand(id, "renew", renewal, passphrase, force, lifetime: lifetime, singleRenewal: true)) is not { } queued)
            return;
        log?.Invoke($"Dashboard: command {queued.Sequence} (renew{(force ? ", forced" : "")}) queued for {id} {by}.", id);
        Redirect(context, back + "done=queued");
    }

    // Queues an update for each selected host. One passphrase signs all of them.
    private async Task UpdateHosts(HttpContext context, PageView view, Dictionary<string, string> form, string by)
    {
        string? only = form.GetValueOrDefault("client");
        string? from = From(form.GetValueOrDefault("from"));
        var selected = form.Keys.Where(name => name.StartsWith("client-", StringComparison.Ordinal))
            .Select(name => name["client-".Length..]).ToHashSet(StringComparer.Ordinal);
        int? hours = Hours(form);
        string passphrase = form.GetValueOrDefault("passphrase") ?? "";
        Task Again(string? error, int status, string? blocked = null) => Write(context, DashboardPages.HostUpdates(view,
            HostUpdates(only), hours ?? 48, from, error, selected), status);

        var plan = HostUpdates(only);
        if (plan.KeyProblem != null)
        {
            await Again(null, StatusCodes.Status409Conflict);
            return;
        }
        // The page named one release. Another one needs a new look at its release notes.
        if (plan.Version == null || form.GetValueOrDefault("version") != plan.Version.ToString())
        {
            await Again(CollectorStore.ReleaseChanged, StatusCodes.Status409Conflict);
            return;
        }
        if (selected.Count == 0)
        {
            await Again("Select at least one host.", StatusCodes.Status400BadRequest);
            return;
        }
        if (await Sign(context, hours, passphrase, by, Again, lifetime =>
                store.QueueUpdates(selected.Order(StringComparer.Ordinal), plan.Version, passphrase, lifetime)) is not { } results)
            return;
        foreach (var (id, command, _) in results)
            if (command != null)
                log?.Invoke($"Dashboard: command {command.Sequence} (update to {command.Detail}) queued for {id} {by}.", id);
        var problems = results.Where(result => result.Problem != null).ToList();
        if (problems.Count == 0)
        {
            Redirect(context, (from == "host" && results.Count == 1 ? $"/host?client={results[0].Id}&" : "/hosts?") + "done=update-queued");
            return;
        }
        int queued = results.Count - problems.Count;
        await Again($"{(queued == 0 ? "No update was queued." : $"{queued} of {results.Count} updates were queued.")} " +
            string.Join(" ", problems.Select(result => $"{store.Host(result.Id)?.Label ?? Protocol.Printable(result.Id)}: {result.Problem}")),
            StatusCodes.Status409Conflict);
    }

    private async Task Rollback(HttpContext context, PageView view, HostView host, Dictionary<string, string> form, string by)
    {
        int? hours = Hours(form);
        string passphrase = form.GetValueOrDefault("passphrase") ?? "";
        string? target = store.RollbackTarget(host);
        Task Again(string? error, int status, string? blocked = null)
        {
            var current = store.Host(host.Id) ?? host;
            return Write(context, DashboardPages.Rollback(view, current, store.RollbackTarget(current),
                KeyProblem(KeyState()), hours ?? 48, error), status);
        }
        if (target == null || KeyProblem(KeyState()) != null || form.GetValueOrDefault("version") != target)
        {
            await Again(null, StatusCodes.Status409Conflict);
            return;
        }
        if (await Sign(context, hours, passphrase, by, Again, lifetime =>
                store.QueueCommand(host.Id, "rollback", "", passphrase, lifetime: lifetime, confirmedVersion: target)) is not { } queued)
            return;
        log?.Invoke($"Dashboard: command {queued.Sequence} (rollback to {queued.Detail}) queued for {host.Id} {by}.", host.Id);
        Redirect(context, $"/host?client={host.Id}&done=rollback-queued");
    }

    private static string? From(string? value) => value == "host" ? value : null;

    // The lifetime of a request in hours, or null when the form has no valid value.
    private static int? Hours(Dictionary<string, string> form) =>
        int.TryParse(form.GetValueOrDefault("ttl"), NumberStyles.None, CultureInfo.InvariantCulture, out int hours) &&
        hours is >= 1 and <= 720 ? hours : null;

    // Runs the work that needs the management key. Returns null after it answered the request with an error.
    private async Task<T?> Sign<T>(HttpContext context, int? hours, string passphrase, string by,
        Func<string?, int, string?, Task> again, Func<TimeSpan, T> work) where T : class
    {
        Task Again(string error, int status) => again(error, status, null);
        if (hours == null)
        {
            await Again("Enter a number of hours from 1 to 720.", StatusCodes.Status400BadRequest);
            return null;
        }
        if (passphrase.Length == 0)
        {
            await Again("Enter the management passphrase.", StatusCodes.Status400BadRequest);
            return null;
        }
        if (!await signing.WaitAsync(TimeSpan.FromSeconds(10), context.RequestAborted))
        {
            await Again("The collector is signing another request. Try again.", StatusCodes.Status503ServiceUnavailable);
            return null;
        }
        try
        {
            bool paused;
            lock (gate) paused = signingPausedUntil > time.GetUtcNow();
            if (paused)
            {
                await Again("Too many wrong passphrases. Signing from the dashboard is paused for a few minutes. " +
                    "The command line still works.", StatusCodes.Status429TooManyRequests);
                return null;
            }
            // Key derivation is slow by design, so it runs off the request thread.
            var result = await Task.Run(() => work(TimeSpan.FromHours(hours.Value)));
            lock (gate) passphraseFailures = 0;
            return result;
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
            return null;
        }
        catch (CollectorException e)
        {
            await Again(e.Message, StatusCodes.Status409Conflict);
            return null;
        }
        finally
        {
            signing.Release();
        }
    }

    // Reads a form post after checking that it comes from a page of this dashboard and carries the
    // expected token. A refused post is answered through the callback and null is returned.
    private async Task<Dictionary<string, string>?> ReadForm(HttpContext context, string token, Func<int, Task> refuse,
        int maxBytes = MaxFormBytes)
    {
        var request = context.Request;
        string origin = request.Headers.Origin.ToString();
        string site = request.Headers["Sec-Fetch-Site"].ToString();
        if (!string.Equals(origin, $"https://{request.Host.Value}", StringComparison.OrdinalIgnoreCase) ||
            (site.Length > 0 && site != "same-origin"))
        {
            log?.Invoke($"Dashboard: form post refused from {Client(context)}: not sent by this dashboard.", null);
            await refuse(StatusCodes.Status403Forbidden);
            return null;
        }
        if (request.ContentType?.Split(';')[0].Trim().Equals("application/x-www-form-urlencoded",
                StringComparison.OrdinalIgnoreCase) != true || request.ContentLength is not >= 0 ||
            request.ContentLength > maxBytes)
        {
            await refuse(request.ContentLength > maxBytes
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
            await refuse(StatusCodes.Status400BadRequest);
            return null;
        }
        var form = new Dictionary<string, string>();
        foreach (var (name, values) in QueryHelpers.ParseQuery(Encoding.UTF8.GetString(body)))
            if (values.Count == 1)
                form[name] = values[0] ?? "";
        CryptographicOperations.ZeroMemory(body);
        if (token.Length == 0 || !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(token),
                Encoding.UTF8.GetBytes(form.GetValueOrDefault("csrf") ?? "")))
        {
            log?.Invoke($"Dashboard: form post refused from {Client(context)}: form token mismatch.", null);
            await refuse(StatusCodes.Status403Forbidden);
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

    private static string? KeyProblem(string keyState) => keyState switch
    {
        "present" => null,
        "offline" => "This collector signs requests offline. Use the command line with --export and sign-command.",
        _ => "The management key is not available to the dashboard. See Settings."
    };

    // The hosts that run an older FastACME version, or one of them, and whether each can be updated from here.
    private HostUpdatesView HostUpdates(string? only)
    {
        var state = store.Updates();
        var hosts = store.OutdatedHosts(state).Where(entry => string.IsNullOrEmpty(only) || entry.Host.Id == only)
            .OrderBy(entry => entry.Host.Label == null).ThenBy(entry => entry.Host.Label, StringComparer.OrdinalIgnoreCase)
            .ThenBy(entry => entry.Host.Id, StringComparer.Ordinal).ToList();
        return new(hosts.Count == 0 ? null : hosts[0].Update.Version, hosts.Any(entry => entry.Update.Security),
            state.FastAcme?.Rules?.RollbackSafe == true, KeyProblem(KeyState()),
            [.. hosts.Select(entry =>
            {
                store.UpdateTarget(entry.Host, state, store.Commands(entry.Host.Id), out string? blocked);
                return new HostUpdate(entry.Host, blocked);
            })], string.IsNullOrEmpty(only) ? null : only);
    }

    private string HostPage(PageView view, HostView host, string? labelError = null, string? label = null)
    {
        var state = store.Updates();
        var queue = store.Queue(host.Id);
        var commands = queue?.Commands;
        store.UpdateTarget(host, state, commands, out string? blocked);
        return DashboardPages.Host(view, host, Entries([(host, commands)]), commands, blocked,
            CollectorStore.RollbackTarget(host, state, queue), labelError, label);
    }

    // Why the dashboard cannot queue a renewal for this certificate, or null when it can.
    private static string? Blocked(HostView host, string? renewalId, string keyState,
        IReadOnlyList<QueuedCommand>? commands, out QueuedCommand? open)
    {
        // Show existing work even if the host or key no longer permits new requests.
        open = CollectorStore.OpenRenewal(commands, renewalId);
        if (!host.Managed || renewalId == null)
            return "This host has not turned on remote management.";
        if (!host.Confirmed)
            return "The latest report did not confirm this host's management settings. Wait for its next report.";
        if (!host.Allows("renew"))
            return "This host has not allowed remote renewal.";
        if (KeyProblem(keyState) is { } problem)
            return problem;
        if (commands == null)
            return "The request queue of this host cannot be read.";
        return open == null ? null : CollectorStore.RenewalAlreadyOpen;
    }

    // Include every paired report, even when it contributed no visible certificate rows.
    private static IEnumerable<DateTimeOffset> Reports(IEnumerable<HostView> hosts)
    {
        foreach (var host in hosts)
            if (host.Paired && host.ReceivedAt is { } received)
                yield return received;
    }

    private static IEnumerable<(CertificateRow Certificate, DashboardRow Row)> Rows(HostView host)
    {
        if (host.ReceivedAt is not { } received)
            yield break;
        foreach (var row in host.Certificates)
            yield return (row, new(row.Website, row.ExpiresAt.ToUniversalTime(), received.ToUniversalTime(),
                row.CertificateType, row.ChallengeType, host.FastAcmeVersion ?? "", host.Id, host.Label, row.Lifetime()));
    }

    // Certificate rows of the given hosts, soonest expiry first, with the state of each renewal.
    private List<CertificateEntry> Entries(IEnumerable<(HostView Host, IReadOnlyList<QueuedCommand>? Commands)> hosts)
    {
        string keyState = KeyState();
        var entries = new List<CertificateEntry>();
        foreach (var (host, commands) in hosts)
        {
            foreach (var (certificate, row) in Rows(host))
            {
                var blocked = Blocked(host, certificate.RenewalId, keyState, commands, out var open);
                entries.Add(new(row, certificate.RenewalId, open, open == null ? blocked : null));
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
        var releases = store.Updates();
        return new(reportingEndpoint.ToString(),
            current, previous, hosts.Count, options.StaleHours, $"https://{request.Host.Value}",
            CollectorStore.Facts(certificate()), KeyState(), hosts.Count(host => host.Allows("renew")),
            hosts.Count(host => host.Allows("update")),
            hosts.Sum(OpenRequests), updates?.Installed ?? UpdateState.InstalledCollector, store.Origin,
            Accounts.List().Count, AlertSummary(), releases, store.OutdatedHosts(releases, hosts).Count,
            install?.Available == true, install?.Progress() ?? new(null, UpdateStage.None));
    }

    private static Task Write(HttpContext context, string html, int status = StatusCodes.Status200OK, bool script = false)
    {
        if (script)
            context.Response.Headers.ContentSecurityPolicy = Policy(forms: true, script: true);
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

    // The address of the browser. Behind the trusted proxy it is the last address that the proxy added.
    private string Client(HttpContext context)
    {
        if (context.Connection.RemoteIpAddress is not { } address)
            return "unknown";
        if (address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();
        if (options.TrustedProxy is { } proxy && address.Equals(proxy) &&
            context.Request.Headers["X-Forwarded-For"].LastOrDefault()?.Split(',')[^1].Trim() is { } forwarded &&
            IPAddress.TryParse(forwarded, out var original))
            address = original.IsIPv4MappedToIPv6 ? original.MapToIPv4() : original;
        // A zone index is only meaningful on this host and is not part of the address.
        return address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId != 0
            ? new IPAddress(address.GetAddressBytes()).ToString() : address.ToString();
    }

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
