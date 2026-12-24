using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FastACME.Updates;

namespace FastACME.Collector;

// Signing in, the forced setup of a new account and the confirmation before sensitive changes.
internal sealed partial class DashboardSite
{
    // The prefix makes browsers accept the cookies only over HTTPS, for this host and for every path.
    private const string SessionCookie = "__Host-collector-session";
    // Ties the forms of the sign-in page to the browser that opened it.
    private const string FormCookie = "__Host-collector-form";
    private const int MaxWrongCodes = 5;

    private readonly SessionTable sessions = new(clock ?? TimeProvider.System);
    private readonly SignInThrottle throttle = new(clock ?? TimeProvider.System);
    private readonly PasswordVerifier verifier = new();
    private readonly PasskeyService passkeys = new(store.Accounts, clock ?? TimeProvider.System);

    private AccountStore Accounts => store.Accounts;

    // The only place that decides who a request comes from. It returns null for a request without a
    // valid session. A change on the command line, such as a reset, applies to the next request.
    private Visitor? SignedIn(HttpRequest request)
    {
        if (sessions.Find(request.Cookies[SessionCookie], active: request.Query["refresh"] != "1") is not { } session)
            return null;
        if (Find(session.User) is { Disabled: false } account && account.Id == session.AccountId && account.Epoch == session.Epoch)
            return new(account, session);
        sessions.End(session);
        return null;
    }

    // An account with a damaged file cannot sign in. The command line reports the damage.
    private Account? Find(string name)
    {
        try
        {
            return Accounts.Find(name);
        }
        catch (CollectorException)
        {
            return null;
        }
    }

    private Task AskToSignIn(HttpContext context, bool post)
    {
        var request = context.Request;
        string here = request.Path + request.QueryString;
        // A strict cookie is missing when a link in another site or a message opens the dashboard.
        // Loading the same page again from here includes it.
        if (!post && !request.Cookies.ContainsKey(SessionCookie) && request.Headers["Sec-Fetch-Site"] == "cross-site" &&
            request.Headers["Sec-Fetch-Dest"] == "document")
            return Write(context, DashboardPages.Reopen(here));
        if (IsOptions(context))
            return Json(context, new { error = "Your session has ended. Sign in again." }, StatusCodes.Status401Unauthorized);
        Redirect(context, "/login" + (post || here == "/" ? "" : "?next=" + Uri.EscapeDataString(here)));
        return Task.CompletedTask;
    }

    // A page of this dashboard to open next, or the start page. Anything else is ignored, so a link to
    // the sign-in page cannot send people to another site.
    private static string Next(string? next)
    {
        if (next is not { Length: > 0 and <= 512 } || next.Any(c => c is <= ' ' or > '~' or '\\'))
            return "/";
        return Pages.TryGetValue(next.Split('?', '#')[0], out var page) && page is { Get: true, Route: not Route.Confirm } &&
            page.Audience is not (Audience.SignIn or Audience.Setup) ? next : "/";
    }

    private PasskeySite? Site(HttpContext context) => PasskeyService.Site(store.Origin, context.Request);

    // Script requests these pages and expects JSON.
    private static bool IsOptions(HttpContext context) =>
        context.Request.Path.Value!.EndsWith("/passkey/options", StringComparison.Ordinal);

    private Task SignIn(Route route, HttpContext context, bool post, Visitor? visitor)
    {
        if (route == Route.SignOut)
            return SignOut(context, visitor);
        if (route == Route.SetupLink)
            return OpenSetupLink(context, post);
        if (visitor?.Session.Stage == SessionStage.Full && !post)
        {
            Redirect(context, Next(context.Request.Query["next"]));
            return Task.CompletedTask;
        }
        if (route is not (Route.Code or Route.Recovery))
            return SignInPage(route, context, post);
        if (visitor?.Session.Stage == SessionStage.SecondStep)
            return SecondStep(route, context, post, visitor);
        Redirect(context, "/login");
        return Task.CompletedTask;
    }

    private async Task SignOut(HttpContext context, Visitor? visitor)
    {
        if (visitor != null)
        {
            var view = View(visitor);
            if (await ReadForm(context, view.Token, status => Refuse(context, view, status)) == null)
                return;
            sessions.End(visitor.Session);
        }
        SetCookie(context, SessionCookie, null);
        Redirect(context, "/login");
    }

    // The form token of the sign-in page. The first visit sets the cookie that it is bound to.
    private string SignInToken(HttpContext context)
    {
        string cookie = context.Request.Cookies[FormCookie] ?? "";
        if (Protocol.Decode(cookie, 32) == null)
        {
            cookie = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
            SetCookie(context, FormCookie, cookie);
        }
        return Token("sign-in", cookie);
    }

    // Shows the sign-in page again with the reason, or with the time to wait.
    private delegate Task Again(int status, string? error = null, TimeSpan? pause = null, string? unknownPasskey = null);

    private async Task SignInPage(Route route, HttpContext context, bool post)
    {
        string token = SignInToken(context);
        string name = "";
        string next = Next(context.Request.Query["next"]);
        var site = Site(context);
        Task Show(int status, string? error = null, TimeSpan? pause = null, string? unknownPasskey = null)
        {
            RetryAfter(context, pause);
            return Write(context, DashboardPages.SignIn(new(token, context.Request.Host.Value!, next, name, site?.Domain,
                unknownPasskey, pause, error)), status, script: true);
        }

        if (!post)
        {
            await Show(StatusCodes.Status200OK, context.Request.Query["ended"] == "codes"
                ? "Too many wrong codes. Sign in again." : null);
            return;
        }
        bool options = route == Route.PasskeyOptions;
        Task Refuse(int status, string message) => options ? Json(context, new { error = message }, status) : Show(status, message);
        if (await ReadForm(context, token, status => Refuse(status, "This page had expired. Try again.")) is not { } form)
            return;
        next = Next(form.GetValueOrDefault("next"));
        if (route == Route.SignIn)
        {
            string typed = (form.GetValueOrDefault("username") ?? "").Trim();
            name = typed.Length <= 64 ? typed : "";
            await PasswordSignIn(context, typed.ToLowerInvariant(), form.GetValueOrDefault("password") ?? "", next, Show);
        }
        else if (site == null)
        {
            await Refuse(StatusCodes.Status400BadRequest, "Passkeys are not available at this address.");
        }
        else if (options)
        {
            if (throttle.PasskeyPause(Client(context)) is { } pause)
            {
                RetryAfter(context, pause);
                await Refuse(StatusCodes.Status429TooManyRequests, DashboardPages.Paused(pause));
                return;
            }
            var (json, state) = await passkeys.RequestOptions(site, null, context);
            await Options(context, json, passkeys.Seal(state, context.Request.Cookies[FormCookie]!));
        }
        else
        {
            await PasskeySignIn(context, site, form, next, Show);
        }
    }

    private async Task PasswordSignIn(HttpContext context, string name, string password, string next, Again again)
    {
        string client = Client(context);
        // Names that cannot exist share one counter.
        string counter = AccountStore.IsName(name) ? name : "?";
        var account = Find(name);
        if (throttle.PasswordPause(client, counter) is { } pause)
        {
            Failed(context, "throttled", account);
            await again(StatusCodes.Status429TooManyRequests, pause: pause);
            return;
        }
        switch (await CheckPassword(account, password, context.RequestAborted))
        {
            case null:
                await again(StatusCodes.Status503ServiceUnavailable, "The collector is busy. Try again in a moment.");
                return;
            case false:
                throttle.PasswordFailed(client, counter);
                Failed(context, "password", account);
                await again(StatusCodes.Status403Forbidden, "The username or password is not correct.",
                    throttle.PasswordPause(client, counter));
                return;
        }
        var now = time.GetUtcNow();
        bool setup = account!.Password == null;
        var session = new Session(account, now, client, Agent(context))
        {
            Stage = account.Password != null && account.HasSecondStep ? SessionStage.SecondStep : SessionStage.Setup,
            Method = setup ? "setup password" : "password", Next = next
        };
        SetCookie(context, SessionCookie, sessions.Start(session));
        if (session.Stage == SessionStage.SecondStep)
        {
            Redirect(context, "/login/code");
            return;
        }
        throttle.SignedIn(account.Name);
        Succeeded(client, setup ? "setup-password" : "password", account.Name);
        Redirect(context, "/setup");
    }

    // Null when too many checks are waiting. A setup password is random, so its digest is enough. Every
    // other answer takes one full password check, whether the account exists or not.
    private async Task<bool?> CheckPassword(Account? account, string password, CancellationToken cancellationToken)
    {
        bool? valid = account != null && Accounts.IsSetupPassword(account, password) ? true
            : await verifier.Verify(account?.Password, password, cancellationToken);
        return valid == true ? account is { Disabled: false } : valid;
    }

    private async Task PasskeySignIn(HttpContext context, PasskeySite site, Dictionary<string, string> form, string next, Again again)
    {
        string client = Client(context);
        if (throttle.PasskeyPause(client) is { } pause)
        {
            Failed(context, "throttled", null);
            await again(StatusCodes.Status429TooManyRequests, pause: pause);
            return;
        }
        if (passkeys.Open(form.GetValueOrDefault("state") ?? "", context.Request.Cookies[FormCookie] ?? "") is not { } state)
        {
            await again(StatusCodes.Status400BadRequest, "The passkey request had expired. Try again.");
            return;
        }
        string credential = form.GetValueOrDefault("credential") ?? "";
        var named = PasskeyService.CredentialId(credential);
        var owner = named == null ? null : Accounts.FindByPasskey(named.Value.Id);
        if (owner == null || await passkeys.Verify(site, owner, state, credential, context) is not ({ Disabled: false } account, var passkey))
        {
            throttle.PasskeyFailed(client);
            Failed(context, "passkey", null);
            string? unknown = owner == null ? named?.Text : null;
            await again(StatusCodes.Status403Forbidden, unknown == null ? "The passkey was not accepted."
                : "This passkey does not belong to an account here. Use another one or sign in with your password.",
                throttle.PasskeyPause(client), unknown);
            return;
        }
        UsePasskey(account, passkey);
        var session = new Session(account, time.GetUtcNow(), client, Agent(context)) { Next = next };
        SetCookie(context, SessionCookie, sessions.Start(session));
        Complete(context, session, "passkey", "passkey");
    }

    // Stores the new counter and backup state after a passkey was used.
    private void UsePasskey(Account account, Microsoft.AspNetCore.Identity.UserPasskeyInfo used) =>
        Accounts.TryChange(account.Name, stored => stored with
        {
            Passkeys = [.. stored.Passkeys.Select(passkey => !passkey.Id.AsSpan().SequenceEqual(used.CredentialId) ? passkey
                : passkey with { SignCount = used.SignCount, BackedUp = used.IsBackedUp, LastUsedAt = time.GetUtcNow() })]
        });

    private async Task SecondStep(Route route, HttpContext context, bool post, Visitor visitor)
    {
        var (account, session) = visitor;
        bool recovery = route == Route.Recovery;
        string client = Client(context);
        string signInToken = SignInToken(context);
        var site = Site(context);
        Task Show(int status, string? error = null, TimeSpan? pause = null)
        {
            RetryAfter(context, pause);
            return Write(context, DashboardPages.SecondStep(new(Token(session), signInToken, account.Name, session.Next ?? "/",
                account.Authenticator != null, account.Passkeys.Length > 0, site != null, store.Origin, recovery, pause, error)),
                status, script: true);
        }

        if (!post)
        {
            await Show(StatusCodes.Status200OK);
            return;
        }
        if (await ReadForm(context, Token(session), status => Show(status, "This page had expired. Try again.")) is not { } form)
            return;
        if (throttle.CodePause(client, account.Name) is { } pause)
        {
            Failed(context, "throttled", account);
            await Show(StatusCodes.Status429TooManyRequests, pause: pause);
            return;
        }
        string code = form.GetValueOrDefault("code") ?? "";
        int? left = null;
        if (recovery ? (left = Accounts.UseRecoveryCode(account.Name, code)) != null : Accounts.UseCode(account.Name, code))
        {
            if (recovery)
                Accounts.Note(account.Name, "recovery-used", client, Agent(context), left == 1 ? "1 code left" : $"{left} codes left");
            Complete(context, session, recovery ? "password and recovery code" : "password and code",
                recovery ? "recovery" : "code");
            return;
        }
        throttle.CodeFailed(client, account.Name);
        Failed(context, recovery ? "recovery" : "code", account);
        if (++session.WrongCodes < MaxWrongCodes)
        {
            await Show(StatusCodes.Status403Forbidden, recovery ? "This recovery code is not correct or was already used."
                : "This code is not correct. Wait for the next one and try again.");
            return;
        }
        sessions.End(session);
        SetCookie(context, SessionCookie, null);
        Redirect(context, "/login?ended=codes");
    }

    // Finishes a sign-in: raises the session, replaces its token and opens the requested page.
    private void Complete(HttpContext context, Session session, string method, string reason)
    {
        var now = time.GetUtcNow();
        string client = Client(context);
        var account = Accounts.Change(session.User, stored => stored.Epoch != session.Epoch ? throw Changed()
            : Accounts.Record(stored with { LastSignIn = now }, "sign-in", client, Agent(context), method));
        throttle.SignedIn(account.Name);
        session.Method = method;
        session.ConfirmedAt = now;
        session.Stage = account.Complete ? SessionStage.Full : SessionStage.Setup;
        SetCookie(context, SessionCookie, sessions.Rotate(session));
        Succeeded(client, reason, account.Name);
        Redirect(context, session.Stage == SessionStage.Full ? session.Next ?? "/" : "/setup");
    }

    // The link of the setup command. It shows the first step of the setup and signs in when the password is saved.
    private async Task OpenSetupLink(HttpContext context, bool post)
    {
        string token = SignInToken(context);
        string key = context.Request.Query["key"].ToString();
        Dictionary<string, string>? form = null;
        if (post)
        {
            if ((form = await ReadForm(context, token, status => Refuse(context, View(null), status))) == null)
                return;
            key = form.GetValueOrDefault("key") ?? "";
        }
        if (Accounts.FindBySetupLink(key) is not { } account)
        {
            await Write(context, DashboardPages.SetupLinkEnded(Accounts.NeedsSetup(), PackageInstallation.Current?.Kind),
                StatusCodes.Status410Gone);
            return;
        }
        string client = Client(context);
        var session = new Session(account, time.GetUtcNow(), client, Agent(context)) { Stage = SessionStage.Setup, Method = "setup link" };
        string? error = form == null ? null : await NewPassword(context, new(account, session), form);
        if (form != null && error == null)
        {
            SetCookie(context, SessionCookie, sessions.Start(session));
            throttle.SignedIn(account.Name);
            Succeeded(client, "setup-link", account.Name);
            Redirect(context, "/setup");
            return;
        }
        await Write(context, DashboardPages.NewPassword(token, account.Name, setup: true, error, key),
            error == null ? 200 : StatusCodes.Status400BadRequest, script: true);
    }

    // The first sign-in: a password of its own, a second step, then recovery codes. The account itself
    // records the progress, so an interrupted setup continues with the missing part.
    private async Task Setup(Route route, HttpContext context, bool post, Visitor visitor)
    {
        var (account, session) = visitor;
        var step = account.Password == null ? Route.SetupPassword : !account.HasSecondStep ? Route.SetupSecondStep : Route.SetupRecovery;
        bool belongs = step switch
        {
            Route.SetupPassword => route == Route.SetupPassword,
            Route.SetupSecondStep => route is Route.SetupSecondStep or Route.SetupApp or Route.SetupPasskeyOptions or Route.SetupPasskey,
            _ => route is Route.SetupRecovery or Route.SetupRecoveryFile
        };
        if (!belongs)
        {
            Redirect(context, step switch
            {
                Route.SetupPassword => "/setup/password",
                Route.SetupSecondStep => "/setup/second-step",
                _ => "/setup/recovery"
            });
            return;
        }
        string token = Token(session);
        var site = Site(context);
        Dictionary<string, string>? form = null;
        if (post && (form = await ReadForm(context, token, status => IsOptions(context)
                ? Json(context, new { error = "This page has expired. Reload it and try again." }, status)
                : Refuse(context, View(visitor), status))) == null)
            return;

        switch (route)
        {
            case Route.SetupPassword:
            {
                string? error = form == null ? null : await NewPassword(context, visitor, form);
                if (form != null && error == null)
                {
                    SetCookie(context, SessionCookie, sessions.Rotate(session));
                    Redirect(context, "/setup/second-step");
                    return;
                }
                await Write(context, DashboardPages.NewPassword(token, account.Name, setup: true, error),
                    error == null ? 200 : StatusCodes.Status400BadRequest, script: true);
                return;
            }
            case Route.SetupSecondStep:
                await Write(context, DashboardPages.ChooseSecondStep(token, site != null, store.Origin,
                    $"https://{context.Request.Host.Value}"), script: true);
                return;
            case Route.SetupApp:
                await AuthenticatorSetup(context, visitor, form, token, setup: true, "/setup/recovery");
                return;
            case Route.SetupPasskeyOptions:
                await NewPasskeyOptions(context, visitor);
                return;
            case Route.SetupPasskey:
                if (await NewPasskey(context, visitor, form!) is { } refused)
                    await Write(context, DashboardPages.ChooseSecondStep(token, site != null, store.Origin,
                        $"https://{context.Request.Host.Value}", refused), StatusCodes.Status400BadRequest, script: true);
                else
                    Redirect(context, "/setup/recovery");
                return;
            case Route.SetupRecoveryFile:
                await RecoveryFile(context, session, account);
                return;
            default:
                if (form == null || form.GetValueOrDefault("saved") != "yes")
                {
                    await Write(context, DashboardPages.RecoveryCodes(token, session.NewRecoveryCodes ??= OneTimeCode.NewRecoveryCodes(),
                        setup: true, form == null ? null : "Confirm that you have saved the codes."),
                        form == null ? 200 : StatusCodes.Status400BadRequest, script: true);
                    return;
                }
                SaveRecoveryCodes(context, visitor);
                Complete(context, session, session.Method, "setup");
                if (session.Next is null or "/")
                    Redirect(context, "/?done=welcome");
                return;
        }
    }

    // Changes the password after checking it. Returns the reason when it is refused.
    private async Task<string?> NewPassword(HttpContext context, Visitor visitor, Dictionary<string, string> form)
    {
        string password = form.GetValueOrDefault("new-password") ?? "";
        if (PasswordRules.Problem(password, visitor.Name, context.Request.Host.Host) is { } problem)
            return problem;
        if (password != form.GetValueOrDefault("repeat-password"))
            return "The passwords do not match.";
        if (Accounts.IsSetupPassword(visitor.Account, password))
            return "Choose a password that differs from the setup password.";
        PasswordHash? hash = null;
        if (!await verifier.Run(() => hash = PasswordHash.Create(password, time.GetUtcNow()), context.RequestAborted))
            return "The collector is busy. Try again in a moment.";
        // A new epoch signs out the other sessions of the account.
        Change(context, visitor, "password-changed", account => account with
        {
            Password = hash, Setup = null, Epoch = AccountStore.NewEpoch()
        });
        return null;
    }

    // Shows the secret for an authenticator app, then turns the app on with a first valid code.
    private async Task AuthenticatorSetup(HttpContext context, Visitor visitor, Dictionary<string, string>? form, string token,
        bool setup, string done)
    {
        var session = visitor.Session;
        byte[] secret = session.NewSecret ??= OneTimeCode.NewSecret();
        if (form != null && OneTimeCode.Match(secret, form.GetValueOrDefault("code") ?? "", time.GetUtcNow(), 0) is { } step)
        {
            Change(context, visitor, "app-added", account => account with
            {
                Authenticator = new(secret, time.GetUtcNow(), step), Epoch = EpochWithSecondStep(account)
            });
            session.NewSecret = null;
            Redirect(context, done);
            return;
        }
        await Write(context, DashboardPages.AuthenticatorApp(token, secret, visitor.Name, context.Request.Host.Host, setup,
            form == null ? null : "This code is not correct. Check the time on your phone and enter the current code."),
            form == null ? 200 : StatusCodes.Status400BadRequest, script: true);
    }

    private async Task NewPasskeyOptions(HttpContext context, Visitor visitor)
    {
        if (Site(context) is not { } site)
        {
            await Json(context, new { error = "Passkeys are not available at this address." }, StatusCodes.Status400BadRequest);
            return;
        }
        if (visitor.Account.Passkeys.Length >= AccountStore.MaxPasskeys)
        {
            await Json(context, new { error = "This account has the maximum number of passkeys. Remove one first." },
                StatusCodes.Status400BadRequest);
            return;
        }
        var (json, state) = await passkeys.CreationOptions(site, visitor.Account, context);
        (visitor.Session.PasskeyState, visitor.Session.PasskeyStateAt) = (state, time.GetUtcNow());
        await Options(context, json, "session");
    }

    // Adds the passkey that the browser created. Returns the reason when it is refused.
    private async Task<string?> NewPasskey(HttpContext context, Visitor visitor, Dictionary<string, string> form)
    {
        const string refused = "The passkey could not be added. Try again.";
        if (Site(context) is not { } site || TakePasskeyState(visitor.Session) is not { } state)
            return refused;
        string name = (form.GetValueOrDefault("name") ?? "").Trim();
        if (!IsPasskeyName(name))
            name = Agent(context) ?? "Passkey";
        if (await passkeys.Register(site, visitor.Account, state, form.GetValueOrDefault("credential") ?? "", name, context)
            is not { } passkey)
            return refused;
        Change(context, visitor, "passkey-added", account =>
            account.Passkeys.Length >= AccountStore.MaxPasskeys || account.Passkeys.Any(known => known.Key == passkey.Key)
                ? throw new CollectorException("This passkey cannot be added to the account.")
                : account with { Passkeys = [.. account.Passkeys, passkey], Epoch = EpochWithSecondStep(account) }, name);
        return null;
    }

    // The first second step ends the other sessions of the account. They started with the password alone.
    private static string EpochWithSecondStep(Account account) =>
        account.HasSecondStep ? account.Epoch : AccountStore.NewEpoch();

    private static bool IsPasskeyName(string name) => Protocol.IsValid(name, 64);

    // Each registration or confirmation works once and only for a few minutes.
    private string? TakePasskeyState(Session session)
    {
        string? state = session.PasskeyState;
        session.PasskeyState = null;
        return time.GetUtcNow() - session.PasskeyStateAt < PasskeyService.ChallengeLifetime ? state : null;
    }

    private void SaveRecoveryCodes(HttpContext context, Visitor visitor)
    {
        if (visitor.Session.NewRecoveryCodes is not { } codes)
            throw new CollectorException("The recovery codes were not saved. Open the page again.");
        Change(context, visitor, "recovery-created", account => account with
        {
            Recovery = new([.. codes.Select(code => OneTimeCode.RecoveryDigest(code)!)], time.GetUtcNow())
        });
        visitor.Session.NewRecoveryCodes = null;
    }

    // The new recovery codes as a text file. They exist only until they are saved to the account.
    private static Task RecoveryFile(HttpContext context, Session session, Account account)
    {
        if (session.NewRecoveryCodes is not { } codes)
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return Task.CompletedTask;
        }
        context.Response.ContentType = "text/plain; charset=utf-8";
        context.Response.Headers.ContentDisposition = "attachment; filename=\"fastacme-collector-recovery-codes.txt\"";
        return context.Response.WriteAsync($"FastACME Collector recovery codes\r\nhttps://{context.Request.Host.Value}\r\n" +
            $"Username: {account.Name}\r\n\r\n{string.Join("\r\n", codes)}\r\n\r\nEach code works once in place of the second step.\r\n",
            context.RequestAborted);
    }

    // Asks for the password or a passkey again before a sensitive change, then returns to the page.
    private Task AskToConfirm(HttpContext context, Route route, Dictionary<string, string>? form)
    {
        if (IsOptions(context))
            return Json(context, new { error = "Your sign-in is too old for this change. Reload the page." },
                StatusCodes.Status403Forbidden);
        string value(string name) => Uri.EscapeDataString(form!.GetValueOrDefault(name) ?? "");
        // A form is not sent again. The user returns to the page that contains it.
        string next = form == null ? context.Request.Path + context.Request.QueryString : route switch
        {
            Route.Label => $"/host?client={value("client")}",
            Route.Cancel => form.GetValueOrDefault("from") == "host" ? $"/host?client={value("client")}" : "/",
            Route.Revoke => $"/revoke?client={value("client")}",
            Route.ChangeUser => $"/settings/users/change?user={value("user")}&do={value("do")}",
            Route.AlertRecipient or Route.AlertConfirm or Route.AlertResend or Route.AlertTest or Route.AlertRemove =>
                $"/settings/alerts/recipient?address={value("address")}",
            Route.AlertSwitch or Route.AlertRelay or Route.AlertRelayRemove or Route.AlertRules => "/settings/alerts",
            Route.Updates => "/settings",
            Route.RenamePasskey or Route.RemovePasskey => $"{context.Request.Path}?id={value("id")}",
            _ => context.Request.Path
        };
        Redirect(context, "/confirm?next=" + Uri.EscapeDataString(next));
        return Task.CompletedTask;
    }

    private async Task Confirm(Route route, HttpContext context, PageView view, Visitor visitor, Dictionary<string, string>? form)
    {
        var (account, session) = visitor;
        string client = Client(context);
        string next = Next(form == null ? context.Request.Query["next"] : form.GetValueOrDefault("next"));
        var site = account.Passkeys.Length > 0 ? Site(context) : null;
        Task Show(int status, string? error = null, TimeSpan? pause = null)
        {
            RetryAfter(context, pause);
            return Write(context, DashboardPages.Confirm(view, account.Name, next, site != null, pause, error), status, script: true);
        }

        if (form == null)
        {
            await Show(StatusCodes.Status200OK);
            return;
        }
        if (route == Route.ConfirmPasskeyOptions)
        {
            if (site == null)
            {
                await Json(context, new { error = "Passkeys are not available at this address." }, StatusCodes.Status400BadRequest);
                return;
            }
            var (json, state) = await passkeys.RequestOptions(site, account, context);
            (session.PasskeyState, session.PasskeyStateAt) = (state, time.GetUtcNow());
            await Options(context, json, "session");
            return;
        }
        if (route == Route.ConfirmPasskey)
        {
            if (site == null || TakePasskeyState(session) is not { } state ||
                await passkeys.Verify(site, account, state, form.GetValueOrDefault("credential") ?? "", context) is not var (owner, passkey) ||
                owner.Id != account.Id)
            {
                Failed(context, "passkey", account);
                await Show(StatusCodes.Status403Forbidden, "The passkey was not accepted.");
                return;
            }
            UsePasskey(account, passkey);
        }
        else
        {
            if (throttle.PasswordPause(client, account.Name) is { } pause)
            {
                Failed(context, "throttled", account);
                await Show(StatusCodes.Status429TooManyRequests, pause: pause);
                return;
            }
            bool? valid = await CheckPassword(account, form.GetValueOrDefault("password") ?? "", context.RequestAborted);
            if (valid != true)
            {
                if (valid == false)
                {
                    throttle.PasswordFailed(client, account.Name);
                    Failed(context, "password", account);
                }
                await Show(valid == null ? StatusCodes.Status503ServiceUnavailable : StatusCodes.Status403Forbidden,
                    valid == null ? "The collector is busy. Try again in a moment." : "The password is not correct.");
                return;
            }
        }
        session.ConfirmedAt = time.GetUtcNow();
        Redirect(context, next);
    }

    // Changes the account of the visitor, adds the event to its activity and keeps this session valid.
    private Account Change(HttpContext context, Visitor visitor, string kind, Func<Account, Account> change, string? detail = null)
    {
        string client = Client(context);
        var changed = Accounts.Change(visitor.Name, account => account.Epoch != visitor.Session.Epoch ? throw Changed()
            : Accounts.Record(change(account), kind, client, Agent(context), detail));
        visitor.Session.Epoch = changed.Epoch;
        signIns?.Invoke($"auth: change client={client} user={visitor.Name} event={kind}", client);
        return changed;
    }

    private static CollectorException Changed() => new("Your account was changed at the same time. Sign in again.");

    // The entry that fail2ban counts. It never contains typed text, only the name of an existing account.
    private void Failed(HttpContext context, string reason, Account? account)
    {
        string client = Client(context);
        signIns?.Invoke($"auth: failure client={client} reason={reason} user={account?.Name ?? "-"}", client);
        if (account != null && reason != "throttled")
            Accounts.Note(account.Name, "failure", client, Agent(context));
    }

    private void Succeeded(string client, string method, string user) =>
        signIns?.Invoke($"auth: success client={client} method={method} user={user}", client);

    private static string? Agent(HttpContext context) => Browser.Describe(context.Request.Headers.UserAgent.ToString());

    private static void SetCookie(HttpContext context, string name, string? value) => context.Response.Cookies.Append(name, value ?? "", new()
    {
        HttpOnly = true, Secure = true, SameSite = SameSiteMode.Strict, Path = "/",
        Expires = value == null ? DateTimeOffset.UnixEpoch : null
    });

    private static void RetryAfter(HttpContext context, TimeSpan? pause)
    {
        if (pause is { } wait)
            context.Response.Headers.RetryAfter = Math.Ceiling(wait.TotalSeconds).ToString("0", CultureInfo.InvariantCulture);
    }

    // The options are JSON from the passkey implementation, so they are embedded as they are.
    private static Task Options(HttpContext context, string options, string state) =>
        Json(context, new { options = JsonSerializer.Deserialize<JsonElement>(options), state });

    private static Task Json<T>(HttpContext context, T value, int status = StatusCodes.Status200OK)
    {
        context.Response.StatusCode = status;
        context.Response.ContentType = "application/json; charset=utf-8";
        return context.Response.Body.WriteAsync(JsonSerializer.SerializeToUtf8Bytes(value), context.RequestAborted).AsTask();
    }

    // Pages that password managers look for: where to change a password and where to manage passkeys.
    private async Task<bool> WellKnown(HttpContext context, string path)
    {
        if (path == "/.well-known/change-password")
        {
            Redirect(context, "/settings/profile/password");
            return true;
        }
        if (path != "/.well-known/passkey-endpoints" || store.Origin is not { } origin)
            return false;
        await Json(context, new { enroll = $"{origin}/settings/profile/passkey", manage = $"{origin}/settings/profile" });
        return true;
    }
}
