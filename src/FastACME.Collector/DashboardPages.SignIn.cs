using System.Globalization;
using System.Text;
using FastACME.Updates;

namespace FastACME.Collector;

// Values of the sign-in page. Domain is set when passkeys work at this address. UnknownPasskey is a
// credential ID that the browser should stop offering.
internal sealed record SignInView(string Token, string Address, string Next, string User, string? Domain,
    string? UnknownPasskey, TimeSpan? Pause, string? Error);

// Values of the second step. Passkeys use the form token of the sign-in page, because a passkey is a
// complete sign-in of its own.
internal sealed record SecondStepView(string Token, string PasskeyToken, string User, string Next, bool HasApp, bool HasPasskey,
    bool PasskeysHere, string? Origin, bool Recovery, TimeSpan? Pause, string? Error);

// Pages before the sign-in is complete, and forms that the setup shares with the profile.
internal static partial class DashboardPages
{
    // A page with one box in the middle, without navigation.
    private static string Box(string title, StringBuilder body, bool wide = false, bool script = true) =>
        Start(title, script, length: body.Length).Append("<main class=\"box").Append(wide ? " wide" : "").Append("\"><h1>")
            .Append(Dashboard.Logo).Append("</h1><div class=\"sheet panel\">").Append(body)
            .Append("</div></main></body></html>").ToString();

    // Loads the requested page again from this site, which lets the browser include the session cookie.
    public static string Reopen(string location) => Start("Opening", script: false,
        $"<meta http-equiv=\"refresh\" content=\"0;url={E(location)}\">").Append("<main class=box><p><a href=\"")
        .Append(E(location)).Append("\">Continue to the dashboard</a></p></main></body></html>").ToString();

    public static string Paused(TimeSpan pause) => "Too many attempts. Try again in " + (pause.TotalSeconds > 90
        ? Count((int)Math.Ceiling(pause.TotalMinutes), "minute") : Count((int)Math.Ceiling(pause.TotalSeconds), "second")) + ".";

    private static StringBuilder AppendError(StringBuilder html, string? error, TimeSpan? pause = null)
    {
        if (pause is { } wait)
            error = Paused(wait);
        return error == null ? html : html.Append("<p class=\"warn red\" role=alert id=error>").Append(E(error)).Append("</p>");
    }

    // The button that uses or creates a passkey. The script shows it when the browser supports passkeys.
    private static StringBuilder AppendPasskeyForm(StringBuilder html, string kind, string action, string token, string text,
        bool primary = false, string? next = null, bool autofill = false, string extra = "")
    {
        html.Append("<form class=stack method=post action=\"").Append(action).Append("\" data-passkey=").Append(kind)
            .Append(autofill ? " data-autofill" : "").Append(" hidden>").Append(Hidden("csrf", token)).Append(Hidden("credential", ""))
            .Append(Hidden("state", ""));
        if (next != null)
            html.Append(Hidden("next", next));
        return html.Append(extra).Append("<button class=\"btn big").Append(primary ? " primary" : "")
            .Append("\" type=submit><svg aria-hidden=true><use href=#key /></svg>").Append(text)
            .Append("</button><p class=\"warn red\" role=alert hidden></p></form>");
    }

    public static string SignIn(SignInView view)
    {
        var html = new StringBuilder("<h2>Sign in</h2><p>").Append(E(view.Address)).Append("</p>");
        AppendError(html, view.Error, view.Pause);
        if (view is { UnknownPasskey: not null, Domain: not null })
            html.Append("<div hidden data-unknown-passkey=\"").Append(E(view.UnknownPasskey)).Append("\" data-domain=\"")
                .Append(E(view.Domain)).Append("\"></div>");
        html.Append("<form class=stack method=post action=\"/login\">").Append(Hidden("csrf", view.Token))
            .Append(Hidden("next", view.Next)).Append("<div class=field><label for=username>Username</label>")
            .Append("<input type=text id=username name=username autocomplete=\"username")
            .Append(view.Domain != null ? " webauthn" : "").Append("\" autocapitalize=none autocorrect=off spellcheck=false ")
            .Append("maxlength=64 required enterkeyhint=next value=\"").Append(E(view.User)).Append('"')
            .Append(view.User.Length == 0 ? " autofocus" : "").Append("></div>")
            .Append("<div class=field><label for=password>Password</label><input type=password id=password name=password ")
            .Append("autocomplete=current-password required enterkeyhint=go").Append(view.Error != null ? " aria-describedby=error" : "")
            .Append(view.User.Length == 0 ? "" : " autofocus")
            .Append("></div><button class=\"btn big primary\" type=submit>Sign in</button></form>");
        if (view.Domain != null)
        {
            html.Append("<div class=alternative>");
            AppendPasskeyForm(html, "get", "/login/passkey", view.Token, "Sign in with a passkey", next: view.Next, autofill: true)
                .Append("</div>");
        }
        return Box("Sign in", html);
    }

    public static string SecondStep(SecondStepView view)
    {
        bool passkey = view is { HasPasskey: true, PasskeysHere: true };
        bool code = view.Recovery || view.HasApp;
        var html = new StringBuilder("<h2>").Append(view.Recovery ? "Use a recovery code" : "Two-step sign-in").Append("</h2><p>")
            .Append(view.Recovery ? "Enter one of the codes that you saved when you set up your account. Each code works once."
                : code ? "Enter the 6-digit code from your authenticator app."
                : passkey ? "Use your passkey to finish signing in."
                : "Your account uses a passkey, which works only at " + (view.Origin == null ? "another address"
                    : $"<a href=\"{E(view.Origin)}\">{E(view.Origin)}</a>") + ". Sign in there or use a recovery code.").Append("</p>");
        AppendError(html, view.Error, view.Pause);
        if (code)
        {
            html.Append("<form class=stack method=post action=\"").Append(view.Recovery ? "/login/recovery" : "/login/code").Append("\">")
                .Append(Hidden("csrf", view.Token)).Append("<div class=field><label for=code>")
                .Append(view.Recovery ? "Recovery code" : "Code").Append("</label>");
            html.Append(view.Recovery
                ? "<input type=text id=code name=code class=code autocomplete=off autocapitalize=characters autocorrect=off " +
                  "spellcheck=false maxlength=20 placeholder=XXXX-XXXX-XXXX required autofocus enterkeyhint=go>"
                : "<input type=text id=code name=code class=code inputmode=numeric autocomplete=one-time-code " +
                  "pattern=\"[0-9 ]{6,7}\" title=\"6 digits\" maxlength=7 required autofocus enterkeyhint=go>");
            html.Append("</div><button class=\"btn big primary\" type=submit>").Append(view.Recovery ? "Sign in" : "Verify")
                .Append("</button></form>");
        }
        if (passkey && !view.Recovery)
        {
            html.Append(code ? "<div class=alternative>" : "<div>");
            AppendPasskeyForm(html, "get", "/login/passkey", view.PasskeyToken, "Use a passkey", primary: !code, next: view.Next)
                .Append("</div>");
        }
        html.Append("<p class=links>").Append(view.Recovery ? "<a href=\"/login/code\">Back</a>"
                : "<a href=\"/login/recovery\">Use a recovery code</a>").Append("</p><p class=quiet>Signing in as <strong>")
            .Append(E(view.User)).Append("</strong>. <a href=\"/login\">Start over</a></p>");
        return Box(view.Recovery ? "Recovery code" : "Two-step sign-in", html);
    }

    // Asks who is there before a sensitive change.
    public static string Confirm(PageView view, string user, string next, bool passkey, TimeSpan? pause, string? error)
    {
        var html = new StringBuilder("<div class=\"sheet panel small\"><h2>Confirm that it is you</h2>")
            .Append("<p>This change needs a recent sign-in. You will not be asked again for 15 minutes.</p>");
        AppendError(html, error, pause);
        if (passkey)
            AppendPasskeyForm(html, "get", "/confirm/passkey", view.Token, "Use a passkey", primary: true, next: next);
        html.Append(passkey ? "<div class=alternative>" : "<div>").Append("<form class=stack method=post action=\"/confirm\">")
            .Append(Hidden("csrf", view.Token)).Append(Hidden("next", next))
            .Append("<input type=text name=username autocomplete=username value=\"").Append(E(user)).Append("\" readonly hidden>")
            .Append("<div class=field><label for=password>Password</label><input type=password id=password name=password ")
            .Append("autocomplete=current-password required").Append(passkey ? "" : " autofocus")
            .Append("></div><div class=row><a class=btn href=\"/\">Cancel</a><button class=\"btn")
            .Append(passkey ? "" : " primary").Append("\" type=submit>Confirm</button></div></form></div></div>");
        return Page("Confirm that it is you", "", view, html, script: true);
    }

    private static readonly string[] SetupSteps = ["New password", "Second step", "Recovery codes"];

    // Shows where the user is in the first sign-in.
    private static StringBuilder Progress(int current)
    {
        var html = new StringBuilder("<ol class=steps aria-label=\"Account setup\">");
        for (int i = 0; i < SetupSteps.Length; ++i)
            html.Append(i < current ? "<li class=done>" : i == current ? "<li aria-current=step>" : "<li>").Append(SetupSteps[i])
                .Append("</li>");
        return html.Append("</ol>");
    }

    // How to create a setup link, for the kind of installation that serves the page.
    private static string SetupCommand(string? installation) => installation switch
    {
        PackageInstallation.Windows => "choose Set up sign-in in the menu of the tray icon",
        PackageInstallation.Debian => "run sudo fastacme-collector setup",
        _ => "run the setup command of the collector"
    };

    // Shown above the certificates while nobody has set up the sign-in.
    public static string SetupHint(string? installation) =>
        $"Sign-in is not set up, so this page only shows certificates. To add hosts, settings and email alerts, {SetupCommand(installation)}.";

    // The answer to a setup link that has expired or was used.
    public static string SetupLinkEnded(bool needed, string? installation) => Box("Setup link", new StringBuilder(needed
        ? "<h2>This setup link no longer works</h2><p>A link works once and for 15 minutes. To get a new one, " +
          E(SetupCommand(installation)) + ".</p>"
        : "<h2>The dashboard is already set up</h2><p>Sign in with your account.</p>" +
          "<div class=\"row top\"><a class=\"btn primary\" href=\"/login\">Sign in</a></div>"), script: false);

    // The key belongs to a setup link, which replaces the setup password.
    public static string NewPassword(string token, string user, bool setup, string? error, string? key = null)
    {
        var html = (setup ? Progress(0) : new StringBuilder()).Append("<h2>").Append(key == null ? "Choose a new password" : "Create your administrator account")
            .Append("</h2><p>").Append(key != null
            ? "Choose the password for this dashboard. Your password manager can generate and save it."
            : setup ? "The setup password works only until you choose your own. Your password manager can generate and save the new one."
            : "Your other sessions are signed out after the change. Your second step stays the same.").Append("</p>");
        AppendError(html, error);
        html.Append("<form class=stack method=post action=\"").Append(key != null ? DashboardSite.SetupLinkPath
                : setup ? "/setup/password" : "/settings/profile/password")
            .Append("\">").Append(Hidden("csrf", token)).Append(key == null ? "" : Hidden("key", key))
            .Append("<div class=field><label for=username>Username</label><input type=text id=username name=username ")
            .Append("autocomplete=username readonly value=\"").Append(E(user)).Append("\"></div>")
            .Append(CultureInfo.InvariantCulture, $"<div class=field><label for=new-password>New password</label><input type=password id=new-password name=new-password autocomplete=new-password minlength={PasswordRules.MinLength} maxlength={PasswordRules.MaxLength} ")
            .Append(CultureInfo.InvariantCulture, $"passwordrules=\"minlength: {PasswordRules.MinLength}; maxlength: {PasswordRules.MaxLength}; allowed: ascii-printable;\" aria-describedby=rules required autofocus>")
            .Append(CultureInfo.InvariantCulture, $"<span class=hint id=rules>At least {PasswordRules.MinLength} characters. Any characters, including spaces.</span></div>")
            .Append(CultureInfo.InvariantCulture, $"<div class=field><label for=repeat-password>Repeat new password</label><input type=password id=repeat-password name=repeat-password autocomplete=new-password maxlength={PasswordRules.MaxLength} required></div>")
            .Append("<div class=row>").Append(setup ? "" : "<a class=btn href=\"/settings/profile\">Cancel</a>")
            .Append("<button class=\"btn primary\" type=submit>").Append(setup ? "Continue" : "Change password")
            .Append("</button></div></form>");
        return Box("New password", html, wide: true);
    }

    // Why passkeys cannot be used at this address, as HTML.
    private static string NoPasskeys(string? origin, string address) => origin != null
        ? $"Passkeys work only at <a href=\"{E(origin)}\">{E(origin)}</a>. Open the dashboard there to use them."
        : "Browsers allow passkeys only for a host name with a trusted certificate, not for " +
          $"<code>{E(address)}</code> as it is set up now. An administrator can set the address with <code>dashboard-origin</code>.";

    public static string ChooseSecondStep(string token, bool passkeysHere, string? origin, string address, string? error = null)
    {
        const string app = "<svg aria-hidden=true><use href=#phone /></svg><div><h3>Use an authenticator app</h3>" +
            "<p>Enter a 6-digit code from an authenticator app or your password manager each time you sign in.</p></div>";
        var html = Progress(1).Append("<h2>Add a second step</h2>")
            .Append("<p>Every account needs one. It protects the dashboard if your password is stolen.</p>");
        AppendError(html, error);
        if (passkeysHere)
        {
            html.Append("<section class=\"option best\"><svg aria-hidden=true><use href=#key /></svg><div><h3>Create a passkey ")
                .Append("<span class=pill>Recommended</span></h3><p>Sign in with your fingerprint, face, device PIN or a security ")
                .Append("key. There is nothing to type and it cannot be phished.</p></div>");
            AppendPasskeyForm(html, "create", "/setup/passkey", token, "Create a passkey", primary: true)
                .Append("<p class=quiet data-no-passkeys>This browser does not support passkeys, or scripts are blocked.</p></section>");
        }
        html.Append("<section class=option>").Append(app).Append("<a class=\"btn big").Append(passkeysHere ? "" : " primary")
            .Append("\" href=\"/setup/app\">Set up app</a></section>");
        if (!passkeysHere)
            html.Append("<section class=\"option off\"><svg aria-hidden=true><use href=#key /></svg><div>")
                .Append("<h3>Passkeys are not available here</h3><p>").Append(NoPasskeys(origin, address))
                .Append(" You can add a passkey in My profile later.</p></div></section>");
        return Box("Add a second step", html, wide: true);
    }

    public static string AuthenticatorApp(string token, byte[] secret, string user, string host, bool setup, string? error)
    {
        string key = string.Join(' ', OneTimeCode.Encode(secret).Chunk(4).Select(part => new string(part)));
        var html = (setup ? Progress(1) : new StringBuilder()).Append("<h2>Set up your authenticator app</h2>")
            .Append("<p>Works with any authenticator app and with password managers that store one-time codes.</p>");
        AppendError(html, error);
        html.Append("<div class=app>").Append(QrCode.Svg(OneTimeCode.Uri(secret, user, host), "QR code for the authenticator app"))
            .Append("<ol><li><strong>Scan the QR code</strong> with your app, or enter this key by hand:<br><code class=secret>")
            .Append(key).Append("</code></li><li><strong>Enter the 6-digit code</strong> that the app shows.<form class=stack method=post action=\"")
            .Append(setup ? "/setup/app" : "/settings/profile/app").Append("\">").Append(Hidden("csrf", token))
            .Append("<input type=text name=code class=code aria-label=\"6-digit code\" inputmode=numeric autocomplete=one-time-code ")
            .Append("pattern=\"[0-9 ]{6,7}\" title=\"6 digits\" maxlength=7 required autofocus enterkeyhint=done>")
            .Append("<div class=row><a class=btn href=\"").Append(setup ? "/setup/second-step" : "/settings/profile")
            .Append("\">").Append(setup ? "Back" : "Cancel").Append("</a><button class=\"btn primary\" type=submit>Turn on</button>")
            .Append("</div></form></li></ol></div>");
        return Box("Authenticator app", html, wide: true);
    }

    public static string RecoveryCodes(string token, string[] codes, bool setup, string? error)
    {
        var html = (setup ? Progress(2) : new StringBuilder()).Append("<h2>Save your recovery codes</h2>")
            .Append("<p>Each code works once in place of your second step. They are shown only now, so store them in your ")
            .Append("password manager or print them.").Append(setup ? "" : " Your earlier codes stop working when you save these.")
            .Append("</p>");
        AppendError(html, error);
        html.Append("<ul class=codes id=codes>");
        foreach (var code in codes)
            html.Append("<li>").Append(code).Append("</li>");
        html.Append("</ul><div class=\"row start\"><button class=btn type=button data-copy=codes hidden>Copy</button><a class=btn download href=\"")
            .Append(setup ? "/setup" : "/settings/profile").Append("/recovery-codes.txt\">Download</a>")
            .Append("<button class=btn type=button data-print hidden>Print</button></div><form class=stack method=post action=\"")
            .Append(setup ? "/setup/recovery" : "/settings/profile/recovery").Append("\">").Append(Hidden("csrf", token))
            .Append("<label class=check><input type=checkbox name=saved value=yes required><span>I have saved these codes</span></label><div class=row>")
            .Append(setup ? "" : "<a class=btn href=\"/settings/profile\">Cancel</a>")
            .Append("<button class=\"btn primary\" type=submit>").Append(setup ? "Continue to the dashboard" : "Use these codes")
            .Append("</button></div></form>");
        return Box("Recovery codes", html, wide: true);
    }

    // Styles of the sign-in, profile and user pages.
    private const string AccountStyles = """

        .who{display:flex;align-items:center;gap:4px 18px;flex-wrap:wrap}.who form{display:flex;align-items:center;gap:12px;margin:0;padding-left:18px;border-left:1px solid var(--line)}
        .who form a{color:var(--muted);font-weight:600;text-decoration:none}.who form a:hover{color:var(--ink)}
        .tabs{margin:0 0 18px}.certs.view thead th:last-child{width:calc(184px + 2 * var(--pad))}.renewals.view thead th:last-child,.requests.view thead th:last-child{width:auto}
        .box{width:min(94%,430px);padding:28px 0 40px}.box.wide{width:min(94%,720px)}.box h1{justify-content:center}.box .panel{width:100%}.panel.small{width:min(100%,430px)}
        .panel h2{font-size:20px}.panel>p{color:var(--muted)}.panel>p a,.alternative a,.option a:not(.btn),.quiet a{color:var(--accent);font-weight:600}.panel>.warn.red{color:var(--red);margin:18px 0}
        .field{display:grid;gap:6px}.field .hint{margin:0}[hidden]{display:none!important}
        .big{min-height:44px;font-size:14.5px;width:100%}.big svg,.option>svg{width:19px;height:19px}
        input[readonly]{background:var(--head)!important;color:var(--muted)!important}.box input:not([type=hidden],[type=checkbox]){min-height:44px;font-size:16px}
        input.code{font:600 20px/1 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace!important;letter-spacing:.18em;text-align:center;max-width:290px}.box:not(.wide) input.code{max-width:none}
        .reveal{position:relative}.reveal input{padding-right:70px!important}.reveal button{position:absolute;right:6px;top:50%;translate:0 -50%;border:0;background:none;color:var(--accent);font:inherit;font-size:13px;font-weight:650;padding:7px 9px;border-radius:6px;cursor:pointer}
        .alternative{margin-top:20px;border-top:1px solid var(--line)}.alternative:has(>form[hidden]:only-child){display:none}.links{margin-top:20px!important}
        .steps{display:flex;gap:8px 22px;flex-wrap:wrap;list-style:none;counter-reset:step;margin:0 0 22px;padding:0;color:var(--muted);font-size:13px;font-weight:650}
        .steps li{counter-increment:step;display:flex;gap:8px;align-items:center}.steps li:before{content:counter(step);display:grid;place-items:center;width:23px;height:23px;border-radius:50%;background:var(--code);font-size:12px}
        .steps [aria-current]{color:var(--ink)}.steps [aria-current]:before{background:var(--accent);color:var(--onaccent)}.steps .done:before{content:"✓";background:var(--goodbg);color:var(--good)}
        .option{display:grid;grid-template-columns:40px minmax(0,1fr) minmax(0,190px);gap:6px 16px;align-items:center;margin-top:14px;padding:18px 20px;border:1px solid var(--line);border-radius:12px}
        .option>svg{color:var(--accent);background:var(--code);width:40px;height:40px;padding:9px;border-radius:10px}.option.best{border:2px solid var(--accent)}.option.off{background:var(--head)}.option.off>div{grid-column:2/-1}.option form.stack{margin:0;gap:8px}
        .option p{color:var(--muted)}.option form p{margin:0;font-size:12.5px;padding:8px 10px}.option h3 .pill{margin-left:6px}
        .app{display:grid;grid-template-columns:auto minmax(0,1fr);gap:26px;margin-top:20px;align-items:start}.qr{width:212px;height:212px;border-radius:10px;border:1px solid var(--line)}
        .app ol{margin:0;padding-left:18px;display:grid;gap:16px}.app form.stack{margin-top:10px}.app .row{justify-content:flex-start}.secret{display:inline-block;margin-top:6px;user-select:all}
        .codes{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px 18px;margin:20px 0 0;padding:18px 22px;list-style:none;background:var(--head);border:1px solid var(--line);border-radius:12px;color:var(--ink);font:600 16px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;user-select:all}
        .row.start{justify-content:flex-start;margin-top:14px}.check{display:flex;align-items:center;gap:10px;font-weight:600}.check input{width:17px;height:17px;accent-color:var(--accent)}
        .list-card{list-style:none;margin:0;padding:0}.list-card li,.item{display:flex;gap:8px 14px;justify-content:space-between;align-items:center;padding:12px 0;border-top:1px solid var(--line);color:var(--ink)}
        .list-card li>div{min-width:0;overflow-wrap:anywhere}.list-card .inline,.item .inline{display:flex;gap:6px;flex:none}.list-card time,.list-card .when{color:var(--muted);font-size:12.5px;flex:none}
        .card h3.part{margin:18px 0 8px}.card .row.start{margin-top:12px}.stacked{display:grid;gap:18px;align-content:start}
        .users thead th:first-child{width:18%}.users thead th:last-child{width:calc(150px + 2 * var(--pad))}
        @media(max-width:960px){.who{width:100%;justify-content:space-between;margin-bottom:14px}.who nav{margin-bottom:0}.who form{border:0;padding:0}.tabs{margin-left:0}}
        @media(max-width:640px){.option{grid-template-columns:40px minmax(0,1fr)}.option>.btn,.option>form,.option>[data-no-passkeys]{grid-column:1/-1}.app{grid-template-columns:minmax(0,1fr)}.qr{justify-self:center}.codes{font-size:14px;padding:14px;gap:6px 10px}}
        @media print{body{background:#fff}.box h1,.row,.steps,form,header{display:none!important}.sheet{border:0;box-shadow:none}}
        """;
}
