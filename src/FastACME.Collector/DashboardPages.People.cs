using System.Globalization;
using System.Text;
using System.Text.Json;
using FastACME.Collector.Alerts;

namespace FastACME.Collector;

// Values of the profile page. Domain is set when passkeys work at the address in use.
internal sealed record ProfileView(Account Account, Session Session, IReadOnlyList<Session> Sessions, string? Domain, string? Origin,
    AlertSettings? Alerts);

// The profile page and the user pages.
internal static partial class DashboardPages
{
    private static string RoleName(Account account) => account.Administrator ? "Administrator" : "Viewer";

    private static string Day(DateTimeOffset time) => $"<time datetime=\"{Dashboard.Iso(time)}\">" +
        time.UtcDateTime.ToString("MMM d, yyyy", CultureInfo.InvariantCulture) + "</time>";

    public static string Profile(PageView view, ProfileView profile)
    {
        var account = profile.Account;
        var html = SettingsTabs(view, "/settings/profile").Append("<div class=grid><div class=stacked><section class=card>")
            .Append("<h2>Account</h2><p>Your username, role and email address.</p><div class=item><div>Username<span class=hint><code>")
            .Append(E(account.Name)).Append("</code> ").Append(RoleName(account)).Append("</span></div></div>")
            .Append("<div class=item><div>Email<span class=hint>").Append(account.Email == null ? "Not set" : $"<bdi>{E(account.Email)}</bdi>")
            .Append("</span></div><span class=inline>").Append(account.Email == null ? ""
                : account.EmailConfirmed ? "<span class=\"pill ok\">Confirmed</span>"
                : "<a class=btn href=\"/settings/profile/email/confirm\">Confirm</a>")
            .Append("<a class=btn href=\"/settings/profile/email\">Change</a></span></div>")
            .Append("<div class=item><div>Password<span class=hint>Changed ").Append(Day(account.Password!.ChangedAt))
            .Append("</span></div><a class=btn href=\"/settings/profile/password\">Change password</a></div></section>");

        AppendMyAlerts(html, view, account, profile.Alerts);
        html.Append("<section class=card><h2>Sessions</h2><p>Where this account is signed in. A session ends after 12 hours, or after ")
            .Append("60 minutes without activity.</p><ul class=list-card>");
        foreach (var session in profile.Sessions)
        {
            bool current = session == profile.Session;
            html.Append("<li><div>").Append(E(session.Agent ?? "Unknown browser")).Append("<span class=hint>")
                .Append(E(session.Client)).Append(", signed in ").Append(Stamp(session.CreatedAt)).Append(" with ")
                .Append(E(session.Method)).Append("</span></div>");
            if (current)
                html.Append("<span class=\"pill ok\">This browser</span>");
            else
                AppendButton(html, view, "/settings/profile/sessions", "Sign out", ("id", session.Id));
            html.Append("</li>");
        }
        html.Append("</ul>");
        if (profile.Sessions.Count > 1)
        {
            html.Append("<div class=\"row start\">");
            AppendButton(html, view, "/settings/profile/sessions", "Sign out all other sessions").Append("</div>");
        }
        html.Append("</section></div><div class=stacked><section class=card><h2>Two-step sign-in</h2>")
            .Append("<p>Every account needs a passkey or an authenticator app.</p><h3 class=part>Passkeys</h3>");

        if (account.Passkeys.Length > 0)
            html.Append("<ul class=list-card>");
        foreach (var passkey in account.Passkeys)
        {
            html.Append("<li><div><bdi>").Append(E(passkey.Name)).Append("</bdi> <span class=\"pill none\">")
                .Append(passkey.Synced ? "Synced" : "This device only").Append("</span><span class=hint>Added ").Append(Day(passkey.AddedAt));
            if (passkey.LastUsedAt is { } used)
                html.Append(", last used ").Append(Day(used));
            html.Append("</span></div><span class=inline><a class=btn href=\"").Append(Link("/settings/profile/passkey/rename", ("id", passkey.Key)))
                .Append("\">Rename</a><a class=btn href=\"").Append(Link("/settings/profile/passkey/remove", ("id", passkey.Key)))
                .Append("\">Remove</a></span></li>");
        }
        if (account.Passkeys.Length > 0)
            html.Append("</ul>");
        html.Append("<div class=\"row start\"><a class=btn href=\"/settings/profile/passkey\"><svg aria-hidden=true><use href=#key /></svg>")
            .Append("Add a passkey</a></div>");
        // The browser can hide passkeys that were removed here.
        if (profile.Domain != null)
            html.Append("<div hidden data-accepted-passkeys=\"").Append(E(JsonSerializer.Serialize(new
            {
                rpId = profile.Domain,
                userId = System.Buffers.Text.Base64Url.EncodeToString(Encoding.UTF8.GetBytes(account.Id)),
                allAcceptedCredentialIds = account.Passkeys.Select(passkey => passkey.Key)
            }))).Append("\"></div>");

        html.Append("<h3 class=part>Authenticator app</h3><div class=item><div>");
        if (account.Authenticator is { } app)
            html.Append("<span class=\"pill ok\">On</span><span class=hint>Added ").Append(Day(app.AddedAt)).Append("</span></div><span class=inline>")
                .Append("<a class=btn href=\"/settings/profile/app\">Replace</a><a class=btn href=\"/settings/profile/app/remove\">Remove</a></span>");
        else
            html.Append("<span class=\"pill none\">Off</span></div><a class=btn href=\"/settings/profile/app\">Set up</a>");
        int left = account.Recovery?.Digests.Length ?? 0;
        html.Append("</div><h3 class=part>Recovery codes</h3><div class=item><div>").Append(left <= 3 ? "<span class=\"pill wait\">" : "<span class=\"pill ok\">")
            .Append(left).Append(" of ").Append(OneTimeCode.RecoveryCount).Append(" left</span>");
        if (account.Recovery is { } recovery)
            html.Append("<span class=hint>Created ").Append(Day(recovery.CreatedAt)).Append("</span>");
        html.Append("</div><a class=btn href=\"/settings/profile/recovery\">Create new codes</a></div></section>");

        html.Append("<section class=card><h2>Recent activity</h2><p>Sign-ins and security changes. If you do not recognize an entry, ")
            .Append("change your password.</p><ul class=list-card>");
        foreach (var entry in account.Activity)
        {
            html.Append("<li><div>").Append(E(Describe(entry))).Append("<span class=hint>").Append(E(entry.Client));
            if (entry.Agent != null)
                html.Append(", ").Append(E(entry.Agent));
            html.Append("</span></div><span class=when>").Append(Stamp(entry.At)).Append("</span></li>");
        }
        html.Append("</ul></section></div></div>");
        return Page("My profile", "/settings", view, html, script: true);
    }

    // Also names the change in the email about it.
    internal static string Describe(AccountEvent entry)
    {
        string text = entry.Kind switch
        {
            "sign-in" => "Signed in with " + entry.Detail,
            "failure" => entry.Count == 1 ? "Failed sign-in attempt" : $"{entry.Count} failed sign-in attempts",
            "password-changed" => "Password changed",
            "email-changed" => "Email address changed",
            "email-confirmed" => "Email address confirmed",
            "app-added" => "Authenticator app turned on",
            "app-removed" => "Authenticator app removed",
            "passkey-added" => "Passkey added: " + entry.Detail,
            "passkey-renamed" => "Passkey renamed: " + entry.Detail,
            "passkey-removed" => "Passkey removed: " + entry.Detail,
            "recovery-created" => "Recovery codes created",
            "recovery-used" => "Recovery code used, " + entry.Detail,
            "sessions-ended" => "Other sessions signed out",
            "user-added" => "Account created",
            "user-reset" => "Sign-in reset",
            "user-disabled" => "Account disabled",
            "user-enabled" => "Account enabled",
            "user-signed-out" => "All sessions signed out",
            "role-changed" => "Role changed",
            _ => entry.Kind
        };
        return entry.Kind.StartsWith("user-", StringComparison.Ordinal) || entry.Kind == "role-changed"
            ? entry.Detail == null ? text : $"{text} {entry.Detail}" : text;
    }

    // A form that is only a button.
    private static StringBuilder AppendButton(StringBuilder html, PageView view, string action, string text,
        params (string Name, string Value)[] values)
    {
        html.Append("<form class=inline method=post action=\"").Append(action).Append("\">").Append(Hidden("csrf", view.Token));
        foreach (var (name, value) in values)
            html.Append(Hidden(name, value));
        return html.Append("<button class=btn type=submit>").Append(text).Append("</button></form>");
    }

    // Asks before a change that a form without fields makes.
    public static string Ask(PageView view, string title, string message, string action, string button, string back,
        params (string Name, string Value)[] values)
    {
        var html = new StringBuilder("<div class=\"sheet panel\"><h2>").Append(E(title)).Append("</h2><p>").Append(E(message))
            .Append("</p><form class=stack method=post action=\"").Append(action).Append("\">").Append(Hidden("csrf", view.Token));
        foreach (var (name, value) in values)
            html.Append(Hidden(name, value));
        html.Append("<div class=row><a class=btn href=\"").Append(back).Append("\">Cancel</a><button class=\"btn danger primary\" type=submit>")
            .Append(E(button)).Append("</button></div></form></div>");
        return Page(button, "/settings", view, html);
    }

    public static string Email(PageView view, string? email, string? error)
    {
        var html = new StringBuilder("<div class=\"sheet panel\"><h2>Change your email address</h2>")
            .Append("<p>Receives your alerts and messages about security changes to this account. It is never used to sign in or to reset a password.</p>");
        AppendError(html, error).Append("<form class=stack method=post action=\"/settings/profile/email\">").Append(Hidden("csrf", view.Token))
            .Append("<div class=field><label for=email>Email address</label><input type=email id=email name=email autocomplete=email ")
            .Append("aria-describedby=email-help maxlength=").Append(AccountStore.MaxEmail).Append(" value=\"").Append(E(email ?? ""))
            .Append("\"><span class=hint id=email-help>A new address receives a confirmation code. Leave it empty to remove the address.</span></div>")
            .Append("<div class=row><a class=btn href=\"/settings/profile\">Cancel</a><button class=\"btn primary\" type=submit>Save</button></div></form></div>");
        return Page("Email address", "/settings", view, html);
    }

    public static string AddPasskey(PageView view, bool available, string? origin, string address, string? browser, string? error)
    {
        var html = new StringBuilder("<div class=\"sheet panel\"><h2>Add a passkey</h2>")
            .Append("<p>Sign in with your fingerprint, face, device PIN or a security key. A passkey is a complete sign-in, so no password is needed.</p>");
        AppendError(html, error);
        if (available)
            AppendPasskeyForm(html, "create", "/settings/profile/passkey", view.Token, "Create a passkey", primary: true, extra:
                    "<div class=field><label for=name>Name</label><input type=text id=name name=name maxlength=64 autocomplete=off value=\"" +
                    E(browser ?? "Passkey") + "\" aria-describedby=name-help><span class=hint id=name-help>Shown in your profile, for example the device it is on.</span></div>")
                .Append("<p class=quiet data-no-passkeys>This browser does not support passkeys, or scripts are blocked.</p>");
        else
            html.Append("<p class=warn>").Append(NoPasskeys(origin, address)).Append("</p>");
        html.Append("<div class=\"row top\"><a class=btn href=\"/settings/profile\">Back</a></div></div>");
        return Page("Add a passkey", "/settings", view, html, script: true);
    }

    public static string RenamePasskey(PageView view, string id, string name, string? error)
    {
        var html = new StringBuilder("<div class=\"sheet panel\"><h2>Rename the passkey</h2>")
            .Append("<p>The name is only shown here. Your device or password manager keeps its own.</p>");
        AppendError(html, error).Append("<form class=stack method=post action=\"/settings/profile/passkey/rename\">")
            .Append(Hidden("csrf", view.Token)).Append(Hidden("id", id))
            .Append("<div class=field><label for=name>Name</label><input type=text id=name name=name maxlength=64 required autocomplete=off value=\"")
            .Append(E(name)).Append("\"></div><div class=row><a class=btn href=\"/settings/profile\">Cancel</a>")
            .Append("<button class=\"btn primary\" type=submit>Save</button></div></form></div>");
        return Page("Rename the passkey", "/settings", view, html);
    }

    public static string Users(PageView view, IReadOnlyList<Account> users, Account self)
    {
        var html = SettingsTabs(view, "/settings/users").Append("<div class=bar><p>").Append(Count(users.Count, "user"))
            .Append(". Everyone needs a second step to sign in.</p><a class=\"btn primary\" href=\"/settings/users/add\">Add a user</a></div>")
            .Append("""
                <div class="sheet list"><table class=users aria-label="Users"><thead><tr>
                <th scope="col">User</th><th scope="col">Email</th><th scope="col">Role</th><th scope="col">Second step</th>
                <th scope="col">Last sign-in</th><th scope="col">Status</th><th scope="col">Actions</th>
                </tr></thead><tbody>
                """);
        foreach (var user in users)
        {
            html.Append("<tr><th scope=row>").Append(E(user.Name)).Append(user.Id == self.Id ? " <span class=\"pill none\">You</span>" : "")
                .Append("</th><td data-label=\"Email\">").Append(user.Email == null ? "–" : $"<bdi>{E(user.Email)}</bdi>")
                .Append("</td><td data-label=\"Role\">").Append(RoleName(user)).Append("</td><td data-label=\"Second step\">");
            string method = AccountStore.SecondStep(user);
            html.Append(method == "none" ? "Not set up" : char.ToUpperInvariant(method[0]) + method[1..])
                .Append("</td><td data-label=\"Last sign-in\">").Append(user.LastSignIn is { } last ? Stamp(last) : "Never")
                .Append("</td><td data-label=\"Status\">").Append(user.Disabled ? "<span class=\"pill none\">Disabled</span>"
                    : user.Complete ? "<span class=\"pill ok\">Active</span>"
                    : user.Setup?.ExpiresAt <= view.Now ? "<span class=\"pill bad\">Setup expired</span>"
                    : "<span class=\"pill wait\">Setup pending</span>")
                .Append("</td><td data-label=\"Actions\" class=actions>");
            if (user.Id == self.Id)
            {
                html.Append("<a class=btn href=\"/settings/profile\">My profile</a></td></tr>");
                continue;
            }
            html.Append("<details class=menu name=row><summary class=\"btn icon\" aria-label=\"Actions for ").Append(E(user.Name))
                .Append("\"><svg aria-hidden=true><use href=#more /></svg></summary><div>");
            Item("role", user.Administrator ? "Make viewer…" : "Make administrator…");
            Item("reset", "Reset sign-in…");
            Item("sign-out", "Sign out sessions…");
            Item(user.Disabled ? "enable" : "disable", user.Disabled ? "Enable…" : "Disable…");
            html.Append("<hr>");
            Item("remove", "Remove…", danger: true);
            html.Append("</div></details></td></tr>");

            void Item(string action, string text, bool danger = false) => html.Append(danger ? "<a class=danger href=\"" : "<a href=\"")
                .Append(Link("/settings/users/change", ("user", user.Name), ("do", action))).Append("\">").Append(text).Append("</a>");
        }
        html.Append("</tbody></table></div>");
        return Page("Users", "/settings", view, html);
    }

    public static string AddUser(PageView view, string name, string email, string role, string? error = null)
    {
        var html = new StringBuilder("<div class=\"sheet panel\"><h2>Add a user</h2>")
            .Append("<p>The next page shows a setup password. The user signs in with it once, then chooses a password and a second step.</p>");
        AppendError(html, error).Append("<form class=stack method=post action=\"/settings/users/add\">").Append(Hidden("csrf", view.Token))
            .Append("<div class=field><label for=username>Username</label><input type=text id=username name=username autocomplete=off ")
            .Append("autocapitalize=none autocorrect=off spellcheck=false maxlength=32 required autofocus aria-describedby=username-help value=\"")
            .Append(E(name)).Append("\"><span class=hint id=username-help>Letters a to z, digits, dot, hyphen and underscore.</span></div>")
            .Append("<div class=field><label for=email>Email address (optional)</label><input type=email id=email name=email autocomplete=off maxlength=")
            .Append(AccountStore.MaxEmail).Append(" value=\"").Append(E(email)).Append("\"></div><fieldset><legend class=sr>Role</legend>")
            .Append("<label class=choice><input type=radio name=role value=viewer").Append(role == Account.ViewerRole ? " checked" : "")
            .Append("><span>Viewer<small>Sees certificates and hosts and manages their own profile.</small></span></label>")
            .Append("<label class=choice><input type=radio name=role value=administrator").Append(role == Account.AdministratorRole ? " checked" : "")
            .Append("><span>Administrator<small>Also manages users and settings and, with dashboard actions on, hosts and renewals.</small></span></label></fieldset>")
            .Append("<div class=row><a class=btn href=\"/settings/users\">Cancel</a><button class=\"btn primary\" type=submit>Add user</button></div></form></div>");
        return Page("Add a user", "/settings", view, html);
    }

    public static string SetupPassword(PageView view, string name, string password, DateTimeOffset expires, string address, bool added)
    {
        var html = new StringBuilder("<div class=\"sheet panel\"><h2>").Append(added ? "User added: " : "Sign-in reset: ").Append(E(name))
            .Append("</h2><p>Give the user this address, username and setup password over a private channel.</p><dl><dt>Address</dt><dd><code>")
            .Append(E(address)).Append("</code></dd><dt>Username</dt><dd><code>").Append(E(name))
            .Append("</code></dd><dt>Setup password</dt><dd><span class=keybox id=setup-password>").Append(E(password))
            .Append("</span></dd><dt>Expires</dt><dd>").Append(Stamp(expires)).Append("</dd></dl>")
            .Append("<p class=warn>The setup password is shown once. It stops working when the user chooses a password.</p>")
            .Append("<div class=\"row top\"><button class=btn type=button data-copy=setup-password hidden>Copy password</button>")
            .Append("<a class=\"btn primary\" href=\"/settings/users\">Done</a></div></div>");
        return Page("Setup password", "/settings", view, html, script: true);
    }

    public static string ChangeUser(PageView view, Account user, string action)
    {
        var (title, message, button) = action switch
        {
            "role" when user.Administrator => ($"Make {user.Name} a viewer?",
                "The user can no longer change users, settings or hosts. Their sessions are signed out.", "Make viewer"),
            "role" => ($"Make {user.Name} an administrator?",
                "The user can manage users and settings and, with dashboard actions on, hosts and renewals. Their sessions are signed out.",
                "Make administrator"),
            "reset" => ($"Reset the sign-in of {user.Name}?",
                "This removes the password, passkeys, authenticator app and recovery codes and signs the user out. You receive a new setup password.",
                "Reset sign-in"),
            "sign-out" => ($"Sign out {user.Name}?", "All sessions of this user end. The user can sign in again.", "Sign out sessions"),
            "disable" => ($"Disable {user.Name}?", "The user is signed out and cannot sign in until you enable the account again.", "Disable user"),
            "enable" => ($"Enable {user.Name}?", "The user can sign in again with the same password and second step.", "Enable user"),
            _ => ($"Remove {user.Name}?", "The account and its sign-in settings are deleted. This cannot be undone.", "Remove user")
        };
        (string, string)[] role = action != "role" ? []
            : [("role", user.Administrator ? Account.ViewerRole : Account.AdministratorRole)];
        return Ask(view, title, message, "/settings/users/change", button, "/settings/users",
            [("user", user.Name), ("do", action), .. role]);
    }
}
