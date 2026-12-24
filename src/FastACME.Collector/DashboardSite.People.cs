namespace FastACME.Collector;

// The profile of the signed-in user and the user list for administrators.
internal sealed partial class DashboardSite
{
    private async Task People(Route route, HttpContext context, PageView view, Visitor visitor, Dictionary<string, string>? form)
    {
        var (account, session) = visitor;
        var site = Site(context);
        const int invalid = StatusCodes.Status400BadRequest;
        void Done(string code) => Redirect(context, "/settings/profile?done=" + code);
        switch (route)
        {
            case Route.Settings:
                Redirect(context, "/settings/profile");
                return;
            case Route.Profile:
                await Write(context, DashboardPages.Profile(view, new(account, session, sessions.Of(account), site?.Domain, store.Origin,
                    AlertSummary())),
                    script: true);
                return;

            case Route.Email:
            {
                string? email = form?.GetValueOrDefault("email")?.Trim();
                if (form == null || (email!.Length > 0 && !AccountStore.IsEmail(email)))
                {
                    await Write(context, DashboardPages.Email(view, email ?? account.Email,
                        form == null ? null : "Enter an email address such as name@example.com."), form == null ? 200 : invalid);
                    return;
                }
                await SaveEmail(context, view, visitor, email.Length == 0 ? null : email);
                return;
            }
            case Route.ConfirmEmail or Route.EmailCode:
                await ConfirmEmail(route, context, view, visitor, form);
                return;
            case Route.MyAlerts:
                await MyAlerts(context, view, visitor, form);
                return;

            case Route.Password:
            {
                string? error = form == null ? null : await NewPassword(context, visitor, form);
                if (form == null || error != null)
                {
                    await Write(context, DashboardPages.NewPassword(view.Token, account.Name, setup: false, error),
                        form == null ? 200 : invalid, script: true);
                    return;
                }
                SetCookie(context, SessionCookie, sessions.Rotate(session));
                Done("password");
                return;
            }

            case Route.App:
                await AuthenticatorSetup(context, visitor, form, view.Token, setup: false, "/settings/profile?done=app");
                return;
            case Route.RemoveApp:
                if (account.Authenticator == null)
                {
                    Redirect(context, "/settings/profile");
                    return;
                }
                if (account.Passkeys.Length == 0)
                {
                    await Problem("Add a passkey first", "The authenticator app is your only second step. Every account needs one.");
                    return;
                }
                if (form == null)
                {
                    await Write(context, DashboardPages.Ask(view, "Remove the authenticator app?",
                        "Its codes stop working. You can still sign in with your passkeys.", "/settings/profile/app/remove",
                        "Remove app", "/settings/profile"));
                    return;
                }
                Change(context, visitor, "app-removed", stored => stored.Passkeys.Length == 0 ? throw LastSecondStep()
                    : stored with { Authenticator = null });
                Done("app-removed");
                return;

            case Route.AddPasskeyOptions:
                await NewPasskeyOptions(context, visitor);
                return;
            case Route.AddPasskey:
            {
                string? error = form == null ? null : await NewPasskey(context, visitor, form);
                if (form != null && error == null)
                    Done("passkey");
                else
                    await Write(context, DashboardPages.AddPasskey(view, site != null, store.Origin,
                        $"https://{context.Request.Host.Value}", Agent(context), error), error == null ? 200 : invalid, script: true);
                return;
            }
            case Route.RenamePasskey or Route.RemovePasskey:
                await ChangePasskey(route, context, view, visitor, form);
                return;

            case Route.RecoveryFile:
                await RecoveryFile(context, session, account);
                return;
            case Route.RecoveryCodes:
                if (form?.GetValueOrDefault("saved") == "yes")
                {
                    SaveRecoveryCodes(context, visitor);
                    Done("recovery");
                    return;
                }
                await Write(context, DashboardPages.RecoveryCodes(view.Token, session.NewRecoveryCodes ??= OneTimeCode.NewRecoveryCodes(),
                    setup: false, form == null ? null : "Confirm that you have saved the codes."), form == null ? 200 : invalid, script: true);
                return;

            case Route.EndSessions:
                // Without an ID, every session except this one ends.
                foreach (var other in sessions.Of(account).Where(other => other != session &&
                    (form!.GetValueOrDefault("id") is not { Length: > 0 } id || other.Id == id)))
                    sessions.End(other);
                Change(context, visitor, "sessions-ended", stored => stored);
                Done("sessions");
                return;

            case Route.Users:
                await Write(context, DashboardPages.Users(view, Accounts.List(), account));
                return;
            case Route.AddUser:
                await AddUser(context, view, visitor, form);
                return;
            default:
                await ChangeUser(context, view, visitor, form);
                return;
        }

        Task Problem(string title, string message) =>
            Write(context, DashboardPages.Problem(view, title, message, "/settings/profile"), StatusCodes.Status409Conflict);
    }

    private static CollectorException LastSecondStep() =>
        new("Every account needs a second step. Add another passkey or an authenticator app first.");

    private async Task ChangePasskey(Route route, HttpContext context, PageView view, Visitor visitor, Dictionary<string, string>? form)
    {
        var account = visitor.Account;
        string id = (form == null ? context.Request.Query["id"].ToString() : form.GetValueOrDefault("id")) ?? "";
        if (account.Passkeys.FirstOrDefault(passkey => passkey.Key == id) is not { } passkey)
        {
            await Write(context, DashboardPages.Problem(view, "Passkey not found", "It may have been removed already.",
                "/settings/profile"), StatusCodes.Status404NotFound);
            return;
        }
        if (route == Route.RenamePasskey)
        {
            string name = form?.GetValueOrDefault("name")?.Trim() ?? passkey.Name;
            if (form == null || !IsPasskeyName(name))
            {
                await Write(context, DashboardPages.RenamePasskey(view, id, name,
                    form == null ? null : "Use a name of 1 to 64 printable characters."),
                    form == null ? 200 : StatusCodes.Status400BadRequest);
                return;
            }
            Change(context, visitor, "passkey-renamed", stored => stored with
            {
                Passkeys = [.. stored.Passkeys.Select(known => known.Key == id ? known with { Name = name } : known)]
            }, name);
            Redirect(context, "/settings/profile?done=passkey-renamed");
            return;
        }
        if (account.Passkeys.Length == 1 && account.Authenticator == null)
        {
            await Write(context, DashboardPages.Problem(view, "Add another second step first",
                "This passkey is your only second step. Every account needs one.", "/settings/profile"), StatusCodes.Status409Conflict);
            return;
        }
        if (form == null)
        {
            await Write(context, DashboardPages.Ask(view, $"Remove the passkey {passkey.Name}?",
                "It can no longer sign in to this account. Delete it from your device or password manager as well.",
                "/settings/profile/passkey/remove", "Remove passkey", "/settings/profile", ("id", id)));
            return;
        }
        Change(context, visitor, "passkey-removed", stored =>
        {
            var left = stored with { Passkeys = [.. stored.Passkeys.Where(known => known.Key != id)] };
            return left.HasSecondStep ? left : throw LastSecondStep();
        }, passkey.Name);
        Redirect(context, "/settings/profile?done=passkey-removed");
    }

    private async Task AddUser(HttpContext context, PageView view, Visitor visitor, Dictionary<string, string>? form)
    {
        string name = form?.GetValueOrDefault("username")?.Trim().ToLowerInvariant() ?? "";
        string email = form?.GetValueOrDefault("email")?.Trim() ?? "";
        string role = form?.GetValueOrDefault("role") == Account.AdministratorRole ? Account.AdministratorRole : Account.ViewerRole;
        if (form == null)
        {
            await Write(context, DashboardPages.AddUser(view, name, email, role));
            return;
        }
        string password;
        try
        {
            password = Accounts.Add(name, role, email.Length == 0 ? null : email);
        }
        catch (CollectorException e)
        {
            await Write(context, DashboardPages.AddUser(view, name, email, role, e.Message), StatusCodes.Status400BadRequest);
            return;
        }
        Administered(context, visitor, "user-added", name);
        await Write(context, DashboardPages.SetupPassword(view, name, password, time.GetUtcNow() + AccountStore.SetupLifetime,
            $"https://{context.Request.Host.Value}", added: true), script: true);
    }

    // Changes that administrators make to other accounts. Each one is confirmed on a page of its own.
    private async Task ChangeUser(HttpContext context, PageView view, Visitor visitor, Dictionary<string, string>? form)
    {
        var query = context.Request.Query;
        string name = (form == null ? query["user"].ToString() : form.GetValueOrDefault("user")) ?? "";
        string action = (form == null ? query["do"].ToString() : form.GetValueOrDefault("do")) ?? "";
        if (Find(name) is not { } user || action is not ("role" or "reset" or "sign-out" or "disable" or "enable" or "remove"))
        {
            await Write(context, DashboardPages.Problem(view, "User not found", "This user does not exist. It may have been removed.",
                "/settings/users"), StatusCodes.Status404NotFound);
            return;
        }
        // Nobody can lock themselves out or lower their own role by accident.
        if (user.Id == visitor.Account.Id)
        {
            await Write(context, DashboardPages.Problem(view, "This is your own account",
                "Change your sign-in settings in My profile. Ask another administrator to change your role or to remove the account.",
                "/settings/users"), StatusCodes.Status409Conflict);
            return;
        }
        if (form == null)
        {
            await Write(context, DashboardPages.ChangeUser(view, user, action));
            return;
        }
        try
        {
            switch (action)
            {
                case "role":
                    // The wanted role, so that a repeated or concurrent request does not switch it back.
                    Accounts.SetRole(name, form.GetValueOrDefault("role") ?? "");
                    Administered(context, visitor, "role-changed", name);
                    break;
                case "disable" or "enable":
                    Accounts.SetDisabled(name, action == "disable");
                    Administered(context, visitor, action == "disable" ? "user-disabled" : "user-enabled", name);
                    break;
                case "sign-out":
                    Accounts.SignOut(name);
                    Administered(context, visitor, "user-signed-out", name);
                    break;
                case "remove":
                    Accounts.Remove(name);
                    Administered(context, visitor, "user-removed", name);
                    break;
                case "reset":
                    string password = Accounts.Reset(name);
                    Administered(context, visitor, "user-reset", name);
                    await Write(context, DashboardPages.SetupPassword(view, name, password,
                        time.GetUtcNow() + AccountStore.SetupLifetime, $"https://{context.Request.Host.Value}", added: false), script: true);
                    return;
            }
        }
        catch (CollectorException e)
        {
            await Write(context, DashboardPages.Problem(view, "The change was not made", e.Message, "/settings/users"),
                StatusCodes.Status409Conflict);
            return;
        }
        Redirect(context, "/settings/users?done=" + action switch
        {
            "role" => "role", "disable" => "disabled", "enable" => "enabled", "sign-out" => "signed-out", _ => "removed"
        });
    }

    // Logs a change to another account and adds it to the activity of that account.
    private void Administered(HttpContext context, Visitor visitor, string kind, string user)
    {
        string client = Client(context);
        Accounts.Note(user, kind, client, Agent(context), "by " + visitor.Name);
        signIns?.Invoke($"auth: change client={client} user={visitor.Name} event={kind} target={user}", client);
    }
}
