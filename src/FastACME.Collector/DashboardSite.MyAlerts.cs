using FastACME.Collector.Alerts;

namespace FastACME.Collector;

// The email address of the signed-in user and the alerts that the user receives there.
internal sealed partial class DashboardSite
{
    private const string EmailPage = "/settings/profile/email/confirm";

    // Saves an address and sends a code to it when a relay is set. The address that was confirmed
    // before receives no more alerts, but serve still reports the change to it.
    private async Task SaveEmail(HttpContext context, PageView view, Visitor visitor, string? email)
    {
        if (email == visitor.Account.Email)
        {
            Redirect(context, "/settings/profile");
            return;
        }
        var changed = Change(context, visitor, "email-changed", stored => stored with
        {
            Email = email, EmailConfirmed = false, EmailCode = null
        });
        if (email == null || AlertSummary()?.Smtp == null)
            Redirect(context, "/settings/profile?done=email");
        else
            await SendEmailCode(context, view, visitor with { Account = changed });
    }

    private async Task ConfirmEmail(Route route, HttpContext context, PageView view, Visitor visitor, Dictionary<string, string>? form)
    {
        var account = visitor.Account;
        if (account.Email == null || account.EmailConfirmed)
        {
            Redirect(context, "/settings/profile");
            return;
        }
        bool relay = AlertSummary()?.Smtp != null;
        if (route == Route.EmailCode && relay)
        {
            await SendEmailCode(context, view, visitor);
            return;
        }
        if (route == Route.EmailCode || form == null)
        {
            await Write(context, DashboardPages.ConfirmEmail(view, account, relay),
                form == null ? StatusCodes.Status200OK : StatusCodes.Status409Conflict);
            return;
        }
        string code = form.GetValueOrDefault("code") ?? "";
        bool Matches(Account stored) => stored.Email is { } email &&
            AlertStore.Matches(email, stored.EmailCode?.Hash, stored.EmailCode?.ExpiresAt, code, time.GetUtcNow());
        if (!Matches(account))
        {
            await Write(context, DashboardPages.ConfirmEmail(view, account, relay,
                "The code does not match or has expired. Send a new code if needed."), StatusCodes.Status400BadRequest);
            return;
        }
        Change(context, visitor, "email-confirmed", stored => Matches(stored)
            ? stored with { EmailConfirmed = true, EmailCode = null } : throw Changed());
        Redirect(context, "/settings/profile?done=email-confirmed");
    }

    // Replaces the confirmation code. The earlier code stays valid when no message may be sent now.
    private async Task SendEmailCode(HttpContext context, PageView view, Visitor visitor)
    {
        var account = visitor.Account;
        string? problem = MailLimit;
        int status = StatusCodes.Status429TooManyRequests;
        if (TakeMail(account))
        {
            var (hash, expires, code) = AlertStore.NewCode(account.Email!, time.GetUtcNow());
            account = Accounts.Change(account.Name, stored =>
                stored.Epoch != visitor.Session.Epoch || stored.Email != account.Email || stored.EmailConfirmed ? throw Changed()
                : stored with { EmailCode = new(hash, expires) });
            log?.Invoke($"Dashboard: confirmation code for the address of {account.Name} requested by {account.Name} " +
                $"from {Client(context)}.", null);
            using var limit = new CancellationTokenSource(MailTimeout);
            problem = await editor.SendAccountCode(alerts.Load(), account, code, limit.Token);
            status = StatusCodes.Status502BadGateway;
        }
        if (problem == null)
            Redirect(context, EmailPage + "?done=code-sent");
        else
            await Write(context, DashboardPages.ConfirmEmail(view with
            {
                Notices = [new Notice("The confirmation email was not sent. " + problem, "failed"), .. view.Notices]
            }, account, relay: true), status);
    }

    private async Task MyAlerts(HttpContext context, PageView view, Visitor visitor, Dictionary<string, string>? form)
    {
        var account = visitor.Account;
        Task Show(Dictionary<string, Delivery> events, string[]? hosts, string? error = null) =>
            Write(context, DashboardPages.MyAlerts(view, account, AlertSummary(), new(null, "", events, hosts, HostNames(hosts), error)),
                error == null ? StatusCodes.Status200OK : StatusCodes.Status400BadRequest);
        if (form == null)
        {
            await Show(account.Alerts?.Events ?? AlertCatalog.Defaults(), account.Alerts?.Hosts);
            return;
        }
        var (events, hosts) = (Events(form), Hosts(form));
        if (Preset(form) is { } preset)
        {
            view = view with { Notices = [new Notice("Choices filled in. Save to apply them."), .. view.Notices] };
            await Show(preset, hosts);
            return;
        }
        try
        {
            var chosen = editor.Personal(account, events, hosts);
            Accounts.Change(account.Name, stored => stored.Epoch != visitor.Session.Epoch ? throw Changed()
                : stored with { Alerts = chosen });
        }
        catch (AlertInputException e)
        {
            await Show(events, hosts, e.Message);
            return;
        }
        log?.Invoke($"Dashboard: alerts for user {account.Name} changed by {account.Name} from {Client(context)}.", null);
        Redirect(context, "/settings/profile?done=my-alerts");
    }
}
