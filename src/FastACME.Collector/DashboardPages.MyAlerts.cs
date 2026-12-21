using System.Text;
using FastACME.Collector.Alerts;

namespace FastACME.Collector;

// The alerts of the signed-in user and the confirmation of the address that receives them.
internal static partial class DashboardPages
{
    private static void AppendMyAlerts(StringBuilder html, PageView view, Account account, AlertSettings? settings)
    {
        html.Append("<section class=card id=alerts><h2>My alerts</h2><p>Certificate and host alerts sent to your email address.</p>");
        AppendAlertObstacle(html, view, account, settings);
        var events = account.Alerts == null ? [] : AlertCatalog.For(account, account.Alerts.Events);
        html.Append("<div class=item><div>");
        if (events.Count == 0)
            html.Append("No alerts chosen");
        else
            html.Append(Count(events.Values.Count(delivery => delivery == Delivery.Instant), "alert")).Append(" immediately, ")
                .Append(events.Values.Count(delivery => delivery == Delivery.Digest)).Append(" in the daily summary<span class=hint>")
                .Append(account.Alerts!.Hosts == null ? "All hosts" : Count(account.Alerts.Hosts.Length, "selected host")).Append("</span>");
        html.Append("</div><a class=btn href=\"/settings/profile/alerts\">Choose alerts</a></div></section>");
    }

    // Says why no alerts reach the user yet.
    private static void AppendAlertObstacle(StringBuilder html, PageView view, Account account, AlertSettings? settings)
    {
        if (account.Email == null)
            html.Append("<p class=warn>Alerts need an email address. <a href=\"/settings/profile/email\">Add one</a></p>");
        else if (!account.EmailConfirmed)
            html.Append("<p class=warn>Alerts start after you confirm your email address. ")
                .Append("<a href=\"/settings/profile/email/confirm\">Confirm it</a></p>");
        if (settings is not { Enabled: true, Smtp: not null })
            html.Append("<p class=warn>Email alerts are off on this collector. ").Append(view.Administrator
                ? "<a href=\"/settings/alerts\">Turn them on</a>" : "An administrator can turn them on.").Append("</p>");
    }

    public static string MyAlerts(PageView view, Account account, AlertSettings? settings, RecipientView choices)
    {
        var html = SettingsTabs(view, "/settings/profile").Append("<div class=split><section class=\"card choices\"><h2>My alerts</h2>")
            .Append("<p>Choose for each alert whether it is sent to you immediately, in the daily summary")
            .Append(settings == null ? "" : $" at {settings.DigestHour:00}:00").Append(", or not at all.</p>");
        AppendAlertObstacle(html, view, account, settings);
        if (account.Alerts == null)
            html.Append("<p class=quiet>These are the defaults. No alerts are sent to you until you save.</p>");
        AppendError(html, choices.Error);
        // The first submit button is the one that the Enter key uses.
        html.Append("<form class=stack method=post action=\"/settings/profile/alerts\">").Append(Hidden("csrf", view.Token))
            .Append("<button class=sr type=submit tabindex=-1 aria-hidden=true>Save</button>");
        AppendChoices(html, AlertCatalog.For(account), choices.Events, choices.Hosts, choices.Known);
        html.Append("<p class=quiet>Messages about security changes to your account are always sent to your confirmed address ")
            .Append("while email alerts are on.</p><div class=row><a class=btn href=\"/settings/profile\">Cancel</a>")
            .Append("<button class=\"btn primary\" type=submit>Save choices</button></div></form></section></div>");
        return Page("My alerts", "/settings", view, html);
    }

    public static string ConfirmEmail(PageView view, Account account, bool relay, string? error = null)
    {
        bool waiting = account.EmailCode?.ExpiresAt > view.Now;
        var html = new StringBuilder("<div class=\"sheet panel\"><h2>Confirm your email address</h2><p>")
            .Append(waiting ? "Enter the code that was sent to " : "Alerts and messages about your account are sent only to a confirmed address: ")
            .Append("<bdi>").Append(E(account.Email!)).Append("</bdi>.</p>");
        AppendError(html, error);
        if (waiting)
        {
            html.Append("<form class=stack method=post action=\"/settings/profile/email/confirm\">").Append(Hidden("csrf", view.Token))
                .Append("<div class=field><label for=code>Confirmation code</label><input type=text id=code name=code maxlength=20 required ")
                .Append("autofocus autocomplete=one-time-code autocapitalize=characters spellcheck=false aria-describedby=code-help>")
                .Append("<span class=hint id=code-help>Valid until ").Append(Stamp(account.EmailCode!.ExpiresAt))
                .Append(".</span></div><div class=row><a class=btn href=\"/settings/profile\">Later</a>")
                .Append("<button class=\"btn primary\" type=submit>Confirm address</button></div></form>");
        }
        if (relay)
            html.Append("<form class=stack method=post action=\"/settings/profile/email/code\">").Append(Hidden("csrf", view.Token))
                .Append("<div class=\"row top\">").Append(waiting ? "" : "<a class=btn href=\"/settings/profile\">Later</a>")
                .Append(waiting ? "<button class=btn type=submit>Send a new code</button>"
                    : "<button class=\"btn primary\" type=submit>Send a code</button>").Append("</div></form>");
        else
            html.Append("<p class=warn>The collector cannot send a code because no mail relay is set. ").Append(view.Administrator
                    ? "<a href=\"/settings/alerts\">Set the relay</a>" : "An administrator can set it.")
                .Append("</p><div class=\"row top\"><a class=btn href=\"/settings/profile\">Back</a></div>");
        return Page("Confirm your email address", "/settings", view, html.Append("</div>"));
    }
}
