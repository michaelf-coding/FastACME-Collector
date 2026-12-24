using System.Text;
using FastACME.Collector.Alerts;

namespace FastACME.Collector;

// Form values as text, so that a refused form is shown again as it was entered.
internal sealed record RelayForm(string Host, string Port, string Security, string From, string User, string Pin);

internal sealed record RulesForm(string DueDays, string Hour, bool HideWebsites, string DashboardUrl);

internal sealed record AlertsView(AlertSettings Settings, AlertRuntime Runtime, bool HasPassword, RelayForm Relay,
    RulesForm Rules, int StaleHours, int Users, string? RelayError = null, string? RulesError = null);

internal sealed record HostName(string Id, string? Label);

// Saved is null for a recipient that is being added. Null Hosts means every host.
internal sealed record RecipientView(Recipient? Saved, string Address, Dictionary<string, Delivery> Events,
    string[]? Hosts, IReadOnlyList<HostName> Known, string? Error = null);

// Pages for the mail relay, the alert rules and the recipients.
internal static partial class DashboardPages
{
    public static string Alerts(PageView view, AlertsView alerts)
    {
        var settings = alerts.Settings;
        var runtime = alerts.Runtime;
        var html = SettingsTabs(view, "/settings/alerts").Append("<div class=bar><div><h2>Email alerts <span class=\"pill ")
            .Append(settings.Enabled ? "ok\">On" : "none\">Off").Append("</span></h2><p>");
        if (settings.Smtp == null)
            html.Append("Save a mail relay and add a recipient, then turn alerts on.");
        else if (!settings.Enabled)
            html.Append("No alerts are sent while alerts are off.");
        else
        {
            if (runtime.LastSuccess is { } sent)
                html.Append("Last alert email sent ").Append(Stamp(sent)).Append(". ");
            else
                html.Append("No alert email has been sent yet. ");
            html.Append(Count(runtime.Outbox.Length, "email")).Append(" waiting, ")
                .Append(Count(runtime.Digest.Sum(d => d.Value.Length), "alert")).Append(" held for the daily summary.");
        }
        html.Append("</p></div>");
        if (settings.Smtp != null)
            html.Append("<form method=post action=\"/settings/alerts/switch\">").Append(Hidden("csrf", view.Token))
                .Append(Hidden("alerts", settings.Enabled ? "off" : "on")).Append("<button class=\"btn")
                .Append(settings.Enabled ? "" : " primary").Append("\" type=submit>Turn alerts ")
                .Append(settings.Enabled ? "off" : "on").Append("</button></form>");
        html.Append("</div>");
        if (settings.Enabled && alerts.Users == 0 && !settings.Recipients.Any(r => r.Confirmed))
            html.Append("<p class=notice>No recipient is confirmed yet, so no alerts are sent.</p>");
        if (settings.Enabled && runtime.DroppedAlerts > 0)
            html.Append("<p class=\"notice failed\">Alerts dropped at queue limits since alerts were enabled: ")
                .Append(runtime.DroppedAlerts).Append(".</p>");
        if (settings.Enabled && runtime.LastError != null && !(runtime.LastErrorAt < runtime.LastSuccess))
            html.Append("<p class=\"notice failed\">The last delivery failed")
                .Append(runtime.LastErrorAt is { } at ? " on " + Stamp(at) : "").Append(". ").Append(E(runtime.LastError))
                .Append("</p>");

        html.Append("<div class=grid>");
        AppendRelay(html, view, alerts);
        AppendRules(html, view, alerts);
        html.Append("</div><div class=\"bar section\"><div><h2>Recipients</h2><p>")
            .Append(alerts.Users switch
            {
                0 => "Dashboard users can also choose alerts for themselves in My profile.",
                1 => "1 dashboard user also receives alerts chosen in My profile.",
                _ => $"{alerts.Users} dashboard users also receive alerts chosen in My profile."
            }).Append("</p></div>")
            .Append("<a class=\"btn primary\" href=\"/settings/alerts/add\">Add recipient</a></div>")
            .Append("""
                <div class="sheet list"><table class=recipients aria-label="Recipients"><thead><tr>
                <th scope="col">Address</th><th scope="col">Status</th><th scope="col">Immediate</th>
                <th scope="col">Daily summary</th><th scope="col">Hosts</th><th scope="col">Actions</th>
                </tr></thead><tbody>
                """);
        foreach (var recipient in settings.Recipients.OrderBy(r => r.Address, StringComparer.OrdinalIgnoreCase))
        {
            html.Append("<tr><th scope=row><bdi>").Append(E(recipient.Address)).Append("</bdi></th><td data-label=\"Status\">");
            AppendConfirmation(html, view, recipient);
            html.Append("</td><td data-label=\"Immediate\">")
                .Append(Count(recipient.Events.Count(e => e.Value == Delivery.Instant), "alert"))
                .Append("</td><td data-label=\"Daily summary\">")
                .Append(Count(recipient.Events.Count(e => e.Value == Delivery.Digest), "alert"))
                .Append("</td><td data-label=\"Hosts\">").Append(recipient.Hosts == null ? "All" : $"{recipient.Hosts.Length}")
                .Append("</td><td data-label=\"Actions\" class=actions><a class=btn href=\"")
                .Append(Link("/settings/alerts/recipient", ("address", recipient.Address))).Append("\">")
                .Append(recipient.Confirmed ? "Edit" : "Confirm").Append("</a></td></tr>");
        }
        if (settings.Recipients.Length == 0)
            html.Append("<tr class=empty><td colspan=6>No recipients yet.</td></tr>");
        return Page("Email alerts", "/settings", view, html.Append("</tbody></table></div>"));
    }

    private static void AppendRelay(StringBuilder html, PageView view, AlertsView alerts)
    {
        var relay = alerts.Relay;
        html.Append("<section class=card id=relay><h2>Mail relay</h2><p>The SMTP server that sends the alerts.</p>");
        AppendError(html, alerts.RelayError);
        html.Append("<form class=stack method=post action=\"/settings/alerts/relay\" autocomplete=off>").Append(Hidden("csrf", view.Token))
            .Append("<div class=pair>");
        AppendText(html, "Server", "host", relay.Host, 253, placeholder: "smtp.example.net", required: true);
        html.Append("<label>Port<input type=number name=port min=1 max=65535 required value=\"").Append(E(relay.Port))
            .Append("\"></label></div><label>Security<select name=security>");
        foreach (var (value, text) in new[] { ("starttls", "STARTTLS, usually port 587"),
            ("tls", "Implicit TLS, usually port 465"), ("none", "None, only for a relay on this machine") })
            html.Append("<option value=").Append(value).Append(value == relay.Security ? " selected>" : ">").Append(text)
                .Append("</option>");
        html.Append("</select></label>");
        AppendText(html, "Sender", "from", relay.From, 320, placeholder: "FastACME Collector <alerts@example.net>", required: true);
        AppendText(html, "User name (optional)", "user", relay.User, 254);
        html.Append("<label>Password<input type=password name=password maxlength=512 autocomplete=new-password><span class=hint>")
            .Append(alerts.HasPassword
                ? "A password is saved and is never shown. Leave this empty to keep it. Enter it again when you change " +
                  "the server, port, security, user name or fingerprint."
                : "Stored on this collector and never shown.").Append("</span></label>");
        AppendText(html, "Relay certificate SHA-256 (optional)", "pin", relay.Pin, 95,
            "Only for a relay with a private certificate. Leave empty to use the system trust store.");
        html.Append("<div class=row><button class=\"btn primary\" type=submit>Save relay</button></div></form>");
        if (alerts.Settings.Smtp != null)
            html.Append("<details class=more><summary>Remove relay</summary><form class=stack method=post action=\"/settings/alerts/relay/remove\">")
                .Append(Hidden("csrf", view.Token)).Append("<p>Deletes the relay and its password and turns alerts off. ")
                .Append("Recipients are kept.</p><div class=row><button class=\"btn danger\" type=submit>Remove relay</button>")
                .Append("</div></form></details>");
        html.Append("</section>");
    }

    private static void AppendRules(StringBuilder html, PageView view, AlertsView alerts)
    {
        var rules = alerts.Rules;
        html.Append("<section class=card id=rules><h2>Rules</h2><p>These apply to every recipient.</p>");
        AppendError(html, alerts.RulesError);
        html.Append("<form class=stack method=post action=\"/settings/alerts/rules\">").Append(Hidden("csrf", view.Token));
        AppendText(html, "Due for renewal, days before expiry", "due", rules.DueDays, 60,
            "Up to 8 thresholds from 1 to 365. One alert per certificate and threshold. A threshold never exceeds a " +
            "quarter of a certificate's lifetime, if the host reports when it was renewed.", required: true);
        html.Append("<label>Daily summary<select name=hour>");
        for (int hour = 0; hour < 24; ++hour)
            html.Append("<option value=").Append(hour).Append($"{hour}" == rules.Hour ? " selected>" : ">")
                .Append($"{hour:00}:00").Append("</option>");
        html.Append("</select><span class=hint>In the collector's local time.</span></label>");
        AppendText(html, "Dashboard link in emails (optional)", "url", rules.DashboardUrl, 200,
            "The https:// address of this dashboard.", "https://collector.example.net:9443/");
        html.Append("<label class=choice><input type=checkbox name=hide value=1").Append(rules.HideWebsites ? " checked" : "")
            .Append("><span>Hide website names<small>Emails contain host names and counts only.</small></span></label>")
            .Append("<p class=quiet>A host counts as stopped after ")
            .Append(E(Dashboard.Duration(TimeSpan.FromHours(alerts.StaleHours))))
            .Append(" without a report. Set with <code>serve --stale-after HOURS</code>.</p>")
            .Append("<div class=row><button class=\"btn primary\" type=submit>Save rules</button></div></form></section>");
    }

    public static string AlertRecipient(PageView view, RecipientView recipient, AlertSettings settings)
    {
        var saved = recipient.Saved;
        var html = SettingsTabs(view, "/settings/alerts").Append("<div class=split>");
        if (saved != null)
            AppendRecipientState(html, view, saved, settings);
        html.Append("<section class=\"card choices\"><h2>").Append(saved == null ? "Add a recipient" : "Alerts")
            .Append("</h2><p>Choose for each alert whether it is sent immediately, in the daily summary at ")
            .Append($"{settings.DigestHour:00}:00").Append(", or not at all.</p>");
        AppendError(html, recipient.Error);
        // The first submit button is the one that the Enter key uses.
        html.Append("<form class=stack method=post action=\"").Append(saved == null ? "/settings/alerts/add" : "/settings/alerts/recipient")
            .Append("\">").Append(Hidden("csrf", view.Token))
            .Append("<button class=sr type=submit tabindex=-1 aria-hidden=true>Save</button>");
        if (saved == null)
            AppendText(html, "Email address", "address", recipient.Address, 254,
                "Receives a confirmation code. Alerts start after the code is entered here.", "alerts@example.net", required: true);
        else
            html.Append(Hidden("address", saved.Address));
        AppendChoices(html, AlertCatalog.Types, recipient.Events, recipient.Hosts, recipient.Known);
        html.Append("<div class=row><a class=btn href=\"/settings/alerts\">").Append(saved == null ? "Cancel" : "Back")
            .Append("</a><button class=\"btn primary\" type=submit>").Append(saved == null ? "Add recipient" : "Save choices")
            .Append("</button></div></form></section></div>");
        return Page(saved == null ? "Add a recipient" : saved.Address, "/settings", view, html);
    }

    // The choice for each alert and the hosts to include, inside a form.
    private static void AppendChoices(StringBuilder html, IEnumerable<AlertType> types, Dictionary<string, Delivery> events,
        string[]? hosts, IReadOnlyList<HostName> known)
    {
        html.Append("<div class=presets role=group aria-labelledby=presets><span id=presets>Fill in</span>");
        foreach (var (value, text) in new[] { ("defaults", "Defaults"), ("problems", "Problems only"),
            ("all", "Everything"), ("none", "Nothing") })
            html.Append("<button class=btn type=submit name=preset value=").Append(value).Append(" formnovalidate>")
                .Append(text).Append("</button>");
        html.Append("</div>");
        foreach (var group in types.GroupBy(type => type.Group))
        {
            html.Append("<div><h3>").Append(E(group.Key)).Append("</h3>");
            foreach (var type in group)
            {
                var chosen = events.GetValueOrDefault(type.Id, Delivery.Off);
                html.Append("<div class=pick role=radiogroup aria-labelledby=t-").Append(type.Id).Append("><span id=t-")
                    .Append(type.Id).Append('>').Append(E(type.Title)).Append("</span><span class=seg>");
                foreach (var (value, text, delivery) in new[] { ("off", "Off", Delivery.Off),
                    ("digest", "Daily", Delivery.Digest), ("instant", "Immediate", Delivery.Instant) })
                    html.Append("<label><input type=radio name=").Append(type.Id).Append(" value=").Append(value)
                        .Append(delivery == chosen ? " checked" : "").Append("><span>").Append(text).Append("</span></label>");
                html.Append("</span></div>");
            }
            html.Append("</div>");
        }
        html.Append("<fieldset><legend class=legend>Hosts to include</legend><label class=choice><input type=radio name=scope value=all")
            .Append(hosts == null ? " checked" : "")
            .Append("><span>All hosts<small>Includes hosts that are paired later.</small></span></label>")
            .Append("<label class=choice><input type=radio name=scope value=some").Append(hosts != null ? " checked" : "")
            .Append("><span>Only the selected hosts<small>Collector alerts are always included.</small></span></label>");
        if (known.Count == 0)
            html.Append("<p class=quiet>No hosts are paired yet.</p>");
        else
            html.Append("<div class=hostlist>");
        foreach (var host in known)
        {
            html.Append("<label class=tick><input type=checkbox name=client-").Append(E(host.Id)).Append(" value=1")
                .Append(hosts?.Contains(host.Id) == true ? " checked" : "").Append("><span>");
            AppendChoiceName(html, host.Id, host.Label).Append("</span></label>");
        }
        if (known.Count > 0)
            html.Append("</div>");
        html.Append("</fieldset>");
    }

    // The address with its confirmation, a test message and removal.
    private static void AppendRecipientState(StringBuilder html, PageView view, Recipient saved, AlertSettings settings)
    {
        string Fields() => Hidden("csrf", view.Token) + Hidden("address", saved.Address);
        html.Append("<section class=card><h2><bdi>").Append(E(saved.Address)).Append("</bdi></h2><p>");
        AppendConfirmation(html, view, saved);
        html.Append("</p>");
        if (settings.Smtp == null)
            html.Append("<p class=warn>No mail relay is set, so the collector cannot send email. ")
                .Append("<a href=\"/settings/alerts\">Set the relay</a></p>");
        else if (!settings.Enabled)
            html.Append("<p class=warn>Email alerts are off. <a href=\"/settings/alerts\">Turn them on</a></p>");
        if (!saved.Confirmed)
        {
            html.Append("<form class=stack method=post action=\"/settings/alerts/confirm\">").Append(Fields());
            AppendText(html, "Confirmation code", "code", "", 20, "From the email that was sent to this address.", required: true);
            html.Append("<div class=row><button class=\"btn primary\" type=submit>Confirm address</button></div></form>");
        }
        html.Append("<div class=\"row top\">");
        if (settings.Smtp != null)
        {
            if (!saved.Confirmed)
                html.Append("<form method=post action=\"/settings/alerts/resend\">").Append(Fields())
                    .Append("<button class=btn type=submit>Send new code</button></form>");
            html.Append("<form method=post action=\"/settings/alerts/test\">").Append(Fields())
                .Append("<button class=btn type=submit>Send test message</button></form>");
        }
        html.Append("</div><details class=more><summary>Remove recipient</summary><form class=stack method=post action=\"/settings/alerts/remove\">")
            .Append(Fields()).Append("<p>This address receives no more alerts. Adding it again needs a new confirmation.</p>")
            .Append("<div class=row><button class=\"btn danger\" type=submit>Remove recipient</button></div></form></details></section>");
    }

    private static void AppendConfirmation(StringBuilder html, PageView view, Recipient recipient) => html.Append(
        recipient.Confirmed ? "<span class=\"pill ok\">Confirmed</span>"
        : recipient.CodeExpires > view.Now ? "<span class=\"pill wait\">Awaiting confirmation</span>"
        : "<span class=\"pill none\">Code expired</span>");

    private static void AppendText(StringBuilder html, string label, string name, string value, int limit,
        string? hint = null, string? placeholder = null, bool required = false)
    {
        html.Append("<label>").Append(E(label)).Append("<input type=text name=").Append(name).Append(" maxlength=")
            .Append(limit).Append(" autocomplete=off spellcheck=false").Append(required ? " required" : "");
        if (placeholder != null)
            html.Append(" placeholder=\"").Append(E(placeholder)).Append('"');
        html.Append(" value=\"").Append(E(value)).Append("\">");
        if (hint != null)
            html.Append("<span class=hint>").Append(E(hint)).Append("</span>");
        html.Append("</label>");
    }

    private static string AlertSummary(AlertSettings? alerts)
    {
        if (alerts == null)
            return "<dt>Status</dt><dd><span class=\"pill bad\">Unreadable</span><span class=hint>Restore " +
                "<code>alerts/settings.json</code> from backup</span></dd>";
        int confirmed = alerts.Recipients.Count(r => r.Confirmed), waiting = alerts.Recipients.Length - confirmed;
        return "<dt>Status</dt><dd>" + (alerts.Enabled ? "<span class=\"pill ok\">On</span>" : "<span class=\"pill none\">Off</span>") +
            "</dd><dt>Mail relay</dt><dd>" + (alerts.Smtp is { } smtp ? $"<code>{E(smtp.Host)}:{smtp.Port}</code>" : "Not set") +
            $"</dd><dt>Recipients</dt><dd>{confirmed} confirmed" + (waiting > 0 ? $", {waiting} awaiting confirmation" : "") +
            $"</dd><dt>Daily summary</dt><dd>{alerts.DigestHour:00}:00, collector local time</dd>" +
            "<dt>Manage</dt><dd><a href=\"/settings/alerts\">Relay, rules and recipients</a></dd>";
    }
}
