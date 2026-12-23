using System.Globalization;
using System.Text;
using FastACME.Updates;

namespace FastACME.Collector;

// A message above the page content. Tone is "" for a warning, "info", "done" or "failed".
internal sealed record Notice(string Text, string Tone = "", string? Link = null, (string Address, string Text)? Action = null);

// What every page needs: the form token of the session, the current time, the notices and who reads it.
// User is null before the sign-in is complete. Actions is true when the reader may change hosts. Updates
// is the result of the update check, or null while the check is off.
internal sealed record PageView(string Token, DateTimeOffset Now, TimeSpan StaleAfter, IReadOnlyList<Notice> Notices,
    string? User = null, bool Administrator = false, bool Actions = false, UpdateState? Updates = null);

// One certificate row with the state of its renewal: the open request, or the reason why the
// dashboard cannot queue one.
internal sealed record CertificateEntry(DashboardRow Row, string? RenewalId, QueuedCommand? Open, string? Blocked);

internal sealed record HostEntry(HostView Host, int OpenRequests);

// A host with an older FastACME version, and why it cannot be updated from the dashboard, or null.
internal sealed record HostUpdate(HostView Host, string? Blocked);

// The update page. Version is null when no host needs an update. Only is the ID when the page is about one host.
internal sealed record HostUpdatesView(Version? Version, bool Security, bool RollbackSafe, string? KeyProblem,
    IReadOnlyList<HostUpdate> Hosts, string? Only);

// Values of the settings page. KeyState is "present", "offline" or "missing".
internal sealed record SettingsView(string ReportingEndpoint, string ReportingKey, string? PreviousReportingKey,
    int PairedHosts, int StaleHours, string Address, CertificateFacts Certificate, string KeyState,
    int HostsAllowingRenewal, int HostsAllowingUpdates, int OpenRequests, string Version, string? Origin, int Users,
    Alerts.AlertSettings? Alerts, UpdateState Updates, int OutdatedHosts, bool CanUpdate, UpdateProgress Update);

// The update page. Available is null when the collector is current or is updated manually.
internal sealed record UpdateView(string Installed, AvailableUpdate? Available, UpdateProgress Progress);

// One card of the settings page. Body and Actions are HTML.
internal sealed record SettingsSection(string Id, string Title, string Summary, string Body, string Actions = "");

// Pages of the dashboard in password mode. Every change is an HTML form post that carries the form
// token of the session. Only passkeys need script, and only the sign-in and profile pages load it.
internal static partial class DashboardPages
{
    public static string Certificates(PageView view, IReadOnlyList<CertificateEntry> entries)
    {
        var html = new StringBuilder("<div class=\"sheet list\"><table class=\"certs").Append(view.Actions ? "" : " view").Append("""
            " aria-label="Certificates"><thead><tr>
            <th scope="col">Website name</th><th scope="col">SSL cert expiry</th><th scope="col">Last updated</th>
            <th scope="col">Certificate type</th><th scope="col">Challenge type</th><th scope="col">FastACME version</th>
            <th scope="col">Client</th>
            """).Append(view.Actions ? "<th scope=\"col\">Actions</th></tr></thead><tbody>" : "</tr></thead><tbody>");
        foreach (var entry in entries)
        {
            Dashboard.AppendCells(html, entry.Row, view.Now, view.StaleAfter, view.Updates);
            if (view.Actions)
            {
                html.Append("<td data-label=\"Actions\" class=actions>");
                AppendRenewal(html, view, entry, hostPage: false);
                html.Append("</td>");
            }
            html.Append("</tr>");
        }
        if (entries.Count == 0)
            html.Append("<tr class=empty><td colspan=").Append(view.Actions ? 8 : 7)
                .Append(">No certificates reported yet.</td></tr>");
        html.Append("</tbody></table></div>");
        return Page("Certificates", "/", view, html, refresh: "/");
    }

    // The renewal control of one certificate and the menu with its other actions.
    private static void AppendRenewal(StringBuilder html, PageView view, CertificateEntry entry, bool hostPage)
    {
        var row = entry.Row;
        string? from = hostPage ? "host" : null;
        string renew = Link("/renew", ("client", row.ClientId), ("renewal", entry.RenewalId), ("from", from));
        if (entry.Open is { } open)
            html.Append("<span class=\"pill wait\">").Append(open.Deliveries > 0 ? "Sent" : "Queued").Append("</span>");
        else if (entry.Blocked == null)
            html.Append("<a class=btn href=\"").Append(renew).Append("\">Renew</a>");
        else
            html.Append("<span class=\"btn off\" aria-disabled=true title=\"").Append(E(entry.Blocked))
                .Append("\">Renew</span>");

        html.Append("<details class=menu name=row><summary class=\"btn icon\" aria-label=\"More actions for ")
            .Append(E(row.Website)).Append("\"><svg aria-hidden=true><use href=#more /></svg></summary><div>");
        if (entry.Open is { } queued)
            AppendCancel(html, view, row.ClientId, queued.Sequence, from, "Cancel request");
        else if (entry.Blocked == null)
            html.Append("<a href=\"").Append(renew).Append("\">Renew when due…</a><a href=\"")
                .Append(Link("/renew", ("client", row.ClientId), ("renewal", entry.RenewalId), ("force", "1"),
                    ("from", from)))
                .Append("\">Force renewal…</a>");
        else
            html.Append("<p class=why>").Append(E(entry.Blocked)).Append("</p>");
        if (!hostPage)
            html.Append("<a href=\"").Append(Link("/host", ("client", row.ClientId))).Append("\">Host details</a>")
                .Append("<hr><a class=danger href=\"").Append(Link("/revoke", ("client", row.ClientId)))
                .Append("\">Revoke host…</a>");
        html.Append("</div></details>");
    }

    private static void AppendCancel(StringBuilder html, PageView view, string client, ulong sequence, string? from,
        string text)
    {
        html.Append("<form method=post action=\"/cancel\">").Append(Hidden("csrf", view.Token))
            .Append(Hidden("client", client)).Append(Hidden("sequence", sequence.ToString(CultureInfo.InvariantCulture)));
        if (from != null)
            html.Append(Hidden("from", from));
        html.Append("<button type=submit>").Append(text).Append("</button></form>");
    }

    public static string Hosts(PageView view, IReadOnlyList<HostEntry> hosts)
    {
        int paired = hosts.Count(h => h.Host.Paired);
        int waiting = hosts.Count(h => h.Host.PendingUntil > view.Now);
        var html = new StringBuilder("<div class=bar><p>").Append(Count(paired, "host")).Append(" paired.");
        if (waiting > 0)
            html.Append(' ').Append(Count(waiting, "pairing key")).Append(" waiting for ")
                .Append(waiting == 1 ? "its" : "their").Append(" first report.");
        int outdated = hosts.Count(h => Outdated(view, h.Host) != null);
        if (outdated > 0)
            html.Append(' ').Append(Count(outdated, "host")).Append(outdated == 1 ? " runs" : " run").Append(" an older FastACME version.");
        html.Append("</p>").Append(view.Actions ? "<div class=row>" +
                (outdated > 0 ? "<a class=btn href=\"/update\">Update hosts…</a>" : "") +
                "<a class=\"btn primary\" href=\"/pair\">Pair a host</a></div>" : "").Append("""
            </div>
            <div class="sheet list"><table class=hosts aria-label="Hosts"><thead><tr>
            <th scope="col">Host</th><th scope="col">Status</th><th scope="col">Certificates</th>
            <th scope="col">Last report</th><th scope="col">FastACME version</th><th scope="col">Remote actions</th>
            <th scope="col">Actions</th>
            </tr></thead><tbody>
            """);
        foreach (var (host, open) in hosts)
        {
            string details = Link("/host", ("client", host.Id));
            html.Append("<tr><th scope=row>");
            AppendName(html, host).Append("</th><td data-label=\"Status\">");
            AppendStatus(html, view, host).Append("</td>");
            if (host.Paired)
            {
                html.Append("<td data-label=\"Certificates\">").Append(host.Certificates.Length);
                if (host.Hidden > 0)
                    html.Append("<span class=hint>").Append(host.Hidden).Append(" hidden</span>");
                html.Append("</td><td data-label=\"Last report\">");
                AppendReported(html, view, host).Append("</td><td data-label=\"FastACME version\">");
                Dashboard.AppendVersion(html, host.FastAcmeVersion, view.Updates)
                    .Append("</td><td data-label=\"Remote actions\">");
                AppendManagement(html, host);
                if (open > 0)
                    html.Append(" <span class=\"pill wait\">").Append(open).Append(" open</span>");
                html.Append("</td><td data-label=\"Actions\" class=actions><a class=btn href=\"").Append(details)
                    .Append("\">Details</a>");
            }
            else
            {
                html.Append("<td data-label=\"Certificates\">–</td><td data-label=\"Last report\">–</td>")
                    .Append("<td data-label=\"FastACME version\">–</td><td data-label=\"Remote actions\">–</td>")
                    .Append("<td data-label=\"Actions\" class=actions><span class=\"btn off\" aria-disabled=true>Details</span>");
            }
            if (!view.Actions)
            {
                html.Append("</td></tr>");
                continue;
            }
            html.Append("<details class=menu name=row><summary class=\"btn icon\" aria-label=\"More actions for ")
                .Append(E(host.Label ?? host.Id)).Append("\"><svg aria-hidden=true><use href=#more /></svg></summary><div>");
            if (host.Paired && Outdated(view, host) != null)
                html.Append("<a href=\"").Append(Link("/update", ("client", host.Id))).Append("\">Update FastACME…</a>");
            if (host.Paired)
                html.Append("<a href=\"").Append(details).Append("#label\">Rename…</a><hr>");
            html.Append("<a class=danger href=\"").Append(Link("/revoke", ("client", host.Id))).Append("\">")
                .Append(host.Paired ? "Revoke host…" : "Withdraw key…").Append("</a></div></details></td></tr>");
        }
        if (hosts.Count == 0)
            html.Append("<tr class=empty><td colspan=7>No hosts paired yet.</td></tr>");
        html.Append("</tbody></table></div>");
        return Page("Hosts", "/hosts", view, html, refresh: "/hosts");
    }

    public static string Host(PageView view, HostView host, IReadOnlyList<CertificateEntry> certificates,
        IReadOnlyList<QueuedCommand>? commands, string? updateBlocked, string? rollback, string? labelError = null, string? label = null)
    {
        var html = new StringBuilder("<div class=bar><div><h2><bdi>").Append(E(host.Label ?? "Host"))
            .Append("</bdi></h2><p><code>").Append(E(host.Id))
            .Append("</code></p></div><a class=btn href=\"/hosts\">All hosts</a></div><div class=grid><section class=card>")
            .Append("<h3>Status</h3><dl><dt>Pairing</dt><dd>");
        AppendStatus(html, view, host).Append("</dd>");
        if (host.Paired)
        {
            html.Append("<dt>Last report</dt><dd>");
            AppendReported(html, view, host).Append("</dd>");
            if (host.SeenAt is { } seen)
                html.Append("<dt>Last management contact</dt><dd>").Append(Stamp(seen)).Append("</dd>");
            html.Append("<dt>FastACME version</dt><dd>");
            Dashboard.AppendVersion(html, host.FastAcmeVersion, view.Updates);
            if (view.Actions && Outdated(view, host) != null)
                html.Append("<span class=hint>").Append(updateBlocked == null
                    ? $"<a href=\"{Link("/update", ("client", host.Id), ("from", "host"))}\">Update this host…</a>" : E(updateBlocked)).Append("</span>");
            if (view.Actions && rollback != null)
                html.Append("<span class=hint><a href=\"").Append(Link("/rollback", ("client", host.Id))).Append("\">Return to version ")
                    .Append(E(rollback)).Append("…</a></span>");
            html.Append("</dd><dt>Remote actions</dt><dd>");
            AppendManagement(html, host);
            html.Append("<span class=hint>").Append(host.Allows("renew") || host.Allows("update")
                    ? "Change on the host with <code>wacs --collector manage</code>"
                    : host.Managed && !host.Confirmed
                        ? "The latest report did not confirm the host's management settings"
                        : "Allow on the host with <code>wacs --collector manage</code>")
                .Append("</span></dd>");
            if (host.Hidden > 0)
                html.Append("<dt>Hidden rows</dt><dd>").Append(host.Hidden)
                    .Append("<span class=hint>Rows with website names that this version does not show</span></dd>");
        }
        html.Append("</dl></section>");
        if (view.Actions)
            AppendLabel(html, view, host, labelError, label);
        html.Append("</div>");

        if (host.Paired)
        {
            html.Append("""
                <h2 class=section>Certificates</h2>
                <div class="sheet list"><table class="renewals
                """).Append(view.Actions ? "" : " view").Append("""
                " aria-label="Certificates of this host"><thead><tr>
                <th scope="col">Website name</th><th scope="col">SSL cert expiry</th><th scope="col">Challenge type</th>
                <th scope="col">Renewal ID</th>
                """).Append(view.Actions ? "<th scope=\"col\">Actions</th></tr></thead><tbody>" : "</tr></thead><tbody>");
            foreach (var entry in certificates)
            {
                html.Append("<tr><th scope=row><bdi>").Append(E(entry.Row.Website))
                    .Append("</bdi></th><td data-label=\"SSL cert expiry\">");
                Dashboard.AppendExpiry(html, entry.Row.ExpiresAt, view.Now)
                    .Append("</td><td data-label=\"Challenge type\"><code>").Append(E(entry.Row.ChallengeType))
                    .Append("</code></td><td data-label=\"Renewal ID\">")
                    .Append(entry.RenewalId == null ? "–" : $"<code>{E(entry.RenewalId)}</code>")
                    .Append("</td>");
                if (view.Actions)
                {
                    html.Append("<td data-label=\"Actions\" class=actions>");
                    AppendRenewal(html, view, entry, hostPage: true);
                    html.Append("</td>");
                }
                html.Append("</tr>");
            }
            if (certificates.Count == 0)
                html.Append("<tr class=empty><td colspan=").Append(view.Actions ? 5 : 4)
                    .Append(">This host reports no certificates.</td></tr>");
            html.Append("</tbody></table></div><h2 class=section>Requests</h2>");
            if (commands == null)
                html.Append("<p class=\"warn red\">The request queue of this host cannot be read. Restore it from ")
                    .Append("backup or revoke the host.</p>");
            else if (commands.Count == 0)
                html.Append("<p class=quiet>No requests have been queued for this host.</p>");
            else
                AppendRequests(html, view, host, commands);
        }

        if (!view.Actions)
            return Page(host.Label ?? "Host", "/hosts", view, html);
        html.Append("<h2 class=section>").Append(host.Paired ? "Revoke" : "Withdraw").Append("</h2><section class=card><p>")
            .Append(host.Paired
                ? "Revoking removes this host's access, its certificate rows and its requests. The host must be " +
                  "paired again before it can report."
                : "Withdrawing removes the pairing key before a host uses it.")
            .Append("</p><a class=\"btn danger\" href=\"").Append(Link("/revoke", ("client", host.Id))).Append("\">")
            .Append(host.Paired ? "Revoke host…" : "Withdraw key…").Append("</a></section>");
        return Page(host.Label ?? "Host", "/hosts", view, html);
    }

    private static void AppendLabel(StringBuilder html, PageView view, HostView host, string? error, string? label)
    {
        html.Append("<section class=card id=label><h3 id=label-title>Label</h3>")
            .Append("<p id=label-help>Shown with this host's rows. Leave it empty to remove the label.</p>");
        if (error != null)
            html.Append("<p class=\"warn red\" role=alert>").Append(E(error)).Append("</p>");
        html.Append("<form class=stack method=post action=\"/label\">").Append(Hidden("csrf", view.Token))
            .Append(Hidden("client", host.Id))
            .Append("<input type=text name=label aria-labelledby=label-title aria-describedby=label-help maxlength=")
            .Append(CollectorStore.MaxLabel).Append(" autocomplete=off value=\"").Append(E(label ?? host.Label ?? ""))
            .Append("\"><div class=row><button class=btn type=submit>Save label</button></div></form></section>");
    }

    private static void AppendRequests(StringBuilder html, PageView view, HostView host,
        IReadOnlyList<QueuedCommand> commands)
    {
        html.Append("""
            <div class="sheet list"><table class="requests
            """).Append(view.Actions ? "" : " view").Append("""
            " aria-label="Requests for this host"><thead><tr>
            <th scope="col">Number</th><th scope="col">Request</th><th scope="col">Certificate</th>
            <th scope="col">Status</th><th scope="col">Queued</th><th scope="col">Expires</th>
            """).Append(view.Actions ? "<th scope=\"col\">Actions</th></tr></thead><tbody>" : "</tr></thead><tbody>");
        foreach (var command in commands.OrderByDescending(c => c.Sequence))
        {
            var sites = host.Certificates.Where(c => c.RenewalId == command.RenewalId).Select(c => c.Website).ToArray();
            var (status, tone) = Describe(command);
            html.Append("<tr><th scope=row>").Append(command.Sequence).Append("</th><td data-label=\"Request\">")
                .Append(E(command.Action switch
                {
                    "renew" => command.Detail == "forced" ? "Forced renewal" : "Renewal when due",
                    "setChallengeProfile" => "Challenge profile",
                    "requestCsr" => "Signing request",
                    "installCertificate" => "Certificate installation",
                    "update" => $"FastACME update to {command.Detail}",
                    "rollback" => $"Return to FastACME {command.Detail}",
                    _ => command.Action
                })).Append("</td><td data-label=\"Certificate\">")
                .Append(command.RenewalId.Length == 0 ? "–" : sites.Length > 0 ? $"<bdi>{E(string.Join(", ", sites))}</bdi>" : $"<code>{E(command.RenewalId)}</code>")
                .Append("</td><td data-label=\"Status\"><span class=\"pill ").Append(tone).Append("\">").Append(E(status))
                .Append("</span>");
            if (command.Outcome is { Reason: not null } or { Message: not null })
                html.Append("<span class=hint>").Append(E(string.Join(": ",
                    new[] { command.Outcome.Reason, command.Outcome.Message }.Where(text => text != null)))).Append("</span>");
            html.Append("</td><td data-label=\"Queued\">").Append(Stamp(command.IssuedAt))
                .Append("</td><td data-label=\"Expires\">").Append(Stamp(command.ExpiresAt))
                .Append("</td>");
            if (!view.Actions)
            {
                html.Append("</tr>");
                continue;
            }
            html.Append("<td data-label=\"Actions\" class=actions>");
            if (command.Outcome == null)
            {
                html.Append("<span class=inline>");
                AppendCancel(html, view, host.Id, command.Sequence, "host", "Cancel");
                html.Append("</span>");
            }
            else
            {
                html.Append('–');
            }
            html.Append("</td></tr>");
        }
        html.Append("</tbody></table></div>");
    }

    private static (string Text, string Tone) Describe(QueuedCommand command) => command.Outcome?.Status switch
    {
        null => command.Deliveries == 0 ? ("Queued", "wait") : ("Sent", "wait"),
        "applied" => ("Applied", "ok"),
        "failed" => ("Failed", "bad"),
        "rejected" => ("Rejected by the host", "bad"),
        "cancelled" => ("Cancelled", "none"),
        "expired" => ("Expired", "none"),
        "lost" => ("No result reported", "none"),
        var other => (other, "none")
    };

    public static string Renew(PageView view, HostView host, string renewalId, IReadOnlyList<CertificateRow> certificates,
        bool force, int hours, bool fromHost, string? blocked = null, string? error = null)
    {
        string back = fromHost ? Link("/host", ("client", host.Id)) : "/";
        var html = new StringBuilder("""
            <div class="sheet panel"><h2>Request renewal</h2>
            <p>The host receives this request in the reply to its next poll and runs the renewal with its own plugins and credentials.</p>
            <dl><dt>Host</dt><dd>
            """);
        AppendName(html, host, inline: true).Append("</dd>");
        foreach (var certificate in certificates.OrderBy(c => c.ExpiresAt))
            html.Append("<dt>Certificate</dt><dd><bdi>").Append(E(certificate.Website)).Append("</bdi>")
                .Append("<span class=hint>").Append(certificate.ExpiresAt <= view.Now ? "Expired " : "Expires ")
                .Append(Stamp(certificate.ExpiresAt)).Append("</span></dd>");
        html.Append("<dt>Renewal ID</dt><dd><code>").Append(E(renewalId)).Append("</code></dd></dl>");
        if (blocked != null)
        {
            html.Append("<p class=warn>").Append(E(blocked)).Append("</p><div class=\"row top\"><a class=btn href=\"")
                .Append(back).Append("\">Back</a></div></div>");
            return Page("Request renewal", "/", view, html);
        }
        if (error != null)
            html.Append("<p class=\"warn red\" role=alert>").Append(E(error)).Append("</p>");
        html.Append("<form class=stack method=post action=\"/renew\">").Append(Hidden("csrf", view.Token))
            .Append(Hidden("client", host.Id)).Append(Hidden("renewal", renewalId));
        if (fromHost)
            html.Append(Hidden("from", "host"));
        html.Append("<fieldset><legend class=sr>Renewal type</legend>")
            .Append("<label class=choice><input type=radio name=mode value=due").Append(force ? "" : " checked")
            .Append("><span>Renew when due<small>The host renews only if the certificate is inside its renewal ")
            .Append("window.</small></span></label>")
            .Append("<label class=choice><input type=radio name=mode value=force").Append(force ? " checked" : "")
            .Append("><span>Force renewal now<small>Runs before the certificate is due. Counts toward the certificate ")
            .Append("authority's rate limits and can repeat installation steps.</small></span></label></fieldset>");
        AppendSigning(html, hours, "Signs this request.", back, "Queue renewal");
        return Page("Request renewal", "/", view, html.Append("</form></div>"));
    }

    // Lists the hosts that run an older version, with a checkbox for each one that can be updated from here.
    public static string HostUpdates(PageView view, HostUpdatesView update, int hours, string? from, string? error = null,
        IReadOnlySet<string>? selected = null)
    {
        string back = from == "host" && update.Only != null ? Link("/host", ("client", update.Only)) : "/hosts";
        var html = new StringBuilder("<div class=\"sheet panel\">");
        if (error != null)
            html.Append("<p class=\"warn red\" role=alert>").Append(E(error)).Append("</p>");
        if (update.Version is not { } version)
        {
            html.Append("<h2>No update to install</h2><p>").Append(update.Only == null
                    ? "No paired host runs a FastACME version that is older than the latest known release."
                    : "This host runs the latest known FastACME version.")
                .Append("</p><div class=\"row top\"><a class=btn href=\"").Append(back).Append("\">Back</a></div></div>");
            return Page("Update hosts", "/hosts", view, html);
        }
        string notes = new AvailableUpdate(UpdateManifest.FastAcme, version, update.Security).Notes;
        html.Append("<h2>Update to FastACME ").Append(version).Append("</h2><p>Each host receives this request in the reply to its next poll. ")
            .Append("It downloads the release from github.com, checks its signature and installs it.</p>")
            .Append("<dl><dt>Release</dt><dd><a href=\"").Append(E(notes))
            .Append("\">Release notes</a>").Append(update.Security ? " <span class=\"pill bad\">Security release</span>" : "").Append("</dd></dl>");
        bool possible = update.KeyProblem == null && update.Hosts.Any(entry => entry.Blocked == null);
        if (update.KeyProblem != null)
            html.Append("<p class=warn>").Append(E(update.KeyProblem)).Append("</p>");
        if (possible)
            html.Append("<form class=stack method=post action=\"/update\">").Append(Hidden("csrf", view.Token))
                .Append(Hidden("version", version.ToString())).Append(update.Only == null ? "" : Hidden("client", update.Only))
                .Append(from == null ? "" : Hidden("from", from));
        html.Append("<fieldset><legend class=legend>Hosts</legend>");
        foreach (var (host, blocked) in update.Hosts)
        {
            bool offered = possible && blocked == null;
            html.Append("<label class=choice><input type=checkbox name=\"client-").Append(E(host.Id)).Append("\" value=1")
                .Append(!offered ? " disabled" : selected == null || selected.Contains(host.Id) ? " checked" : "").Append("><span>");
            AppendChoiceName(html, host.Id, host.Label).Append("<small>Version ").Append(E(host.FastAcmeVersion ?? "")).Append(". ")
                .Append(E(blocked ?? "")).Append("</small></span></label>");
        }
        html.Append("</fieldset>");
        if (!possible)
        {
            html.Append("<div class=\"row top\"><a class=btn href=\"").Append(back).Append("\">Back</a></div></div>");
            return Page("Update hosts", "/hosts", view, html);
        }
        html.Append("<p class=warn>").Append(E(UpdateWarnings.Hosts(update.RollbackSafe))).Append("</p>");
        AppendSigning(html, hours, "Signs one request for each selected host.", back, "Queue update");
        return Page("Update hosts", "/hosts", view, html.Append("</form></div>"));
    }

    public static string Rollback(PageView view, HostView host, string? target, string? problem, int hours, string? error = null)
    {
        string back = Link("/host", ("client", host.Id));
        var html = new StringBuilder("<div class=\"sheet panel\">");
        if (target == null || problem != null)
        {
            html.Append("<h2>Return to the previous version</h2><p class=warn>")
                .Append(E(problem ?? "This host cannot return to a previous version from here. Run wacs --rollback on the host."))
                .Append("</p><div class=\"row top\"><a class=btn href=\"").Append(back).Append("\">Back</a></div></div>");
            return Page("Previous version", "/hosts", view, html);
        }
        html.Append("<h2>Return to FastACME ").Append(E(target)).Append("?</h2><p>The host restores the program files that its last update ")
            .Append("replaced. Settings, renewals and certificates are not changed.</p><dl><dt>Host</dt><dd>");
        AppendName(html, host, inline: true).Append("</dd><dt>Installed version</dt><dd>").Append(E(host.FastAcmeVersion ?? ""))
            .Append("</dd></dl>");
        if (error != null)
            html.Append("<p class=\"warn red\" role=alert>").Append(E(error)).Append("</p>");
        html.Append("<form class=stack method=post action=\"/rollback\">").Append(Hidden("csrf", view.Token))
            .Append(Hidden("client", host.Id)).Append(Hidden("version", target));
        AppendSigning(html, hours, "Signs this request.", back, "Queue request");
        return Page("Previous version", "/hosts", view, html.Append("</form></div>"));
    }

    // The fields and buttons that end every form for a signed request.
    private static void AppendSigning(StringBuilder html, int hours, string purpose, string back, string button) => html
        .Append("<label>Request expires after (hours)<input type=number name=ttl min=1 max=720 required value=").Append(hours)
        .Append("></label><label>Management passphrase<input type=password name=passphrase autocomplete=off required>")
        .Append("<span class=hint>").Append(purpose).Append(" The collector uses the passphrase once and does not store it.</span></label>")
        .Append("<div class=row><a class=btn href=\"").Append(back).Append("\">Cancel</a><button class=\"btn primary\" type=submit>")
        .Append(button).Append("</button></div>");

    private static AvailableUpdate? Outdated(PageView view, HostView host) =>
        host.Paired ? view.Updates?.For(UpdateManifest.FastAcme, host.FastAcmeVersion) : null;

    public static string Revoke(PageView view, HostView host, int openRequests)
    {
        string name = host.Label ?? (host.Paired ? "this host" : "this pairing key");
        var html = new StringBuilder("<div class=\"sheet panel\"><h2>")
            .Append(host.Paired ? "Revoke " : "Withdraw the pairing key for ").Append("<bdi>").Append(E(name))
            .Append("</bdi>?</h2><p>").Append(host.Paired
                ? "Revoking removes this host's access, its certificate rows and its requests. The host can no " +
                  "longer report until it is paired again with a new key."
                : "The key can no longer be used to pair a host.")
            .Append("</p><dl><dt>Host</dt><dd>");
        AppendName(html, host, inline: true).Append("</dd>");
        if (host.Paired)
        {
            html.Append("<dt>Certificates</dt><dd>").Append(Count(host.Certificates.Length + host.Hidden, "row"))
                .Append(" will be removed");
            if (host.Certificates.Length > 0)
                html.Append("<span class=hint><bdi>")
                    .Append(E(string.Join(", ", host.Certificates.Select(c => c.Website).Take(6))))
                    .Append(host.Certificates.Length > 6 ? ", …" : "").Append("</bdi></span>");
            html.Append("</dd><dt>Last report</dt><dd>");
            AppendReported(html, view, host).Append("</dd>");
            if (openRequests > 0)
                html.Append("<dt>Open requests</dt><dd>").Append(openRequests).Append(" will be removed</dd>");
        }
        html.Append("</dl><p class=\"warn red\">This cannot be undone.</p><form class=stack method=post action=\"/revoke\">")
            .Append(Hidden("csrf", view.Token)).Append(Hidden("client", host.Id))
            .Append(Hidden("action", host.Paired ? "revoke" : "withdraw"))
            .Append("<div class=row><a class=btn href=\"/hosts\">Cancel</a><button class=\"btn danger primary\" type=submit>")
            .Append(host.Paired ? "Revoke host" : "Withdraw key").Append("</button></div></form></div>");
        return Page(host.Paired ? "Revoke host" : "Withdraw key", "/hosts", view, html);
    }

    public static string Pair(PageView view, string? label = null, string? error = null)
    {
        var html = new StringBuilder("""
            <div class="sheet panel"><h2>Pair a host</h2>
            <p>Creates a single-use pairing key. Enter it on the host with <code>wacs --collector setup</code> within 15 minutes.</p>
            """);
        if (error != null)
            html.Append("<p class=\"warn red\" role=alert>").Append(E(error)).Append("</p>");
        html.Append("<form class=stack method=post action=\"/pair\">").Append(Hidden("csrf", view.Token))
            .Append("<label>Label (optional)<input type=text name=label maxlength=").Append(CollectorStore.MaxLabel)
            .Append(" autocomplete=off value=\"").Append(E(label ?? "")).Append("\">")
            .Append("<span class=hint>Shown with the host's rows, for example its role or location.</span></label>")
            .Append("<div class=row><a class=btn href=\"/hosts\">Cancel</a>")
            .Append("<button class=\"btn primary\" type=submit>Create pairing key</button></div></form></div>");
        return Page("Pair a host", "/hosts", view, html);
    }

    public static string PairingKey(PageView view, string? label, string key, int port, DateTimeOffset expires)
    {
        var html = new StringBuilder("<div class=\"sheet panel\"><h2>Pairing key");
        if (label != null)
            html.Append(" for <bdi>").Append(E(label)).Append("</bdi>");
        html.Append("""
            </h2>
            <p>Run <code>wacs --collector setup</code> on the host and enter these values. Setup sends the first report, which must arrive before the key expires.</p>
            <dl><dt>Collector IP address</dt><dd>An address of this collector that the host can reach</dd>
            <dt>UDP port</dt><dd><code>
            """).Append(port).Append("</code></dd><dt>Remote key</dt><dd><span class=keybox>").Append(E(key))
            .Append("</span></dd><dt>Expires</dt><dd>").Append(Stamp(expires)).Append(", unless used first</dd></dl>")
            .Append("<p class=warn>This key is shown once. Transfer it privately and keep it out of shell history ")
            .Append("and logs.</p><div class=\"row top\"><a class=\"btn primary\" href=\"/hosts\">Done</a></div></div>");
        return Page("Pairing key", "/hosts", view, html);
    }

    // Sections appear in this order. A new section is one more entry.
    private static IEnumerable<SettingsSection> SettingsSections(SettingsView settings, PageView view)
    {
        var certificate = settings.Certificate;
        int days = (int)Math.Floor((certificate.ExpiresAt - view.Now.UtcDateTime).TotalDays);
        yield return new("reporting", "Reporting", "Paired hosts send signed, encrypted reports to this UDP endpoint.",
            $"<dt>Listening on</dt><dd><code>{E(settings.ReportingEndpoint)}</code> UDP</dd>" +
            $"<dt>Reporting key SHA-256</dt><dd><code class=fp>{E(settings.ReportingKey)}</code>" +
            (settings.PreviousReportingKey == null ? "" : "<span class=hint>The previous key is accepted until " +
                $"<code>rotate-reporting-key --retire</code>: <code>{E(settings.PreviousReportingKey)}</code></span>") +
            $"</dd><dt>Paired hosts</dt><dd>{settings.PairedHosts} <a href=\"/hosts\">Manage hosts</a></dd>" +
            $"<dt>Stale after</dt><dd>{E(Dashboard.Duration(TimeSpan.FromHours(settings.StaleHours)))}" +
            "<span class=hint>Set with <code>serve --stale-after HOURS</code></span></dd>");
        yield return new("dashboard", "Dashboard", "This site. Everyone signs in with an account and a second step.",
            $"<dt>Address</dt><dd><code>{E(settings.Address)}</code></dd>" +
            $"<dt>Users</dt><dd>{settings.Users} <a href=\"/settings/users\">Manage users</a></dd>" +
            "<dt>Passkeys</dt><dd>" + (settings.Origin == null
                ? "<span class=\"pill none\">Not set up</span><span class=hint>Set the address with <code>dashboard-origin</code>. " +
                  "It needs a host name and a trusted certificate</span>"
                : $"<span class=\"pill ok\">On</span><span class=hint>At <code>{E(settings.Origin)}</code></span>") + "</dd>" +
            "<dt>Dashboard actions</dt><dd>" + (view.Actions
                ? "<span class=\"pill ok\">On</span><span class=hint>Turn off with <code>dashboard-actions off</code></span>"
                : "<span class=\"pill none\">Off</span><span class=hint>Turn on with <code>dashboard-actions on</code></span>") + "</dd>");
        yield return new("certificate", "TLS certificate", "Shared by the dashboard and the read-only API.",
            $"<dt>SHA-256 fingerprint</dt><dd><code class=fp>{E(certificate.Fingerprint)}</code></dd>" +
            $"<dt>Expires</dt><dd>{certificate.ExpiresAt.ToString("MMM d, yyyy", CultureInfo.InvariantCulture)} " +
            (days < 0 ? "(expired)" : $"({Count(days, "day")})") + "</dd>" +
            $"<dt>Names</dt><dd><bdi>{E(string.Join(", ", certificate.Names))}</bdi></dd>" +
            $"<dt>Issuer</dt><dd><bdi>{E(certificate.Issuer ?? "Self-signed")}</bdi>" +
            "<span class=hint>Renew or import with <code>renew-cert</code> and <code>import-cert</code></span></dd>");
        yield return new("renewal", "Remote actions",
            "Hosts that allow it accept renewal and update requests signed with the management key.",
            "<dt>Management key</dt><dd>" + settings.KeyState switch
            {
                "present" => "<span class=\"pill ok\">On this collector</span>" +
                    "<span class=hint>Each request asks for the passphrase</span>",
                "offline" => "<span class=\"pill none\">Signed offline</span>" +
                    "<span class=hint>Queue requests with <code>command --export</code> and <code>sign-command</code></span>",
                _ => "<span class=\"pill wait\">Not available</span><span class=hint>" +
                    (PackageInstallation.Current?.Kind == PackageInstallation.Windows
                        ? "Choose Allow renewals from the browser in the menu of the tray icon"
                        : "Create it with <code>manage-key</code>, or let the service read it. See docs/dashboard-actions.md") + "</span>"
            } + "</dd>" +
            $"<dt>Hosts allowing renewal</dt><dd>{settings.HostsAllowingRenewal} of {settings.PairedHosts}</dd>" +
            $"<dt>Hosts allowing updates</dt><dd>{settings.HostsAllowingUpdates} of {settings.PairedHosts}</dd>" +
            $"<dt>Open requests</dt><dd>{settings.OpenRequests}</dd>");
        var updates = settings.Updates;
        string LastCheck(string product)
        {
            if (updates.AttemptedAt == null)
                return "";
            if (updates.Product(product).CheckedAt is not { } success)
                return "<span class=hint>Check failed. No successful check yet.</span>";
            return "<span class=hint>" + (updates.CheckFailed(product) ? "<span class=\"pill wait\">Stale</span> Check failed. " : "") +
                $"Last successful check {Stamp(success)}</span>";
        }

        string Install(AvailableUpdate update) => !settings.CanUpdate || updates.CheckFailed(UpdateManifest.Collector) ? ""
            : update.InstallBlocked is { } reason ? " " + E(reason)
            : " · <a href=\"/settings/update\">Install</a>";

        yield return new("updates", "Updates",
            "Once a day the collector downloads signed release information from github.com. It installs an update only on request.",
            "<dt>Daily check</dt><dd>" + (updates.Enabled ? "<span class=\"pill ok\">On</span>"
                : "<span class=\"pill none\">Off</span>") + "</dd><dt>Last attempt</dt><dd>" +
            (updates.AttemptedAt is { } last ? Stamp(last) : "Not run yet") + "</dd>" +
            $"<dt>Collector version</dt><dd>{E(settings.Version)}" +
            (updates.For(UpdateManifest.Collector, settings.Version) is { } update
                ? $"<span class=hint>{E(update.Title)} is available. <a href=\"{E(update.Notes)}\">Release notes</a>" +
                    Install(update) + "</span>"
                : updates.Collector?.Latest != null && !updates.CheckFailed(UpdateManifest.Collector)
                    ? "<span class=hint>Up to date</span>" : "") + LastCheck(UpdateManifest.Collector) + "</dd>" +
            (settings.Update.Stage != UpdateStage.None ? $"<dt>Last update</dt><dd>{Outcome(settings.Update)}" +
                "<span class=hint><a href=\"/settings/update\">Details</a></span></dd>" : "") +
            "<dt>Latest FastACME</dt><dd>" + (updates.FastAcme?.Latest is { } latest
                ? $"{E(latest)}<span class=hint>{Count(settings.OutdatedHosts, "host")} on an older version" +
                    (view.Actions && settings.OutdatedHosts > 0 ? " · <a href=\"/update\">Update hosts</a>" : "") + "</span>" : "Unknown") +
            LastCheck(UpdateManifest.FastAcme) + "</dd>",
            "<form class=row method=post action=\"/settings/updates\">" + Hidden("csrf", view.Token) +
            $"<button class=btn type=submit name=action value={(updates.Enabled ? "off>Turn off" : "on>Turn on")}</button>" +
            "<button class=btn type=submit name=action value=check>Check now</button></form>");
        yield return new("email", "Email alerts", "Mail about certificates, renewals and hosts that need attention.",
            AlertSummary(settings.Alerts));
    }

    public static string Settings(PageView view, SettingsView settings)
    {
        var html = SettingsTabs(view, "/settings").Append("<div class=grid>");
        foreach (var section in SettingsSections(settings, view))
            html.Append("<section class=card id=").Append(section.Id).Append("><h2>").Append(E(section.Title))
                .Append("</h2><p>").Append(E(section.Summary)).Append("</p><dl>").Append(section.Body)
                .Append("</dl>").Append(section.Actions).Append("</section>");
        return Page("Settings", "/settings", view, html.Append("</div>"));
    }

    // The parts of the settings. Viewers have only their own profile.
    private static StringBuilder SettingsTabs(PageView view, string current)
    {
        var html = new StringBuilder();
        if (!view.Administrator)
            return html;
        html.Append("<nav class=tabs aria-label=Settings>");
        foreach (var (name, path) in new[] { ("General", "/settings"), ("Users", "/settings/users"),
            ("Email alerts", "/settings/alerts"), ("My profile", "/settings/profile") })
            html.Append("<a href=\"").Append(path).Append(path == current ? "\" aria-current=page>" : "\">").Append(name).Append("</a>");
        return html.Append("</nav>");
    }

    private static string Outcome(UpdateProgress progress) => progress switch
    {
        { Active: true } => "<span class=\"pill wait\">In progress</span>",
        { Stage: UpdateStage.NoAnswer } => "<span class=\"pill bad\">No answer</span>",
        { Result.Outcome: UpdateOutcome.Updated } => "<span class=\"pill ok\">Installed</span>",
        { Result.Outcome: UpdateOutcome.RolledBack } => "<span class=\"pill none\">Previous version restored</span>",
        { Result.Outcome: UpdateOutcome.Restored } => "<span class=\"pill bad\">Failed, previous version restored</span>",
        { Result.Outcome: UpdateOutcome.Refused } => "<span class=\"pill bad\">Not installed</span>",
        _ => "<span class=\"pill bad\">Needs attention</span>"
    };

    // Shows an available release with a button to install it, the progress, or the result of the last update.
    public static string Update(PageView view, UpdateView update)
    {
        var html = new StringBuilder("<div class=\"sheet panel\">");
        var (result, stage) = update.Progress;
        if (update.Progress.Active)
        {
            html.Append("<div data-poll><h2>The update is in progress</h2><p role=status>").Append(E(update.Progress.Description))
                .Append("</p><p>The dashboard is unavailable for a part of the update, and you have to sign in again afterwards. ")
                .Append("Hosts repeat reports that they could not deliver.</p>")
                .Append("<div class=\"row top\"><a class=btn href=\"/settings/update\">Show progress</a></div></div></div>");
            return Page("Update", "/settings", view, html, script: true);
        }

        if (stage == UpdateStage.NoAnswer)
            html.Append("<p class=\"warn red\">").Append(E(update.Progress.Description)).Append(' ')
                .Append(OperatingSystem.IsWindows() ? "Check the FastACME Collector Update service and its log <code>updates\\update.log</code> in the program folder."
                    : "Check it with <code>journalctl -u fastacme-collector-update</code>.").Append("</p>");
        else if (result != null)
            html.Append("<p class=\"").Append(result.Outcome is UpdateOutcome.Updated or UpdateOutcome.RolledBack ? "hint" : "warn red")
                .Append("\">").Append(E(update.Progress.Description)).Append(' ').Append(Stamp(result.At)).Append("</p>");
        if (update.Available is not { InstallBlocked: null } release)
        {
            html.Append(update.Available == null ? "<h2>No update to install</h2>" : "<h2>Automatic update unavailable</h2>")
                .Append("<p>This collector runs version ").Append(E(update.Installed)).Append(".</p>");
            if (update.Available?.InstallBlocked is { } reason)
                html.Append("<p>").Append(E(reason)).Append(" <a href=\"").Append(E(update.Available.Notes))
                    .Append("\">Release notes</a></p>");
            html.Append("<div class=\"row top\"><a class=btn href=\"/settings\">Back</a></div></div>");
            return Page("Update", "/settings", view, html);
        }
        html.Append("<h2>Install ").Append(E(release.Title)).Append("?</h2><p>The update service downloads the package from github.com, ")
            .Append("checks its signature and installs it. If the new version does not start, the current version is restored.</p>")
            .Append("<dl><dt>Installed version</dt><dd>").Append(E(update.Installed)).Append("</dd><dt>New version</dt><dd>")
            .Append(release.Version).Append(" <span class=hint><a href=\"").Append(E(release.Notes)).Append("\">Release notes</a></span></dd></dl>")
            .Append("<p class=warn>").Append(E(UpdateWarnings.Collector)).Append("</p>")
            .Append("<form class=stack method=post action=\"/settings/update\">").Append(Hidden("csrf", view.Token))
            .Append(Hidden("version", release.Version.ToString()))
            .Append("<div class=row><a class=btn href=\"/settings\">Cancel</a><button class=\"btn primary\" type=submit>Install update</button>")
            .Append("</div></form></div>");
        return Page("Update", "/settings", view, html);
    }

    // A message in place of a page: a missing host, a refused form or a state error.
    public static string Problem(PageView view, string title, string message, string back = "/")
    {
        var html = new StringBuilder("<div class=\"sheet panel\"><h2>").Append(E(title)).Append("</h2><p>")
            .Append(E(message)).Append("</p><div class=\"row top\"><a class=btn href=\"").Append(E(back))
            .Append("\">Back</a></div></div>");
        return Page(title, "", view, html);
    }

    // Labels need not be unique. Include the start of the ID in the checkbox label, or the full ID if unnamed.
    private static StringBuilder AppendChoiceName(StringBuilder html, string id, string? label)
    {
        if (label != null)
            html.Append("<bdi>").Append(E(label)).Append("</bdi> ");
        return html.Append("<code>").Append(E(label != null && id.Length > 8 ? id[..8] : id)).Append("</code>");
    }

    private static StringBuilder AppendName(StringBuilder html, HostView host, bool inline = false)
    {
        if (host.Label != null)
            html.Append(inline ? "<strong><bdi>" : "<bdi class=label>").Append(E(host.Label))
                .Append(inline ? "</bdi></strong> " : "</bdi>");
        return html.Append("<code>").Append(E(host.Id)).Append("</code>");
    }

    private static StringBuilder AppendStatus(StringBuilder html, PageView view, HostView host)
    {
        if (host.PendingUntil is not { } until)
            return html.Append("<span class=\"pill ok\">Paired</span>");
        if (until <= view.Now)
            return html.Append("<span class=\"pill none\">Key expired</span>");
        int minutes = Math.Max(1, (int)Math.Ceiling((until - view.Now).TotalMinutes));
        return html.Append("<span class=\"pill wait\">Key issued</span><span class=hint>Expires in ")
            .Append(Count(minutes, "minute")).Append("</span>");
    }

    private static StringBuilder AppendReported(StringBuilder html, PageView view, HostView host)
    {
        if (host.ReceivedAt is not { } received)
            return html.Append('–');
        var age = view.Now - received;
        return Dashboard.AppendAge(html, received, age, age > view.StaleAfter ? view.StaleAfter : null);
    }

    private static void AppendManagement(StringBuilder html, HostView host) => html.Append(
        host.Allows("renew") || host.Allows("update") ? string.Join(' ', new[] { ("renew", "Renewals"), ("update", "Updates") }
            .Where(action => host.Allows(action.Item1)).Select(action => $"<span class=\"pill ok\">{action.Item2}</span>"))
        : host.Managed && !host.Confirmed ? "<span class=\"pill wait\">Unconfirmed</span>"
        : "<span class=\"pill none\">Reporting only</span>");

    private static string Count(int count, string noun) => $"{count} {noun}{(count == 1 ? "" : "s")}";

    private static string Stamp(DateTimeOffset time) =>
        $"<time datetime=\"{Dashboard.Iso(time)}\">" +
        time.UtcDateTime.ToString("MMM d, yyyy HH:mm 'UTC'", CultureInfo.InvariantCulture) + "</time>";

    private static string Hidden(string name, string value) => $"<input type=hidden name={name} value=\"{E(value)}\">";

    // A local URL, encoded for an attribute. Parameters without a value are left out.
    private static string Link(string path, params (string Name, string? Value)[] query)
    {
        var url = new StringBuilder(path);
        char separator = '?';
        foreach (var (name, value) in query)
        {
            if (value == null)
                continue;
            url.Append(separator).Append(name).Append('=').Append(Uri.EscapeDataString(value));
            separator = '&';
        }
        return E(url.ToString());
    }

    private static string E(string value) => Dashboard.E(value);

    private static readonly (string Title, string Path)[] Navigation =
        [("Certificates", "/"), ("Hosts", "/hosts"), ("Settings", "/settings")];

    private static string Page(string title, string current, PageView view, StringBuilder body, string? refresh = null,
        bool script = false)
    {
        // The refresh target drops the query, so a confirmation is shown once. Its marker keeps an
        // open page from extending the session.
        var html = Start(title, script, refresh == null ? "" : $"<meta http-equiv=\"refresh\" content=\"60;url={refresh}?refresh=1\">",
            body.Length).Append("<header><h1>").Append(Dashboard.Logo).Append("</h1>");
        if (view.User != null)
        {
            html.Append("<div class=who><nav aria-label=\"Sections\">");
            foreach (var (name, path) in Navigation)
                html.Append("<a href=\"").Append(path).Append(path == current ? "\" aria-current=page>" : "\">").Append(name)
                    .Append("</a>");
            html.Append("</nav><form method=post action=\"/logout\">").Append(Hidden("csrf", view.Token))
                .Append("<a href=\"/settings/profile\">").Append(E(view.User))
                .Append("</a><button class=btn type=submit>Sign out</button></form></div>");
        }
        html.Append("</header>\n<main>");
        foreach (var notice in view.Notices)
            Dashboard.AppendNotice(html, notice);
        return html.Append(body).Append("</main></body></html>").ToString();
    }

    // The document up to the heading.
    private static StringBuilder Start(string title, bool script, string meta = "", int length = 0)
    {
        var html = new StringBuilder(Styles.Length + length + 4096)
            .Append("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">")
            .Append("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>").Append(E(title))
            .Append(" · FastACME Collector</title>").Append(Dashboard.Icons).Append(meta);
        if (script)
            html.Append("<script src=\"/assets/sign-in.js\" defer></script>");
        return html.Append("\n<style>\n").Append(Styles).Append(AccountStyles).Append("\n</style></head><body>\n").Append(Sprite);
    }

    // The certificate table keeps the look of the read-only page.
    private const string Styles = $$$"""
        *{box-sizing:border-box} :root{color-scheme:light dark;--back:#f3f6fa;--sheet:#fff;--ink:#11283e;--copy:#344c62;--muted:#50657a;--line:#dce5ed;--head:#f8fafd;--accent:#096c81;--onaccent:#fff;--icon:#738fa6;--code:#edf2f7;--hover:#fafcff;--good:#07644c;--goodbg:#e6f7f0;--soon:#805400;--soonbg:#fff2c8;--red:#a72438;--redbg:#ffe9ec;--shade:0 3px 7px #15355406,0 12px 36px #15355405;--lift:0 4px 10px #1535540f,0 18px 44px #1535541f}
        body{margin:0;background:var(--back);color:var(--copy);font:14px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Arial,sans-serif;font-variant-numeric:tabular-nums}
        header,main{width:min(96%,1400px);margin:auto}main{padding-bottom:30px}
        header{display:flex;align-items:center;justify-content:space-between;gap:0 24px;flex-wrap:wrap}
        h1{display:flex;gap:12px;align-items:center;font-size:23px;letter-spacing:-.8px;color:var(--ink);margin:34px 0 24px;font-weight:750}
        h1 span{color:var(--accent);font-weight:500;letter-spacing:-.6px}h1 svg{width:38px;height:42px}
        nav{display:flex;gap:4px;flex-wrap:wrap}
        nav a{padding:8px 14px;border-radius:9px;color:var(--muted);font-weight:650;text-decoration:none}
        nav a:hover{color:var(--ink)}nav a[aria-current]{background:var(--sheet);color:var(--ink);box-shadow:inset 0 0 0 1px var(--line)}
        .sheet,.card{background:var(--sheet);border:1px solid var(--line);border-radius:13px;box-shadow:var(--shade)}
        table{--pad:clamp(6px,3vw - 23px,16px);border-collapse:separate;border-spacing:0;width:100%;text-align:left;table-layout:fixed}
        th,td{padding:16px var(--pad);overflow-wrap:anywhere;vertical-align:middle}
        thead th{color:var(--muted);font-size:12px;line-height:1.4;font-weight:650;background:var(--head);padding-top:15px;padding-bottom:15px}
        thead th:first-child{border-radius:12px 0 0}thead th:last-child{border-radius:0 12px 0 0}
        .certs thead th:first-child{width:19%}.certs thead th:nth-child(2),.renewals thead th:nth-child(2){width:calc(141px + 2 * var(--pad))}
        .certs thead th:nth-child(3){width:10.5%}.certs thead th:nth-child(6){width:calc(112px + 2 * var(--pad))}.certs thead th:nth-child(7){width:calc(184px + 2 * var(--pad))}
        .certs thead th:last-child,.renewals thead th:last-child{width:calc(104px + 2 * var(--pad))}
        .hosts thead th:first-child{width:22%}.hosts thead th:last-child{width:calc(150px + 2 * var(--pad))}
        .renewals thead th:first-child{width:26%}.requests thead th:first-child{width:calc(64px + 2 * var(--pad))}.requests thead th:last-child{width:calc(96px + 2 * var(--pad))}
        tbody th,tbody td{border-top:1px solid var(--line)}tbody tr:hover>*{background:var(--hover)}
        tbody tr:last-child>:first-child{border-radius:0 0 0 12px}tbody tr:last-child>:last-child{border-radius:0 0 12px}
        tbody th{font-weight:600;color:var(--ink)}.certs tbody th{padding-left:calc(25px + var(--pad));position:relative}
        .site{color:var(--icon);position:absolute;top:calc(50% - 8px);left:var(--pad)}
        svg{width:16px;height:16px;flex:none}code{background:var(--code);font-size:12.5px;line-height:1.8;padding:4px 7px;border-radius:5px}
        .expiry{display:inline-flex;gap:9px;align-items:center;font-size:13px;font-weight:650;padding:6px 12px;border-radius:8px;min-width:141px}
        small{display:block;font-size:11.5px;font-weight:500}.valid{color:var(--good);background:var(--goodbg)}.soon{color:var(--soon);background:var(--soonbg)}.expired{color:var(--red);background:var(--redbg)}
        .age{white-space:nowrap;display:inline-flex;gap:7px;align-items:center;font-weight:650;padding:4px 9px;border-radius:7px}.stale{color:var(--soon);background:var(--soonbg)}
        .label{display:block;font-weight:600;color:var(--ink);margin-bottom:4px}
        .notice{margin:0 0 18px;padding:12px 16px;border-radius:10px;font-weight:600;color:var(--soon);background:var(--soonbg)}
        .notice.done{color:var(--good);background:var(--goodbg)}.notice.failed{color:var(--red);background:var(--redbg)}
        {{{Dashboard.UpdateStyles}}}
        .empty td{display:table-cell;text-align:center;color:var(--muted);padding:56px 16px}
        .sr{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
        .btn{display:inline-flex;align-items:center;justify-content:center;gap:7px;min-height:32px;padding:5px 12px;border:1px solid var(--line);border-radius:8px;background:var(--sheet);color:var(--ink);font:inherit;font-size:13px;font-weight:650;line-height:1.3;text-decoration:none;cursor:pointer;white-space:nowrap}
        .btn:hover{border-color:var(--icon)}.btn:focus-visible,summary:focus-visible,a:focus-visible,input:focus-visible,select:focus-visible,button:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
        .btn.primary{background:var(--accent);border-color:var(--accent);color:var(--onaccent)}
        .btn.danger{color:var(--red)}.btn.danger.primary{background:var(--red);border-color:var(--red);color:var(--onaccent)}
        .btn.off{color:var(--muted);background:var(--head);cursor:default;border-color:var(--line)}
        .btn.icon{width:32px;padding:0}
        .actions{white-space:nowrap}.actions>*{vertical-align:middle}.actions>*+*{margin-left:6px}
        .pill{white-space:nowrap;display:inline-flex;gap:6px;align-items:center;padding:4px 10px;border-radius:999px;font-size:12.5px;font-weight:650;color:var(--accent);background:var(--code)}
        .pill.ok{color:var(--good);background:var(--goodbg)}.pill.wait{color:var(--soon);background:var(--soonbg)}.pill.none{color:var(--muted)}.pill.bad{color:var(--red);background:var(--redbg)}
        .menu{display:inline-block;position:relative}.menu summary{list-style:none}.menu summary::-webkit-details-marker{display:none}
        .menu[open] summary{border-color:var(--icon);background:var(--head)}
        .menu>div{position:absolute;right:0;top:calc(100% + 6px);z-index:5;min-width:196px;padding:6px;background:var(--sheet);border:1px solid var(--line);border-radius:11px;box-shadow:var(--lift);white-space:normal}
        tbody tr:nth-last-child(-n+2):not(:nth-child(-n+3)) .menu>div{top:auto;bottom:calc(100% + 6px)}
        .menu a,.menu button{display:block;width:100%;padding:8px 11px;border:0;border-radius:7px;background:none;color:var(--ink);font:inherit;font-weight:600;text-align:left;text-decoration:none;cursor:pointer}
        .menu a:hover,.menu button:hover{background:var(--head)}.menu a.danger{color:var(--red)}.menu hr{border:0;border-top:1px solid var(--line);margin:6px 0}
        .menu form,.inline form{margin:0}.why{margin:0;padding:8px 11px;color:var(--muted);font-size:12.5px;max-width:240px}
        .inline button{min-height:32px;padding:5px 12px;border:1px solid var(--line);border-radius:8px;background:var(--sheet);color:var(--ink);font:inherit;font-size:13px;font-weight:650;cursor:pointer}
        .card a:not(.btn),.bar a:not(.btn),.panel a:not(.btn){color:var(--accent);font-weight:600}
        .fp{display:block;padding:7px 10px;line-height:1.55}
        .bar{display:flex;align-items:center;justify-content:space-between;gap:12px 24px;flex-wrap:wrap;margin:0 0 16px}
        .bar p{margin:0;color:var(--muted)}.bar h2{margin-bottom:8px}
        h2{margin:0 0 4px;font-size:17px;letter-spacing:-.3px;color:var(--ink)}h3{margin:0 0 4px;font-size:15px;color:var(--ink)}
        .section{margin:28px 0 12px}.quiet{margin:0;color:var(--muted)}
        .panel{width:min(100%,620px);margin:0 auto;padding:26px 28px 28px}.panel p{margin:6px 0 0}
        .grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px}
        .card{padding:22px 24px}.card>p{margin:0 0 14px;color:var(--muted)}
        dl{display:grid;grid-template-columns:minmax(120px,34%) minmax(0,1fr);gap:0;margin:16px 0 0}
        dt,dd{margin:0;padding:10px 0;border-top:1px solid var(--line)}dt{color:var(--muted);font-weight:600;padding-right:16px}
        dd{color:var(--ink);overflow-wrap:anywhere}dd code{white-space:normal;overflow-wrap:anywhere}
        .hint{display:block;margin-top:4px;color:var(--muted);font-size:12.5px;font-weight:400}
        form.stack{display:grid;gap:16px;margin-top:20px}.card form.stack{margin-top:0}fieldset{display:grid;gap:10px;border:0;margin:0;padding:0;min-width:0}
        label{display:grid;gap:6px;color:var(--ink);font-weight:650}
        input[type=text],input[type=password],input[type=number],input[type=email],select{width:100%;min-height:38px;padding:7px 11px;border:1px solid var(--line);border-radius:8px;background:var(--sheet);color:var(--ink);font:inherit}
        .choice{display:flex;gap:10px;align-items:flex-start;font-weight:600;padding:12px 14px;border:1px solid var(--line);border-radius:10px}
        .choice input{margin:3px 0 0;accent-color:var(--accent)}.choice small{font-weight:400;color:var(--muted);font-size:12.5px}
        .row{display:flex;gap:10px;justify-content:flex-end;flex-wrap:wrap;margin-top:6px}.row.top{margin-top:20px}
        .keybox{display:block;padding:12px 14px;border-radius:9px;background:var(--code);font:12.5px/1.6 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;overflow-wrap:anywhere;color:var(--ink);user-select:all}
        .warn{margin:18px 0 0;padding:12px 14px;border-radius:10px;color:var(--soon);background:var(--soonbg);font-weight:600}
        .warn.red{color:var(--red);background:var(--redbg)}.warn a:not(.btn){color:inherit}.card>.warn{margin:0 0 14px;color:var(--soon)}.card>.warn.red{color:var(--red)}.card .warn a:not(.btn){color:inherit;text-decoration:underline}
        .bar.section{margin:28px 0 12px}.bar.section h2{margin:0}.bar .row{margin:0}.bar form,.row form{margin:0}h2 .pill{letter-spacing:0;vertical-align:2px;margin-left:6px}
        .pair{display:grid;grid-template-columns:minmax(0,1fr) 110px;gap:12px}
        .split{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,300px),1fr));gap:18px;align-items:start}.split>.choices{grid-column:span 2}.split>.choices:only-child{grid-column:auto;width:min(100%,760px);margin:0 auto}
        .more{margin-top:18px;padding-top:14px;border-top:1px solid var(--line)}.more summary{cursor:pointer;color:var(--red);font-weight:650}.more p{margin:0;color:var(--muted)}.card .more form.stack{margin-top:12px}
        .presets{display:flex;align-items:center;gap:8px;flex-wrap:wrap;color:var(--muted);font-weight:600}.legend{padding:0;margin-bottom:10px;font-size:15px;font-weight:700;color:var(--ink)}
        .pick{display:flex;align-items:center;justify-content:space-between;gap:8px 20px;flex-wrap:wrap;padding:9px 0;border-top:1px solid var(--line);color:var(--ink)}h3+.pick{margin-top:8px}
        .seg{display:inline-flex;border:1px solid var(--line);border-radius:8px}.seg label{display:block;position:relative}.seg input{position:absolute;inset:0;width:100%;height:100%;margin:0;opacity:0;cursor:pointer}
        .seg label>span{display:block;padding:6px 13px;font-size:13px;color:var(--muted);border-radius:7px}.seg input:checked+span{background:var(--accent);color:var(--onaccent)}.seg input:focus-visible+span{outline:2px solid var(--accent);outline-offset:2px}
        .hostlist{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,210px),1fr));gap:4px 16px;max-height:320px;overflow:auto;padding:2px 4px}.tick{display:flex;gap:9px;align-items:center;font-weight:500;padding:5px 0;overflow-wrap:anywhere;min-width:0}.tick input{accent-color:var(--accent);margin:0;flex:none}
        .recipients thead th:first-child{width:30%}.recipients thead th:last-child{width:calc(104px + 2 * var(--pad))}
        @media(prefers-color-scheme:dark){:root{--back:#0b141e;--sheet:#131f2c;--ink:#ecf3fa;--copy:#c7d7e6;--muted:#acc0d3;--line:#2a394b;--head:#192736;--accent:#70d9d5;--onaccent:#0b141e;--icon:#86a4bc;--code:#243648;--hover:#182b3a;--good:#79e7be;--goodbg:#113931;--soon:#ffdc73;--soonbg:#443518;--red:#ffa0ab;--redbg:#48232f;--lift:0 4px 10px #0006,0 18px 44px #0009}}
        @media(max-width:1180px){.certs thead th:first-child{width:16%}.certs thead th:nth-child(3){width:10%}.certs thead th:nth-child(6){width:8%}}
        @media(max-width:960px){
        h1{margin:20px 0 12px;font-size:21px}h1 svg{width:34px;height:36px}nav{margin:0 0 16px -8px}
        .sheet.list{border:0;background:none;box-shadow:none;border-radius:0}
        table,tbody{display:block}thead{position:absolute;clip-path:inset(50%);width:1px;height:1px;overflow:hidden}
        tbody tr{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));border:1px solid var(--line);background:var(--sheet);border-radius:12px;margin-bottom:14px}
        tbody tr:last-child{margin-bottom:0}tbody th,tbody td{border-top:0}tbody tr:hover>*{background:none}
        tbody th,.certs tbody th{grid-column:1/-1;border-bottom:1px solid var(--line);padding:14px 16px;background:var(--head);border-radius:12px 12px 0 0}
        .certs tbody th{padding-left:42px}tbody tr:hover>th{background:var(--head)}tbody tr:last-child>th:first-child{border-radius:12px 12px 0 0}
        .site{left:16px}td{display:flex;flex-direction:column;align-items:flex-start;gap:4px;padding:10px 14px;min-width:0}
        td:before{content:attr(data-label);font-size:12px;color:var(--muted);font-weight:600}
        .certs td:nth-child(2),.certs td:nth-child(7),td.actions{grid-column:1/-1;flex-direction:row;align-items:center;justify-content:space-between}
        .certs td:nth-child(2){padding-top:14px}td.actions{padding:12px 14px;border-top:1px solid var(--line);justify-content:flex-end;gap:8px}
        td.actions:before{margin-right:auto}.actions>*+*{margin-left:0}
        .empty td{grid-column:1/-1}.empty td:before{content:none}td>*{max-width:100%}
        .grid,.split{grid-template-columns:minmax(0,1fr)}.split>.choices{grid-column:auto}.panel{padding:22px 18px}
        }@media(max-width:325px){.certs td:nth-child(2){flex-direction:column;align-items:start}}
        """;

    private const string Sprite = $$$"""
        <svg style="display:none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
        {{{Dashboard.Symbols}}}
          <symbol id="more" viewBox="0 0 20 20"><g fill="currentColor"><circle cx="4.5" cy="10" r="1.6"/><circle cx="10" cy="10" r="1.6"/><circle cx="15.5" cy="10" r="1.6"/></g></symbol>
          <symbol id="key" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="15" r="4.5"/><path d="m11.5 11.5 8-8M16 7l3 3M13.5 9.5l2 2"/></g></symbol>
          <symbol id="phone" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="6.5" y="2.5" width="11" height="19" rx="2.5"/><path d="M10 6.5h4M9.5 12h1m3 0h1m-5 3.5h1m3 0h1"/></g></symbol>
        </svg>

        """;
}
