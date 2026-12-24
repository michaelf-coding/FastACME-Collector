using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using FastACME.Updates;

namespace FastACME.Collector;

internal static class Dashboard
{
    // Hosts report daily. A row older than two reports is marked stale.
    public const int DefaultStaleHours = 48;

    public static string Render(IReadOnlyList<DashboardRow> rows) => Render(rows, DateTimeOffset.UtcNow);

    internal static string Render(IReadOnlyList<DashboardRow> rows, DateTimeOffset now, string? notice = null,
        int staleHours = DefaultStaleHours, UpdateState? updates = null, AvailableUpdate? collector = null, string? hint = null,
        IEnumerable<DateTimeOffset>? reports = null)
    {
        now = now.ToUniversalTime();
        var staleAfter = TimeSpan.FromHours(staleHours);
        var above = new StringBuilder();
        if (hint != null)
            AppendNotice(above, new(hint, "info"));
        if (collector != null)
            AppendNotice(above, UpdateNotice(collector));
        reports ??= rows.DistinctBy(row => row.ClientId).Select(row => row.LastUpdated);
        foreach (var text in Notices(reports, now, notice, staleAfter))
            AppendNotice(above, new(text));
        var html = new StringBuilder(above.Length == 0 ? Template : Template.Replace("<main>", above + "<main>"));
        foreach (var row in Ordered(rows))
            AppendCells(html, row, now, staleAfter, updates).Append("</tr>");
        if (rows.Count == 0)
            html.Append("<tr class=empty><td colspan=7>No certificates reported yet.</td></tr>");
        return html.Append("</tbody></table></main></body></html>").ToString();
    }

    internal static Notice UpdateNotice(AvailableUpdate update) =>
        new($"{update.Title} is available.", update.Security ? "" : "info", update.Notes);

    // The link, if any, leads to release notes.
    internal static void AppendNotice(StringBuilder html, Notice notice)
    {
        html.Append("<p class=\"notice").Append(notice.Tone.Length == 0 ? "" : " " + notice.Tone).Append("\" role=status>")
            .Append(E(notice.Text));
        if (notice.Link != null)
            html.Append(" <a href=\"").Append(E(notice.Link)).Append("\">Release notes</a>");
        if (notice.Action is { } action)
            html.Append(" · <a href=\"").Append(E(action.Address)).Append("\">").Append(E(action.Text)).Append("</a>");
        html.Append("</p>");
    }

    // The FastACME version of a host, with a link to a newer release.
    internal static StringBuilder AppendVersion(StringBuilder html, string? version, UpdateState? updates)
    {
        html.Append("<bdi>").Append(E(version ?? "")).Append("</bdi>");
        if (updates?.For(UpdateManifest.FastAcme, version) is { } update)
            html.Append("<a class=\"update").Append(update.Security ? " security" : "").Append("\" href=\"")
                .Append(E(update.Notes)).Append("\" title=\"").Append(E(update.Title)).Append(" is available\">")
                .Append(update.Version).Append(update.Security ? " security update" : " available").Append("</a>");
        return html;
    }

    // The caller's notice, then a count of the hosts whose latest report is older than the limit.
    internal static List<string> Notices(IEnumerable<DateTimeOffset> reports, DateTimeOffset now, string? notice,
        TimeSpan staleAfter)
    {
        int quiet = reports.Count(received => now - received > staleAfter);
        var notices = new List<string>();
        if (notice != null) notices.Add(notice);
        if (quiet > 0)
            notices.Add($"{quiet} {(quiet == 1 ? "host has" : "hosts have")} not reported for more than " +
                $"{Duration(staleAfter)}. Certificate information may be out of date.");
        return notices;
    }

    // Soonest expiry first.
    internal static IEnumerable<DashboardRow> Ordered(IEnumerable<DashboardRow> rows) =>
        rows.OrderBy(r => r.ExpiresAt).ThenBy(r => r.Website, StringComparer.OrdinalIgnoreCase);

    // Opens a table row and writes its seven data cells. The caller closes the row.
    internal static StringBuilder AppendCells(StringBuilder html, DashboardRow row, DateTimeOffset now,
        TimeSpan staleAfter, UpdateState? updates = null)
    {
        var age = now - row.LastUpdated;
        html.Append("<tr><th scope=row><svg class=site aria-hidden=true><use href=#globe /></svg><bdi>")
            .Append(E(row.Website)).Append("</bdi></th>");
        html.Append("<td data-label=\"SSL cert expiry\">");
        AppendExpiry(html, row, now).Append("</td>");
        html.Append("<td data-label=\"Last updated\">");
        AppendAge(html, row.LastUpdated, age, age > staleAfter ? staleAfter : null).Append("</td>");
        html.Append("<td data-label=\"Certificate type\"><bdi>").Append(E(row.CertificateType)).Append("</bdi></td>")
            .Append("<td data-label=\"Challenge type\"><code>").Append(E(row.ChallengeType)).Append("</code></td>")
            .Append("<td data-label=\"FastACME version\">");
        AppendVersion(html, row.FastAcmeVersion, updates).Append("</td><td data-label=\"Client\">");
        if (row.ClientLabel != null)
            html.Append("<bdi class=label>").Append(E(row.ClientLabel)).Append("</bdi>");
        return html.Append("<code>").Append(E(row.ClientId)).Append("</code></td>");
    }

    // The expiry date with a status color, symbol and text.
    internal static StringBuilder AppendExpiry(StringBuilder html, DashboardRow row, DateTimeOffset now)
    {
        var expiry = row.ExpiresAt.ToUniversalTime();
        var (tone, label, symbol) = expiry <= now ? ("expired", "Expired", "cross") :
            (now.AddMonths(1) - now).Within(expiry, now, row.Lifetime) ? ("soon", "Expires soon", "clock") :
            ("valid", "Valid", "check");
        return html.Append("<span class=\"expiry ").Append(tone)
            .Append("\" title=\"").Append(label).Append("\"><svg aria-hidden=true><use href=#")
            .Append(symbol).Append(" /></svg><span class=sr>").Append(label).Append(", </span>")
            .Append("<time datetime=\"").Append(Iso(expiry)).Append("\">")
            .Append(expiry.ToString("MMM d, yyyy", CultureInfo.InvariantCulture))
            .Append("<small>").Append(expiry.ToString("HH:mm 'UTC'", CultureInfo.InvariantCulture))
            .Append("</small></time></span>");
    }

    // The age of a report. With a limit, the age is marked as stale.
    internal static StringBuilder AppendAge(StringBuilder html, DateTimeOffset updated, TimeSpan age,
        TimeSpan? staleAfter = null)
    {
        if (staleAfter is { } limit)
            html.Append("<span class=\"age stale\" title=\"Not updated for more than ").Append(Duration(limit))
                .Append("\"><svg aria-hidden=true><use href=#alert /></svg><span class=sr>Stale, </span>");
        html.Append("<time datetime=\"").Append(Iso(updated))
            .Append("\" title=\"").Append(Iso(updated)).Append("\">").Append(Age(age)).Append("</time>");
        return staleAfter == null ? html : html.Append("</span>");
    }

    // Minutes below one hour, hours and minutes below two days, then days and hours.
    internal static string Age(TimeSpan age)
    {
        long minutes = (long)Math.Clamp(Math.Floor(age.TotalMinutes), 0, int.MaxValue);
        return minutes < 60 ? $"{minutes}m ago"
            : minutes < 48 * 60 ? $"{minutes / 60}h {minutes % 60}m ago"
            : $"{minutes / (24 * 60)}d {minutes / 60 % 24}h ago";
    }

    internal static string Duration(TimeSpan span) =>
        span.TotalHours % 24 == 0 && span.TotalHours >= 48 ? $"{span.TotalHours / 24:0} days"
            : span.TotalHours == 1 ? "1 hour" : $"{span.TotalHours:0} hours";

    internal static string E(string value) => HtmlEncoder.Default.Encode(value);
    internal static string Iso(DateTimeOffset t) => t.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);

    // Links to the icons, which the dashboard serves without a password.
    internal const string Icons =
        """<link rel="icon" href="/favicon.ico" sizes="32x32"><link rel="icon" href="/favicon.svg" type="image/svg+xml">""";

    // The notice and the link for an available update.
    internal const string UpdateStyles =
        ".notice.info{color:var(--accent);background:var(--code)}.notice a{color:inherit}" +
        ".update{display:block;width:fit-content;margin-top:4px;color:var(--accent);font-size:12.5px;font-weight:650}" +
        ".update.security{color:var(--soon)}";

    // Symbols that pages reference with <use>.
    internal const string Symbols = """
        <symbol id="check" viewBox="0 0 20 20"><g fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"><circle cx="10" cy="10" r="8"/><path d="m6.5 10 2.5 2.5 4.6-5"/></g></symbol>
        <symbol id="clock" viewBox="0 0 20 20"><g fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"><circle cx="10" cy="10" r="8"/><path d="M10 5v5l3 1.7"/></g></symbol>
        <symbol id="cross" viewBox="0 0 20 20"><g fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"><circle cx="10" cy="10" r="8"/><path d="m7 7 6 6m0-6-6 6"/></g></symbol>
        <symbol id="alert" viewBox="0 0 20 20"><g fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M10 2.5 18 17H2Z"/><path d="M10 8v4m0 2.6v.1"/></g></symbol>
        <symbol id="globe" viewBox="0 0 20 20"><g fill="none" stroke="currentColor" stroke-width="1.4"><circle cx="10" cy="10" r="8.2"/><ellipse cx="10" cy="10" rx="3.8" ry="8.2"/><path d="M2 10h16"/></g></symbol>
        """;

    // The mark and the product name inside the page heading.
    internal const string Logo = """
        <svg aria-hidden="true" viewBox="0 0 40 44">
          <path fill="#0c5277" d="m20 1 17 6v13q0 14-17 23Q3 34 3 20V7Z"/>
          <path fill="#0a8c96" d="m20 1 17 6v13q0 14-17 23Z"/>
          <path fill="#fff" d="M10 21h6l3 4 9-13h6L19 33Z"/>
          <path fill="#72efdd" d="M0 14h18l-3 4H3Z"/>
        </svg><strong>FastACME <span>Collector</span></strong>
        """;

    private const string Template = $$$"""
        <!doctype html>
        <html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
        <title>FastACME Collector</title>{{{Icons}}}<meta http-equiv="refresh" content="60">
        <style>
        *{box-sizing:border-box} :root{color-scheme:light dark;--back:#f3f6fa;--sheet:#fff;--ink:#11283e;--copy:#344c62;--muted:#50657a;--line:#dce5ed;--head:#f8fafd;--accent:#096c81;--icon:#738fa6;--code:#edf2f7;--hover:#fafcff;--good:#07644c;--goodbg:#e6f7f0;--soon:#805400;--soonbg:#fff2c8;--red:#a72438;--redbg:#ffe9ec}
        body{margin:0;background:var(--back);color:var(--copy);font:14px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Arial,sans-serif;font-variant-numeric:tabular-nums}
        header,main{width:min(94%,1320px);margin:auto}h1{display:flex;gap:12px;align-items:center;font-size:23px;letter-spacing:-.8px;color:var(--ink);margin:34px 0 24px;font-weight:750}
        h1 span{color:var(--accent);font-weight:500;letter-spacing:-.6px}h1 svg{width:38px;height:42px}
        main{background:var(--sheet);border:1px solid var(--line);border-radius:13px;box-shadow:0 3px 7px #15355406,0 12px 36px #15355405;margin-bottom:30px;overflow:hidden}
        table{--pad:clamp(6px,3vw - 23px,16px);border-collapse:collapse;width:100%;text-align:left;table-layout:fixed}
        th,td{padding:16px var(--pad);overflow-wrap:anywhere;vertical-align:middle}
        thead th{color:var(--muted);font-size:12px;line-height:1.4;font-weight:650;background:var(--head);padding-top:15px;padding-bottom:15px}
        thead th:first-child{width:20%}thead th:nth-child(2){width:calc(141px + 2 * var(--pad))}
        thead th:nth-child(3){width:11%}thead th:last-child{width:calc(184px + 2 * var(--pad))}
        @media(max-width:1100px){thead th:nth-child(3){width:10%}thead th:nth-child(6){width:8.5%}}
        tbody tr{border-top:1px solid var(--line)}tbody tr:hover{background:var(--hover)}
        tbody th{font-weight:600;color:var(--ink);padding-left:calc(25px + var(--pad));position:relative}
        .site{color:var(--icon);position:absolute;top:calc(50% - 8px);left:var(--pad)}
        svg{width:16px;height:16px;flex:none}code{background:var(--code);font-size:12.5px;line-height:1.8;padding:4px 7px;border-radius:5px}
        .expiry{display:inline-flex;gap:9px;align-items:center;font-size:13px;font-weight:650;padding:6px 12px;border-radius:8px;min-width:141px}
        small{display:block;font-size:11.5px;font-weight:500}.valid{color:var(--good);background:var(--goodbg)}.soon{color:var(--soon);background:var(--soonbg)}.expired{color:var(--red);background:var(--redbg)}
        .age{display:inline-flex;gap:7px;align-items:center;font-weight:650;padding:4px 9px;border-radius:7px}.stale{color:var(--soon);background:var(--soonbg)}
        .label{display:block;font-weight:600;color:var(--ink);margin-bottom:4px}
        .notice{width:min(94%,1320px);margin:0 auto 18px;padding:12px 16px;border-radius:10px;font-weight:600;color:var(--soon);background:var(--soonbg)}
        {{{UpdateStyles}}}
        .empty td{display:table-cell;text-align:center;color:var(--muted);padding:56px 16px}
        .sr{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
        @media(prefers-color-scheme:dark){:root{--back:#0b141e;--sheet:#131f2c;--ink:#ecf3fa;--copy:#c7d7e6;--muted:#acc0d3;--line:#2a394b;--head:#192736;--accent:#70d9d5;--icon:#86a4bc;--code:#243648;--hover:#182b3a;--good:#79e7be;--goodbg:#113931;--soon:#ffdc73;--soonbg:#443518;--red:#ffa0ab;--redbg:#48232f}}
        @media(max-width:960px){
        h1{margin:20px 0;font-size:21px}h1 svg{width:34px;height:36px}
        main{border:0;background:none;box-shadow:none;border-radius:0}
        table,tbody{display:block}thead{position:absolute;clip-path:inset(50%);width:1px;height:1px;overflow:hidden}
        tbody tr{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));border:1px solid var(--line);background:var(--sheet);border-radius:12px;margin-bottom:14px}
        tbody th{grid-column:1/-1;border-bottom:1px solid var(--line);padding:14px 16px 14px 42px;background:var(--head);border-radius:12px 12px 0 0}
        .site{left:16px}td{display:flex;flex-direction:column;align-items:flex-start;gap:4px;padding:10px 14px;min-width:0}
        td:before{content:attr(data-label);font-size:12px;color:var(--muted);font-weight:600}
        td:nth-child(2),td:nth-child(7){grid-column:1/-1;flex-direction:row;align-items:center;justify-content:space-between}
        td:nth-child(2){padding-top:14px}td:nth-child(7){padding-bottom:14px}
        .empty td{grid-column:1/-1}.empty td:before{content:none}td>*{max-width:100%}
        }@media(max-width:325px){td:nth-child(2){flex-direction:column;align-items:start}}
        </style></head><body>
        <svg style="display:none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
        {{{Symbols}}}
        </svg>
        <header><h1>{{{Logo}}}</h1></header>
        <main><table aria-label="Certificates"><thead><tr>
        <th scope="col">Website name</th><th scope="col">SSL cert expiry</th><th scope="col">Last updated</th>
        <th scope="col">Certificate type</th><th scope="col">Challenge type</th><th scope="col">FastACME version</th>
        <th scope="col">Client</th>
        </tr></thead><tbody>
        """;
}
