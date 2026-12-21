using System.Net;
using System.Security.Cryptography;
using System.Text;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;

namespace FastACME.Collector.Alerts;

internal interface IMailTransport
{
    Task SendAsync(SmtpSettings smtp, string? password, MimeMessage message, CancellationToken cancellationToken);
}

// Sends through the configured relay with MailKit. A plain connection is allowed only to a
// loopback relay. A pinned certificate replaces chain validation; otherwise the system trust
// store decides.
internal sealed class SmtpTransport : IMailTransport
{
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    public async Task SendAsync(SmtpSettings smtp, string? password, MimeMessage message,
        CancellationToken cancellationToken)
    {
        using var client = new SmtpClient { Timeout = (int)Timeout.TotalMilliseconds };
        if (smtp.PinnedCertificate is { } pin)
            client.ServerCertificateValidationCallback = (_, certificate, _, _) => certificate != null &&
                CryptographicOperations.FixedTimeEquals(SHA256.HashData(certificate.GetRawCertData()),
                    Convert.FromHexString(pin));
        var security = smtp.Security switch
        {
            SmtpSecurity.Tls => SecureSocketOptions.SslOnConnect,
            SmtpSecurity.StartTls => SecureSocketOptions.StartTls,
            _ => SecureSocketOptions.None
        };
        await client.ConnectAsync(smtp.Host, smtp.Port, security, cancellationToken);
        if (smtp.User != null)
            await client.AuthenticateAsync(smtp.User, password ?? "", cancellationToken);
        await client.SendAsync(new MailKit.SendRequest(message), cancellationToken);
        await client.DisconnectAsync(true, cancellationToken);
    }
}

// Builds alert emails. Every value from a host has passed the protocol text rules, and the HTML
// part encodes it, so a report cannot add headers or markup.
internal static class AlertMail
{
    private const string Product = "FastACME Collector";
    private const int MaxItems = 200;

    public static MimeMessage Build(AlertSettings settings, string to, IReadOnlyList<AlertEvent> events,
        bool digest = false, bool personal = false)
    {
        var items = events.Take(MaxItems).ToList();
        string Summary(AlertEvent e) => settings.HideWebsites ? e.Hidden : e.Summary;
        string Detail(AlertEvent e) => settings.HideWebsites ? "" : e.Detail;
        string subject = digest ? $"[{Product}] Daily summary: {Count(events.Count)}"
            : events.Count == 1 ? $"[{Product}] {Summary(events[0])}" : $"[{Product}] {Count(events.Count)}";

        var text = new StringBuilder();
        var html = new StringBuilder("<!DOCTYPE html><html><body style=\"font-family:sans-serif;font-size:14px;" +
            "line-height:1.5;color:#1b2430\">");
        foreach (var group in items.GroupBy(e => AlertCatalog.Find(e.Type)?.Title ?? e.Type))
        {
            text.AppendLine(group.Key.ToUpperInvariant());
            html.Append($"<h3 style=\"font-size:15px;margin:18px 0 6px\">{Encode(group.Key)}</h3>");
            foreach (var item in group)
            {
                text.AppendLine($"- {Summary(item)}");
                if (Detail(item).Length > 0)
                    text.AppendLine($"  {Detail(item)}");
                html.Append($"<p style=\"margin:0 0 10px\"><b>{Encode(Summary(item))}</b>");
                if (Detail(item).Length > 0)
                    html.Append($"<br>{Encode(Detail(item))}");
                html.Append("</p>");
            }
            text.AppendLine();
        }
        if (events.Count > items.Count)
        {
            text.AppendLine($"{events.Count - items.Count} more alerts are not shown. Check the dashboard.");
            html.Append($"<p>{events.Count - items.Count} more alerts are not shown. Check the dashboard.</p>");
        }
        AppendFooter(settings, text, html, personal ? "To change which alerts you receive, open My profile in the dashboard."
            : ManagedByAdministrator);
        html.Append("</body></html>");
        return Message(settings, to, subject, text.ToString(), html.ToString());
    }

    // Tells a user about security changes to the account.
    public static MimeMessage Account(AlertSettings settings, string to, string account, IReadOnlyList<AlertEvent> events)
    {
        string intro = $"Your dashboard account {account} was changed:";
        const string advice = "If you do not recognize a change, change your password and tell the collector administrator.";
        var text = new StringBuilder(intro).AppendLine().AppendLine();
        var html = new StringBuilder("<!DOCTYPE html><html><body style=\"font-family:sans-serif;font-size:14px;" +
            $"line-height:1.5;color:#1b2430\"><p>{Encode(intro)}</p>");
        foreach (var item in events)
        {
            text.AppendLine($"- {item.Summary}").AppendLine($"  {item.Detail}");
            html.Append($"<p style=\"margin:0 0 10px\"><b>{Encode(item.Summary)}</b><br>{Encode(item.Detail)}</p>");
        }
        text.AppendLine().AppendLine(advice).AppendLine();
        html.Append($"<p>{Encode(advice)}</p>");
        AppendFooter(settings, text, html, "These messages go to the confirmed address of the account.");
        html.Append("</body></html>");
        return Message(settings, to, $"[{Product}] " + (events.Count == 1 ? events[0].Summary : "Changes to your account"),
            text.ToString(), html.ToString());
    }

    // With an account name, the code is for the person who entered the address in the profile.
    public static MimeMessage Confirmation(AlertSettings settings, string to, string code, string? account = null)
    {
        string body = (account == null
                ? $"This address was added to the email alerts of {Product}. To start receiving alerts, " +
                  "give this confirmation code to the collector administrator:"
                : $"This address was entered for the dashboard account {account} of {Product}. To confirm it, " +
                  "enter this code in My profile:") +
            $"\n\n    {code}\n\nThe code is valid for 24 hours. If you did not expect this email, ignore it. No alerts are sent " +
            "until the address is confirmed.";
        var text = new StringBuilder(body).AppendLine().AppendLine();
        var html = new StringBuilder("<!DOCTYPE html><html><body style=\"font-family:sans-serif;font-size:14px\">")
            .Append($"<p>{Encode(body.Split("\n\n")[0])}</p><p style=\"font-size:20px;font-family:monospace\">" +
                $"<b>{Encode(code)}</b></p><p>{Encode(body.Split("\n\n")[2])}</p>");
        AppendFooter(settings, text, html, account == null ? ManagedByAdministrator : null);
        html.Append("</body></html>");
        return Message(settings, to, $"[{Product}] Confirm your email address", text.ToString(), html.ToString());
    }

    public static MimeMessage Test(AlertSettings settings, string to)
    {
        const string body = "This is a test message. The collector can deliver email alerts through the " +
            "configured relay.";
        var text = new StringBuilder(body).AppendLine().AppendLine();
        var html = new StringBuilder($"<!DOCTYPE html><html><body style=\"font-family:sans-serif;font-size:14px\">" +
            $"<p>{Encode(body)}</p>");
        AppendFooter(settings, text, html, ManagedByAdministrator);
        html.Append("</body></html>");
        return Message(settings, to, $"[{Product}] Test message", text.ToString(), html.ToString());
    }

    private const string ManagedByAdministrator =
        "To change which alerts this address receives, ask the collector administrator.";

    private static void AppendFooter(AlertSettings settings, StringBuilder text, StringBuilder html, string? note)
    {
        string sender = $"Sent by {Product}." + (note == null ? "" : " " + note);
        text.AppendLine("--");
        if (settings.DashboardUrl is { } url)
            text.AppendLine($"Dashboard: {url}");
        text.AppendLine(sender);
        html.Append("<hr style=\"border:0;border-top:1px solid #dde3ec;margin-top:20px\">" +
            "<p style=\"color:#5b6676;font-size:12px\">");
        if (settings.DashboardUrl is { } link)
            html.Append($"<a href=\"{Encode(link)}\">Open the dashboard</a><br>");
        html.Append($"{Encode(sender)}</p>");
    }

    private static MimeMessage Message(AlertSettings settings, string to, string subject, string text, string html)
    {
        var message = new MimeMessage();
        message.From.Add(MailboxAddress.Parse(settings.Smtp!.From));
        message.To.Add(MailboxAddress.Parse(to));
        message.Subject = subject.Length > 200 ? subject[..197] + "..." : subject;
        message.Headers.Add("Auto-Submitted", "auto-generated");
        message.Body = new BodyBuilder { TextBody = text, HtmlBody = html }.ToMessageBody();
        return message;
    }

    private static string Count(int count) => count == 1 ? "1 alert" : $"{count} alerts";

    private static string Encode(string text) => WebUtility.HtmlEncode(text);
}
