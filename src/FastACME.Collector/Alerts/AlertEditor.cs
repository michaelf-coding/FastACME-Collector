using System.Globalization;

namespace FastACME.Collector.Alerts;

// A value that was not accepted. The message says what to enter instead.
internal sealed class AlertInputException(string message) : CollectorException(message);

// Changes to alert settings. The command line and the dashboard share these rules.
internal sealed class AlertEditor(CollectorStore store, AlertStore alerts, IMailTransport transport, TimeProvider time)
{
    public AlertSettings Switch(bool on) => alerts.Update(s => on && s.Smtp == null
        ? throw new AlertInputException("Set a mail relay before turning alerts on.")
        : s with { Enabled = on });

    // Checks each value of a relay, so that a refusal names the value to correct.
    public static SmtpSettings Relay(string host, string port, string security, string from, string? user, string? pin)
    {
        host = host.Trim().ToLowerInvariant();
        if (!AlertStore.ValidHost(host))
            throw new AlertInputException("Enter the DNS name or IP address of the relay, such as smtp.example.net.");
        if (!int.TryParse(port, NumberStyles.None, CultureInfo.InvariantCulture, out int number) || number is < 1 or > 65535)
            throw new AlertInputException("Use a relay port from 1 to 65535.");
        var mode = security switch
        {
            "starttls" => SmtpSecurity.StartTls,
            "tls" => SmtpSecurity.Tls,
            "none" => SmtpSecurity.None,
            _ => throw new AlertInputException("Use starttls, tls or none for the relay security.")
        };
        if (mode == SmtpSecurity.None && host != "localhost" && !AlertStore.IsLoopback(host))
            throw new AlertInputException("Use STARTTLS or TLS for a relay that is not on this machine.");
        from = from.Trim();
        if (!AlertStore.ValidSender(from))
            throw new AlertInputException(
                "Enter a sender address such as alerts@example.net or Name <alerts@example.net>.");
        user = string.IsNullOrWhiteSpace(user) ? null : user.Trim();
        if (user != null && !Protocol.IsValid(user, 254))
            throw new AlertInputException("Use a relay user name of at most 254 printable characters.");
        pin = pin?.Replace(":", "").Replace(" ", "").ToUpperInvariant();
        if (string.IsNullOrEmpty(pin))
            pin = null;
        if (pin != null && (pin.Length != 64 || !pin.All(Uri.IsHexDigit)))
            throw new AlertInputException("Enter the SHA-256 fingerprint of the relay certificate as 64 hexadecimal digits.");
        return new(host, number, mode, from, user, pin);
    }

    // A null password keeps the saved one, but only while the relay it is sent to stays the same.
    public void SetRelay(SmtpSettings relay, string? password)
    {
        if (relay.User == null && !string.IsNullOrEmpty(password))
            throw new AlertInputException("Enter the user name that belongs to the relay password.");
        if (password != null && (password.Length > 512 || password.Any(char.IsControl)))
            throw new AlertInputException("Use a relay password of at most 512 characters without control characters.");
        alerts.SetRelay(relay, password);
    }

    public void ClearRelay() => alerts.SetRelay(null, null);

    // Null values stay unchanged. An empty dashboard address or "none" removes the link.
    public AlertSettings SetRules(string? dueDays = null, string? digestHour = null, bool? hideWebsites = null,
        string? dashboardUrl = null, bool? updateCheck = null) => alerts.Update(s =>
    {
        if (dueDays != null)
        {
            var days = dueDays.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
                .Select(d => int.TryParse(d, NumberStyles.None, CultureInfo.InvariantCulture, out int n) ? n : -1)
                .Distinct().OrderDescending().ToArray();
            if (days.Length is 0 or > 8 || days.Any(d => d is < 1 or > 365))
                throw new AlertInputException("Use 1 to 8 thresholds between 1 and 365 days, such as 30,14,7.");
            s = s with { DueDays = days };
        }
        if (digestHour != null)
            s = s with
            {
                DigestHour = int.TryParse(digestHour, NumberStyles.None, CultureInfo.InvariantCulture, out int hour) &&
                    hour <= 23 ? hour : throw new AlertInputException("Use an hour from 0 to 23.")
            };
        if (dashboardUrl != null)
        {
            string url = dashboardUrl.Trim();
            s = s with
            {
                DashboardUrl = url is "" or "none" ? null : AlertStore.ValidDashboardUrl(url) ? url.TrimEnd('/') + "/"
                    : throw new AlertInputException("Use an https:// address without a query, such as " +
                        "https://collector.example.net:9443/.")
            };
        }
        return s with
        {
            HideWebsites = hideWebsites ?? s.HideWebsites,
            UpdateCheck = updateCheck ?? s.UpdateCheck
        };
    });

    public static string Address(string text) => AlertStore.NormalizeAddress(text)
        ?? throw new AlertInputException("Use a single email address such as alerts@example.net.");

    public static Recipient? Find(AlertSettings settings, string? address) => settings.Recipients.FirstOrDefault(r =>
        string.Equals(r.Address, address, StringComparison.OrdinalIgnoreCase));

    // Adds an unconfirmed recipient and returns its confirmation code. No hosts means every host.
    public (AlertSettings Settings, string Code) Add(string address, Dictionary<string, Delivery> events, string[]? hosts)
    {
        CheckHosts(hosts);
        var (added, code) = AlertStore.WithCode(new Recipient(Address(address), false, Chosen(events), hosts), time.GetUtcNow());
        return (alerts.Update(s => s.Recipients.Length >= AlertSettings.MaxRecipients
            ? throw new AlertInputException($"Use at most {AlertSettings.MaxRecipients} recipients.")
            : Find(s, address) != null ? throw new AlertInputException("The address is already a recipient.")
            : s with { Recipients = [.. s.Recipients, added] }), code);
    }

    public void Save(string address, Func<Recipient, Recipient> change) => Change(address, r =>
    {
        var updated = change(r);
        if (updated.Hosts != r.Hosts)
            CheckHosts(updated.Hosts);
        return updated with { Events = Chosen(updated.Events) };
    });

    public AlertSettings Confirm(string address, string code) => Change(address, r =>
        r.Confirmed ? throw new AlertInputException("The address is already confirmed.")
        : !AlertStore.Matches(r, code, time.GetUtcNow())
            ? throw new AlertInputException("The code does not match or has expired. Send a new code if needed.")
        : r with { Confirmed = true, CodeHash = null, CodeExpires = null });

    // Replaces the confirmation code of an unconfirmed recipient.
    public (AlertSettings Settings, string Code) Renew(string address)
    {
        string code = "";
        var settings = Change(address, r =>
        {
            if (r.Confirmed)
                throw new AlertInputException("The address is already confirmed.");
            (var renewed, code) = AlertStore.WithCode(r, time.GetUtcNow());
            return renewed;
        });
        return (settings, code);
    }

    public void Remove(string address) => alerts.Update(s =>
    {
        var current = Known(s, address);
        return s with { Recipients = [.. s.Recipients.Where(r => r != current)] };
    });

    // The choices of a dashboard user, limited to the alerts that the user may receive.
    public PersonalAlerts Personal(Account account, Dictionary<string, Delivery> events, string[]? hosts)
    {
        CheckHosts(hosts);
        return new(AlertCatalog.For(account, events), hosts);
    }

    // These return null when the relay accepted the message, otherwise what went wrong.
    public Task<string?> SendCode(AlertSettings settings, string address, string code, CancellationToken cancellationToken) =>
        Send(settings, () => AlertMail.Confirmation(settings, address, code), cancellationToken);

    public Task<string?> SendAccountCode(AlertSettings settings, Account account, string code, CancellationToken cancellationToken) =>
        Send(settings, () => AlertMail.Confirmation(settings, account.Email!, code, account.Name), cancellationToken);

    public Task<string?> SendTest(AlertSettings settings, string address, CancellationToken cancellationToken) =>
        Send(settings, () => AlertMail.Test(settings, address), cancellationToken);

    private async Task<string?> Send(AlertSettings settings, Func<MimeKit.MimeMessage> message,
        CancellationToken cancellationToken)
    {
        if (settings.Smtp == null)
            throw new AlertInputException("Set a mail relay first.");
        try
        {
            await transport.SendAsync(settings.Smtp, alerts.Password(), message(), cancellationToken);
            return null;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return "The relay did not answer in time.";
        }
        catch (Exception e) when (e is not CollectorException)
        {
            return AlertService.Describe(e);
        }
    }

    private AlertSettings Change(string address, Func<Recipient, Recipient> change) => alerts.Update(s =>
    {
        var current = Known(s, address);
        var updated = change(current);
        return s with { Recipients = [.. s.Recipients.Select(r => r == current ? updated : r)] };
    });

    private static Recipient Known(AlertSettings settings, string address) =>
        Find(settings, address) ?? throw new AlertInputException("The address is not a recipient.");

    // Settings list only the alerts that are sent.
    private static Dictionary<string, Delivery> Chosen(Dictionary<string, Delivery> events) =>
        events.Where(e => e.Value != Delivery.Off).ToDictionary(e => e.Key, e => e.Value);

    private void CheckHosts(string[]? hosts)
    {
        if (hosts == null)
            return;
        var known = store.ClientViews().Select(v => v.Id).ToHashSet();
        if (hosts.Length == 0 || hosts.Any(id => !known.Contains(id)))
            throw new AlertInputException("Choose at least one host that is paired with the collector, or all hosts.");
    }
}
