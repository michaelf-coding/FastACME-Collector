using FastACME.Collector.Alerts;

namespace FastACME.Collector;

// Email alert pages: the relay, the rules, and the recipients with their choices.
internal sealed partial class DashboardSite
{
    // A form that lists every host needs more room than the other forms.
    private const int MaxChoiceBytes = 131072;
    private const int MaxMail = 10;
    private static readonly TimeSpan MailWindow = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan MailTimeout = TimeSpan.FromSeconds(20);

    private readonly AlertStore alerts = new(store.DataPath);
    private readonly AlertEditor editor = new(store, new AlertStore(store.DataPath), mail ?? new SmtpTransport(),
        clock ?? TimeProvider.System);
    // Confirmation codes and test messages that this process sent recently, by account.
    private readonly Dictionary<string, Queue<DateTimeOffset>> mailed = new();

    private Task GetAlerts(Route route, HttpContext context, PageView view)
    {
        switch (route)
        {
            case Route.Alerts:
                return Write(context, DashboardPages.Alerts(view, Alerts()));
            case Route.AlertAdd:
                return Write(context, DashboardPages.AlertRecipient(view, new(null, "", AlertCatalog.Defaults(), null,
                    HostNames(null)), alerts.Load()));
            default:
                var settings = alerts.Load();
                return AlertEditor.Find(settings, context.Request.Query["address"]) is { } recipient
                    ? Write(context, DashboardPages.AlertRecipient(view, Choices(recipient), settings))
                    : MissingRecipient(context, view);
        }
    }

    private async Task PostAlerts(Route route, HttpContext context, PageView view, Visitor visitor,
        Dictionary<string, string> form)
    {
        string by = $"by {visitor.Name} from {Client(context)}";
        string Field(string name) => form.GetValueOrDefault(name) ?? "";
        string address = Field("address");
        string page = $"/settings/alerts/recipient?address={Uri.EscapeDataString(address)}&";
        try
        {
            switch (route)
            {
                case Route.AlertSwitch:
                    bool on = Field("alerts") == "on";
                    editor.Switch(on);
                    log?.Invoke($"Dashboard: email alerts turned {(on ? "on" : "off")} {by}.", null);
                    Redirect(context, $"/settings/alerts?done=alerts-{(on ? "on" : "off")}");
                    return;
                case Route.AlertRelay:
                {
                    var relay = AlertEditor.Relay(Field("host"), Field("port"), Field("security"), Field("from"),
                        Field("user"), Field("pin"));
                    string password = Field("password");
                    editor.SetRelay(relay, password.Length == 0 ? null : password);
                    log?.Invoke($"Dashboard: mail relay set to {relay.Host}:{relay.Port} {by}.", null);
                    Redirect(context, "/settings/alerts?done=relay-saved");
                    return;
                }
                case Route.AlertRelayRemove:
                    editor.ClearRelay();
                    log?.Invoke($"Dashboard: mail relay removed and email alerts turned off {by}.", null);
                    Redirect(context, "/settings/alerts?done=relay-removed");
                    return;
                case Route.AlertRules:
                    editor.SetRules(Field("due"), Field("hour"), Field("hide") == "1", Field("url"), Field("updates") == "1");
                    log?.Invoke($"Dashboard: alert rules changed {by}.", null);
                    Redirect(context, "/settings/alerts?done=rules-saved");
                    return;
                case Route.AlertAdd:
                {
                    if (Preset(form) is { } preset)
                    {
                        await Unsaved(preset);
                        return;
                    }
                    var (settings, code) = editor.Add(address.Trim(), Events(form), Hosts(form));
                    address = address.Trim();
                    page = $"/settings/alerts/recipient?address={Uri.EscapeDataString(address)}&";
                    log?.Invoke($"Dashboard: alert recipient {address} added {by}.", null);
                    if (settings.Smtp == null)
                        Redirect(context, page + "done=recipient-added");
                    else
                        await Send(cancel => editor.SendCode(settings, address, code, cancel), "code-sent",
                            "The recipient was added, but the confirmation email was not sent.");
                    return;
                }
            }

            if (AlertEditor.Find(alerts.Load(), address) is not { } recipient)
            {
                await MissingRecipient(context, view);
                return;
            }
            address = recipient.Address;
            switch (route)
            {
                case Route.AlertRecipient:
                    if (Preset(form) is { } preset)
                    {
                        await Unsaved(preset);
                        return;
                    }
                    var (events, hosts) = (Events(form), Hosts(form));
                    editor.Save(address, r => r with { Events = events, Hosts = hosts });
                    log?.Invoke($"Dashboard: alerts for {address} changed {by}.", null);
                    Redirect(context, page + "done=recipient-saved");
                    return;
                case Route.AlertConfirm:
                    editor.Confirm(address, Field("code"));
                    log?.Invoke($"Dashboard: alert recipient {address} confirmed {by}.", null);
                    Redirect(context, page + "done=recipient-confirmed");
                    return;
                case Route.AlertResend:
                    if (alerts.Load().Smtp == null)
                        throw new AlertInputException("Set a mail relay first.");
                    if (recipient.Confirmed)
                        throw new AlertInputException("The address is already confirmed.");
                    log?.Invoke($"Dashboard: new confirmation code for {address} requested {by}.", null);
                    // The earlier code stays valid when no message may be sent now.
                    await Send(cancel =>
                    {
                        var (settings, code) = editor.Renew(address);
                        return editor.SendCode(settings, address, code, cancel);
                    }, "code-sent", "The confirmation email was not sent.");
                    return;
                case Route.AlertTest:
                    log?.Invoke($"Dashboard: test message to {address} requested {by}.", null);
                    await Send(cancel => editor.SendTest(alerts.Load(), address, cancel), "test-sent",
                        "The test message was not sent.");
                    return;
                default:
                    editor.Remove(address);
                    log?.Invoke($"Dashboard: alert recipient {address} removed {by}.", null);
                    Redirect(context, "/settings/alerts?done=recipient-removed");
                    return;
            }
        }
        catch (AlertInputException e)
        {
            await Again(e.Message);
        }

        // Shows the page again with the values that were entered. The relay password is left out.
        Task Again(string error)
        {
            string html;
            if (route == Route.AlertRelay)
                html = DashboardPages.Alerts(view, Alerts() with { RelayError = error, Relay = new(Field("host"),
                    Field("port"), Field("security"), Field("from"), Field("user"), Field("pin")) });
            else if (route == Route.AlertRules)
                html = DashboardPages.Alerts(view, Alerts() with { RulesError = error, Rules = new(Field("due"),
                    Field("hour"), Field("hide") == "1", Field("url"), Field("updates") == "1") });
            else if (route == Route.AlertAdd)
                html = DashboardPages.AlertRecipient(view, new(null, address, Events(form), Hosts(form),
                    HostNames(Hosts(form)), error), alerts.Load());
            else if (AlertEditor.Find(alerts.Load(), address) is { } recipient)
                html = route == Route.AlertRecipient
                    ? DashboardPages.AlertRecipient(view, new(recipient, recipient.Address, Events(form), Hosts(form),
                        HostNames(Hosts(form)), error), alerts.Load())
                    : DashboardPages.AlertRecipient(Failed(error), Choices(recipient), alerts.Load());
            else
                html = DashboardPages.Alerts(Failed(error), Alerts());
            return Write(context, html, StatusCodes.Status400BadRequest);
        }

        PageView Failed(string text) => view with { Notices = [new Notice(text, "failed"), .. view.Notices] };

        // Fills in a set of choices without saving it.
        Task Unsaved(Dictionary<string, Delivery> preset)
        {
            var settings = alerts.Load();
            var recipient = route == Route.AlertAdd ? null : AlertEditor.Find(settings, address);
            var filled = view with { Notices = [new Notice("Choices filled in. Save to apply them."), .. view.Notices] };
            return Write(context, DashboardPages.AlertRecipient(filled, new(recipient, address, preset, Hosts(form),
                HostNames(Hosts(form))), settings));
        }

        async Task Send(Func<CancellationToken, Task<string?>> send, string done, string failed)
        {
            string? problem;
            int status = StatusCodes.Status502BadGateway;
            if (!TakeMail(visitor.Account))
            {
                problem = MailLimit;
                status = StatusCodes.Status429TooManyRequests;
            }
            else
            {
                // The message is sent even if the browser stops waiting.
                using var limit = new CancellationTokenSource(MailTimeout);
                problem = await send(limit.Token);
            }
            if (problem == null)
            {
                Redirect(context, page + "done=" + done);
                return;
            }
            var settings = alerts.Load();
            if (AlertEditor.Find(settings, address) is { } recipient)
                await Write(context, DashboardPages.AlertRecipient(Failed($"{failed} {problem}"), Choices(recipient),
                    settings), status);
            else
                await MissingRecipient(context, view);
        }
    }

    private static string MailLimit =>
        $"You can send at most {MaxMail} messages in {MailWindow.TotalMinutes:0} minutes. Try again later.";

    private bool TakeMail(Account account)
    {
        var now = time.GetUtcNow();
        lock (mailed)
        {
            if (!mailed.TryGetValue(account.Id, out var sent))
                sent = mailed[account.Id] = new();
            while (sent.TryPeek(out var oldest) && now - oldest >= MailWindow)
                sent.Dequeue();
            if (sent.Count >= MaxMail)
                return false;
            sent.Enqueue(now);
            return true;
        }
    }

    private AlertsView Alerts()
    {
        var settings = alerts.Load();
        var smtp = settings.Smtp;
        return new(settings, AlertService.LoadRuntime(alerts), alerts.Password() != null,
            smtp == null ? new("", "587", "starttls", "", "", "") : new(smtp.Host, $"{smtp.Port}",
                smtp.Security switch { SmtpSecurity.StartTls => "starttls", SmtpSecurity.Tls => "tls", _ => "none" },
                smtp.From, smtp.User ?? "", smtp.PinnedCertificate ?? ""),
            new(string.Join(", ", settings.DueDays), $"{settings.DigestHour}", settings.HideWebsites,
                settings.DashboardUrl ?? "", settings.UpdateCheck), options.StaleHours,
            Accounts.List().Count(AlertService.WantsAlerts));
    }

    // Null when the stored settings cannot be read. The other settings are still shown then.
    private AlertSettings? AlertSummary()
    {
        try
        {
            return alerts.Load();
        }
        catch (CollectorException)
        {
            return null;
        }
    }

    private RecipientView Choices(Recipient recipient) =>
        new(recipient, recipient.Address, recipient.Events, recipient.Hosts, HostNames(recipient.Hosts));

    // Paired hosts and any other listed client, by label.
    private List<HostName> HostNames(string[]? listed) => [.. store.Hosts()
        .Where(host => host.Paired || listed?.Contains(host.Id) == true)
        .OrderBy(host => host.Label == null).ThenBy(host => host.Label, StringComparer.OrdinalIgnoreCase)
        .ThenBy(host => host.Id, StringComparer.Ordinal).Select(host => new HostName(host.Id, host.Label))];

    // An alert that the form does not name is off.
    private static Dictionary<string, Delivery> Events(Dictionary<string, string> form) =>
        AlertCatalog.Types.ToDictionary(type => type.Id, type => form.GetValueOrDefault(type.Id) switch
        {
            "instant" => Delivery.Instant,
            "digest" => Delivery.Digest,
            _ => Delivery.Off
        });

    // Null means every host.
    private static string[]? Hosts(Dictionary<string, string> form) => form.GetValueOrDefault("scope") != "some" ? null
        : [.. form.Keys.Where(name => name.StartsWith("client-", StringComparison.Ordinal)).Select(name => name[7..])];

    private static Dictionary<string, Delivery>? Preset(Dictionary<string, string> form) =>
        form.GetValueOrDefault("preset") switch
        {
            "defaults" => AlertCatalog.Defaults(),
            "problems" => AlertCatalog.Types.Where(type => type.Failure).ToDictionary(type => type.Id, _ => Delivery.Instant),
            "all" => AlertCatalog.Types.ToDictionary(type => type.Id, _ => Delivery.Instant),
            "none" => [],
            _ => null
        };

    private static Task MissingRecipient(HttpContext context, PageView view) => Write(context,
        DashboardPages.Problem(view, "Recipient not found", "This address does not receive alerts. It may have " +
            "been removed.", "/settings/alerts"), StatusCodes.Status404NotFound);
}
