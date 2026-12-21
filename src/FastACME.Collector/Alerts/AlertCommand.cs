using System.Globalization;
using System.Text;

namespace FastACME.Collector.Alerts;

// The alerts command line. Settings are written by these commands and read by serve within a minute.
internal static class AlertCommand
{
    public const string Usage = """
          alerts status|events [--data PATH]       Show alert settings, recipients and delivery state,
                                                   or list the alerts a recipient can choose
          alerts on|off [--data PATH]              Start or stop sending alerts
          alerts smtp HOST PORT starttls|tls|none --from ADDRESS [--user NAME] [--pin SHA256] [--data PATH]
          alerts smtp --clear [--data PATH]        Set or remove the mail relay. --user prompts for the
                                                   password. none is allowed only for a loopback relay.
          alerts rules [--due-days LIST] [--digest-hour H] [--hide-websites on|off]
                [--dashboard-url URL|none] [--update-check on|off] [--data PATH]
          alerts add ADDRESS [--instant LIST] [--digest LIST] [--off LIST] [--hosts IDS|all] [--data PATH]
          alerts set ADDRESS [--instant LIST] [--digest LIST] [--off LIST] [--hosts IDS|all] [--data PATH]
          alerts show|resend|remove|test ADDRESS [--data PATH]
          alerts confirm ADDRESS CODE [--data PATH]
                LIST is a comma-separated list of alert names from alerts events, "failures" or "all".
                add sends a confirmation code. Alerts start after confirm.
        """;

    private static readonly string[] ValueFlags =
    [
        "--data", "--from", "--user", "--pin", "--due-days", "--digest-hour", "--hide-websites",
        "--dashboard-url", "--update-check", "--instant", "--digest", "--off", "--hosts"
    ];

    public static async Task RunAsync(string[] args, IMailTransport? transport = null, TimeProvider? clock = null,
        TextWriter? output = null, Func<string, string>? readSecret = null)
    {
        transport ??= new SmtpTransport();
        var time = clock ?? TimeProvider.System;
        var write = output ?? Console.Out;
        var flags = new Dictionary<string, string>();
        var switches = new HashSet<string>();
        var values = new List<string>();
        for (int i = 0; i < args.Length; ++i)
        {
            if (ValueFlags.Contains(args[i]))
            {
                if (++i >= args.Length || flags.ContainsKey(args[i - 1]) || string.IsNullOrWhiteSpace(args[i]))
                    throw Options.InvalidArguments();
                flags[args[i - 1]] = args[i];
            }
            else if (args[i] == "--clear")
            {
                if (!switches.Add(args[i]))
                    throw Options.InvalidArguments();
            }
            else if (args[i].StartsWith("--", StringComparison.Ordinal))
                throw Options.InvalidArguments();
            else
                values.Add(args[i]);
        }
        if (values.Count == 0)
            throw Options.InvalidArguments();
        string action = values[0];
        values.RemoveAt(0);
        string data = Options.LocalDirectory(flags.Remove("--data", out var path) ? path : Options.DefaultData());
        var allowed = action switch
        {
            "smtp" => new[] { "--from", "--user", "--pin" },
            "rules" => ["--due-days", "--digest-hour", "--hide-websites", "--dashboard-url", "--update-check"],
            "add" or "set" => ["--instant", "--digest", "--off", "--hosts"],
            _ => []
        };
        int expected = action switch
        {
            "status" or "events" or "on" or "off" or "rules" => 0,
            "smtp" => switches.Contains("--clear") ? 0 : 3,
            "add" or "set" or "show" or "resend" or "remove" or "test" => 1,
            "confirm" => 2,
            _ => throw Options.InvalidArguments()
        };
        if (values.Count != expected || flags.Keys.Any(f => !allowed.Contains(f)) ||
            (switches.Contains("--clear") && (action != "smtp" || flags.Count > 0)) ||
            (action == "smtp" && !switches.Contains("--clear") && !flags.ContainsKey("--from")) ||
            values.Any(v => !Protocol.IsValid(v, 320)))
            throw Options.InvalidArguments();

        var store = new CollectorStore(data);
        store.Settings(); // Requires an initialized collector.
        var alerts = new AlertStore(data);
        var now = time.GetUtcNow();
        readSecret ??= prompt => Passphrase.Read(prompt);

        switch (action)
        {
            case "status":
                write.Write(Status(alerts.Load(), AlertService.LoadRuntime(alerts), alerts.Password() != null));
                return;
            case "events":
                foreach (var group in AlertCatalog.Types.GroupBy(t => t.Group))
                {
                    write.WriteLine(group.Key);
                    foreach (var type in group)
                        write.WriteLine($"  {type.Id,-22} {type.Title}{(type.Failure ? " (failure)" : "")}, " +
                            $"default {Name(type.Default)}");
                }
                return;
            case "on" or "off":
                var toggled = alerts.Update(s =>
                {
                    if (action == "on" && s.Smtp == null)
                        throw new CollectorException("Set a mail relay with alerts smtp first.");
                    return s with { Enabled = action == "on" };
                });
                write.WriteLine(action == "off" ? "Alerts are off." : toggled.Recipients.Any(r => r.Confirmed)
                    ? "Alerts are on. serve applies the change within a minute."
                    : "Alerts are on, but no recipient is confirmed yet. Add one with alerts add.");
                return;
            case "smtp":
                if (switches.Contains("--clear"))
                {
                    alerts.Update(s => s with { Smtp = null, Enabled = false });
                    alerts.SetPassword(null);
                    write.WriteLine("Mail relay removed. Alerts are off.");
                    return;
                }
                if (!int.TryParse(values[1], NumberStyles.None, CultureInfo.InvariantCulture, out int port))
                    throw Options.InvalidArguments();
                var security = values[2] switch
                {
                    "starttls" => SmtpSecurity.StartTls,
                    "tls" => SmtpSecurity.Tls,
                    "none" => SmtpSecurity.None,
                    _ => throw Options.InvalidArguments()
                };
                var smtp = new SmtpSettings(values[0].ToLowerInvariant(), port, security, flags["--from"],
                    flags.GetValueOrDefault("--user"), flags.GetValueOrDefault("--pin")?.Replace(":", "").ToUpperInvariant());
                if (!AlertStore.Valid(AlertSettings.Default with { Smtp = smtp }))
                    throw new CollectorException(security == SmtpSecurity.None && !AlertStore.IsLoopback(smtp.Host) &&
                        smtp.Host != "localhost" ? "Use starttls or tls for a relay that is not on this machine."
                        : "Check the relay host, port, sender address and certificate fingerprint.");
                string? password = smtp.User == null ? null : readSecret("SMTP password");
                alerts.Update(s => s with { Smtp = smtp });
                alerts.SetPassword(password);
                write.WriteLine("Mail relay saved. Check it with alerts test ADDRESS.");
                return;
            case "rules":
                var rules = alerts.Update(s => Rules(s, flags));
                write.Write(Status(rules, null, alerts.Password() != null, recipients: false));
                return;
        }

        string address = AlertStore.NormalizeAddress(values[0])
            ?? throw new CollectorException("Use a single email address such as alerts@example.net.");
        var settings = alerts.Load();
        var existing = settings.Recipients.FirstOrDefault(r => string.Equals(r.Address, address,
            StringComparison.OrdinalIgnoreCase));
        if (action != "add" && action != "test" && existing == null)
            throw new CollectorException("Unknown recipient. Run alerts status to list them.");

        switch (action)
        {
            case "add":
                if (existing != null)
                    throw new CollectorException("The address is already a recipient. Use alerts set to change it.");
                var hosts = Hosts(store, flags.GetValueOrDefault("--hosts"));
                var (added, code) = AlertStore.WithCode(new Recipient(address, false,
                    Events(AlertCatalog.Defaults(), flags), hosts is { } h ? h.Length == 0 ? null : h : null, null),
                    now);
                settings = alerts.Update(s => s.Recipients.Length >= AlertSettings.MaxRecipients
                    ? throw new CollectorException($"Use at most {AlertSettings.MaxRecipients} recipients.")
                    : s.Recipients.Any(r => string.Equals(r.Address, address, StringComparison.OrdinalIgnoreCase))
                        ? throw new CollectorException("The address is already a recipient.")
                        : s with { Recipients = [.. s.Recipients, added] });
                await SendConfirmation(settings, alerts, transport, address, code, write);
                return;
            case "set":
                var hostList = Hosts(store, flags.GetValueOrDefault("--hosts"));
                alerts.Update(s => s with
                {
                    Recipients = [.. s.Recipients.Select(r => r.Address != existing!.Address ? r : r with
                    {
                        Events = Events(r.Events, flags),
                        Hosts = hostList == null ? r.Hosts : hostList.Length == 0 ? null : hostList
                    })]
                });
                write.Write(Show(alerts.Load().Recipients.First(r => r.Address == existing!.Address)));
                return;
            case "show":
                write.Write(Show(existing!));
                return;
            case "remove":
                alerts.Update(s => s with { Recipients = [.. s.Recipients.Where(r => r.Address != existing!.Address)] });
                write.WriteLine("Recipient removed.");
                return;
            case "confirm":
                alerts.Update(s =>
                {
                    var current = s.Recipients.FirstOrDefault(r => r.Address == existing!.Address);
                    if (current == null || current.Confirmed)
                        throw new CollectorException("The address is already confirmed or was removed.");
                    if (!AlertStore.Matches(current, values[1], now))
                        throw new CollectorException("The code does not match or has expired. Run alerts resend.");
                    return s with
                    {
                        Recipients = [.. s.Recipients.Select(r => r != current ? r
                            : r with { Confirmed = true, CodeHash = null, CodeExpires = null })]
                    };
                });
                write.WriteLine(settings.Enabled ? "Address confirmed. It receives alerts from now on."
                    : "Address confirmed. Turn alerts on with alerts on.");
                return;
            case "resend":
                if (existing!.Confirmed)
                    throw new CollectorException("The address is already confirmed.");
                var (renewed, fresh) = AlertStore.WithCode(existing, now);
                settings = alerts.Update(s => s with
                {
                    Recipients = [.. s.Recipients.Select(r => r.Address == existing.Address ? renewed : r)]
                });
                await SendConfirmation(settings, alerts, transport, address, fresh, write);
                return;
            case "test":
                if (settings.Smtp == null)
                    throw new CollectorException("Set a mail relay with alerts smtp first.");
                try
                {
                    await transport.SendAsync(settings.Smtp, alerts.Password(), AlertMail.Test(settings, address),
                        CancellationToken.None);
                }
                catch (Exception e) when (e is not CollectorException)
                {
                    throw new CollectorException($"The relay did not accept the message. {AlertService.Describe(e)}");
                }
                write.WriteLine($"Test message accepted by {settings.Smtp.Host} for {address}.");
                return;
        }
    }

    private static async Task SendConfirmation(AlertSettings settings, AlertStore alerts, IMailTransport transport,
        string address, string code, TextWriter write)
    {
        if (settings.Smtp == null)
        {
            write.WriteLine("Recipient added. Set a mail relay with alerts smtp, then run alerts resend to send " +
                "the confirmation code.");
            return;
        }
        try
        {
            await transport.SendAsync(settings.Smtp, alerts.Password(), AlertMail.Confirmation(settings, address, code),
                CancellationToken.None);
            write.WriteLine($"Confirmation code sent to {address}. Run alerts confirm {address} CODE with the code " +
                "from that email within 24 hours.");
        }
        catch (Exception e)
        {
            write.WriteLine($"Recipient added, but the confirmation email failed: {AlertService.Describe(e)}. " +
                "Fix the relay, then run alerts resend.");
        }
    }

    private static AlertSettings Rules(AlertSettings s, Dictionary<string, string> flags)
    {
        if (flags.TryGetValue("--due-days", out var days))
        {
            var parsed = days.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
                .Select(d => int.TryParse(d, NumberStyles.None, CultureInfo.InvariantCulture, out int n) ? n : -1)
                .Distinct().OrderDescending().ToArray();
            if (parsed.Length is 0 or > 8 || parsed.Any(d => d is < 1 or > 365))
                throw new CollectorException("Use 1 to 8 thresholds between 1 and 365 days, such as 30,14,7.");
            s = s with { DueDays = parsed };
        }
        if (flags.TryGetValue("--digest-hour", out var hour))
            s = s with
            {
                DigestHour = int.TryParse(hour, NumberStyles.None, CultureInfo.InvariantCulture, out int h) && h <= 23
                    ? h : throw new CollectorException("Use an hour from 0 to 23.")
            };
        if (flags.TryGetValue("--hide-websites", out var hide))
            s = s with { HideWebsites = OnOff(hide) };
        if (flags.TryGetValue("--update-check", out var check))
            s = s with { UpdateCheck = OnOff(check) };
        if (flags.TryGetValue("--dashboard-url", out var url))
            s = s with
            {
                DashboardUrl = url == "none" ? null : AlertStore.ValidDashboardUrl(url) ? url.TrimEnd('/') + "/"
                    : throw new CollectorException("Use an https:// address without a query, such as " +
                        "https://collector.example.net:9443/.")
            };
        return s;
    }

    private static bool OnOff(string value) => value switch
    {
        "on" => true,
        "off" => false,
        _ => throw Options.InvalidArguments()
    };

    private static Dictionary<string, Delivery> Events(Dictionary<string, Delivery> start,
        Dictionary<string, string> flags)
    {
        var events = new Dictionary<string, Delivery>(start);
        foreach (var (flag, delivery) in new[] { ("--instant", Delivery.Instant), ("--digest", Delivery.Digest),
            ("--off", Delivery.Off) })
            if (flags.TryGetValue(flag, out var list))
                foreach (var id in AlertCatalog.Expand(list))
                    events[id] = delivery;
        foreach (var off in events.Where(e => e.Value == Delivery.Off).Select(e => e.Key).ToList())
            events.Remove(off);
        return events;
    }

    // Null leaves the filter unchanged. An empty array means every host.
    private static string[]? Hosts(CollectorStore store, string? list)
    {
        if (list == null)
            return null;
        if (list == "all")
            return [];
        var ids = list.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Distinct().ToArray();
        var known = store.ClientViews().Select(v => v.Id).ToHashSet();
        if (ids.Length == 0 || ids.Any(id => !known.Contains(id)))
            throw new CollectorException("Use client IDs from status, separated by commas, or all.");
        return ids;
    }

    private static string Name(Delivery delivery) => delivery switch
    {
        Delivery.Instant => "instant",
        Delivery.Digest => "daily summary",
        _ => "off"
    };

    internal static string Show(Recipient recipient)
    {
        var text = new StringBuilder().AppendLine($"{recipient.Address}  {(recipient.Confirmed ? "confirmed"
            : $"awaiting confirmation until {recipient.CodeExpires:O}")}");
        text.AppendLine($"Hosts: {(recipient.Hosts == null ? "all" : string.Join(", ", recipient.Hosts))}");
        foreach (var type in AlertCatalog.Types)
            text.AppendLine($"  {type.Id,-22} {Name(recipient.Events.GetValueOrDefault(type.Id, Delivery.Off))}");
        return text.ToString();
    }

    internal static string Status(AlertSettings settings, AlertRuntime? runtime, bool hasPassword,
        bool recipients = true)
    {
        var text = new StringBuilder();
        text.AppendLine($"Alerts: {(settings.Enabled ? "on" : "off")}");
        if (settings.Smtp is { } smtp)
        {
            text.AppendLine($"Relay: {smtp.Host}:{smtp.Port} {smtp.Security switch
            {
                SmtpSecurity.StartTls => "STARTTLS",
                SmtpSecurity.Tls => "implicit TLS",
                _ => "plain (loopback)"
            }}{(smtp.PinnedCertificate != null ? ", pinned certificate" : "")}");
            text.AppendLine($"Sender: {smtp.From}");
            if (smtp.User != null)
                text.AppendLine($"User: {smtp.User}, password {(hasPassword ? "saved" : "missing")}");
        }
        else
        {
            text.AppendLine("Relay: not set");
        }
        text.AppendLine($"Due for renewal: {string.Join(", ", settings.DueDays)} days before expiry");
        text.AppendLine($"Daily summary: {settings.DigestHour:00}:00 collector local time");
        text.AppendLine($"Website names in email: {(settings.HideWebsites ? "hidden" : "shown")}");
        text.AppendLine($"Dashboard link: {settings.DashboardUrl ?? "none"}");
        text.AppendLine($"Update check: {(settings.UpdateCheck ? "on" : "off")}");
        if (runtime != null)
        {
            text.AppendLine($"Last sent: {runtime.LastSuccess?.ToString("O") ?? "never"}");
            if (runtime.LastError != null)
                text.AppendLine($"Last error: {runtime.LastErrorAt:O} {runtime.LastError}");
            text.AppendLine($"Waiting: {runtime.Outbox.Length} emails, " +
                $"{runtime.Digest.Sum(d => d.Value.Length)} alerts for the daily summary");
        }
        if (recipients)
        {
            text.AppendLine($"Recipients: {settings.Recipients.Length}");
            foreach (var r in settings.Recipients)
                text.AppendLine($"  {r.Address}  {(r.Confirmed ? "confirmed" : "awaiting confirmation")}, " +
                    $"{r.Events.Count(e => e.Value == Delivery.Instant)} instant, " +
                    $"{r.Events.Count(e => e.Value == Delivery.Digest)} in daily summary" +
                    (r.Hosts == null ? "" : $", {r.Hosts.Length} hosts"));
        }
        return text.ToString();
    }
}
