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
        var editor = new AlertEditor(store, alerts, transport ?? new SmtpTransport(), clock ?? TimeProvider.System);
        readSecret ??= prompt => Passphrase.Read(prompt);

        switch (action)
        {
            case "status":
                write.Write(Status(alerts.Load(), AlertService.LoadRuntime(alerts), alerts.Password() != null,
                    users: store.Accounts.List().Count(AlertService.WantsAlerts)));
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
                var toggled = editor.Switch(action == "on");
                write.WriteLine(action == "off" ? "Alerts are off." : toggled.Recipients.Any(r => r.Confirmed) ||
                    store.Accounts.List().Any(AlertService.WantsAlerts)
                    ? "Alerts are on. serve applies the change within a minute."
                    : "Alerts are on, but no recipient is confirmed yet. Add one with alerts add.");
                return;
            case "smtp":
                if (switches.Contains("--clear"))
                {
                    editor.ClearRelay();
                    write.WriteLine("Mail relay removed. Alerts are off.");
                    return;
                }
                var smtp = AlertEditor.Relay(values[0], values[1], values[2], flags["--from"],
                    flags.GetValueOrDefault("--user"), flags.GetValueOrDefault("--pin"));
                editor.SetRelay(smtp, smtp.User == null ? null : readSecret("SMTP password"));
                write.WriteLine("Mail relay saved. Check it with alerts test ADDRESS.");
                return;
            case "rules":
                var rules = editor.SetRules(flags.GetValueOrDefault("--due-days"), flags.GetValueOrDefault("--digest-hour"),
                    OnOff(flags.GetValueOrDefault("--hide-websites")), flags.GetValueOrDefault("--dashboard-url"),
                    OnOff(flags.GetValueOrDefault("--update-check")));
                write.Write(Status(rules, null, alerts.Password() != null, recipients: false));
                return;
        }

        string address = AlertEditor.Address(values[0]);
        var settings = alerts.Load();
        var existing = AlertEditor.Find(settings, address);
        if (action != "add" && action != "test" && existing == null)
            throw new CollectorException("Unknown recipient. Run alerts status to list them.");
        string? failure;

        switch (action)
        {
            case "add":
                (settings, string code) = editor.Add(address, Events(AlertCatalog.Defaults(), flags),
                    Hosts(flags.GetValueOrDefault("--hosts")));
                if (settings.Smtp == null)
                {
                    write.WriteLine("Recipient added. Set a mail relay with alerts smtp, then run alerts resend to send " +
                        "the confirmation code.");
                    return;
                }
                failure = await editor.SendCode(settings, address, code, CancellationToken.None);
                write.WriteLine(failure == null ? CodeSent(address) : "Recipient added, but the confirmation email " +
                    $"failed: {failure}. Fix the relay, then run alerts resend.");
                return;
            case "set":
                editor.Save(address, r => r with
                {
                    Events = Events(r.Events, flags),
                    Hosts = flags.TryGetValue("--hosts", out var hosts) ? Hosts(hosts) : r.Hosts
                });
                write.Write(Show(AlertEditor.Find(alerts.Load(), address)!));
                return;
            case "show":
                write.Write(Show(existing!));
                return;
            case "remove":
                editor.Remove(address);
                write.WriteLine("Recipient removed.");
                return;
            case "confirm":
                editor.Confirm(address, values[1]);
                write.WriteLine(settings.Enabled ? "Address confirmed. It receives alerts from now on."
                    : "Address confirmed. Turn alerts on with alerts on.");
                return;
            case "resend":
                if (settings.Smtp == null)
                    throw new CollectorException("Set a mail relay with alerts smtp first.");
                (settings, string fresh) = editor.Renew(address);
                failure = await editor.SendCode(settings, existing!.Address, fresh, CancellationToken.None);
                write.WriteLine(failure == null ? CodeSent(existing.Address)
                    : $"The confirmation email failed: {failure}. Fix the relay, then run alerts resend.");
                return;
            case "test":
                failure = await editor.SendTest(settings, address, CancellationToken.None);
                if (failure != null)
                    throw new CollectorException($"The relay did not accept the message. {failure}");
                write.WriteLine($"Test message accepted by {settings.Smtp!.Host} for {address}.");
                return;
        }
    }

    private static string CodeSent(string address) => $"Confirmation code sent to {address}. Run alerts confirm " +
        $"{address} CODE with the code from that email within 24 hours.";

    private static bool? OnOff(string? value) => value switch
    {
        null => null,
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
        return events;
    }

    // Null means every host.
    private static string[]? Hosts(string? list) => list is null or "all" ? null
        : [.. list.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Distinct()];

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
        bool recipients = true, int users = 0)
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
            text.AppendLine($"Dashboard users with alerts of their own: {users}");
        }
        return text.ToString();
    }
}
