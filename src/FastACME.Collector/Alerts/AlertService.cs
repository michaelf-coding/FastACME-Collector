using System.Collections.Concurrent;
using System.Globalization;
using System.Text.Json;

namespace FastACME.Collector.Alerts;

// Account names the dashboard user in a message about changes to the account.
internal sealed record PendingMail(string To, AlertEvent[] Events, bool Digest, int Attempts,
    DateTimeOffset Created, DateTimeOffset NextAttempt, string? Account = null);

// The confirmed address of an account and its latest activity at the previous evaluation.
internal sealed record AccountState(string? Address, DateTimeOffset Latest);

// State that only serve writes: what the monitor has seen, mail waiting for delivery or for the
// daily summary, recent sends for the hourly limit, and the last delivery result.
internal sealed record AlertRuntime(MonitorState Monitor, PendingMail[] Outbox,
    Dictionary<string, AlertEvent[]> Digest, DateOnly? LastDigest, Dictionary<string, DateTimeOffset[]> Sent,
    DateTimeOffset? LastSuccess = null, string? LastError = null, DateTimeOffset? LastErrorAt = null,
    Dictionary<string, AccountState>? Accounts = null)
{
    public static AlertRuntime Empty => new(MonitorState.Empty, [], [], null, []);
}

internal interface IUpdateSource
{
    // The latest released version, or null when unknown. Implementations cache the answer.
    Task<string?> LatestAsync(CancellationToken cancellationToken);
}

// Evaluates alert rules once a minute in serve and delivers the resulting email.
internal sealed class AlertService(CollectorStore store, AlertStore alerts, IMailTransport transport,
    TimeProvider time, TimeSpan staleAfter, Func<CollectorCertificateView?> collectorCertificate,
    Action<string> log, IUpdateSource? updates = null, string? currentVersion = null)
{
    public const string RuntimeFile = "runtime.json";
    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(1);
    public const int MaxPerHour = 30;
    public const int MaxOutbox = 500;
    public const int MaxDigestEvents = 1000;
    private static readonly TimeSpan GiveUpAfter = TimeSpan.FromHours(24);

    // Account activity that is mailed to the user. Sign-ins and new names are only listed in the profile.
    private static readonly HashSet<string> SecurityChanges =
    [
        "password-changed", "email-changed", "app-added", "app-removed", "passkey-added", "passkey-removed",
        "recovery-created", "recovery-used", "user-reset", "user-disabled", "user-enabled", "role-changed"
    ];

    private readonly ConcurrentDictionary<string, ConcurrentQueue<DateTimeOffset>> refusals = new();
    private byte[]? lastWritten;
    private string? lastProblem;

    // Records a refused request from a known client for the reports-refused alert.
    public void RecordRefusal(string clientId, string code)
    {
        if (refusals.Count < 4096 || refusals.ContainsKey(clientId))
            refusals.GetOrAdd(clientId, _ => new()).Enqueue(time.GetUtcNow());
    }

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        try
        {
            while (true)
            {
                try
                {
                    await TickAsync(cancellationToken);
                    lastProblem = null;
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    string problem = e is CollectorException ? e.Message : $"Alerts failed ({e.GetType().Name}).";
                    if (problem != lastProblem)
                        log(problem);
                    lastProblem = problem;
                }
                await Task.Delay(Interval, time, cancellationToken);
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    public async Task TickAsync(CancellationToken cancellationToken)
    {
        var settings = alerts.Load();
        var now = time.GetUtcNow();
        var runtime = LoadRuntime();
        if (!settings.Enabled || settings.Smtp == null)
        {
            // Turning alerts on again starts from a fresh baseline instead of reporting old changes.
            if (runtime.Monitor.Baselined || runtime.Outbox.Length > 0 || runtime.Digest.Count > 0)
                SaveRuntime(AlertRuntime.Empty);
            return;
        }

        string? latest = null;
        if (settings.UpdateCheck && updates != null)
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            limit.CancelAfter(TimeSpan.FromSeconds(15));
            try { latest = await updates.LatestAsync(limit.Token); }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { }
        }

        var (events, monitor) = AlertMonitor.Evaluate(runtime.Monitor, store.ClientViews(), now, staleAfter,
            settings.DueDays, collectorCertificate(), RefusalCounts(now), latest, currentVersion);
        var accounts = store.Accounts.List();
        var recipients = Recipients(settings, accounts);
        runtime = Route(runtime with { Monitor = monitor }, recipients, events, now);
        runtime = AccountChanges(runtime, accounts, now);
        runtime = CollectDigest(runtime, settings, recipients, now);
        runtime = await DeliverAsync(runtime, settings, recipients, now, cancellationToken);
        SaveRuntime(runtime);
    }

    private Dictionary<string, int> RefusalCounts(DateTimeOffset now)
    {
        var counts = new Dictionary<string, int>();
        foreach (var (id, queue) in refusals)
        {
            while (queue.TryPeek(out var at) && now - at > TimeSpan.FromHours(1))
                queue.TryDequeue(out _);
            if (queue.IsEmpty)
                refusals.TryRemove(id, out _);
            else
                counts[id] = queue.Count;
        }
        return counts;
    }

    // The confirmed recipients by address: those that administrators manage and the users who chose
    // alerts in their profile. An address can have one entry of each kind.
    internal static ILookup<string, Recipient> Recipients(AlertSettings settings, IEnumerable<Account> accounts) =>
        settings.Recipients.Where(r => r.Confirmed).Concat(accounts.Where(WantsAlerts).Select(Personal))
            .ToLookup(r => r.Address, StringComparer.OrdinalIgnoreCase);

    // True when a user receives the alerts chosen in the profile.
    public static bool WantsAlerts(Account account) =>
        account is { Disabled: false, ConfirmedEmail: not null, Alerts: { } alerts } &&
        AlertCatalog.For(account, alerts.Events).Count > 0;

    private static Recipient Personal(Account account) =>
        new(account.Email!, true, AlertCatalog.For(account, account.Alerts!.Events), account.Alerts.Hosts);

    // Queues mail about security changes since the previous evaluation. It goes to the address that was
    // confirmed then, so a change of the address is reported to the earlier one.
    private static AlertRuntime AccountChanges(AlertRuntime runtime, IReadOnlyList<Account> accounts, DateTimeOffset now)
    {
        var states = new Dictionary<string, AccountState>();
        var outbox = runtime.Outbox.ToList();
        foreach (var account in accounts)
        {
            var latest = account.Activity.Select(entry => entry.At).Append(account.CreatedAt).Max();
            if (runtime.Accounts?.GetValueOrDefault(account.Id) is { } before)
            {
                // An address that was just confirmed learns only about later changes.
                var since = before.Address != null ? before.Latest : account.Activity
                    .Where(entry => entry.Kind == "email-confirmed").Select(entry => entry.At).Append(before.Latest).Max();
                AlertEvent[] changes = [.. account.Activity
                    .Where(entry => entry.At > since && SecurityChanges.Contains(entry.Kind))
                    .OrderBy(entry => entry.At).Select(Change)];
                if (changes.Length > 0 && (before.Address ?? account.ConfirmedEmail) is { } address)
                    outbox.Add(new(address, changes, false, 0, now, now, account.Name));
                if (before.Latest > latest)
                    latest = before.Latest;
            }
            states[account.Id] = new(account.ConfirmedEmail, latest);
        }
        return runtime with { Accounts = states, Outbox = [.. outbox.TakeLast(MaxOutbox)] };
    }

    private static AlertEvent Change(AccountEvent entry)
    {
        string summary = DashboardPages.Describe(entry);
        return new("account", null, summary, summary, string.Create(CultureInfo.InvariantCulture,
            $"{entry.At.UtcDateTime:MMM d, yyyy HH:mm} UTC, {entry.Client}{(entry.Agent == null ? "" : ", " + entry.Agent)}"),
            entry.At);
    }

    // Sends each event to every address that chose it, as an instant email or into the daily summary.
    // Host filters apply to alerts about a host. With two entries for an address, immediate wins.
    internal static AlertRuntime Route(AlertRuntime runtime, ILookup<string, Recipient> recipients,
        IReadOnlyList<AlertEvent> events, DateTimeOffset now)
    {
        if (events.Count == 0)
            return runtime;
        var outbox = runtime.Outbox.ToList();
        var digest = runtime.Digest.ToDictionary(d => d.Key, d => d.Value.ToList(), StringComparer.OrdinalIgnoreCase);
        foreach (var recipient in recipients)
        {
            var instant = new List<AlertEvent>();
            foreach (var item in events)
            {
                var chosen = recipient.Where(r => item.ClientId == null || r.Hosts?.Contains(item.ClientId) != false)
                    .Select(r => r.Events.GetValueOrDefault(item.Type)).ToList();
                if (chosen.Contains(Delivery.Instant))
                    instant.Add(item);
                else if (chosen.Contains(Delivery.Digest))
                {
                    var list = digest.TryGetValue(recipient.Key, out var existing) ? existing
                        : digest[recipient.Key] = [];
                    if (list.Count < MaxDigestEvents)
                        list.Add(item);
                }
            }
            if (instant.Count > 0)
                outbox.Add(new(recipient.Key, [.. instant], false, 0, now, now));
        }
        return runtime with
        {
            Outbox = [.. outbox.TakeLast(MaxOutbox)],
            Digest = digest.ToDictionary(d => d.Key, d => d.Value.ToArray())
        };
    }

    // Moves the collected summary events into the outbox once a day at the configured local hour.
    private AlertRuntime CollectDigest(AlertRuntime runtime, AlertSettings settings,
        ILookup<string, Recipient> recipients, DateTimeOffset now)
    {
        var local = TimeZoneInfo.ConvertTime(now, time.LocalTimeZone);
        var today = DateOnly.FromDateTime(local.DateTime);
        if (local.Hour < settings.DigestHour || runtime.LastDigest == today)
            return runtime;
        var outbox = runtime.Outbox.ToList();
        foreach (var (address, items) in runtime.Digest)
            if (items.Length > 0 && recipients.Contains(address))
                outbox.Add(new(address, items, true, 0, now, now));
        return runtime with { Outbox = [.. outbox.TakeLast(MaxOutbox)], Digest = [], LastDigest = today };
    }

    private async Task<AlertRuntime> DeliverAsync(AlertRuntime runtime, AlertSettings settings,
        ILookup<string, Recipient> recipients, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var sent = runtime.Sent.ToDictionary(s => s.Key, s => s.Value.Where(t => now - t < TimeSpan.FromHours(1)).ToList());
        var remaining = new List<PendingMail>();
        var failures = new List<AlertEvent>();
        string? password = null;
        bool passwordRead = false;
        DateTimeOffset? lastSuccess = runtime.LastSuccess, lastErrorAt = runtime.LastErrorAt;
        string? lastError = runtime.LastError;

        foreach (var group in runtime.Outbox.GroupBy(m => (m.To, m.Digest, m.Account)))
        {
            if (group.Key.Account == null && !recipients.Contains(group.Key.To))
                continue; // The recipient was removed or unconfirmed.
            var due = group.Where(m => m.NextAttempt <= now).ToList();
            remaining.AddRange(group.Where(m => m.NextAttempt > now));
            if (due.Count == 0)
                continue;
            // Merge waiting mail for the same recipient, so a backlog becomes one message.
            var merged = new PendingMail(group.Key.To, [.. due.SelectMany(m => m.Events)], group.Key.Digest,
                due.Max(m => m.Attempts), due.Min(m => m.Created), now, group.Key.Account);
            var recent = sent.TryGetValue(merged.To, out var list) ? list : sent[merged.To] = [];
            if (recent.Count >= MaxPerHour)
            {
                remaining.Add(merged with { NextAttempt = recent.Min().AddHours(1) });
                continue;
            }
            if (!passwordRead)
            {
                password = alerts.Password();
                passwordRead = true;
            }
            try
            {
                var message = merged.Account is { } account ? AlertMail.Account(settings, merged.To, account, merged.Events)
                    : AlertMail.Build(settings, merged.To, merged.Events, merged.Digest,
                        personal: AlertEditor.Find(settings, merged.To) is not { Confirmed: true });
                await transport.SendAsync(settings.Smtp!, password, message, cancellationToken);
                recent.Add(now);
                lastSuccess = now;
                log($"Alert email sent to {merged.To}: {merged.Events.Length} alerts.");
            }
            catch (Exception e) when (e is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                lastError = Describe(e);
                lastErrorAt = now;
                log($"Alert email to {merged.To} failed: {lastError}");
                int attempts = merged.Attempts + 1;
                if (now - merged.Created >= GiveUpAfter)
                {
                    if (!merged.Events.All(x => x.Type == "delivery-failed"))
                        failures.Add(new("delivery-failed", null, $"Alerts for {merged.To} could not be delivered",
                            $"Alerts for {merged.To} could not be delivered",
                            $"{merged.Events.Length} alerts for {merged.To} were dropped after 24 hours of failed " +
                            $"attempts. Last error: {lastError}", now));
                }
                else
                {
                    var delay = TimeSpan.FromMinutes(Math.Min(60, Math.Pow(2, attempts - 1)));
                    remaining.Add(merged with { Attempts = attempts, NextAttempt = now + delay });
                }
            }
        }

        runtime = runtime with
        {
            Outbox = [.. remaining],
            Sent = sent.Where(s => s.Value.Count > 0).ToDictionary(s => s.Key, s => s.Value.ToArray()),
            LastSuccess = lastSuccess, LastError = lastError, LastErrorAt = lastErrorAt
        };
        return failures.Count == 0 ? runtime : Route(runtime, recipients, failures, now);
    }

    internal static string Describe(Exception e)
    {
        string message = Protocol.Printable(e.Message.ReplaceLineEndings(" "));
        return $"{e.GetType().Name}: {(message.Length > 200 ? message[..200] : message)}";
    }

    public AlertRuntime LoadRuntime() => LoadRuntime(alerts);

    public static AlertRuntime LoadRuntime(AlertStore alerts)
    {
        if (!Directory.Exists(alerts.Files.FolderPath) || !alerts.Files.Exists(RuntimeFile))
            return AlertRuntime.Empty;
        try
        {
            return JsonSerializer.Deserialize<AlertRuntime>(alerts.Files.Read(RuntimeFile), AlertStore.Json)
                ?? AlertRuntime.Empty;
        }
        catch (JsonException)
        {
            return AlertRuntime.Empty; // Runtime state is rebuilt from a fresh baseline.
        }
    }

    private void SaveRuntime(AlertRuntime runtime)
    {
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(runtime, AlertStore.Json);
        if (lastWritten != null && bytes.AsSpan().SequenceEqual(lastWritten))
            return;
        alerts.Files.Create();
        alerts.Files.Write(RuntimeFile, bytes);
        lastWritten = bytes;
    }
}
