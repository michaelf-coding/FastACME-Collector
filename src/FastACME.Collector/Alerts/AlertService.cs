using System.Globalization;
using System.Text.Json;
using FastACME.Updates;
using MailKit.Security;

namespace FastACME.Collector.Alerts;

// Account names the dashboard user in a message about changes to the account.
// A batch sharing one retry schedule can contain alerts queued at different times.
// Created is the time an alert was queued and, from the first failed attempt on, the time of that attempt.
// Older runtime files and batches from a single evaluation use Created for all events.
internal sealed record PendingMail(string To, AlertEvent[] Events, bool Digest, int Attempts,
    DateTimeOffset Created, DateTimeOffset NextAttempt, string? Account = null,
    DateTimeOffset[]? CreatedPerEvent = null)
{
    public IEnumerable<(AlertEvent Event, DateTimeOffset Created)> Items() =>
        Events.Select((item, i) => (item, CreatedPerEvent?.Length == Events.Length ? CreatedPerEvent[i] : Created));
}

// The confirmed address of an account and its latest activity at the previous evaluation.
internal sealed record AccountState(string? Address, DateTimeOffset Latest);

// State that only serve writes: what the monitor has seen, mail waiting for delivery or for the
// daily summary, recent sends for the hourly limit, and the last delivery result.
internal sealed record AlertRuntime(MonitorState Monitor, PendingMail[] Outbox,
    Dictionary<string, AlertEvent[]> Digest, DateOnly? LastDigest, Dictionary<string, DateTimeOffset[]> Sent,
    DateTimeOffset? LastSuccess = null, string? LastError = null, DateTimeOffset? LastErrorAt = null,
    Dictionary<string, AccountState>? Accounts = null, long DroppedAlerts = 0, Guid? ResetId = null)
{
    public static AlertRuntime Empty => new(MonitorState.Empty, [], [], null, []);
}

// Evaluates alert rules once a minute in serve and delivers the resulting email. The updates function
// returns the result of the daily update check, or null while the check is off.
internal sealed class AlertService(CollectorStore store, AlertStore alerts, IMailTransport transport,
    TimeProvider time, TimeSpan staleAfter, Func<CollectorCertificateView?> collectorCertificate,
    Action<string> log, Func<UpdateState?>? updates = null, string? currentVersion = null)
{
    public const string RuntimeFile = "runtime.json";
    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(1);
    public const int MaxPerHour = 30;
    public const int MaxOutbox = 500;
    public const int MaxDigestEvents = 1000;
    private const int MaxPendingEvents = 1000;
    private static readonly TimeSpan GiveUpAfter = TimeSpan.FromHours(24);

    // Account activity that is mailed to the user. Sign-ins and new names are only listed in the profile.
    private static readonly HashSet<string> SecurityChanges =
    [
        "password-changed", "email-changed", "app-added", "app-removed", "passkey-added", "passkey-removed",
        "recovery-created", "recovery-used", "user-reset", "user-disabled", "user-enabled", "role-changed"
    ];

    private readonly Dictionary<string, Queue<DateTimeOffset>> refusals = [];
    private Guid? recording;
    private byte[]? lastWritten;
    private string? lastProblem;

    // Records a refused request from a known client for the reports-refused alert.
    public void RecordRefusal(string clientId, string code)
    {
        lock (refusals)
        {
            if (recording == null)
                return;
            if (!refusals.TryGetValue(clientId, out var queue))
            {
                if (refusals.Count >= 4096)
                    return;
                refusals[clientId] = queue = new();
            }
            // Only the latest threshold timestamps can affect the rolling one-hour test.
            if (queue.Count == AlertMonitor.RefusalThreshold)
                queue.Dequeue();
            queue.Enqueue(time.GetUtcNow());
        }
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
        Guid? active = settings.Enabled && settings.Smtp != null ? settings.ResetId : null;
        lock (refusals)
        {
            if (recording != active)
                refusals.Clear();
            recording = active;
        }
        if (active == null)
        {
            if (Directory.Exists(alerts.Files.FolderPath) && alerts.Files.Exists(RuntimeFile))
                SaveRuntime(AlertRuntime.Empty with { ResetId = settings.ResetId });
            return;
        }

        var runtime = LoadRuntime(alerts, settings);
        var (events, monitor) = AlertMonitor.Evaluate(runtime.Monitor, store.ClientViews(), now, staleAfter,
            settings.DueDays, collectorCertificate(), RefusalCounts(now), updates?.Invoke(), currentVersion);
        var accounts = store.Accounts.List();
        var recipients = Recipients(settings, accounts);
        runtime = Route(runtime with { Monitor = monitor }, recipients, events, now);
        runtime = AccountChanges(runtime, accounts, now);
        runtime = CollectDigest(runtime, settings, recipients, now);
        // Persist the new baseline and its mail together before handing work to the relay.
        if (!SaveRuntime(runtime))
            return;
        runtime = await DeliverAsync(runtime, settings, recipients, now, cancellationToken);
        SaveRuntime(runtime);
    }

    internal Dictionary<string, int> RefusalCounts(DateTimeOffset now)
    {
        var counts = new Dictionary<string, int>();
        lock (refusals)
        {
            foreach (var (id, queue) in refusals)
            {
                while (queue.TryPeek(out var at) && now - at > TimeSpan.FromHours(1))
                    queue.Dequeue();
                if (queue.Count == 0)
                    refusals.Remove(id);
                else
                    counts[id] = queue.Count;
            }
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
        return runtime with { Accounts = states, Outbox = [.. outbox] };
    }

    private static AlertEvent Change(AccountEvent entry)
    {
        string summary = DashboardPages.Describe(entry);
        return new("account", null, summary, summary, string.Create(CultureInfo.InvariantCulture,
            $"{entry.At.UtcDateTime:MMM d, yyyy HH:mm} UTC, {entry.Client}{(entry.Agent == null ? "" : ", " + entry.Agent)}"),
            entry.At);
    }

    // Sends each event to every address that chose it, as an instant email or into the daily summary. A
    // security release does not wait for the summary. Host filters apply to alerts about a host. With two
    // entries for an address, immediate wins.
    internal static AlertRuntime Route(AlertRuntime runtime, ILookup<string, Recipient> recipients,
        IReadOnlyList<AlertEvent> events, DateTimeOffset now, string? except = null)
    {
        if (events.Count == 0)
            return runtime;
        var outbox = runtime.Outbox.ToList();
        var digest = runtime.Digest.ToDictionary(d => d.Key, d => d.Value.ToList(), StringComparer.OrdinalIgnoreCase);
        foreach (var recipient in recipients)
        {
            if (string.Equals(recipient.Key, except, StringComparison.OrdinalIgnoreCase))
                continue;
            var instant = new List<AlertEvent>();
            foreach (var item in events)
            {
                var chosen = AlertSubscriptions.For(recipient, item);
                if (chosen == Delivery.Instant)
                    instant.Add(item);
                else if (chosen == Delivery.Digest)
                {
                    var list = digest.TryGetValue(recipient.Key, out var existing) ? existing
                        : digest[recipient.Key] = [];
                    list.Add(item);
                }
            }
            if (instant.Count > 0)
                outbox.Add(new(recipient.Key, [.. instant], false, 0, now, now));
        }
        return runtime with
        {
            Outbox = [.. outbox],
            Digest = digest.ToDictionary(d => d.Key, d => d.Value.ToArray())
        };
    }

    // Moves the collected summary events into the outbox once a day at the configured local hour.
    private AlertRuntime CollectDigest(AlertRuntime runtime, AlertSettings settings,
        ILookup<string, Recipient> recipients, DateTimeOffset now)
    {
        var local = TimeZoneInfo.ConvertTime(now, time.LocalTimeZone);
        var today = DateOnly.FromDateTime(local.DateTime);
        bool due = local.Hour >= settings.DigestHour && runtime.LastDigest != today;
        var outbox = runtime.Outbox.ToList();
        var digest = new Dictionary<string, AlertEvent[]>(StringComparer.OrdinalIgnoreCase);
        foreach (var (address, items) in runtime.Digest)
        {
            var choices = recipients[address];
            var allowed = items.Where(e => AlertSubscriptions.For(choices, e) != Delivery.Off).ToArray();
            if (allowed.Length == 0)
                continue;
            if (due)
                outbox.Add(new(address, allowed, true, 0, now, now));
            else
                digest[address] = allowed;
        }
        return runtime with { Outbox = [.. outbox], Digest = digest, LastDigest = due ? today : runtime.LastDigest };
    }

    // Split a stored batch by its original retry deadlines. Recheck the current subscriptions,
    // including for work still in backoff. Account changes always use the previously confirmed address.
    private static IEnumerable<PendingMail> Eligible(IEnumerable<PendingMail> outbox,
        ILookup<string, Recipient> recipients)
    {
        foreach (var mail in outbox)
        {
            var choices = recipients[mail.To];
            var items = mail.Items().Where(i => mail.Account != null ||
                AlertSubscriptions.For(choices, i.Event) != Delivery.Off);
            foreach (var batch in items.GroupBy(i => i.Created))
                yield return mail with
                {
                    Created = batch.Key, Events = [.. batch.Select(i => i.Event)], CreatedPerEvent = null
                };
        }
    }

    // Keep the retry schedule of every item, even when the hourly limit gives several evaluations
    // the same next send time. Bound the size of a batch as well as the number of batches.
    private static IEnumerable<PendingMail> Coalesce(IEnumerable<PendingMail> outbox)
    {
        foreach (var group in outbox.GroupBy(m => (m.To, m.Account, m.Digest, m.Attempts, m.NextAttempt)))
        {
            var first = group.First();
            foreach (var batch in group.SelectMany(m => m.Items()).Chunk(MaxPendingEvents))
            {
                var created = batch[0].Created;
                yield return first with
                {
                    Events = [.. batch.Select(i => i.Event)], Created = created,
                    CreatedPerEvent = batch.All(i => i.Created == created) ? null : [.. batch.Select(i => i.Created)]
                };
            }
        }
    }

    // Limit only mail still waiting after delivery, including newly routed delivery failures.
    private AlertRuntime LimitQueues(AlertRuntime runtime)
    {
        var outbox = Coalesce(runtime.Outbox).ToArray();
        long dropped = outbox.SkipLast(MaxOutbox).Sum(m => (long)m.Events.Length);
        var digest = new Dictionary<string, AlertEvent[]>(StringComparer.OrdinalIgnoreCase);
        foreach (var (address, items) in runtime.Digest)
        {
            dropped += Math.Max(0, items.Length - MaxDigestEvents);
            digest[address] = items.Length > MaxDigestEvents ? items[..MaxDigestEvents] : items;
        }
        if (dropped > 0)
            log($"Alert queue limits reached. Dropped {dropped} {(dropped == 1 ? "alert" : "alerts")}.");
        return runtime with
        {
            Outbox = [.. outbox.TakeLast(MaxOutbox)], Digest = digest, DroppedAlerts = runtime.DroppedAlerts + dropped
        };
    }

    private async Task<AlertRuntime> DeliverAsync(AlertRuntime runtime, AlertSettings settings,
        ILookup<string, Recipient> recipients, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var sent = runtime.Sent.GroupBy(s => s.Key, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key,
            g => g.SelectMany(s => s.Value).Where(t => now - t < TimeSpan.FromHours(1)).ToList(),
            StringComparer.OrdinalIgnoreCase);
        var pending = Eligible(runtime.Outbox, recipients).ToArray();
        var remaining = pending.Where(m => m.NextAttempt > now).ToList();
        var due = pending.Where(m => m.NextAttempt <= now).GroupBy(m => (m.To, m.Digest, m.Account)).ToArray();
        var failures = new List<(string Address, AlertEvent Alert)>();
        string? password = null;
        bool passwordRead = false;
        DateTimeOffset? lastSuccess = runtime.LastSuccess, lastErrorAt = runtime.LastErrorAt;
        string? lastError = runtime.LastError;

        for (int i = 0; i < due.Length; ++i)
        {
            var group = due[i];
            var (to, digest, account) = group.Key;
            var recent = sent.TryGetValue(to, out var list) ? list : sent[to] = [];
            if (recent.Count >= MaxPerHour)
            {
                var next = recent.Min().AddHours(1);
                remaining.AddRange(group.Select(m => m with { NextAttempt = next }));
                continue;
            }
            if (!passwordRead)
            {
                password = alerts.Password();
                passwordRead = true;
            }
            // Share the transport call, but only advance the retry state of the batches it included.
            var events = group.SelectMany(m => m.Events).ToArray();
            try
            {
                cancellationToken.ThrowIfCancellationRequested();
                var message = account != null ? AlertMail.Account(settings, to, account, events)
                    : AlertMail.Build(settings, to, events, digest,
                        personal: AlertEditor.Find(settings, to) is not { Confirmed: true });
                await transport.SendAsync(settings.Smtp!, password, message, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                // The interrupted send may or may not have reached the relay. Keep it and any
                // unsent groups, without replaying completed sends or counting shutdown as a failure.
                remaining.AddRange(due.Skip(i).SelectMany(g => g));
                SaveRuntime(Result());
                throw;
            }
            catch (Exception e)
            {
                lastError = Describe(e);
                lastErrorAt = now;
                log($"Alert email to {to} failed: {lastError}");
                int expired = 0;
                foreach (var mail in group)
                {
                    // Time spent waiting for the hourly limit or for a stopped collector is not a failure.
                    var since = mail.Attempts == 0 ? now : mail.Created;
                    if (now - since >= GiveUpAfter)
                    {
                        expired += mail.Events.Count(x => x.Type != "delivery-failed");
                        continue;
                    }
                    int attempts = mail.Attempts + 1;
                    var delay = TimeSpan.FromMinutes(Math.Min(60, Math.Pow(2, attempts - 1)));
                    remaining.Add(mail with { Created = since, Attempts = attempts, NextAttempt = now + delay });
                }
                if (expired > 0)
                {
                    string summary = $"Alerts for {to} could not be delivered";
                    string count = expired == 1 ? $"1 alert for {to} was" : $"{expired} alerts for {to} were";
                    failures.Add((to, new("delivery-failed", null, summary, summary,
                        $"{count} dropped after 24 hours of failed attempts. Last error: {lastError}", now)));
                }
                continue;
            }
            recent.Add(now);
            lastSuccess = now;
            log($"Alert email sent to {to}: {events.Length} alerts.");
        }
        return Result();

        AlertRuntime Result()
        {
            var updated = runtime with
            {
                Outbox = [.. remaining],
                Sent = sent.Where(s => s.Value.Count > 0).ToDictionary(s => s.Key, s => s.Value.ToArray()),
                LastSuccess = lastSuccess, LastError = lastError, LastErrorAt = lastErrorAt
            };
            foreach (var (address, failure) in failures)
                updated = Route(updated, recipients, [failure], now, except: address);
            return LimitQueues(updated);
        }
    }

    internal static string Describe(Exception e)
    {
        string message = e.Message.ReplaceLineEndings("\n");
        string hint = "";
        if (e is SslHandshakeException tls)
        {
            // The first paragraph only says that the connection failed. The reasons follow it.
            message = message[(message.IndexOf("\n\n", StringComparison.Ordinal) + 1)..];
            if (tls.ServerCertificate != null)
                hint = " The check includes revocation. Pin the relay certificate if its authority publishes no revocation list.";
        }
        message = Protocol.Printable(string.Join(' ', message.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)));
        return $"{e.GetType().Name}: {(message.Length > 200 ? message[..200] : message)}{hint}";
    }

    public AlertRuntime LoadRuntime() => LoadRuntime(alerts);

    public static AlertRuntime LoadRuntime(AlertStore alerts, AlertSettings? settings = null)
    {
        var reset = (settings ?? alerts.Load()).ResetId;
        if (!Directory.Exists(alerts.Files.FolderPath) || !alerts.Files.Exists(RuntimeFile))
            return AlertRuntime.Empty with { ResetId = reset };
        try
        {
            var runtime = JsonSerializer.Deserialize<AlertRuntime>(
                CompatibleState.Read(alerts.Files, RuntimeFile), AlertStore.Json);
            // 1.4 can rewrite either file independently. Its runtime has no reset
            // ID and its settings use the initial ID. Adopt its delivery history
            // unless both files record different generations of the queue.
            if (runtime != null && (runtime.ResetId == reset || runtime.ResetId == null || reset == Guid.Empty))
                return runtime with { ResetId = reset };
        }
        catch (Exception e) when (e is JsonException or FileNotFoundException)
        {
            // The runtime was invalid or a concurrent disable removed it.
        }
        return AlertRuntime.Empty with { ResetId = reset };
    }

    private bool SaveRuntime(AlertRuntime runtime)
    {
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(runtime, AlertStore.Json);
        alerts.Files.Create();
        using var guard = alerts.Files.Lock();
        // A disable during evaluation or delivery has already cleared the queue.
        // Check even an unchanged checkpoint before retrying its pending mail.
        if (alerts.Load().ResetId != runtime.ResetId)
            return false;
        if (lastWritten != null && bytes.AsSpan().SequenceEqual(lastWritten))
            return true;
        CompatibleState.Write(alerts.Files, RuntimeFile, LegacyAlerts.Runtime(runtime), bytes);
        lastWritten = bytes;
        return true;
    }
}
