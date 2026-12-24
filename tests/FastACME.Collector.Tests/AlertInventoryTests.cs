using System.Text.Json;
using FastACME.Collector;
using FastACME.Collector.Alerts;

internal static class AlertInventoryTests
{
    private static readonly DateTimeOffset Now = new(2027, 1, 15, 6, 0, 0, TimeSpan.Zero);

    public static Task Run()
    {
        Expiries();
        Formats();
        Upgrade();
        Outcomes();
        Lifetimes();
        return Task.CompletedTask;
    }

    private static CertificateRow Row(string name, int days, string? id = "r1") =>
        new(name, Now.AddDays(days), "RSA", "http-01", id);

    private static (List<AlertEvent> Events, MonitorState State) Report(MonitorState state,
        CertificateRow[] rows, params CommandView[] commands)
    {
        var at = state.Hosts.GetValueOrDefault("host")?.ReceivedAt?.AddMinutes(1) ?? Now;
        return AlertMonitor.Evaluate(state, [new("host", null, true, null, at, rows, commands)],
            at, TimeSpan.FromHours(48), [30, 14, 7]);
    }

    // A threshold covers at most a quarter of the lifetime, so a certificate that is renewed on schedule
    // stays quiet. FastACME renews when 30% of the lifetime is left.
    private static void Lifetimes()
    {
        foreach (var (hours, expected) in new[] { (160, 2), (45 * 24, 4), (64 * 24, 5), (90 * 24, 5), (365 * 24, 5) })
        {
            var lifetime = TimeSpan.FromHours(hours);
            var row = new CertificateRow("a.example.org", Now + lifetime, "RSA", "http-01", "r1", null,
                new(Now, "succeeded", 0));
            int[] due = [30, 14, 7, 3, 1];
            List<AlertEvent> At(TimeSpan left, ref MonitorState state, CertificateRow? changed = null)
            {
                var at = row.ExpiresAt - left;
                (var events, state) = AlertMonitor.Evaluate(state, [new("host", null, true, null, at, [changed ?? row], [])],
                    at, TimeSpan.FromHours(48), due);
                return events;
            }

            var state = MonitorState.Empty;
            Test.Check(At(lifetime, ref state).Count == 0 && At(lifetime * 0.29, ref state).Count == 0,
                $"no due alert before a scheduled renewal after 70% of {hours} hours");
            int alerts = 0;
            for (var left = lifetime * 0.25; left > TimeSpan.Zero; left -= TimeSpan.FromHours(1))
                alerts += At(left, ref state).Count(e => e.Type == "certificate-due");
            Test.Check(alerts == expected, $"each distinct threshold of a certificate for {hours} hours is reported once ({alerts})");

            // Without a successful latest renewal the lifetime is unknown.
            foreach (var last in new[] { null, new LastRenewal(Now, "failed", 1) })
            {
                state = MonitorState.Empty;
                var left = TimeSpan.FromDays(Math.Min(29, lifetime.TotalDays));
                Test.Check(At(left, ref state, row with { LastRenewal = last }).Any(e => e.Type == "certificate-due"),
                    $"configured thresholds apply without a known lifetime ({hours} hours, {last?.Status ?? "no result"})");
            }
        }
    }

    private static MonitorState Restart(MonitorState state) =>
        JsonSerializer.Deserialize<MonitorState>(JsonSerializer.Serialize(state, AlertStore.Json), AlertStore.Json)!;

    private static void Expiries()
    {
        var a = Row("a.example.org", -1);
        var b = Row("b.example.org", 90);
        var (events, state) = Report(MonitorState.Empty, [a, b]);
        Test.Check(events is [{ Type: "certificate-expired" } expired] && expired.Summary.Contains(a.Website)
            && !expired.Summary.Contains(b.Website) && !expired.Detail.Contains(b.Website),
            "only the expired order is reported");
        (events, state) = Report(Restart(state), [b]);
        Test.Check(events is [{ Type: "certificate-removed" } removed] && removed.Summary.Contains(a.Website)
            && !removed.Summary.Contains(b.Website), "removing the earliest order does not renew its sibling");
        (events, state) = Report(state, [b, a]);
        Test.Check(events is [{ Type: "certificate-expired" }], "a returning order has its own expiry state");
        (events, state) = Report(state, [a with { ExpiresAt = b.ExpiresAt }, b]);
        Test.Check(events is [{ Type: "certificate-renewed" } renewed] && renewed.Summary.Contains(a.Website)
            && !renewed.Summary.Contains(b.Website), "only the order whose expiry advanced was renewed");

        var early = Row("a.example.org", 2);
        var later = Row("b.example.org", 7) with { ExpiresAt = Now.AddDays(7).AddSeconds(30) };
        (events, state) = Report(MonitorState.Empty, [early, later]);
        Test.Check(events.Count == 2 && events.All(e => e.Type == "certificate-due"),
            "orders with different expiry dates get separate due alerts");
        (events, _) = Report(Restart(state), [later, early]);
        Test.Check(events is [{ Type: "certificate-due" } due] && due.Summary.Contains(later.Website)
            && !due.Summary.Contains(early.Website), "thresholds are tracked per order across report reordering");

        (events, state) = Report(MonitorState.Empty, [a, b with { Website = a.Website }]);
        (events, _) = Report(state, [b with { Website = a.Website }]);
        Test.Check(events is [{ Type: "certificate-removed" } same] && same.Detail.Contains(AlertMonitor.Date(a.ExpiresAt)),
            "unchanged expiry disambiguates repeated names");
        (events, _) = Report(state, [b with { Website = a.Website }, Row(a.Website, 120)]);
        Test.Check(events is [{ Type: "certificate-renewed" } moved]
            && moved.Detail.Contains(AlertMonitor.Date(a.ExpiresAt)),
            "a renewed order may move past its sibling in expiry order");
        (events, _) = Report(state, [b with { Website = a.Website, ChallengeType = "dns-01" }]);
        Test.Check(events is [{ Type: "certificate-removed" } changed]
            && changed.Detail.Contains(AlertMonitor.Date(a.ExpiresAt)),
            "a challenge change keeps a uniquely identifiable expiry for a repeated name");

        (_, state) = Report(MonitorState.Empty, [a]);
        (events, _) = Report(state, [a with { CertificateType = "ECDSA P-256", ExpiresAt = b.ExpiresAt }]);
        Test.Check(events is [{ Type: "certificate-renewed" }], "a unique managed order can renew with a new key type");
    }

    private static void Formats()
    {
        var managed = Row("a.example.org", -1) with { LastRenewal = new(Now.AddHours(-1), "failed", 1) };
        var plain = managed with { RenewalId = null };
        var (_, state) = Report(MonitorState.Empty, [plain]);
        var (events, next) = Report(Restart(state), [managed]);
        Test.Check(events.Count == 0, "adding a renewal ID preserves expiry and failure history");
        (events, next) = Report(Restart(next), [plain]);
        Test.Check(events.Count == 0, "dropping a renewal ID preserves expiry and failure history");
        (events, _) = Report(next, []);
        Test.Check(events is [{ Type: "certificate-removed" }], "true removal after a format change");

        (_, state) = Report(MonitorState.Empty, [managed, Row("b.example.org", 6)]);
        (events, _) = Report(state, [plain]);
        Test.Check(events is [{ Type: "certificate-removed" } removed] && removed.Summary.Contains("b.example.org"),
            "absence of a sibling is visible during a format change");
        (events, _) = Report(state, [managed with { RenewalId = "r2" }, Row("b.example.org", 6)]);
        Test.Check(events.Any(e => e.Type == "certificate-expired") && events.Any(e => e.Type == "certificate-removed"),
            "different explicit renewal IDs are separate inventories");

        (_, state) = Report(MonitorState.Empty, [managed, Row(managed.Website, 90, "r2")]);
        (events, _) = Report(state, [plain]);
        Test.Check(events is [{ Type: "certificate-removed" } absent]
            && absent.Detail.Contains(AlertMonitor.Date(Now.AddDays(90))),
            "an unchanged expiry identifies the surviving order when the ID disappears");
        (events, _) = Report(state, [Row(managed.Website, 120, null)]);
        Test.Check(!events.Any(e => e.Type == "certificate-renewed"),
            "an ambiguous change of format does not infer a renewal from an arbitrary order");
    }

    private static void Upgrade()
    {
        // A 1.4 monitor stored the minimum expiry, even for unrelated orders of a renewal.
        var state = JsonSerializer.Deserialize<MonitorState>("""
            {"baselined":true,"hosts":{"host":{"label":null,"paired":true,"receivedAt":"2027-01-15T06:00:00Z",
              "stale":false,"pendingAlerted":false,"commands":{},"groups":{
                "r:r1":{"websites":["a.example.org","b.example.org"],"expiresAt":"2027-01-14T06:00:00Z",
                  "dueSent":[30,14,7],"expiredSent":true,"failureAt":"2027-01-15T05:00:00Z"},
                "w:c.example.org|RSA|http-01":{"websites":["c.example.org"],"expiresAt":"2027-01-20T06:00:00Z",
                  "dueSent":[30,14,7],"expiredSent":false,"failureAt":null}}}}}
            """, AlertStore.Json)!;
        var a = Row("a.example.org", -1) with { LastRenewal = new(Now.AddHours(-1), "failed", 1) };
        var b = Row("b.example.org", 90);
        var c = Row("c.example.org", 5, "r2");
        var (events, next) = Report(state, [a, b, c]);
        Test.Check(events.Count == 0, "legacy minimum expiry cannot prove a sibling renewed");
        (events, _) = Report(Restart(next), [b, c]);
        Test.Check(events is [{ Type: "certificate-removed" }], "upgraded state tracks independent removals");
        (events, _) = Report(state, [b, c]);
        Test.Check(events is [{ Type: "certificate-removed" } removed] && removed.Summary.Contains(a.Website),
            "a removal during upgrade does not transfer the old minimum to another order");
    }

    private static void Outcomes()
    {
        var command = new CommandView(1, "renew", "r1", Now, null, null, null);
        var a = Row("a.example.org", 60);
        var b = Row("b.example.org", 90);
        var (_, state) = Report(MonitorState.Empty, [a, b], command);
        var (events, _) = Report(state, [a, b], command with { Status = "applied", Reason = "not-due" });
        Test.Check(events is [{ Type: "command-applied" } applied] && applied.Summary.Contains("not due")
            && applied.Hidden.Contains("not due") && applied.Detail.Contains("not due"),
            "an applied check that was not due does not claim a renewal");

        var failure = new LastRenewal(Now.AddSeconds(30), "failed", 2);
        var failed = command with { Status = "failed", Reason = "renewal-failed" };
        a = a with { LastRenewal = failure };
        b = b with { LastRenewal = failure };
        (events, state) = Report(state, [a, b], failed);
        Test.Check(events.Count == 2 && events.Any(e => e.Type == "command-failed")
            && events.Any(e => e.Type == "renewal-failed")
            && events.All(e => !(e.Summary + e.Hidden + e.Detail).Contains("scheduled", StringComparison.OrdinalIgnoreCase)),
            "a managed failure and its recorded attempt retain separate subscriptions without inferring an origin");
        (events, state) = Report(Restart(state), [b], failed);
        Test.Check(events is [{ Type: "certificate-removed" }], "renewal-level failure survives removal of an order");
        (events, _) = Report(state, [b with { LastRenewal = failure with { At = Now.AddMinutes(2) } }], failed);
        Test.Check(events is [{ Type: "renewal-failed" }], "a later failed attempt is reported once");
    }
}
