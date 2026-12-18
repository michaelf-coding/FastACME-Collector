using System.Buffers.Binary;
using System.Buffers.Text;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using FastACME.Collector;
using FastACME.Reporting;

// Version 2 requests, signed commands and replies. The helpers act as a reference reporter.
internal static class ManagementTests
{
    private const string Passphrase = "correct horse battery";

    public static async Task Run(string data)
    {
        Vectors();
        Points();
        Arguments();
        Store(Path.Combine(data, "store"));
        await Udp(Path.Combine(data, "udp"));
        await Cli(Path.Combine(data, "cli"));
        Console.WriteLine("Management key, command queue, version 2 reply and known-answer tests passed.");
    }

    private static void Points()
    {
        for (int i = 0; i < 32; ++i)
        {
            using var key = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            byte[] point = ReportCipher.Point(key);
            Check(P256.OnCurve(point), "generated point on curve");
            point[64] ^= 1;
            Check(!P256.OnCurve(point), "altered point off curve");
            point[64] ^= 1;
            point[0] = 2;
            Check(!P256.OnCurve(point) && !P256.OnCurve(point.AsSpan(0, 64)), "point encoding");
        }
        byte[] large = [4, .. Enumerable.Repeat((byte)0xff, 64)];
        Check(!P256.OnCurve(large), "coordinate above the field prime");
        Reject<CryptographicException>(() => P256.Import(large), "invalid point import");
    }

    private static void Arguments()
    {
        string id = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));
        string hyphen = "-" + id[1..22];
        if (Protocol.Decode(hyphen, 16) != null)
            Check(Options.Parse(["show", hyphen]).Id == hyphen, "client ID with leading hyphen");
        var renew = Options.Parse(["command", "renew", id, "renewal-1", "--force", "--ttl", "6"]);
        Check(renew is { Command: "command", Action: "renew", Force: true, Hours: 6 } && renew.Id == id &&
            renew.Arguments.SequenceEqual(["renewal-1"]), "renew arguments");
        var profile = Options.Parse(["command", "set-profile", id, "renewal-1", "dns"]);
        Check(profile.Arguments.SequenceEqual(["renewal-1", "dns"]) && profile.Hours == 48, "profile arguments");
        Check(Options.Parse(["command", "list"]) is { Action: "list", Id: null }, "list arguments");
        Check(Options.Parse(["command", "install-certificate", id, "r", "--cert", "chain.pem"]).Certificate != null,
            "certificate argument");
        foreach (string[] invalid in new string[][]
        {
            ["command"], ["command", "unknown", id, "r"], ["command", "renew", id], ["command", "renew", "bad", "r"],
            ["command", "renew", id, "r", "extra"], ["command", "set-profile", id, "r"],
            ["command", "set-profile", id, "r", "p", "--force"], ["command", "install-certificate", id, "r"],
            ["command", "renew", id, "r", "--cert", "chain.pem"], ["command", "cancel", id, "0"],
            ["command", "cancel", id, "x"], ["command", "list", id], ["command", "list", "--ttl", "3"],
            ["command", "renew", id, "r", "--ttl", "0"], ["command", "renew", id, "r", "--ttl", "721"],
            ["show"], ["csr", id], ["status", "--force"], ["manage-key", "extra"], ["status", id]
        })
            Reject<CollectorException>(() => Options.Parse(invalid), "arguments " + string.Join(' ', invalid));
    }

    private static void Store(string data)
    {
        var clock = new TestClock();
        var store = new CollectorStore(data, clock);
        store.Initialize(0);
        var now = clock.GetUtcNow();
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var replyKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        string id = store.IssueKey().Split('.')[2];
        int tick = 0;
        var rows = new[]
        {
            new CertificateRow("a.example", now.AddDays(40), "ECDSA P-256", "http-01", "renewal-a", "http"),
            new CertificateRow("b.example", now.AddDays(50), "RSA 2048", "dns-01", "renewal-b", "dns")
        };
        ManagedReport Request(string kind = "poll", ulong last = 0, CommandResult[]? results = null,
            string[]? capabilities = null, PendingRequest[]? requests = null) =>
            new(2, kind, id, clock.GetUtcNow().AddSeconds(++tick), Nonce(), "2.6.0", Point(replyKey), last,
                capabilities ?? ["renew", "challenge-profile", "certificate"], results, ["http", "dns"], requests,
                kind == "report" ? rows : null);

        Reject<CollectorException>(() => store.ManagementKey(Passphrase), "management key absent");
        Reject<CollectorException>(() => store.CreateManagementKey("short"), "short passphrase");
        string shown = store.CreateManagementKey(Passphrase);
        Reject<CollectorException>(() => store.CreateManagementKey(Passphrase), "second management key");
        byte[] management = Base64Url.DecodeFromChars(shown.Split(Environment.NewLine)[0].Split("fam1.")[1]);
        Check(shown == store.ManagementKey(Passphrase) && shown.Contains(Convert.ToHexString(SHA256.HashData(management))) &&
            store.Status().Contains("Management key: present") && !store.Status().Contains("fam1."), "management key text");
        Reject<CollectorException>(() => store.ManagementKey("incorrect passphrase"), "management key text needs the passphrase");
        Check(!File.Exists(Path.Combine(data, "state", "management.key")) &&
            !File.Exists(Path.Combine(data, "state", "management.pub")), "management key outside the state folder");
        string publicFile = Path.Combine(data, "management", "management.pub");
        byte[] publicCopy = File.ReadAllBytes(publicFile);
        using (var replaced = ECDsa.Create(ECCurve.NamedCurves.nistP256))
            File.WriteAllBytes(publicFile, replaced.ExportSubjectPublicKeyInfo());
        Reject<CollectorException>(() => store.ManagementKey(Passphrase), "management key text ignores a replaced public copy");
        File.WriteAllBytes(publicFile, publicCopy);
        Check(store.ExposureWarnings(api: false).Any(w => w.Contains("readable by this process")),
            "warning for a readable management key");
        string keyFile = File.ReadAllText(Path.Combine(data, "management", "management.key"));
        Check(keyFile.StartsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----", StringComparison.Ordinal),
            "management key encrypted at rest");

        Check(Submit(store, signer, Request()) == null, "poll before the first report");
        Reject<CollectorException>(() => store.QueueCommand(id, "renew", "renewal-a", Passphrase), "pending client");
        Check(store.Accept(id, signer.ExportSubjectPublicKeyInfo(), Sign(signer, V1(id, now, [rows[0] with
            { RenewalId = null, ChallengeProfile = null }])), V1(id, now, [rows[0] with
            { RenewalId = null, ChallengeProfile = null }])), "version 1 report");
        Check(!store.Accept(id, signer.ExportSubjectPublicKeyInfo(), Sign(signer, V1(id, now.AddSeconds(1), rows)),
            V1(id, now.AddSeconds(1), rows)), "management fields rejected in version 1");
        Reject<CollectorException>(() => store.QueueCommand(id, "renew", "renewal-a", Passphrase), "unmanaged client");
        tick = 10;

        var first = Body(Submit(store, signer, Request("report", capabilities: ["renew"])));
        Check(first is { Status: "ok", Commands.Length: 0 } && store.Rows().Count == 2 &&
            store.Status().Contains("managed (renew)"), "first managed report");

        // A v1 report can follow a v2 request within the same tick of the collector clock.
        var fallback = V1(id, now.AddSeconds(++tick), []);
        Check(store.Accept(id, signer.ExportSubjectPublicKeyInfo(), Sign(signer, fallback), fallback),
            "version 1 fallback");
        var status = store.Status();
        Check(!status.Contains("managed (") && status.Contains($"last v2 contact {now:O}") &&
            status.Contains("capabilities unconfirmed"), "fallback leaves historical capabilities only");
        clock.UtcNow = now.AddSeconds(1);
        fallback = V1(id, now.AddSeconds(++tick), []);
        Check(store.Accept(id, signer.ExportSubjectPublicKeyInfo(), Sign(signer, fallback), fallback),
            "second version 1 report");
        var history = new CollectorStore(data, clock).Describe(id);
        Check(history.Contains($"Last contact: {clock.UtcNow:O}") && history.Contains($"Last v2 contact: {now:O}") &&
            history.Contains("Capabilities: unconfirmed after v1 report (last v2: renew)"),
            "latest report and latest management contact survive restart");
        Check(Submit(store, signer, Request(capabilities: [])) != null &&
            store.Describe(id).Contains("Capabilities: none") && !store.Status().Contains("managed (") &&
            !store.Status().Contains("unconfirmed"), "v2 poll clears previous capabilities");
        Check(Submit(store, signer, Request("report", capabilities: ["renew"])) != null &&
            store.Status().Contains("managed (renew)"), "v2 report confirms capabilities again");
        var seen = store.Rows()[0].LastUpdated;
        clock.UtcNow = clock.UtcNow.AddMinutes(1);
        Check(Submit(store, signer, Request()) != null && store.Rows().Count == 2 &&
            store.Rows()[0].LastUpdated == seen, "poll keeps the snapshot and its receipt time");
        var stale = Request();
        Check(Submit(store, signer, stale) != null && Submit(store, signer, stale) == null &&
            Submit(store, signer, stale with { Nonce = Nonce() }) == null &&
            Submit(store, signer, stale with { Nonce = Nonce(), ReportedAt = stale.ReportedAt.AddSeconds(-30) }) == null,
            "poll replay and rollback");
        Check(!store.Accept(id, signer.ExportSubjectPublicKeyInfo(), Sign(signer, V1(id, stale.ReportedAt, [])),
            V1(id, stale.ReportedAt, [])), "version 1 report not newer than the last poll");

        // Request validation.
        byte[] valid = Protocol.Encode(Request());
        string json = Encoding.UTF8.GetString(valid);
        Check(Raw(store, signer, id, Encoding.UTF8.GetBytes("{\"futureField\":{\"a\":1}," + json[1..])) != null,
            "unknown properties ignored in version 2");
        foreach (var (name, request) in new (string, ManagedReport)[]
        {
            ("protocol", Request() with { Protocol = 3 }), ("kind", Request() with { Kind = "other" }),
            ("report without certificates", Request() with { Kind = "report" }),
            ("poll with certificates", Request() with { Certificates = rows }),
            ("reply key length", Request() with { ReplyKey = Base64Url.EncodeToString(new byte[64]) }),
            ("reply key off curve", Request() with { ReplyKey = Base64Url.EncodeToString(OffCurve(replyKey)) }),
            ("sequence range", Request() with { LastSequence = Protocol.MaxSequence + 1 }),
            ("capability text", Request(capabilities: ["renew\n"])),
            ("result status", Request(results: [new(1, "done")])),
            ("result sequence", Request(results: [new(0, "applied")])),
            ("result message", Request(results: [new(1, "failed", null, new string('x', 201))])),
            ("request text", Request(requests: [new("renewal-a", "\u0001")])),
            ("client id", Request() with { ClientId = Base64Url.EncodeToString(new byte[16]) })
        })
            Check(Submit(store, signer, request) == null, "invalid request: " + name);
        using (var other = ECDsa.Create(ECCurve.NamedCurves.nistP256))
            Check(Submit(store, other, Request()) == null, "request from another signing key");

        // Queueing rules.
        Check(Submit(store, signer, Request(capabilities: ["renew"])) != null, "single capability enabled");
        Reject<CollectorException>(() => store.QueueCommand(id, "renew", "renewal-a", "wrong passphrase"), "passphrase");
        Reject<CollectorException>(() => store.QueueCommand(id, "renew", "missing", Passphrase), "unknown renewal");
        Reject<CollectorException>(() => store.QueueCommand(id, "setChallengeProfile", "renewal-a", Passphrase,
            profile: "dns"), "capability not enabled");
        Reject<CollectorException>(() => store.QueueCommand(id, "delete", "renewal-a", Passphrase), "unknown action");
        Reject<CollectorException>(() => store.QueueCommand(Base64Url.EncodeToString(new byte[16]), "renew",
            "renewal-a", Passphrase), "unknown client");
        Check(Submit(store, signer, Request()) != null, "all capabilities enabled");
        Reject<CollectorException>(() => store.QueueCommand(id, "setChallengeProfile", "renewal-a", Passphrase,
            profile: "ftp"), "unknown profile");
        Reject<CollectorException>(() => store.QueueCommand(id, "installCertificate", "renewal-a", Passphrase,
            certificateChain: "x"), "no pending signing request");

        // Delivery, verification and results.
        var renew = store.QueueCommand(id, "renew", "renewal-a", Passphrase, force: true);
        var change = store.QueueCommand(id, "setChallengeProfile", "renewal-b", Passphrase, force: true, profile: "dns");
        Check(renew.Sequence == 1 && change.Sequence == 2 && store.OpenCommands().Contains("#1  renew  renewal-a"),
            "sequence assignment");
        var sent = Body(Submit(store, signer, Request()));
        Check(sent.Commands.Length == 2, "open commands delivered");
        var payloads = sent.Commands.Select(c => Base64Url.DecodeFromChars(c.Payload)).ToArray();
        var signatures = sent.Commands.Select(c => Base64Url.DecodeFromChars(c.Signature)).ToArray();
        Check(ReportCommand.Verify(management, payloads[0], signatures[0]) &&
            ReportCommand.Verify(management, payloads[1], signatures[1]), "command signatures");
        Check(!ReportCommand.Verify(management, payloads[0], signatures[1]) &&
            !ReportCommand.Verify(management, [.. payloads[0], (byte)' '], signatures[0]) &&
            !ReportCommand.Verify(signer.ExportSubjectPublicKeyInfo(), payloads[0], signatures[0]) &&
            !ReportCommand.Verify(management, payloads[0], signatures[0][..63]) &&
            !signer.VerifyData(payloads[0], signatures[0], HashAlgorithmName.SHA256), "command signature binding");
        var one = Decode(payloads[0]);
        var two = Decode(payloads[1]);
        Check(one is { V: 1, Sequence: 1, Action: "renew", RenewalId: "renewal-a", Force: true, Profile: null } &&
            one.ClientId == id && one.ExpiresAt - one.IssuedAt == TimeSpan.FromHours(48) &&
            one.IssuedAt.Offset == TimeSpan.Zero, "renew payload");
        Check(two is { Sequence: 2, Action: "setChallengeProfile", Profile: "dns", Force: null } &&
            !Encoding.UTF8.GetString(payloads[1]).Contains("force"), "profile payload omits unused members");
        Check(Body(Submit(store, signer, Request())).Commands.Length == 2 &&
            store.Describe(id).Contains("delivered 2 times"), "commands resent until a result arrives");
        var partial = Body(Submit(store, signer, Request(last: 1, results: [new(1, "applied")])));
        Check(partial.Commands.Single().Payload == sent.Commands[1].Payload &&
            store.Describe(id).Contains("#1  renew  renewal-a  forced  applied"), "result recorded");
        Check(!store.CancelCommand(id, 1, out _) && store.CancelCommand(id, 2, out bool delivered) && delivered &&
            Body(Submit(store, signer, Request(last: 1))).Commands.Length == 0, "cancellation");
        Check(Body(Submit(store, signer, Request(last: 2, results:
                [new(2, "rejected", "capability", "Not enabled."), new(1, "failed")]))).Commands.Length == 0 &&
            store.Describe(id).Contains("rejected (capability): Not enabled.") &&
            store.Describe(id).Contains("forced  applied"), "host result replaces cancellation and is final");
        Reject<CollectorException>(() => store.CancelCommand(id, 9, out _), "unknown command");

        // Commands the host skipped, expired commands and sequence recovery.
        var skipped = store.QueueCommand(id, "renew", "renewal-a", Passphrase);
        Check(skipped.Sequence == 3 && Body(Submit(store, signer, Request(last: 5))).Commands.Length == 0 &&
            store.Describe(id).Contains("lost (no result reported)"), "command without a result");
        Check(store.QueueCommand(id, "requestCsr", "renewal-a", Passphrase, lifetime: TimeSpan.FromHours(1))
            .Sequence == 6, "sequence follows the host");
        clock.UtcNow = clock.UtcNow.AddHours(2);
        Check(Body(Submit(store, signer, Request(last: 5))).Commands.Length == 0 &&
            store.Describe(id).Contains("#6  requestCsr  renewal-a  expired"), "expired command");
        File.Delete(Directory.GetFiles(Path.Combine(data, "state"), "commands-*.json").Single());
        Check(Submit(store, signer, Request(last: 40)) != null &&
            store.QueueCommand(id, "renew", "renewal-a", Passphrase).Sequence == 41, "sequence after queue loss");
        for (int i = 0; i < 15; ++i) store.QueueCommand(id, "renew", "renewal-b", Passphrase);
        Reject<CollectorException>(() => store.QueueCommand(id, "renew", "renewal-b", Passphrase), "open command limit");
        var ordered = Body(Submit(store, signer, Request(last: 40))).Commands
            .Select(c => Decode(Base64Url.DecodeFromChars(c.Payload)).Sequence).ToArray();
        Check(ordered.SequenceEqual(Enumerable.Range(41, 16).Select(n => (ulong)n)), "ascending delivery");
        Check(Body(Submit(store, signer, Request(last: 56, results: Enumerable.Range(41, 16)
            .Select(n => new CommandResult((ulong)n, "applied")).ToArray()))).Commands.Length == 0, "queue drained");

        // Certificates for a key generated on the host.
        using var hostKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string csr = new CertificateRequest("CN=a.example", hostKey, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        Check(Submit(store, signer, Request(last: 56, requests: [new("renewal-a", csr)])) != null &&
            store.PendingRequest(id, "renewal-a") == csr.Trim() &&
            store.Describe(id).Contains("signing request pending"), "pending signing request");
        Reject<CollectorException>(() => store.PendingRequest(id, "renewal-b"), "no signing request");
        string chain = Issue(csr, clock.UtcNow, days: 90, out string leaf);
        string foreign = Issue(new CertificateRequest("CN=a.example", otherKey, HashAlgorithmName.SHA256)
            .CreateSigningRequestPem(), clock.UtcNow, days: 90, out _);
        string expired = Issue(csr, clock.UtcNow.AddDays(-100), days: 90, out _);
        foreach (var (name, pem) in new[] { ("key mismatch", foreign), ("expired leaf", expired), ("no PEM", "text") })
            Reject<CollectorException>(() => store.QueueCommand(id, "installCertificate", "renewal-a", Passphrase,
                certificateChain: pem), "certificate chain: " + name);
        Reject<CollectorException>(() => store.QueueCommand(id, "installCertificate", "renewal-a", Passphrase,
            certificateChain: string.Concat(Enumerable.Repeat(leaf, 9))), "chain length");
        var install = store.QueueCommand(id, "installCertificate", "renewal-a", Passphrase, certificateChain: chain);
        var installed = Decode(Base64Url.DecodeFromChars(Body(Submit(store, signer,
            Request(last: 56, requests: [new("renewal-a", csr)]))).Commands.Single().Payload));
        using (var parsed = X509CertificateLoader.LoadCertificate(PemEncoding.Find(installed.CertificateChain!) is var f
                   ? Convert.FromBase64String(installed.CertificateChain![f.Base64Data]) : []))
            Check(installed.Sequence == install.Sequence && installed.Action == "installCertificate" &&
                parsed.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(hostKey.ExportSubjectPublicKeyInfo()) &&
                install.Detail!.Contains(parsed.GetCertHashString(HashAlgorithmName.SHA256)), "certificate payload");

        // A reply never exceeds its size limit. Later commands wait for the next request.
        string wide = string.Concat(Enumerable.Repeat(leaf, 8));
        Check(wide.Length > 3_000, "chain size for the limit test");
        for (int i = 0; i < 15; ++i)
            store.QueueCommand(id, "installCertificate", "renewal-a", Passphrase, certificateChain: wide);
        var limited = Submit(store, signer, Request(last: 56, requests: [new("renewal-a", csr)]))!;
        var batch = Body(limited).Commands.Select(c => Decode(Base64Url.DecodeFromChars(c.Payload)).Sequence).ToArray();
        Check(limited.Body.Length <= ReportFrame.MaxReply - 81 && batch.Length is > 1 and < 16 &&
            batch.SequenceEqual(batch.Order()) && batch[0] == install.Sequence, "reply size limit");

        // All 16 slots are occupied until the exact expiry time, even if the host goes offline.
        clock.UtcNow = install.ExpiresAt.AddTicks(-1);
        Check(store.OpenCommands().Contains($"#{install.Sequence}  ") &&
            store.OpenCommands().Contains($"#{install.Sequence + 15}  "), "open just before expiry");
        clock.UtcNow = install.ExpiresAt;
        Check(store.OpenCommands().Trim() == "No open commands." &&
            store.Describe(id).Contains($"#{install.Sequence}  installCertificate  renewal-a  {install.Detail}  expired"),
            "expired commands leave the open list without a poll");
        Check(!store.CancelCommand(id, install.Sequence, out delivered) && delivered, "expired commands stay closed");
        var replacement = store.QueueCommand(id, "renew", "renewal-a", Passphrase);
        Check(replacement.Sequence == install.Sequence + 16 && store.OpenCommands().Contains($"#{replacement.Sequence}  "),
            "expiry frees capacity without a poll");
        clock.UtcNow = replacement.ExpiresAt;
        var current = store.QueueCommand(id, "renew", "renewal-b", Passphrase);
        var lines = store.Describe(id).Split(Environment.NewLine).Where(line => line.StartsWith("  #")).ToArray();
        Check(lines.Length == 33 && lines[0].StartsWith("  #42  ") && lines[^1].StartsWith($"  #{current.Sequence}  "),
            "offline queue retains the last 32 finished commands and all open commands");
        var afterExpiry = Body(Submit(store, signer, Request(last: install.Sequence,
            results: [new(install.Sequence, "applied")])));
        Check(Decode(Base64Url.DecodeFromChars(afterExpiry.Commands.Single().Payload)).Sequence == current.Sequence &&
            store.Describe(id).Contains($"#{install.Sequence}  installCertificate  renewal-a  {install.Detail}  applied"),
            "late result replaces expiry and only open commands are delivered");

        store.Revoke(id);
        Check(Directory.GetFiles(Path.Combine(data, "state"), "commands-*.json").Length == 0, "revocation removes the queue");
    }

    private static async Task Udp(string data)
    {
        var store = new CollectorStore(data);
        var endpoint = new IPEndPoint(IPAddress.Loopback, store.Initialize(0));
        byte[] management = Base64Url.DecodeFromChars(
            store.CreateManagementKey(Passphrase).Split(Environment.NewLine)[0].Split("fam1.")[1]);
        var pairing = store.IssueKey().Split('.');
        string id = pairing[2];
        using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        client.Connect(endpoint);
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var hostKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var cancel = new CancellationTokenSource();
        var listener = ReportListener.RunAsync(endpoint, store.Settings().ServerPkcs8, store.GetKey, store.Accept,
            cancel.Token, store.AcceptManaged);
        try
        {
            if (listener.IsCompleted) await listener;
            var now = DateTimeOffset.UtcNow;
            int tick = 0;
            string csr = new CertificateRequest("CN=a.example", hostKey, HashAlgorithmName.SHA256)
                .CreateSigningRequestPem();
            var rows = new[] { new CertificateRow("a.example", now.AddDays(40), "ECDSA P-256", "http-01", "renewal-a") };
            ManagedReport Request(ECDiffieHellman replyKey, string kind = "poll", ulong last = 0,
                CommandResult[]? results = null) =>
                new(2, kind, id, now.AddSeconds(++tick), Nonce(), "2.6.0", Point(replyKey), last,
                    ["renew", "certificate"], results, [], [new("renewal-a", csr)], kind == "report" ? rows : null);

            using var exchange = new Exchange(pairing, signing);
            var report = exchange.Pack(Request(exchange.ReplyKey, "report"));
            var empty = await exchange.Send(client, report);
            Check(empty is { Status: "ok", Commands.Length: 0 } && store.Rows().Count == 1, "version 2 report over UDP");
            await Silent(client, report, "captured version 2 request");
            await Silent(client, exchange.Pack(Request(exchange.ReplyKey), alterPayload: true), "modified version 2 request");
            await Silent(client, exchange.Pack(Request(exchange.ReplyKey), version: 1), "version 2 body in a version 1 frame");

            var renew = store.QueueCommand(id, "renew", "renewal-a", Passphrase);
            string chain = Issue(csr, now, days: 90, out string leaf);
            var install = store.QueueCommand(id, "installCertificate", "renewal-a", Passphrase,
                certificateChain: chain + string.Concat(Enumerable.Repeat(leaf, 6)));
            using var second = new Exchange(pairing, signing);
            var poll = second.Pack(Request(second.ReplyKey));
            var reply = await second.Send(client, poll);
            Check(second.ReplyFragments > 2 && reply.Commands.Length == 2 && reply.Commands.All(c =>
                ReportCommand.Verify(management, Base64Url.DecodeFromChars(c.Payload),
                    Base64Url.DecodeFromChars(c.Signature))), "signed commands in a fragmented reply");
            Check(Decode(Base64Url.DecodeFromChars(reply.Commands[0].Payload)).Sequence == renew.Sequence &&
                Decode(Base64Url.DecodeFromChars(reply.Commands[1].Payload)).Sequence == install.Sequence,
                "reply command order");
            // A reply fragment uses its own fragment key and is never accepted as a request.
            await Silent(client, second.LastReply, "reflected reply fragments");
            using (var wrong = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256))
                Reject<CryptographicException>(() => ReportReply.Open(second.Cipher!, wrong, second.ReplyHeader!,
                    second.ReplyEnvelope!), "reply opened with another key");

            using var third = new Exchange(pairing, signing);
            var done = await third.Send(client, third.Pack(Request(third.ReplyKey, last: install.Sequence, results:
                [new(renew.Sequence, "applied"), new(install.Sequence, "failed", "untrusted-issuer", "No trusted root.")])));
            Check(done.Commands.Length == 0 && store.Describe(id).Contains("failed (untrusted-issuer): No trusted root."),
                "results over UDP");

            // Version 1 and version 2 share one listener and one client state.
            var v1 = UdpTests.Pack(pairing, signing, new Report(id, now.AddSeconds(++tick),
                Nonce(), "2.6.0", []));
            await UdpTests.Send(client, v1);
            Check(store.Rows().Count == 0, "version 1 report after version 2");
        }
        finally
        {
            cancel.Cancel();
            try { await listener; }
            catch (OperationCanceledException) when (cancel.IsCancellationRequested) { }
        }

        // Without a version 2 handler the listener stays silent for version 2 frames.
        using var legacyCancel = new CancellationTokenSource();
        var legacy = ReportListener.RunAsync(endpoint, store.Settings().ServerPkcs8, store.GetKey, store.Accept,
            legacyCancel.Token);
        try
        {
            if (legacy.IsCompleted) await legacy;
            using var exchange = new Exchange(pairing, signing);
            await Silent(client, exchange.Pack(new(2, "poll", id, DateTimeOffset.UtcNow.AddSeconds(30), Nonce(),
                "2.6.0", Point(exchange.ReplyKey))), "version 2 without a handler");
        }
        finally
        {
            legacyCancel.Cancel();
            try { await legacy; }
            catch (OperationCanceledException) when (legacyCancel.IsCancellationRequested) { }
        }
    }

    private static async Task Cli(string directory)
    {
        async Task<(int Code, string Output, string Error)> Execute(string? input, params string[] args)
        {
            var info = new ProcessStartInfo("dotnet")
            {
                CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
                RedirectStandardInput = true, UseShellExecute = false
            };
            info.ArgumentList.Add(typeof(CollectorStore).Assembly.Location);
            foreach (var arg in args) info.ArgumentList.Add(arg);
            info.ArgumentList.Add("--data");
            info.ArgumentList.Add(directory);
            using var process = Process.Start(info)!;
            if (input != null) await process.StandardInput.WriteLineAsync(input);
            process.StandardInput.Close();
            var output = process.StandardOutput.ReadToEndAsync();
            var error = process.StandardError.ReadToEndAsync();
            await process.WaitForExitAsync();
            return (process.ExitCode, (await output).Trim(), (await error).Trim());
        }

        Check((await Execute(null, "init")).Code == 0, "child init");
        Check((await Execute("short", "manage-key")).Code == 1, "child short passphrase");
        var created = await Execute(Passphrase, "manage-key");
        var shown = await Execute(Passphrase, "manage-key");
        Check(created.Code == 0 && created.Output.StartsWith("Management key: fam1.", StringComparison.Ordinal) &&
            shown.Output == created.Output && !created.Output.Contains(Passphrase), "child management key");

        var store = new CollectorStore(directory);
        string id = store.IssueKey().Split('.')[2];
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var replyKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var hostKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow;
        string csr = new CertificateRequest("CN=a.example", hostKey, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        Check(Submit(store, signer, new(2, "report", id, now, Nonce(), "2.6.0", Point(replyKey), 0,
            ["renew", "certificate"], null, [], [new("renewal-a", csr)],
            [new("a.example", now.AddDays(40), "ECDSA P-256", "http-01", "renewal-a")])) != null, "child client");

        Check((await Execute("wrong passphrase", "command", "renew", id, "renewal-a")).Code == 1, "child wrong passphrase");
        var queued = await Execute(Passphrase, "command", "renew", id, "renewal-a", "--force", "--ttl", "2");
        Check(queued.Code == 0 && queued.Output.StartsWith($"Queued command 1 for {id}.", StringComparison.Ordinal),
            "child renew");
        string chainFile = Path.Combine(directory, "chain.txt");
        File.WriteAllText(chainFile, Issue(csr, now, days: 30, out _));
        Check((await Execute(Passphrase, "command", "install-certificate", id, "renewal-a", "--cert", chainFile)).Code == 0,
            "child install certificate");
        Check((await Execute(Passphrase, "command", "set-profile", id, "renewal-a", "dns")).Code == 1,
            "child capability not enabled");
        var list = await Execute(null, "command", "list");
        var show = await Execute(null, "show", id);
        Check(list.Output.Contains($"{id}  #1  renew  renewal-a  forced  queued") &&
            list.Output.Contains("#2  installCertificate  renewal-a  leaf SHA256") &&
            show.Output.Contains("Capabilities: renew, certificate") && show.Output.Contains("renewal renewal-a") &&
            show.Output.Contains("signing request pending"), "child list and show");
        Check((await Execute(null, "csr", id, "renewal-a")).Output.ReplaceLineEndings() == csr.Trim().ReplaceLineEndings(),
            "child signing request");
        Check((await Execute(null, "command", "cancel", id, "2")).Output == "Command cancelled." &&
            (await Execute(null, "command", "cancel", id, "2")).Output == "The command is already closed.",
            "child cancel");
        var sent = Body(Submit(store, signer, new(2, "poll", id, now.AddSeconds(1), Nonce(), "2.6.0",
            Point(replyKey), 0, ["renew", "certificate"])));
        byte[] management = Base64Url.DecodeFromChars(created.Output.Split('\n')[0].Trim().Split("fam1.")[1]);
        var command = sent.Commands.Single();
        Check(ReportCommand.Verify(management, Base64Url.DecodeFromChars(command.Payload),
            Base64Url.DecodeFromChars(command.Signature)) &&
            Decode(Base64Url.DecodeFromChars(command.Payload)) is { Sequence: 1, Force: true } renewal &&
            renewal.ExpiresAt - renewal.IssuedAt == TimeSpan.FromHours(2), "child command verifies");
    }

    // Recomputes every derived value of docs/protocol-vectors.json from its inputs.
    private static void Vectors()
    {
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("vectors.json")!;
        var v = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(stream)!;
        byte[] Hex(string name) => Convert.FromHexString(v[name].GetString()!);
        byte[][] HexList(string name) => v[name].EnumerateArray().Select(e => Convert.FromHexString(e.GetString()!)).ToArray();
        ECDiffieHellman Key(string name)
        {
            var key = ECDiffieHellman.Create();
            key.ImportPkcs8PrivateKey(Convert.FromBase64String(v[name].GetString()!), out _);
            return key;
        }

        byte[] secret = Hex("sharedSecret"), id = Hex("clientId");
        using var collector = Key("collectorKey");
        using var requestEphemeral = Key("requestEphemeralKey");
        using var replyKey = Key("replyKey");
        using var collectorEphemeral = Key("collectorEphemeralKey");
        Check(ReportCipher.Point(collector).AsSpan().SequenceEqual(Hex("collectorPublic")) &&
            ReportCipher.Point(replyKey).AsSpan().SequenceEqual(Hex("replyPublic")), "vector public keys");

        foreach (int version in new[] { 1, 2 })
        {
            string prefix = $"v{version}";
            byte[] header = Hex(prefix + "Header"), clear = Hex(prefix + "Cleartext");
            Check(ReportFrame.Version(header) == version, "vector marker");
            using var sender = ReportCipher.Create(requestEphemeral, collector, true, secret, id, header);
            byte[] envelope = [.. ReportCipher.Point(requestEphemeral), .. sender.Seal(clear, header)];
            Check(envelope.AsSpan().SequenceEqual(Hex(prefix + "Envelope")), $"version {version} envelope vector");
            byte[] admission = ReportFrame.AdmissionKey(secret, version);
            Check(admission.AsSpan().SequenceEqual(Hex(prefix + "FragmentKey")), $"version {version} fragment key vector");
            var fragments = envelope.Chunk(ReportFrame.Chunk).Select((part, index) =>
                ReportFrame.Pack(header, index, part, admission)).ToArray();
            Check(Same(fragments, HexList(prefix + "Fragments")), $"version {version} fragment vector");

            using var receiver = ReportCipher.Create(collector, requestEphemeral, false, secret, id, header);
            Check(receiver.Open(envelope.AsSpan(65), header).AsSpan().SequenceEqual(clear), "vector decryption");
            byte[] signingKey = clear[..91], signature = clear[91..155], body = clear[155..];
            Check(Protocol.Verify(signingKey, signature, body), "vector report signature");
            if (version == 1)
            {
                Check(receiver.Acknowledge(header).AsSpan().SequenceEqual(Hex("v1Acknowledgement")) &&
                    sender.Acknowledge(header).AsSpan().SequenceEqual(Hex("v1Acknowledgement")) &&
                    Protocol.Parse(Base64Url.EncodeToString(id), body) != null, "version 1 acknowledgement vector");
                continue;
            }

            Check(Protocol.ParseManaged(Base64Url.EncodeToString(id), body) is { } request &&
                Base64Url.DecodeFromChars(request.ReplyKey).AsSpan().SequenceEqual(Hex("replyPublic")), "vector request body");
            byte[] replyBody = Encoding.UTF8.GetBytes(v["v2ReplyBody"].GetString()!);
            var reply = ReportReply.Seal(receiver, header, Hex("replyPublic"), secret, replyBody, collectorEphemeral);
            Check(ReportFrame.ReplyAdmissionKey(secret).AsSpan().SequenceEqual(Hex("v2ReplyFragmentKey")) &&
                Same(reply, HexList("v2ReplyFragments")), "reply fragment vector");
            byte[] replyHeader = Hex("v2ReplyHeader"), replyEnvelope = Hex("v2ReplyEnvelope");
            Check(reply.All(part => part.AsSpan(0, 40).SequenceEqual(replyHeader)) &&
                reply.SelectMany(part => part[42..^32]).SequenceEqual(replyEnvelope), "reply envelope vector");
            Check(ReportReply.Open(sender, replyKey, replyHeader, replyEnvelope).AsSpan().SequenceEqual(replyBody),
                "reply decryption vector");
            var signed = JsonSerializer.Deserialize<ReplyBody>(replyBody, JsonSerializerOptions.Web)!.Commands.Single();
            byte[] payload = Base64Url.DecodeFromChars(signed.Payload);
            Check(payload.AsSpan().SequenceEqual(Encoding.UTF8.GetBytes(v["commandPayload"].GetString()!)) &&
                Base64Url.DecodeFromChars(signed.Signature).AsSpan().SequenceEqual(Hex("commandSignature")) &&
                ReportCommand.Verify(Hex("managementPublic"), payload, Hex("commandSignature")) &&
                Convert.ToHexString(SHA256.HashData(Hex("managementPublic"))) == v["managementFingerprint"].GetString() &&
                v["managementKeyString"].GetString() == "fam1." + Base64Url.EncodeToString(Hex("managementPublic")),
                "command signature vector");
        }
    }

    // Prints a new vector file. Run with the argument --vectors.
    internal static void WriteVectors()
    {
        using var collector = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var requestEphemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var replyKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var collectorEphemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var managementKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] secret = SHA256.HashData("FastACME protocol vector token"u8), id = SHA256.HashData("client"u8)[..16];
        string client = Base64Url.EncodeToString(id);
        var at = new DateTimeOffset(2027, 1, 15, 12, 0, 0, TimeSpan.Zero);
        var rows = new[] { new CertificateRow("example.org", at.AddDays(60), "ECDSA P-256", "http-01") };
        var v = new Dictionary<string, object>
        {
            ["sharedSecret"] = Convert.ToHexString(secret), ["clientId"] = Convert.ToHexString(id),
            ["collectorKey"] = Convert.ToBase64String(collector.ExportPkcs8PrivateKey()),
            ["collectorPublic"] = Convert.ToHexString(ReportCipher.Point(collector)),
            ["requestEphemeralKey"] = Convert.ToBase64String(requestEphemeral.ExportPkcs8PrivateKey()),
            ["replyKey"] = Convert.ToBase64String(replyKey.ExportPkcs8PrivateKey()),
            ["replyPublic"] = Convert.ToHexString(ReportCipher.Point(replyKey)),
            ["collectorEphemeralKey"] = Convert.ToBase64String(collectorEphemeral.ExportPkcs8PrivateKey())
        };
        byte[] management = managementKey.ExportSubjectPublicKeyInfo();
        byte[] payload = Protocol.Encode(new Command(1, client, 7, at, at.AddHours(48), "renew", "renewal-1", true));
        byte[] commandSignature = ReportCommand.Sign(managementKey, payload);
        byte[] replyBody = Protocol.Encode(new ReplyBody("ok", [new(Base64Url.EncodeToString(payload),
            Base64Url.EncodeToString(commandSignature))]));
        foreach (int version in new[] { 1, 2 })
        {
            byte[] body = version == 1
                ? Protocol.Encode(new Report(client, at, Base64Url.EncodeToString(id), "2.5.0", rows))
                : Protocol.Encode(new ManagedReport(2, "report", client, at.AddMinutes(1), Base64Url.EncodeToString(id),
                    "2.6.0", Point(replyKey), 6, ["renew"], [new(6, "applied")], ["http"], null,
                    [rows[0] with { RenewalId = "renewal-1", ChallengeProfile = "http" }]));
            byte[] clear = [.. signing.ExportSubjectPublicKeyInfo(), .. Sign(signing, body), .. body];
            byte[] header = [.. version == 1 ? "FAC1"u8 : "FAC2"u8, .. id, .. SHA256.HashData([(byte)version])[..16], 0, 0, 0, 0];
            BinaryPrimitives.WriteInt32BigEndian(header.AsSpan(36), clear.Length + 65 + 16);
            using var sender = ReportCipher.Create(requestEphemeral, collector, true, secret, id, header);
            byte[] envelope = [.. ReportCipher.Point(requestEphemeral), .. sender.Seal(clear, header)];
            byte[] admission = ReportFrame.AdmissionKey(secret, version);
            string prefix = $"v{version}";
            v[prefix + "Header"] = Convert.ToHexString(header);
            v[prefix + "Cleartext"] = Convert.ToHexString(clear);
            v[prefix + "Envelope"] = Convert.ToHexString(envelope);
            v[prefix + "FragmentKey"] = Convert.ToHexString(admission);
            v[prefix + "Fragments"] = envelope.Chunk(ReportFrame.Chunk).Select((part, index) =>
                Convert.ToHexString(ReportFrame.Pack(header, index, part, admission))).ToArray();
            if (version == 1)
            {
                v["v1Acknowledgement"] = Convert.ToHexString(sender.Acknowledge(header));
                continue;
            }
            var reply = ReportReply.Seal(sender, header, ReportCipher.Point(replyKey), secret, replyBody, collectorEphemeral);
            v["v2ReplyBody"] = Encoding.UTF8.GetString(replyBody);
            v["v2ReplyFragmentKey"] = Convert.ToHexString(ReportFrame.ReplyAdmissionKey(secret));
            v["v2ReplyHeader"] = Convert.ToHexString(reply[0].AsSpan(0, 40));
            v["v2ReplyEnvelope"] = Convert.ToHexString(reply.SelectMany(part => part[42..^32]).ToArray());
            v["v2ReplyFragments"] = reply.Select(Convert.ToHexString).ToArray();
        }
        v["managementPublic"] = Convert.ToHexString(management);
        v["managementKeyString"] = "fam1." + Base64Url.EncodeToString(management);
        v["managementFingerprint"] = Convert.ToHexString(SHA256.HashData(management));
        v["commandPayload"] = Encoding.UTF8.GetString(payload);
        v["commandSignature"] = Convert.ToHexString(commandSignature);
        Console.WriteLine(JsonSerializer.Serialize(v, new JsonSerializerOptions
        {
            WriteIndented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
        }));
    }

    // One version 2 request and its reply, from the reporter's side.
    private sealed class Exchange(string[] pairing, ECDsa signing) : IDisposable
    {
        private readonly byte[] id = Base64Url.DecodeFromChars(pairing[2]);
        private readonly byte[] secret = SHA256.HashData(Base64Url.DecodeFromChars(pairing[3]));
        public ECDiffieHellman ReplyKey { get; } = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        public ReportCipher? Cipher { get; private set; }
        public byte[]? ReplyHeader { get; private set; }
        public byte[]? ReplyEnvelope { get; private set; }
        public byte[][] LastReply { get; private set; } = [];
        public int ReplyFragments => LastReply.Length;

        public byte[][] Pack(ManagedReport report, bool alterPayload = false, int version = 2)
        {
            using var server = ECDiffieHellman.Create();
            server.ImportSubjectPublicKeyInfo(Base64Url.DecodeFromChars(pairing[1]), out _);
            using var ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            byte[] body = Protocol.Encode(report);
            byte[] clear = [.. signing.ExportSubjectPublicKeyInfo(), .. Sign(signing, body), .. body];
            byte[] header = ReportFrame.HeaderFor(id, clear.Length + 65 + 16, version);
            Cipher?.Dispose();
            Cipher = ReportCipher.Create(ephemeral, server, true, secret, id, header);
            byte[] payload = [.. ReportCipher.Point(ephemeral), .. Cipher.Seal(clear, header)];
            if (alterPayload) payload[^1] ^= 1;
            byte[] admission = ReportFrame.AdmissionKey(secret, version);
            return payload.Chunk(ReportFrame.Chunk).Select((part, index) =>
                ReportFrame.Pack(header, index, part, admission)).ToArray();
        }

        public async Task<ReplyBody> Send(UdpClient client, byte[][] request)
        {
            foreach (var part in request) await client.SendAsync(part);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            byte[] admission = ReportFrame.ReplyAdmissionKey(secret);
            var parts = new SortedDictionary<int, byte[]>();
            var received = new List<byte[]>();
            int length = -1;
            while (length < 0 || parts.Values.Sum(part => part.Length) < length)
            {
                byte[] datagram = (await client.ReceiveAsync(timeout.Token)).Buffer;
                received.Add(datagram);
                Check(datagram.Length > 74 && datagram.Length <= 42 + ReportFrame.Chunk + 32 &&
                    datagram.AsSpan(0, 36).SequenceEqual(request[0].AsSpan(0, 36)) &&
                    HMACSHA256.HashData(admission, datagram.AsSpan(0, datagram.Length - 32)).AsSpan()
                        .SequenceEqual(datagram.AsSpan(datagram.Length - 32)), "reply fragment authentication");
                length = BinaryPrimitives.ReadInt32BigEndian(datagram.AsSpan(36));
                parts[BinaryPrimitives.ReadUInt16BigEndian(datagram.AsSpan(40))] = datagram[42..^32];
            }
            Check(length <= ReportFrame.MaxReply && parts.Keys.SequenceEqual(Enumerable.Range(0, parts.Count)),
                "reply reassembly");
            LastReply = [.. received];
            ReplyHeader = received[0][..40];
            ReplyEnvelope = parts.Values.SelectMany(part => part).ToArray();
            byte[] body = ReportReply.Open(Cipher!, ReplyKey, ReplyHeader, ReplyEnvelope);
            return JsonSerializer.Deserialize<ReplyBody>(body, JsonSerializerOptions.Web)!;
        }

        public void Dispose()
        {
            Cipher?.Dispose();
            ReplyKey.Dispose();
        }
    }

    private static async Task Silent(UdpClient client, byte[][] fragments, string name)
    {
        foreach (var part in fragments) await client.SendAsync(part);
        using var timeout = new CancellationTokenSource(TimeSpan.FromMilliseconds(150));
        try
        {
            await client.ReceiveAsync(timeout.Token);
            throw new Exception($"Unexpected UDP response for {name}.");
        }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested)
        {
        }
    }

    // Leaf for the public key of a signing request, followed by its issuer.
    private static string Issue(string csr, DateTimeOffset notBefore, int days, out string leaf)
    {
        using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var caRequest = new CertificateRequest("CN=Test issuing CA", caKey, HashAlgorithmName.SHA256);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var ca = caRequest.CreateSelfSigned(notBefore.AddDays(-1), notBefore.AddDays(days + 1));
        var request = CertificateRequest.LoadSigningRequestPem(csr, HashAlgorithmName.SHA256);
        using var certificate = request.Create(ca, notBefore, notBefore.AddDays(days), RandomNumberGenerator.GetBytes(12));
        leaf = certificate.ExportCertificatePem() + "\n";
        return leaf + ca.ExportCertificatePem() + "\n";
    }

    private static byte[] OffCurve(ECDiffieHellman key)
    {
        byte[] point = ReportCipher.Point(key);
        point[64] ^= 1;
        return point;
    }

    private static bool Same(byte[][] left, byte[][] right) =>
        left.Length == right.Length && left.Zip(right).All(pair => pair.First.AsSpan().SequenceEqual(pair.Second));

    private static string Point(ECDiffieHellman key) => Base64Url.EncodeToString(ReportCipher.Point(key));
    private static string Nonce() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));
    private static byte[] Sign(ECDsa key, byte[] body) => key.SignData(body, HashAlgorithmName.SHA256);
    private static byte[] V1(string id, DateTimeOffset at, CertificateRow[] rows) =>
        Protocol.Encode(new Report(id, at, Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(
            at.ToString("O") + rows.Length))[..16]).TrimEnd('=').Replace('+', '-').Replace('/', '_'), "2.5.0", rows));
    private static Reply? Submit(CollectorStore store, ECDsa key, ManagedReport report) =>
        Raw(store, key, report.ClientId, Protocol.Encode(report));
    private static Reply? Raw(CollectorStore store, ECDsa key, string id, byte[] body) =>
        store.AcceptManaged(id, key.ExportSubjectPublicKeyInfo(), Sign(key, body), body);
    private static ReplyBody Body(Reply? reply) =>
        JsonSerializer.Deserialize<ReplyBody>(reply!.Body, JsonSerializerOptions.Web)!;
    private static Command Decode(byte[] payload) =>
        JsonSerializer.Deserialize<Command>(payload, JsonSerializerOptions.Web)!;

    private static void Check(bool passed, string name)
    {
        if (!passed) throw new Exception($"Management check failed: {name}");
    }

    private static void Reject<T>(Action operation, string name) where T : Exception
    {
        try { operation(); }
        catch (T) { return; }
        throw new Exception($"Expected rejection: {name}");
    }
}
