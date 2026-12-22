using System.Net;
using FastACME.Collector;

namespace FastACME.Updates;

// Downloads the signed update manifests of both products from GitHub once a day. The request
// contains no information about the collector or its hosts except the collector version.
internal sealed class UpdateChecker(CollectorStore store, TimeProvider time, Action<string> log,
    Func<string, CancellationToken, Task<UpdateManifest>>? fetch = null, string? installed = null)
{
    public static readonly TimeSpan Interval = TimeSpan.FromHours(24);
    private static readonly TimeSpan Poll = TimeSpan.FromMinutes(5);
    private static readonly HttpClient Client = CreateClient();

    // Keeps collectors that started together from checking at the same minute every day.
    private readonly TimeSpan spread = TimeSpan.FromMinutes(Random.Shared.Next(60));
    private readonly SemaphoreSlim gate = new(1, 1);

    public string Installed { get; } = installed ?? UpdateState.InstalledCollector;

    // The result for the dashboard and for alerts, or null while the check is off.
    public UpdateState? Current() => store.Updates() is { Enabled: true } state ? state : null;

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        try
        {
            while (true)
            {
                try
                {
                    if (Due(store.Updates()))
                        await CheckAsync(cancellationToken);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    log(e is CollectorException ? e.Message : $"The update check failed ({e.GetType().Name}).");
                }
                await Task.Delay(Poll, time, cancellationToken);
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    // A time in the future means that the clock was changed.
    internal bool Due(UpdateState state) => state.Enabled &&
        (state.AttemptedAt is not { } last || (time.GetUtcNow() - last).Duration() >= Interval + spread);

    // Checks both products now. Returns the new state and the problems. A failure for one product
    // does not affect the other.
    public async Task<(UpdateState State, IReadOnlyList<string> Problems)> CheckAsync(CancellationToken cancellationToken)
    {
        await gate.WaitAsync(cancellationToken);
        try
        {
            var now = time.GetUtcNow();
            string[] products = [UpdateManifest.Collector, UpdateManifest.FastAcme];
            var found = new Dictionary<string, UpdateManifest>();
            var problems = new List<string>();
            foreach (var product in products)
            {
                string name = product == UpdateManifest.Collector ? "FastACME Collector" : "FastACME";
                try
                {
                    found.Add(product, await (fetch ?? FetchLatestAsync)(product, cancellationToken));
                }
                catch (HttpRequestException e) when (e.StatusCode == HttpStatusCode.NotFound)
                {
                    problems.Add($"The latest {name} release has no update information.");
                }
                catch (Exception e) when (e is HttpRequestException or UpdateManifestException or IOException ||
                    (e is OperationCanceledException && !cancellationToken.IsCancellationRequested))
                {
                    string reason = Protocol.Printable(e is OperationCanceledException ? "The request timed out."
                        : e.Message.ReplaceLineEndings(" "));
                    problems.Add($"The update check for {name} failed: {reason}");
                }
            }

            UpdateState before = new();
            var after = store.ChangeUpdates(state =>
            {
                before = state;
                state = state with { AttemptedAt = now };
                foreach (var product in products)
                {
                    var previous = state.Product(product);
                    state = state.With(product, found.TryGetValue(product, out var manifest)
                        ? previous.With(manifest, now) : previous with { Failed = true });
                }
                return state;
            });
            foreach (var problem in problems)
                log(problem);
            LogNew(before, after);
            return (after, problems);
        }
        finally
        {
            gate.Release();
        }
    }

    // One line for each new release that concerns this collector or one of its hosts.
    private void LogNew(UpdateState before, UpdateState after)
    {
        if (after.Collector?.Latest != before.Collector?.Latest &&
            after.For(UpdateManifest.Collector, Installed) is { } collector)
            log($"{collector.Title} is available. This collector runs {Installed}. See {collector.Notes}");
        if (after.FastAcme?.Latest != before.FastAcme?.Latest && store.OutdatedHosts(after) is { Count: > 0 } hosts)
        {
            var update = hosts.Select(host => host.Update).MaxBy(u => u.Security)!;
            log($"{update.Title} is available. {hosts.Count} {(hosts.Count == 1 ? "host runs" : "hosts run")} " +
                $"an older version. See {update.Notes}");
        }
    }

    private static HttpClient CreateClient()
    {
        var client = new HttpClient
        {
            Timeout = TimeSpan.FromSeconds(15),
            MaxResponseContentBufferSize = UpdateManifest.MaxManifestBytes
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd($"FastACME-Collector/{UpdateState.InstalledCollector}");
        return client;
    }

    private static Task<UpdateManifest> FetchLatestAsync(string product, CancellationToken cancellationToken) =>
        FetchAsync(product, null, cancellationToken);

    // Downloads and verifies the manifest of one release, or of the latest one.
    internal static async Task<UpdateManifest> FetchAsync(string product, Version? version, CancellationToken cancellationToken)
    {
        string address = $"{UpdateManifest.Releases(product)}/" + (version == null ? "latest/download/" : $"download/v{version}/");
        byte[] manifest = await Client.GetByteArrayAsync(address + UpdateManifest.FileName, cancellationToken);
        byte[] signature = await Client.GetByteArrayAsync(address + UpdateManifest.SignatureName, cancellationToken);
        return UpdateManifest.Verify(manifest, signature, product);
    }
}
