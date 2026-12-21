using System.Net.Http.Headers;
using System.Text.Json;

namespace FastACME.Collector.Alerts;

// Reads the latest release tag from GitHub at most once a day. Only used when the update check is
// turned on, because it is the collector's only outbound request besides email.
internal sealed class GitHubReleases(TimeProvider time, string currentVersion) : IUpdateSource
{
    public const string Endpoint = "https://api.github.com/repos/michaelf-coding/FastACME-Collector/releases/latest";
    private static readonly TimeSpan Period = TimeSpan.FromHours(24);
    private static readonly HttpClient Client = new() { Timeout = TimeSpan.FromSeconds(15) };
    private DateTimeOffset? checkedAt;
    private string? latest;

    public async Task<string?> LatestAsync(CancellationToken cancellationToken)
    {
        var now = time.GetUtcNow();
        if (checkedAt is { } last && now - last < Period)
            return latest;
        checkedAt = now;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, Endpoint);
            request.Headers.UserAgent.Add(new ProductInfoHeaderValue("FastACME-Collector", currentVersion));
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
            using var response = await Client.SendAsync(request, cancellationToken);
            if (!response.IsSuccessStatusCode || response.Content.Headers.ContentLength > 1_048_576)
                return latest;
            using var document = await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync(
                cancellationToken), cancellationToken: cancellationToken);
            if (document.RootElement.TryGetProperty("tag_name", out var tag) &&
                tag.GetString() is { } name && ParseTag(name) is { } version)
                latest = version;
        }
        catch (Exception e) when (e is HttpRequestException or JsonException or InvalidOperationException)
        {
        }
        return latest;
    }

    // Accepts tags such as v1.4.0 and returns 1.4.0.
    internal static string? ParseTag(string tag)
    {
        string text = tag.StartsWith('v') ? tag[1..] : tag;
        return Version.TryParse(text, out var version) && version.Build >= 0 && version.Revision < 0 &&
            text.Length <= 20 ? version.ToString(3) : null;
    }
}
