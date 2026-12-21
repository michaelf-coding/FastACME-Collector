using System.Reflection;

namespace FastACME.Updates;

/// <summary>A release that is newer than an installed version.</summary>
/// <param name="Security">This release, or one between it and the installed version, fixes a security problem.</param>
internal sealed record AvailableUpdate(string Product, Version Version, bool Security)
{
    public string Title => $"{(Product == UpdateManifest.Collector ? "FastACME Collector" : "FastACME")} {Version}" +
        (Security ? " (security release)" : "");
    public string Notes => $"{UpdateManifest.Releases(Product)}/tag/v{Version}";
}

// How installed copies may update to a release. Requires is the oldest version of the other product
// that works with it.
internal sealed record ReleaseRules(bool OneClick, bool RollbackSafe, string MinUpdateFrom, string? Requires = null);

// What the checks found for one product. The versions never decrease, so an old manifest cannot
// hide a newer release. Rules belong to the latest version.
internal sealed record ProductState(DateTimeOffset? CheckedAt = null, string? Latest = null, string? LatestSecurity = null,
    ReleaseRules? Rules = null)
{
    public ProductState With(UpdateManifest manifest, DateTimeOffset now)
    {
        string latest = Highest(Latest, manifest.Version);
        return new(now, latest, manifest.Security ? Highest(LatestSecurity, manifest.Version) : LatestSecurity,
            latest != manifest.Version.ToString() ? Rules : new(manifest.OneClick, manifest.RollbackSafe,
                manifest.MinUpdateFrom.ToString(), manifest.Requires.FirstOrDefault(entry => entry.Key != manifest.Product).Value?.ToString()));
    }

    private static string Highest(string? known, Version version) =>
        (UpdateManifest.TryParseVersion(known, out var parsed) && parsed > version ? parsed : version).ToString();
}

// The setting and the result of the daily update check. The result only informs people. An
// installation has to verify the manifest again.
internal sealed record UpdateState(bool Enabled = true, DateTimeOffset? AttemptedAt = null,
    ProductState? Collector = null, ProductState? FastAcme = null)
{
    public static string InstalledCollector { get; } = typeof(UpdateState).Assembly
        .GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion.Split('+')[0];

    public ProductState Product(string product) =>
        (product == UpdateManifest.Collector ? Collector : FastAcme) ?? new();

    public UpdateState With(string product, ProductState state) =>
        product == UpdateManifest.Collector ? this with { Collector = state } : this with { FastAcme = state };

    // The update for an installed version, or null when it is current or cannot be compared.
    public AvailableUpdate? For(string product, string? installed)
    {
        var state = Product(product);
        return Newer(state.Latest, installed) is { } latest
            ? new(product, latest, Newer(state.LatestSecurity, installed) != null) : null;
    }

    // A stable release supersedes its own prereleases, such as 1.4.0 and 1.4.0-rc.1.
    private static Version? Newer(string? release, string? installed) =>
        UpdateManifest.TryParseVersion(release, out var latest) &&
        UpdateManifest.TryParseVersion(installed?.Split('-')[0], out var current) &&
        (latest > current || (latest == current && installed!.Contains('-'))) ? latest : null;
}
