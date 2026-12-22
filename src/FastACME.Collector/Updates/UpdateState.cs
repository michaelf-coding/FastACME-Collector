using System.Reflection;

namespace FastACME.Updates;

/// <summary>A release that is newer than an installed version.</summary>
/// <param name="Security">This release, or one between it and the installed version, fixes a security problem.</param>
internal sealed record AvailableUpdate(string Product, Version Version, bool Security, string? InstallBlocked = null)
{
    public string Title => $"{(Product == UpdateManifest.Collector ? "FastACME Collector" : "FastACME")} {Version}" +
        (Security ? " (security release)" : "");
    public string Notes => $"{UpdateManifest.Releases(Product)}/tag/v{Version}";
}

// How installed copies may update to a release. Requires is the oldest version of the other product
// that works with it.
internal sealed record ReleaseRules(bool OneClick, bool RollbackSafe, string MinUpdateFrom, string? Requires = null)
{
    public static ReleaseRules From(UpdateManifest manifest) => new(manifest.OneClick, manifest.RollbackSafe,
        manifest.MinUpdateFrom.ToString(), manifest.Requires.FirstOrDefault(entry => entry.Key != manifest.Product).Value?.ToString());

    // The dashboard and command use cached rules. The worker repeats this with the signed manifest.
    public static string? CollectorInstallBlocked(Version latest, Version current, ReleaseRules? rules)
    {
        if (latest <= current)
            return $"FastACME Collector {current} is the latest release.";
        if (rules == null || !UpdateManifest.TryParseVersion(rules.MinUpdateFrom, out var minimum))
            return "The conditions of the latest release are not known. Check for updates again.";
        if (!rules.OneClick || !rules.RollbackSafe)
            return $"FastACME Collector {latest} needs manual steps.";
        if (current < minimum)
            return $"Update to {minimum} first. FastACME Collector {latest} cannot be installed directly over this version.";
        return null;
    }
}

// What the checks found for one product. The versions never decrease, so an old manifest cannot
// hide a newer release. Rules belong to the latest version.
internal sealed record ProductState(DateTimeOffset? CheckedAt = null, string? Latest = null, string? LatestSecurity = null,
    ReleaseRules? Rules = null, bool Failed = false)
{
    public ProductState With(UpdateManifest manifest, DateTimeOffset now)
    {
        string latest = Highest(Latest, manifest.Version);
        return new(now, latest, manifest.Security ? Highest(LatestSecurity, manifest.Version) : LatestSecurity,
            latest != manifest.Version.ToString() ? Rules : ReleaseRules.From(manifest));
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

    // Older files have only timestamps. The flag also covers two attempts at the same clock reading.
    public bool CheckFailed(string product)
    {
        var result = Product(product);
        return result.Failed || (AttemptedAt != null && result.CheckedAt != AttemptedAt);
    }

    // The update for an installed version, or null when it is current or cannot be compared.
    public AvailableUpdate? For(string product, string? installed)
    {
        var state = Product(product);
        if (Newer(state.Latest, installed) is not { } latest)
            return null;
        string? blocked = null;
        if (product == UpdateManifest.Collector)
            blocked = CheckFailed(product) ? "The last Collector check failed. Check for updates again."
                : !UpdateManifest.TryParseVersion(installed, out var current) ? $"Version {installed} is not a release. Install the package manually."
                : ReleaseRules.CollectorInstallBlocked(latest, current, state.Rules);
        return new(product, latest, Newer(state.LatestSecurity, installed) != null, blocked);
    }

    // A stable release supersedes its own prereleases, such as 1.4.0 and 1.4.0-rc.1.
    private static Version? Newer(string? release, string? installed) =>
        UpdateManifest.TryParseVersion(release, out var latest) &&
        UpdateManifest.TryParseVersion(installed?.Split('-')[0], out var current) &&
        (latest > current || (latest == current && installed!.Contains('-'))) ? latest : null;
}
