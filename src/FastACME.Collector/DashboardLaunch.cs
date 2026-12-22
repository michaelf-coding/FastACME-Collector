namespace FastACME.Collector;

// Shared by setup and the standalone Windows tray. A configured DNS origin takes precedence
// over the local listener. Callers append their own page path.
internal static class DashboardLaunch
{
    public const string RegistryPath = @"SOFTWARE\FastACME\Collector";
    public const string RegistryValue = "DashboardOrigin";

    public static string Resolve(string? origin, string listener) => NormalizeOrigin(origin) ?? listener.TrimEnd('/');

    public static string? NormalizeOrigin(string? address)
    {
        if (!Uri.TryCreate(address, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps ||
            uri.UserInfo.Length > 0 || uri.PathAndQuery != "/" || uri.Fragment.Length > 0 ||
            uri.HostNameType != UriHostNameType.Dns)
            return null;
        return $"https://{uri.IdnHost.ToLowerInvariant()}{(uri.IsDefaultPort ? "" : $":{uri.Port}")}";
    }
}
