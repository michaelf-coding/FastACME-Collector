using System.Security.Cryptography.X509Certificates;

namespace FastACME.Collector;

// Decides when a certificate counts as close to its expiry. FastACME renews when 30% of the lifetime is
// left, so a period such as 30 days is limited to the last quarter of a known lifetime. Certificates
// that are renewed on schedule then never reach it, whatever their lifetime is.
internal static class Expiry
{
    public static bool Within(this TimeSpan period, DateTimeOffset expiresAt, DateTimeOffset now, TimeSpan? lifetime) =>
        expiresAt - now <= (lifetime / 4 is { } quarter && quarter < period ? quarter : period);

    // Reports carry no issue date. A successful latest renewal is the closest known time. It can be later
    // than the issue date, never earlier. After a failed attempt the lifetime is unknown.
    public static TimeSpan? Lifetime(this CertificateRow row) =>
        row.LastRenewal is { Status: "succeeded" } last && last.At < row.ExpiresAt ? row.ExpiresAt - last.At : null;

    public static TimeSpan Lifetime(this X509Certificate2 certificate) =>
        certificate.NotAfter - certificate.NotBefore;
}
