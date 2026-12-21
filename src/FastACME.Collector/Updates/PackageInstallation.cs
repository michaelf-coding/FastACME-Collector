using System.Text.Json;
using FastACME.Collector;

namespace FastACME.Updates;

// A request to install a release. Requests of the collector service come from the state folder. They can
// only name a version, and the update service accepts it only when it is the latest signed release.
internal sealed record UpdateRequest(string Id, string? Version, DateTimeOffset RequestedAt, bool Rollback = false);

internal enum UpdateOutcome
{
    /// <summary>The update service is working on the request.</summary>
    Running,
    Updated,
    /// <summary>Nothing was changed.</summary>
    Refused,
    /// <summary>The new version did not work and the previous one is running again.</summary>
    Restored,
    /// <summary>An administrator went back to the previous version.</summary>
    RolledBack,
    /// <summary>Neither version could be installed.</summary>
    Broken
}

// What the update service did with a request. Written by the update service only.
internal sealed record UpdateResult(string RequestId, UpdateOutcome Outcome, string From, string? To, DateTimeOffset At,
    string? Reason = null);

// Text files that describe an update. Every write replaces the whole file.
internal static class UpdateFiles
{
    private const int MaxBytes = 4096;

    public static byte[] Serialize<T>(T value) => JsonSerializer.SerializeToUtf8Bytes(value, JsonSerializerOptions.Web);

    // Returns null for a file that is missing, damaged or not a regular file.
    public static T? Read<T>(string path) where T : class
    {
        try
        {
            var file = new FileInfo(path);
            if (!file.Exists || file.Attributes.HasFlag(FileAttributes.ReparsePoint) || file.Length is 0 or > MaxBytes)
                return null;
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var content = new byte[MaxBytes];
            int length = stream.ReadAtLeast(content, MaxBytes, throwOnEndOfStream: false);
            return JsonSerializer.Deserialize<T>(content.AsSpan(0, length), JsonSerializerOptions.Web);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }

    public static void Write<T>(string path, T value)
    {
        string temporary = path + ".tmp";
        using (var stream = new FileStream(temporary, FileMode.Create, FileAccess.Write))
        {
            stream.Write(Serialize(value));
            stream.Flush(flushToDisk: true);
        }
        File.Move(temporary, path, overwrite: true);
    }
}

// An installation from the Debian package or the Windows installer. Both contain a file that names the
// kind of package. Archives and local builds have no such file and are updated manually.
internal sealed record PackageInstallation(string Kind, string Program, string Home)
{
    public const string Debian = "deb", Windows = "installer";
    public const string Marker = "install-kind";

    // Holds the packages, the progress and a copy of the program that runs during an update. Only root or
    // administrators can change it. The collector service can read the result.
    private const string DebianHome = "/var/lib/fastacme-collector-update", WindowsHome = "updates";
    private const string UpdaterFolder = "updater", PackageFolder = "packages";

    public string Updater => Path.Combine(Home, UpdaterFolder);
    public string Packages => Path.Combine(Home, PackageFolder);
    public string ResultFile => Path.Combine(Home, "result.json");
    public string RequestFile => Path.Combine(Home, "request.json");
    public string PreviousFile => Path.Combine(Home, "previous.json");
    public string JournalFile => Path.Combine(Home, "in-progress.json");

    public static PackageInstallation? Current { get; } = Detect(AppContext.BaseDirectory);

    // The updater runs from a copy of the program, which contains the same file.
    internal static PackageInstallation? Detect(string folder)
    {
        string program = Path.TrimEndingDirectorySeparator(Path.GetFullPath(folder));
        string marker = Path.Combine(program, Marker);
        if (!File.Exists(marker))
            return null;
        string? parent = Path.GetDirectoryName(program);
        switch (File.ReadAllText(marker).Trim())
        {
            case Debian when OperatingSystem.IsLinux():
                return new(Debian, "/opt/fastacme-collector", DebianHome);
            case Windows when OperatingSystem.IsWindows():
                if (Path.GetFileName(program) == UpdaterFolder && Path.GetFileName(parent) == WindowsHome)
                    program = Path.GetDirectoryName(parent)!;
                return new(Windows, program, Path.Combine(program, WindowsHome));
            default:
                return null;
        }
    }

    public UpdateResult? Result() => UpdateFiles.Read<UpdateResult>(ResultFile);
}
