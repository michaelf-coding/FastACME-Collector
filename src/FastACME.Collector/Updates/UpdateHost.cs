using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using FastACME.Collector;

namespace FastACME.Updates;

// Releases on GitHub. Every manifest is verified against the release keys in this program.
internal sealed class GitHubReleases : IReleaseSource
{
    private static readonly HttpClient Client = CreateClient();

    private static HttpClient CreateClient()
    {
        // The caller limits the whole download.
        var client = new HttpClient { Timeout = Timeout.InfiniteTimeSpan };
        client.DefaultRequestHeaders.UserAgent.ParseAdd($"FastACME-Collector/{UpdateState.InstalledCollector}");
        return client;
    }

    public Task<UpdateManifest> Manifest(Version? version, CancellationToken cancellationToken) =>
        UpdateChecker.FetchAsync(UpdateManifest.Collector, version, cancellationToken);

    public async Task<Stream> Open(Version version, UpdateFile file, CancellationToken cancellationToken)
    {
        var response = await Client.GetAsync($"{UpdateManifest.Releases(UpdateManifest.Collector)}/download/v{version}/{file.Name}",
            HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadAsStreamAsync(cancellationToken);
    }
}

// What both platforms share. The data directory is the one of the installed service.
internal abstract class PackageHost(PackageInstallation installation, string data) : IUpdateHost
{
    private static readonly TimeSpan CommandLimit = TimeSpan.FromMinutes(1);
    protected static readonly TimeSpan InstallLimit = TimeSpan.FromMinutes(10);

    protected PackageInstallation Installation => installation;

    public abstract bool ServiceRunning();
    public abstract Task Install(string package, CancellationToken cancellationToken);
    public virtual void BeforeChanges() { }
    public virtual void AfterChanges() { }

    public RunningCollector? Running() =>
        UpdateFiles.Read<RunningCollector>(Path.Combine(data, StateFiles.State, CollectorStore.RunningFile));

    public async Task<string?> InstalledVersion(CancellationToken cancellationToken)
    {
        string program = Path.Combine(installation.Program, OperatingSystem.IsWindows() ? "FastACME.Collector.exe" : "FastACME.Collector");
        try
        {
            var (exitCode, output) = await Run(program, ["--version"], CommandLimit, cancellationToken: cancellationToken);
            return exitCode == 0 ? output.Trim() : null;
        }
        catch (UpdateFailure)
        {
            return null;
        }
    }

    protected static bool Succeeds(string program, params string[] arguments)
    {
        try
        {
            return Run(program, arguments, CommandLimit).GetAwaiter().GetResult().ExitCode == 0;
        }
        catch (UpdateFailure)
        {
            return false;
        }
    }

    // Runs a program and returns its exit code and output.
    protected internal static async Task<(int ExitCode, string Output)> Run(string program, IEnumerable<string> arguments, TimeSpan limit,
        IReadOnlyDictionary<string, string>? environment = null, CancellationToken cancellationToken = default)
    {
        var start = new ProcessStartInfo(program, arguments)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        foreach (var (name, value) in environment ?? new Dictionary<string, string>())
            start.Environment[name] = value;
        try
        {
            using var process = Process.Start(start) ?? throw new UpdateFailure($"{program} did not start.");
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(limit);
            process.StandardInput.Close();
            var output = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var error = process.StandardError.ReadToEndAsync(timeout.Token);
            try
            {
                await process.WaitForExitAsync(timeout.Token);
                return (process.ExitCode, await output + await error);
            }
            catch (OperationCanceledException)
            {
                process.Kill(entireProcessTree: true);
                throw new UpdateFailure($"{Path.GetFileName(program)} did not finish in time.");
            }
        }
        catch (Win32Exception e)
        {
            throw new UpdateFailure($"{Path.GetFileName(program)} did not start. {e.Message}");
        }
    }

    protected static string Tail(string output) =>
        string.Join(' ', output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).TakeLast(3));
}

// The Debian package. The boot unit fastacme-collector-update-recovery.service undoes an interrupted update.
internal sealed class DebianHost(PackageInstallation installation, string data) : PackageHost(installation, data)
{
    public const string Service = "fastacme-collector.service", UpdateService = "fastacme-collector-update.service";
    public const string Systemctl = "/usr/bin/systemctl";

    private static readonly Dictionary<string, string> Quiet = new()
    {
        ["DEBIAN_FRONTEND"] = "noninteractive",
        // The package scripts restart the collector. Nothing else on the system is affected.
        ["NEEDRESTART_SUSPEND"] = "1"
    };

    public override bool ServiceRunning() => Succeeds(Systemctl, "is-active", "--quiet", Service);

    public override async Task Install(string package, CancellationToken cancellationToken)
    {
        // An installation that was cut off has to be completed first. Without one, this does nothing.
        await Run("/usr/bin/dpkg", ["--force-confold", "--configure", "-a"], InstallLimit, Quiet, cancellationToken);
        var (exitCode, output) = await Run("/usr/bin/apt-get", ["install", "-y", "--allow-downgrades", "--reinstall",
            "-o", "DPkg::Lock::Timeout=300", "-o", "Dpkg::Options::=--force-confold", package], InstallLimit, Quiet, cancellationToken);
        if (exitCode != 0)
            throw new UpdateFailure($"apt-get failed with exit code {exitCode}. {Tail(output)}");
    }
}

// The Windows installer. A scheduled task, which exists only during an update, undoes an interrupted one
// after a restart of Windows.
internal sealed class WindowsHost(PackageInstallation installation, string data) : PackageHost(installation, data)
{
    public const string UpdateService = "FastACMECollectorUpdate";
    private const string RecoveryTask = "FastACME Collector update recovery";

    private static string System32(string program) => Path.Combine(Environment.SystemDirectory, program);

    public override bool ServiceRunning()
    {
        // Only the state can have this value. The names of the fields depend on the display language.
        var (exitCode, output) = Run(System32("sc.exe"), ["query", FolderTrust.ServiceName], TimeSpan.FromSeconds(30)).GetAwaiter().GetResult();
        return exitCode == 0 && System.Text.RegularExpressions.Regex.IsMatch(output, @"^[^:]+:\s*4\s",
            System.Text.RegularExpressions.RegexOptions.Multiline);
    }

    public override async Task Install(string package, CancellationToken cancellationToken)
    {
        string log = Path.Combine(Installation.Home, "setup.log");
        var (exitCode, _) = await Run(package, ["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", $"/LOG={log}"], InstallLimit,
            cancellationToken: cancellationToken);
        if (exitCode != 0)
            throw new UpdateFailure($"Setup failed with exit code {exitCode}. See {log}");
    }

    public override void BeforeChanges()
    {
        string program = Path.Combine(Installation.Updater, "FastACME.Collector.exe");
        if (!Succeeds(System32("schtasks.exe"), "/create", "/f", "/tn", RecoveryTask, "/sc", "onstart", "/ru", "SYSTEM",
            "/rl", "highest", "/tr", $"\"{program}\" update --run"))
            throw new UpdateFailure("The recovery task could not be created.");
    }

    public override void AfterChanges() => Succeeds(System32("schtasks.exe"), "/delete", "/f", "/tn", RecoveryTask);

    public static bool StartUpdateService() => Succeeds(System32("sc.exe"), "start", UpdateService);
}
