using System.Diagnostics;
using FastACME.Collector;

namespace FastACME.Updates;

// The update command. People use it to install an update or to go back. The update service uses it with
// --run, which copies the program first, because the package replaces the installed files.
internal static class UpdateCommand
{
    public const string Usage = """
          update [--yes] [--data PATH]             Install the latest Collector release
          update --status [--data PATH]            Show update progress or the latest result
          update --rollback [--yes] [--data PATH]  Restore the version that the last update replaced
        """;

    private static readonly TimeSpan DownloadLimit = TimeSpan.FromMinutes(20), StartLimit = TimeSpan.FromSeconds(30);
    private static TextReader? InteractiveInput => Console.IsInputRedirected ? null : Console.In;

    public static async Task<int> RunAsync(string[] args)
    {
        var flags = new HashSet<string>();
        string? data = null;
        int parent = 0;
        for (int i = 0; i < args.Length; ++i)
        {
            switch (args[i])
            {
                case "--yes" or "--status" or "--rollback" or "--run" or "--windows-service" when flags.Add(args[i]):
                    break;
                case "--data" when data == null && ++i < args.Length && args[i].Length > 0 && !args[i].StartsWith('-'):
                    data = args[i];
                    break;
                case "--wait" when parent == 0 && ++i < args.Length && int.TryParse(args[i], out parent) && parent > 0:
                    break;
                default:
                    throw Options.InvalidArguments();
            }
        }
        bool run = flags.Contains("--run");
        if ((run && (data != null || flags.Any(flag => flag is not ("--run" or "--windows-service")))) ||
            (!run && (parent != 0 || flags.Contains("--windows-service"))) ||
            (flags.Contains("--status") && flags.Count > 1))
            throw Options.InvalidArguments();

        var installation = PackageInstallation.Current ?? throw new CollectorException(
            "This copy was not installed from the Debian package or the Windows installer. " +
            "See docs/deployment.md to update it manually.");
        if (run)
            return await Run(installation, parent, flags.Contains("--windows-service"));

        var store = new CollectorStore(Options.LocalDirectory(data ?? Options.DefaultData()));
        if (flags.Contains("--status"))
        {
            Console.WriteLine(Status(new UpdateRequests(store, installation, TimeProvider.System)));
            return 0;
        }
        return flags.Contains("--rollback") ? await Rollback(installation, flags.Contains("--yes"))
            : await Update(installation, store, flags.Contains("--yes"));
    }

    internal static string Status(UpdateRequests requests)
    {
        var progress = requests.Progress();
        return progress.Result is { } result ? $"{result.At:u} {progress.Description}" : progress.Description;
    }

    // Validate the result before asking for confirmation, including when --yes was given.
    internal static AvailableUpdate? CheckUpdate(UpdateState state, string installed, IReadOnlyList<string> problems)
    {
        // A problem with the other product is not a reason to stop.
        if (state.CheckFailed(UpdateManifest.Collector))
            throw new CollectorException(string.Join(Environment.NewLine, problems));
        var update = state.For(UpdateManifest.Collector, installed);
        if (update?.InstallBlocked is { } reason)
            throw new CollectorException($"{reason} See {update.Notes}");
        return update;
    }

    private static async Task<int> Update(PackageInstallation installation, CollectorStore store, bool confirmed)
    {
        store.Settings();
        var checker = new UpdateChecker(store, TimeProvider.System, _ => { });
        var (state, problems) = await checker.CheckAsync(CancellationToken.None);
        if (CheckUpdate(state, checker.Installed, problems) is not { } update)
        {
            Console.WriteLine($"FastACME Collector {checker.Installed} is the latest release.");
            return 0;
        }
        Console.WriteLine($"Installed version: {checker.Installed}");
        Console.WriteLine($"New version: {update.Version}{(update.Security ? " (security release)" : "")}");
        Console.WriteLine($"Release notes: {update.Notes}");
        if (!ConfirmUpdate(update, confirmed, InteractiveInput, Console.Out))
            return 1;
        var request = store.RequestUpdate(update.Version.ToString(), checker.Installed);
        if (OperatingSystem.IsWindows() && !WindowsHost.StartUpdateService())
            throw new CollectorException("The update service did not start. Use an elevated prompt.");
        return await Follow(installation, request);
    }

    private static async Task<int> Rollback(PackageInstallation installation, bool confirmed)
    {
        if (!Environment.IsPrivilegedProcess)
            throw new CollectorException(OperatingSystem.IsWindows() ? "Use an elevated prompt." : "Run this command as root.");
        if (UpdateFiles.Read<PreviousVersion>(installation.PreviousFile) is not { } previous ||
            previous.ReplacedBy != UpdateState.InstalledCollector)
            throw new CollectorException("There is no previous version to restore.");
        if (!Confirm($"Restore FastACME Collector {previous.Version} and remove {previous.ReplacedBy}?", confirmed,
            InteractiveInput, Console.Out))
            return 1;
        var request = new UpdateRequest(Guid.NewGuid().ToString("N"), previous.Version, DateTimeOffset.UtcNow,
            Rollback: true, From: previous.ReplacedBy);
        using (installation.TryLock() ?? throw new CollectorException("Another update is running."))
        {
            if (UpdateFiles.Read<UpdateRequest>(installation.RequestFile) is { } pending &&
                (request.RequestedAt - pending.RequestedAt).Duration() < SelfUpdater.RequestAge)
                throw new CollectorException("A rollback has already been requested. Check update --status.");
            UpdateFiles.Write(installation.RequestFile, request);
        }
        bool started = OperatingSystem.IsWindows() ? WindowsHost.StartUpdateService()
            : (await PackageHost.Run(DebianHost.Systemctl, ["start", "--no-block", DebianHost.UpdateService], StartLimit)).ExitCode == 0;
        if (!started)
        {
            using var guard = installation.TryLock();
            if (guard != null && UpdateFiles.Read<UpdateRequest>(installation.RequestFile)?.Id == request.Id)
                File.Delete(installation.RequestFile);
            throw new CollectorException("The update service did not start.");
        }
        return await Follow(installation, request);
    }

    internal static bool ConfirmUpdate(AvailableUpdate update, bool confirmed, TextReader? input, TextWriter output)
    {
        output.WriteLine($"Warning: {UpdateWarnings.Collector}");
        return Confirm($"Install FastACME Collector {update.Version}?", confirmed, input, output);
    }

    private static bool Confirm(string question, bool confirmed, TextReader? input, TextWriter output)
    {
        if (confirmed)
            return true;
        if (input == null)
            throw new CollectorException("Add --yes to continue without a prompt.");
        output.Write($"{question} [y/N] ");
        return input.ReadLine()?.Trim().ToLowerInvariant() is "y" or "yes";
    }

    // Waits for the update service. On Windows this program has to end first, because setup cannot replace
    // a program that is running.
    private static async Task<int> Follow(PackageInstallation installation, UpdateRequest request)
    {
        if (OperatingSystem.IsWindows())
        {
            Console.WriteLine("The update has started and takes a few minutes. The dashboard is not available for a part of it.");
            Console.WriteLine("Show the result with: FastACME.Collector.exe update --status");
            return 0;
        }
        Console.WriteLine("The update service is working. This takes a few minutes.");
        while (true)
        {
            var progress = UpdateProgress.Read(installation, request, DateTimeOffset.UtcNow, followRequest: true);
            if (progress.Stage == UpdateStage.Finished)
            {
                Console.WriteLine(progress.Description);
                return progress.Result!.Outcome is UpdateOutcome.Updated or UpdateOutcome.RolledBack ? 0 : 1;
            }
            if (!progress.Active)
                throw new CollectorException($"{progress.Description} Check it with: journalctl -u {DebianHost.UpdateService}");
            await Task.Delay(TimeSpan.FromMilliseconds(500));
        }
    }

    // The entry point of the update service, first in the installed program and then in the copy.
    private static async Task<int> Run(PackageInstallation installation, int parent, bool service)
    {
        if (!Environment.IsPrivilegedProcess)
            throw new CollectorException("Only the update service uses this option.");
        string current = Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory);
        bool copy = current.Equals(installation.Updater, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
        string? problem = ProgramFolder.Problem(installation);
        // With a problem nothing is copied or installed. The request is refused with the reason.
        Task<int> Work() => copy || problem != null ? RunUpdater(installation, parent, problem)
            : StartCopy(installation, wait: !OperatingSystem.IsWindows());
        return OperatingSystem.IsWindows() && service && !copy ? WindowsService.Run(Work) : await Work();
    }

    private static async Task<int> RunUpdater(PackageInstallation installation, int parent, string? problem)
    {
        WindowsService.Started();
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(installation.Home);
            var log = new ServiceLog(installation.Home, name: "update");
            Console.SetOut(log);
            Console.SetError(log);
            WaitForExit(parent);
        }
        string data = (OperatingSystem.IsWindows()
            ? Environment.GetEnvironmentVariable(Options.DataVariable, EnvironmentVariableTarget.Machine) : null)
            ?? (OperatingSystem.IsWindows() ? Options.DefaultData() : "/var/lib/fastacme-collector");
        IUpdateHost host = OperatingSystem.IsWindows() ? new WindowsHost(installation, data) : new DebianHost(installation, data);
        var updater = new SelfUpdater(installation, host, new GitHubReleases(), Console.WriteLine, TimeProvider.System,
            UpdateState.InstalledCollector, problem);
        // Undoing an interrupted update is a success for the service that does it.
        bool recovery = File.Exists(installation.JournalFile);
        using var limit = new CancellationTokenSource(DownloadLimit);
        var result = await updater.RunAsync(new CollectorStore(data).UpdateRequested, limit.Token);
        return (result == null && problem == null) || result?.Outcome is UpdateOutcome.Updated or UpdateOutcome.RolledBack ||
            (recovery && result?.Outcome == UpdateOutcome.Restored) ? 0 : 1;
    }

    private static async Task<int> StartCopy(PackageInstallation installation, bool wait)
    {
        WindowsService.Started();
        // An interrupted update continues with the copy that started it. The installed files may be incomplete.
        if (!File.Exists(installation.JournalFile))
            Copy(installation);
        var start = new ProcessStartInfo(Path.Combine(installation.Updater, Path.GetFileName(Environment.ProcessPath!)))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = installation.Home
        };
        foreach (var argument in new[] { "update", "--run" })
            start.ArgumentList.Add(argument);
        if (!wait)
        {
            start.ArgumentList.Add("--wait");
            start.ArgumentList.Add(Environment.ProcessId.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        using var process = Process.Start(start)!;
        if (!wait)
            return 0;
        await process.WaitForExitAsync();
        return process.ExitCode;
    }

    private static void Copy(PackageInstallation installation)
    {
        if (Directory.Exists(installation.Updater))
            Directory.Delete(installation.Updater, recursive: true);
        Directory.CreateDirectory(installation.Updater);
        foreach (var entry in new DirectoryInfo(installation.Program).EnumerateFileSystemInfos())
        {
            if (entry.FullName == installation.Home)
                continue;
            if (entry is FileInfo file)
                file.CopyTo(Path.Combine(installation.Updater, file.Name));
            else
                foreach (var child in ((DirectoryInfo)entry).EnumerateFiles("*", SearchOption.AllDirectories))
                {
                    string target = Path.Combine(installation.Updater, Path.GetRelativePath(installation.Program, child.FullName));
                    Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                    child.CopyTo(target);
                }
        }
    }

    private static void WaitForExit(int process)
    {
        if (process == 0)
            return;
        try
        {
            Process.GetProcessById(process).WaitForExit(TimeSpan.FromMinutes(1));
        }
        catch (ArgumentException)
        {
            // It has ended.
        }
    }
}
