using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using FastACME.Collector;
using FastACME.Updates;

// Windows service support, the service log and the names shared with the installers.
internal static class ServiceTests
{
    public static void Run(string directory)
    {
        TrayTests.Run(Path.Combine(directory, "tray"));
        Names(directory);
        Arguments(directory);
        Log(Directory.CreateDirectory(Path.Combine(directory, "logs")).FullName);
        if (OperatingSystem.IsWindows())
        {
            Access(Directory.CreateDirectory(Path.Combine(directory, "access")).FullName);
            Program(Directory.CreateDirectory(Path.Combine(directory, "program")));
        }
    }

    private static void Check(bool passed, string name) => Test.Check(passed, name);

    private static void Reject(Action operation, string name) => Test.Reject(operation, name);

    private static string Resource(string name)
    {
        using var stream = typeof(ServiceTests).Assembly.GetManifestResourceStream(name)!;
        return new StreamReader(stream).ReadToEnd();
    }

    private static void Names(string directory)
    {
        // Windows derives a service account identifier from the SHA-1 hash of the upper-case name.
        byte[] hash = SHA1.HashData(Encoding.Unicode.GetBytes(FolderTrust.ServiceName.ToUpperInvariant()));
        string derived = "S-1-5-80-" + string.Join('-', Enumerable.Range(0, 5).Select(i => BitConverter.ToUInt32(hash, i * 4)));
        Check(BitConverter.IsLittleEndian && derived == FolderTrust.ServiceAccount, "service account identifier");

        string installer = Resource("installer.iss");
        Check(installer.Contains($"#define ServiceName \"{FolderTrust.ServiceName}\"") &&
            installer.Contains("--windows-service") && installer.Contains("service-access --data") &&
            installer.Contains($"ValueName: \"{Options.DataVariable}\"") &&
            installer.Contains($"#define FolderRefusedExitCode \"{ProgramFolder.ExitCode}\""), "installer uses the collector's names");
        Check(installer.Contains("#define SetupNeededExitCode \"3\"") && installer.Contains("setup --check --data") &&
            Resource("debian-postinst").Contains("setup --check --data") && Resource("tray-actions.cs").Contains($"\"{DashboardSite.SetupLinkPath}\"") &&
            Options.Parse(["setup", "--check", "--data", directory]).Check, "installers and tray use the setup command");
        Check(Resource("tray-service.cs").Contains($"Name = \"{FolderTrust.ServiceName}\""), "tray service name");
        Check(Resource("tray-actions.cs").Contains(Options.DataVariable), "tray data directory variable");
        Check(Resource("tray-menu.cs").Contains("case Command.Update: Actions.RunCommand(service, \"update\")"),
            "the tray uses the interactive update command without --yes");
        Check(Resource("debian-command").Contains(Options.DataVariable) &&
            Resource("debian-postinst").Contains("unit=fastacme-collector.service"), "Debian package names");
        Check(OperatingSystem.IsWindows() || ProgramFolder.Problem(new("deb", directory, directory)) == null, "the folder check is for Windows");
    }

    private static void Arguments(string directory)
    {
        string? previous = Environment.GetEnvironmentVariable(Options.DataVariable);
        try
        {
            string selected = Path.Combine(directory, "selected");
            Environment.SetEnvironmentVariable(Options.DataVariable, selected);
            Check(Options.Parse(["status"]).Data == selected, "data directory from the environment");
            Check(Options.Parse(["status", "--data", directory]).Data == directory, "--data replaces the environment");
            Check(Options.Parse(["sign-command", "--key", Path.Combine(directory, "key")]).Data == null,
                "offline signing ignores the data directory");
            Environment.SetEnvironmentVariable(Options.DataVariable, "");
            Check(Options.Parse(["status"]).Data is { } standard && standard != selected &&
                Path.GetFileName(standard) == "FastACME-Collector", "empty variable selects the default");
        }
        finally
        {
            Environment.SetEnvironmentVariable(Options.DataVariable, previous);
        }

        Check(Options.Parse(["service-access", "--data", directory]).Command == "service-access", "service-access arguments");
        Reject(() => Options.Parse(["status", "--windows-service", "--data", directory]), "service option outside serve and api");
        if (OperatingSystem.IsWindows())
        {
            Check(Options.Parse(["serve", "--windows-service", "--data", directory]).WindowsService &&
                Options.Parse(["api", "--readers", directory, "--windows-service", "--data", directory]).WindowsService &&
                !Options.Parse(["serve", "--data", directory]).WindowsService, "service option");
        }
        else
        {
            Reject(() => Options.Parse(["serve", "--windows-service", "--data", directory]), "service option requires Windows");
        }
    }

    private static void Log(string folder)
    {
        var clock = new TestClock { UtcNow = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero) };
        string path = Path.Combine(folder, ServiceLog.FileName);
        string previous = Path.Combine(folder, ServiceLog.PreviousFileName);
        using (var log = new ServiceLog(folder, limit: 200, clock))
        {
            log.Write("Reporting on ");
            log.WriteLine("UDP 0.0.0.0:51877");
            log.Write("first\r\nsecond\n");
            log.Write("unfinished");
            Check(File.ReadAllLines(path).SequenceEqual(
            [
                "2026-01-02T03:04:05Z Reporting on UDP 0.0.0.0:51877",
                "2026-01-02T03:04:05Z first",
                "2026-01-02T03:04:05Z second"
            ]), "service log lines carry a timestamp");
            using (var reader = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                log.WriteLine(" line");
                Check(File.ReadAllLines(path).Last() == "2026-01-02T03:04:05Z unfinished line", "log stays writable while it is read");
            }
            Check(!File.Exists(previous), "small log is not rotated");
            for (int i = 0; i < 10; ++i)
                log.WriteLine(new string('x', 40));
            Check(File.Exists(previous) && new FileInfo(previous).Length >= 200 && new FileInfo(previous).Length < 400 &&
                new FileInfo(path).Length < 400, "full log moves to the previous file");
            for (int i = 0; i < 10; ++i)
                log.WriteLine(new string('y', 40));
            Check(File.ReadAllText(previous).Contains('y') && Directory.GetFiles(folder).Length == 2,
                "only one previous log is kept");
        }
        // A log that cannot be written does not stop the collector.
        using var missing = new ServiceLog(Path.Combine(folder, "missing"), ServiceLog.DefaultLimit, clock);
        missing.WriteLine("dropped");
        Check(!Directory.Exists(Path.Combine(folder, "missing")), "unwritable log is ignored");
    }

    // The installer runs service-access as an elevated administrator. The service account then shares
    // the data with administrators, except for the management folder.
    [SupportedOSPlatform("windows")]
    private static void Access(string directory)
    {
        if (!Environment.IsPrivilegedProcess)
        {
            Console.WriteLine("SKIP service access checks (requires an elevated prompt)");
            return;
        }
        var store = new CollectorStore(directory);
        store.Initialize(51877);
        string id = store.IssueKey().Split('.')[2];
        store.GrantServiceAccess();

        var service = new SecurityIdentifier(FolderTrust.ServiceAccount);
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        Dictionary<SecurityIdentifier, FileSystemRights> Rules(FileSystemSecurity acl) => acl
            .GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
            .Where(rule => rule.AccessControlType == AccessControlType.Allow)
            .GroupBy(rule => (SecurityIdentifier)rule.IdentityReference)
            .ToDictionary(group => group.Key, group => group.Aggregate((FileSystemRights)0, (rights, rule) => rights | rule.FileSystemRights));
        DirectorySecurity Folder(string name) => new DirectoryInfo(Path.Combine(directory, name)).GetAccessControl();
        const FileSystemRights change = FileSystemRights.Modify | FileSystemRights.Synchronize;

        foreach (string name in new[] { "state", "accounts", "clients", "rows", "alerts", "logs" })
        {
            var acl = Folder(name);
            var rules = Rules(acl);
            Check(acl.AreAccessRulesProtected && rules.Count == 3 && rules[administrators].HasFlag(FileSystemRights.FullControl) &&
                rules[system].HasFlag(FileSystemRights.FullControl) && (rules[service] | FileSystemRights.Synchronize) == change &&
                administrators.Equals(acl.GetOwner(typeof(SecurityIdentifier))), $"service shares the {name} folder");
        }
        var management = Rules(Folder("management"));
        Check(management.Count == 2 && management.ContainsKey(administrators) && management.ContainsKey(system),
            "service has no access to the management folder");
        var managementFolder = new DirectoryInfo(Path.Combine(directory, "management"));
        var shared = managementFolder.GetAccessControl();
        shared.AddAccessRule(new FileSystemAccessRule(service, FileSystemRights.ReadAndExecute,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        managementFolder.SetAccessControl(shared);
        store.GrantServiceAccess();
        management = Rules(Folder("management"));
        Check(management.Count == 3 && management[service].HasFlag(FileSystemRights.ReadAndExecute) &&
            !management[service].HasFlag(FileSystemRights.Write), "service keeps read access that an administrator granted");
        var root = Rules(new DirectoryInfo(directory).GetAccessControl());
        Check(root.Count == 3 && !root[service].HasFlag(FileSystemRights.Write) &&
            root[service].HasFlag(FileSystemRights.ReadAndExecute), "service can only read the data directory itself");

        var existing = Directory.GetFiles(Path.Combine(directory, "clients")).Single();
        var inherited = new FileInfo(existing).GetAccessControl();
        Check(!inherited.AreAccessRulesProtected && Rules(inherited).Count == 3 &&
            inherited.GetAccessRules(true, false, typeof(SecurityIdentifier)).Count == 0, "existing files inherit the folder access");

        // An administrator keeps full use of the data after the change.
        var reopened = new CollectorStore(directory);
        Check(reopened.Settings().Port == 51877 && reopened.Status().Contains(id), "administrator reads service data");
        reopened.SetLabel(id, "Web server");
        string second = reopened.IssueKey().Split('.')[2];
        reopened.Revoke(second);
        using var certificate = reopened.LoadCertificate();
        Check(reopened.RenewCertificate(30, null, stage: false).Length > 0, "administrator changes service data");
        store.GrantServiceAccess();
        Check(new CollectorStore(directory).Status().Contains("Web server"), "service access can be applied again");

        // Access for any other account is still refused.
        var state = new DirectoryInfo(Path.Combine(directory, "state"));
        var open = state.GetAccessControl();
        open.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
            FileSystemRights.Read, AccessControlType.Allow));
        state.SetAccessControl(open);
        Reject(() => new CollectorStore(directory).Settings(), "folder readable by other users");
        store.GrantServiceAccess();
        Check(new CollectorStore(directory).Settings().Port == 51877, "service access restores private folders");
    }

    // Only administrators may change the program folder and everything in it.
    [SupportedOSPlatform("windows")]
    private static void Program(DirectoryInfo folder)
    {
        if (!Environment.IsPrivilegedProcess)
        {
            Console.WriteLine("SKIP program folder checks (requires an elevated prompt)");
            return;
        }
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        const InheritanceFlags all = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        void Protect(params FileSystemAccessRule[] more)
        {
            var acl = new DirectorySecurity();
            acl.SetAccessRuleProtection(true, false);
            acl.SetOwner(administrators);
            foreach (var rule in (FileSystemAccessRule[])
                [
                    new(administrators, FileSystemRights.FullControl, all, PropagationFlags.None, AccessControlType.Allow),
                    new(system, FileSystemRights.FullControl, all, PropagationFlags.None, AccessControlType.Allow),
                    new(users, FileSystemRights.ReadAndExecute, all, PropagationFlags.None, AccessControlType.Allow), .. more
                ])
                acl.AddAccessRule(rule);
            folder.SetAccessControl(acl);
        }
        string? Refused() => ProgramFolder.UnprotectedEntry(folder.FullName);

        Protect();
        var inner = folder.CreateSubdirectory("updates");
        var file = new FileInfo(Path.Combine(inner.FullName, "result.json"));
        File.WriteAllText(file.FullName, "{}");
        foreach (var entry in new FileSystemInfo[] { inner, file })
            SetOwner(entry, administrators);
        Check(Refused() == null, "program folder of administrators");
        Protect(new FileSystemAccessRule(users, FileSystemRights.WriteData, AccessControlType.Deny),
            new FileSystemAccessRule(new SecurityIdentifier("S-1-3-0"), FileSystemRights.FullControl, all, PropagationFlags.InheritOnly, AccessControlType.Allow));
        Check(Refused() == null, "deny rules and rules for the owner");
        foreach (var right in new[] { FileSystemRights.WriteData, FileSystemRights.AppendData, FileSystemRights.Delete,
            FileSystemRights.DeleteSubdirectoriesAndFiles, FileSystemRights.ChangePermissions, FileSystemRights.TakeOwnership })
        {
            Protect(new FileSystemAccessRule(users, right, AccessControlType.Allow));
            Check(Refused() == folder.FullName, $"other accounts have the right {right}");
        }
        Protect(new FileSystemAccessRule(users, FileSystemRights.Modify, all, PropagationFlags.InheritOnly, AccessControlType.Allow));
        Check(Refused() == folder.FullName, "other accounts can change new files");
        Protect(new FileSystemAccessRule(new SecurityIdentifier(FolderTrust.ServiceAccount), FileSystemRights.Modify, AccessControlType.Allow));
        Check(Refused() == folder.FullName, "the collector service cannot change its program");

        Protect();
        var open = file.GetAccessControl();
        open.AddAccessRule(new(users, FileSystemRights.WriteData, AccessControlType.Allow));
        file.SetAccessControl(open);
        Check(Refused() == file.FullName, "one file that other accounts can change");
        file.Delete();
        Check(Refused() == null, "without that file");
        SetOwner(inner, WindowsIdentity.GetCurrent().User!);
        Check(Refused() == inner.FullName, "folder of another owner");
        SetOwner(inner, administrators);
        Check(ProgramFolder.Problem(new("installer", folder.FullName, inner.FullName)) is { } reason && reason.Contains("docs/deployment.md"),
            "folders above the program count");
        string programs = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        Check(ProgramFolder.InProgramFiles(Path.Combine(programs, "FastACME-Collector")) && !ProgramFolder.InProgramFiles(programs + "-other\\x") &&
            !ProgramFolder.InProgramFiles(Path.Combine(programs, "..", "x")), "Program Files");
    }

    [SupportedOSPlatform("windows")]
    private static void SetOwner(FileSystemInfo entry, SecurityIdentifier owner)
    {
        if (entry is FileInfo file)
        {
            var acl = new FileSecurity();
            acl.SetOwner(owner);
            file.SetAccessControl(acl);
        }
        else
        {
            var acl = new DirectorySecurity();
            acl.SetOwner(owner);
            ((DirectoryInfo)entry).SetAccessControl(acl);
        }
    }
}
