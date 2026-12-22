using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace FastACME.Collector;

// A private folder under the data directory. The state folder holds the collector identity,
// the TLS identity and command queues. Separate folders hold the management key, client
// secrets, dashboard accounts and the published certificate rows, so that each process unit can
// be given access to only the folders it needs. A Windows service also keeps its log in a folder
// of its own.
internal sealed class StateFiles(string data, string name = StateFiles.State)
{
    public const string State = "state";
    public const string Management = "management";
    public const string Clients = "clients";
    public const string Published = "rows";
    public const string Accounts = "accounts";
    public const string Logs = "logs";
    public const string Alerts = "alerts";

    private const UnixFileMode PrivateDirectory = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private const UnixFileMode PrivateFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    // Temporary files of a write in progress. A file older than the grace period was left by a
    // process that stopped between creating and renaming it.
    private const string TemporaryPrefix = ".tmp-";
    private static readonly TimeSpan TemporaryGrace = TimeSpan.FromMinutes(10);
    private readonly string folder = Path.Combine(data, name);
    private bool ownerVerified;
    private bool swept;

    public string FolderPath => folder;

    // True when this process can open the file for reading. Never throws.
    public bool CanRead(string file)
    {
        try
        {
            using var stream = new FileStream(Path.Combine(folder, file), FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    // True when this process can list the folder and it holds at least one client file.
    public bool HasReadableClients()
    {
        try
        {
            return ClientFiles().Any();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    public void Create()
    {
        Directory.CreateDirectory(data);
        if (!Directory.Exists(folder))
        {
            if (OperatingSystem.IsWindows())
            {
                var acl = new DirectorySecurity();
                acl.SetAccessRuleProtection(true, false);
                acl.AddAccessRule(new FileSystemAccessRule(CurrentUser(), FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None, AccessControlType.Allow));
                new DirectoryInfo(folder).Create(acl);
            }
            else
            {
                Directory.CreateDirectory(folder, PrivateDirectory);
            }
        }
        Check();
    }

    public void Check()
    {
        CheckAccess();
        if (!swept)
        {
            swept = true;
            RemoveAbandoned();
        }
    }

    // Read-only status checks must not sweep even abandoned temporary files.
    public void CheckAccess()
    {
        var directory = new DirectoryInfo(folder);
        if (!directory.Exists)
            throw new CollectorException("Run init first.");
        if (directory.Attributes.HasFlag(FileAttributes.ReparsePoint))
            throw new CollectorException($"{Label} must not be a symbolic link or junction: {folder}");
        if (OperatingSystem.IsWindows())
        {
            var acl = directory.GetAccessControl();
            if (!acl.AreAccessRulesProtected)
                throw new CollectorException($"{Label} permissions must be private: {folder}");
            if (AllowsOtherAccounts(acl))
                throw new CollectorException($"{Label} must be private to the collector account and administrators: {folder}");
            if (!ownerVerified && !FolderTrust.TrustedWindowsOwner(acl))
                throw new CollectorException($"{Label} must be owned by the collector account or administrators: {folder}");
        }
        else
        {
            if ((File.GetUnixFileMode(folder) & ~PrivateDirectory) != 0)
                throw new CollectorException($"{Label} must have mode 0700: {folder}");
            if (!ownerVerified && !FolderTrust.TrustedUnixOwner(folder))
                throw new CollectorException($"{Label} must be owned by root or the account that runs the collector: {folder}");
        }
        // Only an administrator can change the owner of an existing folder. Check it once per process.
        ownerVerified = true;
    }

    // Older writes used unprefixed random names that cannot be distinguished from operator files.
    private void RemoveAbandoned()
    {
        try
        {
            var cutoff = DateTime.UtcNow - TemporaryGrace;
            foreach (var file in new DirectoryInfo(folder).EnumerateFiles())
            {
                if (file.Name.StartsWith(TemporaryPrefix, StringComparison.Ordinal) &&
                    file.LastWriteTimeUtc < cutoff && !file.Attributes.HasFlag(FileAttributes.ReparsePoint))
                    file.Delete();
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // A later process retries. Leftover files are private to the collector account.
        }
    }

    private string Label => name switch
    {
        Management => "Management key directory",
        Clients => "Client directory",
        Published => "Published rows directory",
        Accounts => "Account directory",
        Logs => "Log directory",
        Alerts => "Alert directory",
        _ => "State directory"
    };

    // Administrators and SYSTEM can read every file on the machine, and the installed service runs
    // under an account that only the service control manager can use, so their entries are accepted.
    [SupportedOSPlatform("windows")]
    private static bool AllowsOtherAccounts(FileSystemSecurity acl)
    {
        var rules = acl.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>();
        return rules.Any(rule => rule.AccessControlType == AccessControlType.Allow &&
            !FolderTrust.TrustedAccount(rule.IdentityReference));
    }

    // True when an access rule of the folder names the collector service account.
    [SupportedOSPlatform("windows")]
    public bool GrantsServiceAccount()
    {
        try
        {
            var directory = new DirectoryInfo(folder);
            return directory.Exists && directory.GetAccessControl(AccessControlSections.Access)
                .GetAccessRules(true, false, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
                .Any(rule => rule.AccessControlType == AccessControlType.Allow &&
                    rule.IdentityReference.Value == FolderTrust.ServiceAccount);
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }

    // Hands the folder to Administrators and SYSTEM, creating it when missing. The collector service
    // account can change the contents when the service uses the folder. Existing files and folders
    // inside it inherit the same access. Data of an untrusted owner is refused, because any user can
    // create the data directory before the collector is installed. Requires an elevated administrator.
    [SupportedOSPlatform("windows")]
    public void GrantService(FileSystemRights? service)
    {
        var directory = new DirectoryInfo(folder);
        Grant(directory, service, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit);
        try
        {
            var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var contents = new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = 0 };
            foreach (var entry in directory.EnumerateFileSystemInfos("*", contents))
            {
                RequireTrustedOwner(entry);
                FileSystemSecurity inherited = entry is DirectoryInfo ? new DirectorySecurity() : new FileSecurity();
                inherited.SetAccessRuleProtection(false, false);
                inherited.SetOwner(administrators);
                if (entry is DirectoryInfo child)
                    child.SetAccessControl((DirectorySecurity)inherited);
                else
                    ((FileInfo)entry).SetAccessControl((FileSecurity)inherited);
            }
        }
        catch (Exception e) when (e is UnauthorizedAccessException or InvalidOperationException)
        {
            throw Denied(folder);
        }
    }

    // The data directory itself is created below a location where every user may add folders.
    // Administrators and SYSTEM receive full control. The collector service can list the directory
    // and enter its own folders, and no other account can add to it.
    [SupportedOSPlatform("windows")]
    public static void GrantServiceRoot(string data) =>
        Grant(new DirectoryInfo(data), FileSystemRights.ReadAndExecute, InheritanceFlags.None);

    [SupportedOSPlatform("windows")]
    private static void Grant(DirectoryInfo directory, FileSystemRights? service, InheritanceFlags serviceInheritance)
    {
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(true, false);
        acl.AddAccessRule(new FileSystemAccessRule(administrators, FileSystemRights.FullControl, inherit,
            PropagationFlags.None, AccessControlType.Allow));
        acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        if (service is { } rights)
            acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(FolderTrust.ServiceAccount),
                rights, serviceInheritance, PropagationFlags.None, AccessControlType.Allow));
        try
        {
            // The access list is replaced before the owner, because the new list permits the owner change.
            if (directory.Exists)
            {
                RequireTrustedOwner(directory);
                directory.SetAccessControl(acl);
            }
            else
            {
                directory.Create(acl);
            }
            var owner = new DirectorySecurity();
            owner.SetOwner(administrators);
            directory.SetAccessControl(owner);
        }
        catch (Exception e) when (e is UnauthorizedAccessException or InvalidOperationException)
        {
            throw Denied(directory.FullName);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void RequireTrustedOwner(FileSystemInfo entry)
    {
        if (entry.Attributes.HasFlag(FileAttributes.ReparsePoint))
            throw new CollectorException($"The data directory must not contain a symbolic link or junction: {entry.FullName}");
        FileSystemSecurity acl = entry is DirectoryInfo directory
            ? directory.GetAccessControl(AccessControlSections.Owner)
            : ((FileInfo)entry).GetAccessControl(AccessControlSections.Owner);
        if (!FolderTrust.TrustedWindowsOwner(acl))
            throw new CollectorException($"Another account owns {entry.FullName}. " +
                "If you trust the data, take ownership of the data directory first.");
    }

    private static CollectorException Denied(string path) => new(
        $"Cannot change the permissions of {path}. Use an elevated prompt. " +
        "If another account owns the folder, take ownership of the data directory first.");

    [SupportedOSPlatform("windows")]
    private static SecurityIdentifier CurrentUser()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.User ?? throw new UnauthorizedAccessException();
    }

    // Moves a file into another private folder when the target does not exist yet.
    // Returns true when the file was moved.
    public bool MoveTo(string file, StateFiles target)
    {
        string source = Path.Combine(folder, file);
        if (!File.Exists(source) || target.Exists(file))
            return false;
        if (File.GetAttributes(source).HasFlag(FileAttributes.ReparsePoint))
            throw new CollectorException($"Refusing to move a linked file: {source}");
        File.Move(source, Path.Combine(target.folder, file), overwrite: false);
        return true;
    }

    public IEnumerable<string> ClientFiles() =>
        Directory.EnumerateFiles(folder, "client-*.json")
            .Select(path => Path.GetFileName(path))
            .Where(name => name.Length == 44 && name.AsSpan(7, 32).IndexOfAnyExcept("0123456789ABCDEF") < 0);

    public bool Exists(string name) => File.Exists(Path.Combine(folder, name));

    public (DateTime Modified, long Length) Stamp(string name)
    {
        var file = new FileInfo(Path.Combine(folder, name));
        return (file.LastWriteTimeUtc, file.Exists ? file.Length : -1);
    }

    // Read again next time if the file changed during the read or a rapid replacement
    // could still share its timestamp and size.
    public (DateTime Modified, long Length) StableStamp(string name, (DateTime Modified, long Length) before) =>
        Stamp(name) == before && DateTime.UtcNow - before.Modified > TimeSpan.FromSeconds(2) ? before : default;

    public void Delete(string name) => File.Delete(Path.Combine(folder, name));

    // Move a private staged file into place in one operation under the state lock.
    public void Replace(string staged, string active)
    {
        string path = Path.Combine(folder, staged);
        if (File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint) || (OperatingSystem.IsWindows()
                ? AllowsOtherAccounts(new FileInfo(path).GetAccessControl())
                : (File.GetUnixFileMode(path) & ~PrivateFile) != 0))
            throw new CollectorException("The staged identity must be a private file in the state directory.");
        try
        {
            MoveReplacing(path, Path.Combine(folder, active));
            SyncFolder();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new CollectorException("Could not activate the staged identity. Check file permissions and locks.");
        }
    }

    public FileStream Lock()
    {
        var timer = Stopwatch.StartNew();
        while (true)
        {
            try
            {
                return OpenPrivate(Path.Combine(folder, ".lock"), FileMode.OpenOrCreate);
            }
            catch (IOException) when (timer.Elapsed < TimeSpan.FromSeconds(5))
            {
                Thread.Sleep(20);
            }
        }
    }

    private static FileStream OpenPrivate(string path, FileMode mode)
    {
        var options = new FileStreamOptions { Mode = mode, Access = FileAccess.ReadWrite, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = PrivateFile;
        return new FileStream(path, options);
    }

    public byte[] Read(string name)
    {
        using var stream = new FileStream(Path.Combine(folder, name), FileMode.Open, FileAccess.Read,
            FileShare.Read | FileShare.Delete);
        var bytes = new byte[checked((int)stream.Length)];
        stream.ReadExactly(bytes);
        return bytes;
    }

    // Writes through a flushed temporary file and a rename, then syncs the folder so that the
    // rename survives a power failure.
    public void Write(string name, byte[] bytes)
    {
        string temporary = Path.Combine(folder, TemporaryPrefix + Path.GetRandomFileName());
        try
        {
            using (var stream = OpenPrivate(temporary, FileMode.CreateNew))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }
            MoveReplacing(temporary, Path.Combine(folder, name));
            SyncFolder();
        }
        finally
        {
            File.Delete(temporary);
        }
    }

    // On Windows, replacing a file fails while another process has it open, even with delete
    // sharing. Readers hold files only briefly, so a short retry succeeds.
    private static void MoveReplacing(string source, string target)
    {
        for (int attempt = 1; ; ++attempt)
        {
            try
            {
                File.Move(source, target, overwrite: true);
                return;
            }
            catch (Exception e) when (OperatingSystem.IsWindows() && attempt < 50 &&
                e is IOException or UnauthorizedAccessException)
            {
                Thread.Sleep(20);
            }
        }
    }

    private void SyncFolder()
    {
        if (OperatingSystem.IsWindows())
            return; // NTFS journals the rename. There is no directory handle to flush.
        int handle = Open(folder, 0);
        if (handle < 0)
            return;
        try { _ = Fsync(handle); }
        finally { _ = Close(handle); }
    }

    [DllImport("libc", EntryPoint = "open", SetLastError = true)]
    private static extern int Open(string path, int flags);

    [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
    private static extern int Fsync(int handle);

    [DllImport("libc", EntryPoint = "close", SetLastError = true)]
    private static extern int Close(int handle);
}
