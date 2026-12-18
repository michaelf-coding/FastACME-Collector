using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace FastACME.Collector;

// A private folder under the data directory. The state folder holds the collector identity,
// the TLS identity and command queues. Separate folders hold the management key, client
// secrets and the published certificate rows, so that each process unit can be given access
// to only the folders it needs.
internal sealed class StateFiles(string data, string name = StateFiles.State)
{
    public const string State = "state";
    public const string Management = "management";
    public const string Clients = "clients";
    public const string Published = "rows";

    private const UnixFileMode PrivateDirectory = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private const UnixFileMode PrivateFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private readonly string folder = Path.Combine(data, name);
    private bool ownerVerified;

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
                throw new CollectorException($"{Label} must be private to the account that ran init: {folder}");
            if (!ownerVerified && !FolderTrust.TrustedWindowsOwner(acl))
                throw new CollectorException($"{Label} must be owned by the account that ran init: {folder}");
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

    private string Label => name switch
    {
        Management => "Management key directory",
        Clients => "Client directory",
        Published => "Published rows directory",
        _ => "State directory"
    };

    [SupportedOSPlatform("windows")]
    private static bool AllowsOtherAccounts(FileSystemSecurity acl)
    {
        var current = CurrentUser();
        var rules = acl.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>();
        return rules.Any(rule => rule.AccessControlType == AccessControlType.Allow && !rule.IdentityReference.Equals(current));
    }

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
            File.Move(path, Path.Combine(folder, active), overwrite: true);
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

    public void Write(string name, byte[] bytes)
    {
        string temporary = Path.Combine(folder, Path.GetRandomFileName());
        try
        {
            using (var stream = OpenPrivate(temporary, FileMode.CreateNew))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }
            File.Move(temporary, Path.Combine(folder, name), overwrite: true);
        }
        finally
        {
            File.Delete(temporary);
        }
    }
}
