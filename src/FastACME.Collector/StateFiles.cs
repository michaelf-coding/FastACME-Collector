using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace FastACME.Collector;

internal sealed class StateFiles(string data)
{
    private const UnixFileMode PrivateDirectory = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private const UnixFileMode PrivateFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private readonly string folder = Path.Combine(data, "state");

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
            throw new CollectorException("State directory must not be a symbolic link or junction.");
        if (OperatingSystem.IsWindows())
        {
            var current = CurrentUser();
            var acl = directory.GetAccessControl();
            var rules = acl.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>();
            if (!acl.AreAccessRulesProtected)
                throw new CollectorException("State directory permissions must be private.");
            foreach (var rule in rules)
                if (rule.AccessControlType == AccessControlType.Allow && !rule.IdentityReference.Equals(current))
                    throw new CollectorException("State directory must be private to the account that ran init.");
        }
        else if ((File.GetUnixFileMode(folder) & ~PrivateDirectory) != 0)
        {
            throw new CollectorException("State directory must have mode 0700.");
        }
    }

    [SupportedOSPlatform("windows")]
    private static SecurityIdentifier CurrentUser()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.User ?? throw new UnauthorizedAccessException();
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
