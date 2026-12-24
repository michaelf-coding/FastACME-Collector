using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace FastACME.Collector;

// Ownership and write permission rules for folders and files the collector trusts.
// Unix: the owner is root or the effective user, and neither group nor others may write.
// Windows: the owner is the current user, SYSTEM, Administrators, TrustedInstaller or the collector
// service account, and no allow rule grants write, delete, permission or ownership changes to any
// other principal.
internal static class FolderTrust
{
    // Name of the Windows service registered by the installer. It runs as the virtual account
    // NT SERVICE\FastACMECollector. Only the service control manager can start a process with that
    // identity, and only an administrator can register the service.
    public const string ServiceName = "FastACMECollector";

    // Windows derives the identifier of a service account from the SHA-1 hash of the upper-case service name.
    public const string ServiceAccount = "S-1-5-80-656665903-180194403-3653058898-1163553725-1066151320";

    public const string TrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

    private const UnixFileMode GroupOrOtherWrite = UnixFileMode.GroupWrite | UnixFileMode.OtherWrite;
    private static readonly Lazy<uint?> Effective = new(() => Query("/usr/bin/id", "-u"));

    // Returns the numeric owner of a path, or null when it cannot be determined. Tests replace it.
    internal static Func<string, uint?> OwnerLookup { get; set; } = DefaultOwner;

    // Returns the effective user ID of this process, or null when it cannot be determined. Tests replace it.
    internal static Func<uint?> EffectiveUser { get; set; } = () => Effective.Value;

    public static bool TrustedUnixOwner(string path) =>
        OwnerLookup(path) is { } owner && (owner == 0 || owner == EffectiveUser());

    // Unix: trusted owner and no group or other write permission. Windows: see the class comment.
    // With a cache, an owner verdict is reused while the entry's modification time is unchanged.
    public static bool Trusted(FileSystemInfo entry, ConcurrentDictionary<string, DateTime>? verifiedOwners = null)
    {
        entry.Refresh();
        if (!entry.Exists || entry.Attributes.HasFlag(FileAttributes.ReparsePoint))
            return false;
        if (OperatingSystem.IsWindows())
        {
            FileSystemSecurity acl = entry is FileInfo file
                ? file.GetAccessControl() : ((DirectoryInfo)entry).GetAccessControl();
            return TrustedWindowsOwner(acl) && !OthersCanWrite(acl);
        }
        if ((entry.UnixFileMode & GroupOrOtherWrite) != 0)
            return false;
        var modified = entry.LastWriteTimeUtc;
        if (verifiedOwners != null && verifiedOwners.TryGetValue(entry.FullName, out var seen) && seen == modified)
            return true;
        if (!TrustedUnixOwner(entry.FullName))
            return false;
        if (verifiedOwners != null)
            verifiedOwners[entry.FullName] = modified;
        return true;
    }

    [SupportedOSPlatform("windows")]
    public static bool TrustedWindowsOwner(FileSystemSecurity acl) =>
        acl.GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier owner && TrustedAccount(owner);

    [SupportedOSPlatform("windows")]
    private static bool OthersCanWrite(FileSystemSecurity acl)
    {
        const FileSystemRights writes = FileSystemRights.Write | FileSystemRights.Delete |
            FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions |
            FileSystemRights.TakeOwnership;
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType == AccessControlType.Allow &&
                !rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly) &&
                (rule.FileSystemRights & writes) != 0 && !TrustedAccount(rule.IdentityReference))
                return true;
        }
        return false;
    }

    // The current user, SYSTEM, Administrators, TrustedInstaller and the collector service account.
    [SupportedOSPlatform("windows")]
    public static bool TrustedAccount(IdentityReference account)
    {
        if (account is not SecurityIdentifier sid)
            return false;
        using var identity = WindowsIdentity.GetCurrent();
        return (identity.User is { } user && sid.Equals(user)) ||
            sid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
            sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
            sid.Value is TrustedInstaller or ServiceAccount;
    }

    private static uint? DefaultOwner(string path) => OperatingSystem.IsMacOS()
        ? Query("/usr/bin/stat", "-f", "%u", "--", path)
        : Query("/usr/bin/stat", "-c", "%u", "--", path);

    private static uint? Query(string program, params string[] arguments)
    {
        try
        {
            var start = new ProcessStartInfo(program)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            foreach (var argument in arguments)
                start.ArgumentList.Add(argument);
            using var process = Process.Start(start);
            if (process == null)
                return null;
            string output = process.StandardOutput.ReadToEnd();
            process.StandardError.ReadToEnd();
            if (!process.WaitForExit(10_000))
            {
                process.Kill();
                return null;
            }
            return process.ExitCode == 0 && uint.TryParse(output.Trim(), out uint value) ? value : null;
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        {
            return null;
        }
    }
}
