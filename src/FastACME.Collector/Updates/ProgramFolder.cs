using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using FastACME.Collector;

namespace FastACME.Updates;

// Permissions of the Windows program folder. The update service runs from it as SYSTEM, so only SYSTEM,
// Administrators and TrustedInstaller may own or change it. Windows protects Program Files itself.
internal static class ProgramFolder
{
    // The exit code of service-access when the folder is refused. The Windows installer reads it.
    public const int ExitCode = 4;

    private const FileSystemRights GenericWrite = (FileSystemRights)0x40000000, GenericAll = (FileSystemRights)0x10000000;

    // Rights that change an entry or add to a folder.
    [SupportedOSPlatform("windows")]
    private const FileSystemRights Change = FileSystemRights.WriteData | FileSystemRights.AppendData |
        FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes | FileSystemRights.Delete |
        FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership |
        GenericWrite | GenericAll;

    // Rights over a parent folder that replace what it contains. New entries beside the folder are harmless, and
    // Windows lets every user create them on a drive.
    [SupportedOSPlatform("windows")]
    private const FileSystemRights Replace = FileSystemRights.DeleteSubdirectoriesAndFiles |
        FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership | GenericAll;

    // The reason why the installation cannot be updated safely, or null.
    public static string? Problem(PackageInstallation installation)
    {
        if (!OperatingSystem.IsWindows())
            return null;
        string? path;
        try
        {
            path = InProgramFiles(installation.Program) ? null
                : UnprotectedParent(installation.Program) ?? UnprotectedEntry(installation.Program);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException
            or System.Security.SecurityException)
        {
            return $"The permissions of {installation.Program} could not be checked. {e.Message}";
        }
        return path == null ? null : $"{path} is a link or can be changed by accounts other than administrators. " +
            "See \"Installation folder\" in docs/deployment.md.";
    }

    internal static bool InProgramFiles(string program) =>
        new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 }
            .Select(Environment.GetFolderPath).Any(folder => folder.Length > 0 && Path.GetFullPath(program).StartsWith(
                Path.TrimEndingDirectorySeparator(folder) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase));

    // The first folder above the program that other accounts can replace, up to the root of the drive.
    [SupportedOSPlatform("windows")]
    private static string? UnprotectedParent(string program)
    {
        for (var folder = Directory.GetParent(program); folder != null; folder = folder.Parent)
            if (!Protected(folder, folder.Parent == null ? Replace : Replace | FileSystemRights.Delete, inherited: false))
                return folder.FullName;
        return null;
    }

    // The program folder itself or the first entry in it that other accounts can change.
    [SupportedOSPlatform("windows")]
    internal static string? UnprotectedEntry(string program)
    {
        var folder = new DirectoryInfo(program);
        // A link is returned before the enumeration follows it.
        var entries = folder.EnumerateFileSystemInfos("*", new EnumerationOptions
        {
            RecurseSubdirectories = true, AttributesToSkip = 0, IgnoreInaccessible = false
        });
        return entries.Prepend(folder).FirstOrDefault(entry => !Protected(entry, Change, inherited: true))?.FullName;
    }

    // With inherited, rules that apply only to new entries in a folder count as well.
    [SupportedOSPlatform("windows")]
    private static bool Protected(FileSystemInfo entry, FileSystemRights refused, bool inherited)
    {
        if (entry.Attributes.HasFlag(FileAttributes.ReparsePoint))
            return false;
        const AccessControlSections sections = AccessControlSections.Owner | AccessControlSections.Access;
        FileSystemSecurity acl = entry is FileInfo file
            ? file.GetAccessControl(sections) : ((DirectoryInfo)entry).GetAccessControl(sections);
        return Administrative(acl.GetOwner(typeof(SecurityIdentifier))) &&
            acl.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().All(rule =>
                rule.AccessControlType == AccessControlType.Deny || (rule.FileSystemRights & refused) == 0 ||
                (!inherited && rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly)) || Administrative(rule.IdentityReference));
    }

    // CREATOR OWNER and OWNER RIGHTS stand for the owner, which has to be one of the other accounts.
    [SupportedOSPlatform("windows")]
    private static bool Administrative(IdentityReference? account) => account is SecurityIdentifier sid &&
        (sid.IsWellKnown(WellKnownSidType.LocalSystemSid) || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
        sid.Value is FolderTrust.TrustedInstaller or "S-1-3-0" or "S-1-3-4");
}
