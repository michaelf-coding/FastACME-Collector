using System.Runtime.Versioning;
using System.Security.AccessControl;
using FastACME.Updates;
using Microsoft.Win32;

namespace FastACME.Collector;

internal sealed partial class CollectorStore
{
    // Prepares the data directory for the Windows service and creates missing folders. Administrators
    // and SYSTEM receive full control of the directory and every folder. The service account can change
    // the state, account, client, row, alert and log folders. It receives no access to the management folder.
    // An administrator can let the service read that folder for dashboard actions. Null keeps the choice.
    [SupportedOSPlatform("windows")]
    public void GrantServiceAccess(bool? readsManagement = null)
    {
        StateFiles.GrantServiceRoot(data);
        files.GrantService(FileSystemRights.Modify);
        accountFiles.GrantService(FileSystemRights.Modify);
        clients.GrantService(FileSystemRights.Modify);
        published.GrantService(FileSystemRights.Modify);
        new StateFiles(data, StateFiles.Alerts).GrantService(FileSystemRights.Modify);
        new StateFiles(data, StateFiles.Logs).GrantService(FileSystemRights.Modify);
        management.GrantService(readsManagement ?? management.GrantsServiceAccount() ? FileSystemRights.ReadAndExecute : null);
        files.Check();
    }

    // The tray can read the public origin without having access to the private settings.
    // Keep the service path and the address together in a single registry value.
    internal string[]? TrayAddress() => DashboardLaunch.NormalizeOrigin(ReadPreferences().DashboardOrigin) is { } address
        ? [Path.TrimEndingDirectorySeparator(data), address] : null;

    // Called by the installer and the installed dashboard-origin command.
    [SupportedOSPlatform("windows")]
    public void PublishDashboardOrigin()
    {
        if (PackageInstallation.Current?.Kind != PackageInstallation.Windows || !files.GrantsServiceAccount())
            return;
        string path = Path.TrimEndingDirectorySeparator(data);
        string? installed = Environment.GetEnvironmentVariable(Options.DataVariable, EnvironmentVariableTarget.Machine);
        if (installed == null ||
            !string.Equals(path, Path.TrimEndingDirectorySeparator(installed), StringComparison.OrdinalIgnoreCase))
            return;
        try
        {
            using var guard = files.Lock();
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = machine.CreateSubKey(DashboardLaunch.RegistryPath);
            if (TrayAddress() is { } published)
                key.SetValue(DashboardLaunch.RegistryValue, published, RegistryValueKind.MultiString);
            else
                key.DeleteValue(DashboardLaunch.RegistryValue, throwOnMissingValue: false);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            throw new CollectorException("Could not update the dashboard address for the tray and Start menu. " +
                "Run dashboard-origin again in an elevated collector command prompt.");
        }
    }
}
