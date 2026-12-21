using System.Runtime.Versioning;
using System.Security.AccessControl;

namespace FastACME.Collector;

internal sealed partial class CollectorStore
{
    // Prepares the data directory for the Windows service and creates missing folders. Administrators
    // and SYSTEM receive full control of the directory and every folder. The service account can change
    // the state, account, client, row, alert and log folders. It receives no access to the management folder.
    // An administrator can let the service read that folder for dashboard actions, and the choice is kept.
    [SupportedOSPlatform("windows")]
    public void GrantServiceAccess()
    {
        StateFiles.GrantServiceRoot(data);
        files.GrantService(FileSystemRights.Modify);
        accountFiles.GrantService(FileSystemRights.Modify);
        clients.GrantService(FileSystemRights.Modify);
        published.GrantService(FileSystemRights.Modify);
        new StateFiles(data, StateFiles.Alerts).GrantService(FileSystemRights.Modify);
        new StateFiles(data, StateFiles.Logs).GrantService(FileSystemRights.Modify);
        management.GrantService(management.GrantsServiceAccount() ? FileSystemRights.ReadAndExecute : null);
        files.Check();
    }
}
