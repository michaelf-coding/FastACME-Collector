using System.Runtime.Versioning;

namespace FastACME.Collector;

internal sealed partial class CollectorStore
{
    // Prepares the data directory for the Windows service and creates missing folders. Administrators
    // and SYSTEM receive full control of the directory and every folder. The service account can change
    // the state, client, row, alert and log folders. It receives no access to the management folder,
    // which only the command line uses.
    [SupportedOSPlatform("windows")]
    public void GrantServiceAccess()
    {
        StateFiles.GrantServiceRoot(data);
        files.GrantService(serviceAccess: true);
        clients.GrantService(serviceAccess: true);
        published.GrantService(serviceAccess: true);
        new StateFiles(data, StateFiles.Alerts).GrantService(serviceAccess: true);
        new StateFiles(data, StateFiles.Logs).GrantService(serviceAccess: true);
        management.GrantService(serviceAccess: false);
        files.Check();
    }
}
