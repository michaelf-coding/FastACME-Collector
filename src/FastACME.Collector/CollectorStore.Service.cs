using System.Runtime.Versioning;

namespace FastACME.Collector;

internal sealed partial class CollectorStore
{
    // Prepares an initialized data directory for the Windows service. Administrators and SYSTEM
    // receive full control of the directory and every folder. The service account can change the
    // state, client, row and log folders. It receives no access to the management folder, which
    // only the command line uses.
    [SupportedOSPlatform("windows")]
    public void GrantServiceAccess()
    {
        if (!Directory.Exists(files.FolderPath))
            throw new CollectorException("Run init first.");
        StateFiles.GrantServiceRoot(data);
        files.GrantService(serviceAccess: true);
        clients.GrantService(serviceAccess: true);
        published.GrantService(serviceAccess: true);
        new StateFiles(data, StateFiles.Logs).GrantService(serviceAccess: true);
        management.GrantService(serviceAccess: false);
        files.Check();
    }
}
