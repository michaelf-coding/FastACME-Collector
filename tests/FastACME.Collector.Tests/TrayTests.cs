using FastACME.Collector;
using FastACME.Collector.Tray;

// No service, browser, notification icon or machine settings are needed.
internal static class TrayTests
{
    public static void Run(string directory)
    {
        const string listener = "https://[::1]:7443/";
        var service = new ServiceSnapshot(ServiceState.Running, directory, listener);
        var icons = new List<ServiceSnapshot>();
        var status = new TrayStatus(() => service, icons.Add);
        service = service with { State = ServiceState.Stopped };
        var menu = status.Refresh(added: true);
        Test.Check(menu.State == ServiceState.Stopped && icons.SequenceEqual([menu]),
            "an external stop just before opening the menu updates both the menu and icon");
        status.Refresh(added: true);
        Test.Check(icons.SequenceEqual([menu]), "the next timer tick keeps the stopped icon without redrawing");
        status.Refresh(added: false);
        Test.Check(icons.Count == 2, "a missing icon is retried even when the service state is unchanged");
        service = service with { State = ServiceState.Running };
        Test.Check(status.Refresh(added: true) == service && icons.Count == 3 && icons[^1] == service,
            "the timer sees the next start");
    }
}
