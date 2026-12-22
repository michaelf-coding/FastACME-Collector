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

        var store = new CollectorStore(directory);
        store.Initialize(0);
        store.ReportRunning("1.5.0", listener.TrimEnd('/'));
        string origin = store.SetDashboardOrigin("https://Collector.Example.net:10443/")!;
        Test.Check(service.DashboardAddress(store.TrayAddress()) == "https://collector.example.net:10443/" &&
            store.SetUpDashboard().Address.StartsWith(origin + "/setup/start?key=") && !store.ModeUndecided,
            "setup, tray and Start menu use the same configured origin and custom port");
        Test.Check(service.DashboardAddress([directory + "-other", origin]) == listener &&
            service.DashboardAddress([directory, "http://collector.example.net"]) == listener &&
            service.DashboardAddress([directory, origin + "/extra"]) == listener,
            "an unrelated or invalid published address does not replace the local listener");
        store.SetDashboardOrigin(null);
        Test.Check(store.TrayAddress() == null && service.DashboardAddress(null) == listener &&
            store.SetUpDashboard().Address.StartsWith(listener + "setup/start?key="),
            "without an origin the launch address follows the local listener");

        if (OperatingSystem.IsWindows())
        {
            ServiceSnapshot Parse(string args) => CollectorService.FromArguments(ServiceState.Running,
                CollectorService.Split($@"collector.exe serve {args} --windows-service --web-listen ::1 --web-port 7443"));
            foreach (string data in new[] { @"D:\Collector", @"""D:\Collector Data""" })
            {
                var arguments = CollectorService.Split($@"collector.exe serve --data {data} --windows-service --web-listen ::1 --web-port 7443");
                var parsed = CollectorService.FromArguments(ServiceState.Running, arguments);
                string? servicePath = Options.Parse(arguments[1..]).Data;
                Test.Check(parsed.DataDirectory == data.Trim('"') && parsed.DashboardAddress(null) == listener &&
                    servicePath == parsed.DataDirectory && Options.Parse(["setup", "--check", "--data", parsed.DataDirectory]).Data == servicePath,
                    "service, tray and setup agree on the data directory and IPv6 listener");
            }
            foreach (string args in new[] { "", "--data", @"--data ""D:\Collector", @"--data D:\Collector More",
                @"--data D:\One --data D:\Two", @"--data D:\One --data=D:\Two", @"--data relative",
                @"--data \\server\share", @"--data D:\", @"--data D:\%path%" })
                Test.Reject<InvalidOperationException>(() => _ = Parse(args).DataDirectory,
                    "the tray refuses a missing or ambiguous service directory " + args);
        }
    }
}
