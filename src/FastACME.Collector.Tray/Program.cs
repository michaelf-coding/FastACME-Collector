using System.ComponentModel;

namespace FastACME.Collector.Tray;

internal static class Program
{
    // Without arguments the program shows the notification area icon. The installer and the menu
    // use the options:
    //   --open                           also open the dashboard, in a running instance if there is one
    //   --exit                           ask the running instance to exit
    //   --prompt                         open an elevated command prompt for the collector
    //   --control start|stop|restart     change the service state (requires elevation)
    //   --setup                          create a setup link and open it from the running instance
    //                                    (requires elevation)
    [STAThread]
    private static int Main(string[] args)
    {
        if (!OperatingSystem.IsWindows())
            return 1;
        try
        {
            switch (args)
            {
                case []:
                    return Tray.Run(open: false);
                case ["--open"]:
                    return Tray.Run(open: true);
                case ["--exit"]:
                    return Tray.Exit();
                case ["--prompt"]:
                    Actions.Prompt(CollectorService.Query());
                    return 0;
                case ["--control", "start" or "stop" or "restart"]:
                    CollectorService.Control(args[1]);
                    return 0;
                case ["--setup"]:
                    Tray.Send(Actions.CreateSetupLink(CollectorService.Query()));
                    return 0;
                default:
                    return 2;
            }
        }
        catch (Exception e) when (e is Win32Exception or InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            Actions.Fail(e);
            return 1;
        }
    }
}
