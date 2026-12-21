using System.ComponentModel;
using System.Runtime.InteropServices;
using static FastACME.Collector.Tray.Native;

namespace FastACME.Collector.Tray;

// What the menu entries do. The tray runs without administrator rights. Anything that changes the
// service or reads its private data directory starts an elevated process, which Windows confirms
// with the user first.
internal static class Actions
{
    private const string Documentation = "https://github.com/michaelf-coding/FastACME-Collector#documentation";

    private static string Collector => Path.Combine(AppContext.BaseDirectory, "FastACME.Collector.exe");

    private static string SystemProgram(string program) => Path.Combine(Environment.SystemDirectory, program);

    public static void OpenDashboard(ServiceSnapshot service) => Open(service.DashboardAddress);

    public static void OpenDocumentation() => Open(Documentation);

    // Runs this program again with administrator rights to start, stop or restart the service.
    public static void Control(string action) =>
        Elevate(Environment.ProcessPath!, $"--control {action}", visible: false);

    // Runs one collector command in a console window that stays open to show the result.
    public static void RunCommand(ServiceSnapshot service, string command)
    {
        if (Quotable(service.DataDirectory))
            Elevate(SystemProgram("cmd.exe"), $"/k \"\"{Collector}\" {command} --data \"{service.DataDirectory}\"\"");
    }

    // Opens a console in the installation directory with the service data directory selected.
    public static void Prompt(ServiceSnapshot service)
    {
        string directory = AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar);
        if (Quotable(service.DataDirectory) && Quotable(directory))
            Elevate(SystemProgram("cmd.exe"), $"/k \"cd /d \"{directory}\" & set \"FASTACME_COLLECTOR_DATA={service.DataDirectory}\" & " +
                "echo Run FastACME.Collector.exe --help to list the commands.\"");
    }

    public static void ViewLog(ServiceSnapshot service)
    {
        if (Quotable(service.DataDirectory))
            Elevate(SystemProgram("notepad.exe"), $"\"{Path.Combine(service.DataDirectory, "logs", "collector.log")}\"");
    }

    public static void Fail(Exception e) => MessageBoxW(0, e.Message, Tray.Title, MbIconError);

    // A path that contains a quotation mark or a percent sign cannot be passed to the command interpreter unchanged.
    private static bool Quotable(string path)
    {
        if (!path.Contains('"') && !path.Contains('%'))
            return true;
        MessageBoxW(0, $"Run the collector from an elevated prompt for this data directory: {path}", Tray.Title, MbIconInformation);
        return false;
    }

    private static void Open(string address)
    {
        if (ShellExecuteW(0, "open", address, null, null, ShowNormal) <= 32)
            throw new Win32Exception(Marshal.GetLastPInvokeError());
    }

    private static void Elevate(string program, string arguments, bool visible = true)
    {
        if (ShellExecuteW(0, "runas", program, arguments, null, visible ? ShowNormal : ShowHidden) > 32)
            return;
        int error = Marshal.GetLastPInvokeError();
        // Declining the Windows confirmation is not an error.
        if (error != ErrorCancelled)
            throw new Win32Exception(error);
    }
}
