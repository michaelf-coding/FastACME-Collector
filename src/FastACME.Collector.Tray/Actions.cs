using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32;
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

    // Read on every launch so an already running tray follows dashboard-origin changes.
    public static void OpenDashboard(ServiceSnapshot service)
    {
        if (!OperatingSystem.IsWindows())
            return;
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = machine.OpenSubKey(DashboardLaunch.RegistryPath);
        var published = key?.GetValue(DashboardLaunch.RegistryValue) as string[];
        Open(service.DashboardAddress(published));
    }

    public static void OpenDocumentation() => Open(Documentation);

    // Runs this program again with administrator rights to start, stop or restart the service.
    public static void Control(string action) =>
        Elevate(Environment.ProcessPath!, $"--control {action}", visible: false);

    // Runs this program again with administrator rights to turn on the dashboard sign-in. That process
    // sends the link back, so that the browser does not run with administrator rights.
    public static void SetUp() => Elevate(Environment.ProcessPath!, "--setup", visible: false);

    // Runs the setup command and returns the address that it prints. Requires an elevated process.
    public static string CreateSetupLink(ServiceSnapshot service)
    {
        if (service.State != ServiceState.Running)
            throw new InvalidOperationException("Start the collector service first.");
        var info = new ProcessStartInfo(Collector)
        {
            CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false
        };
        foreach (string argument in new[] { "setup", "--data", service.DataDirectory })
            info.ArgumentList.Add(argument);
        using var process = Process.Start(info)!;
        var error = process.StandardError.ReadToEndAsync();
        string output = process.StandardOutput.ReadToEnd().Trim();
        process.WaitForExit();
        return process.ExitCode == 0 ? output : throw new InvalidOperationException(error.Result.Trim());
    }

    // Opens an address from the setup command. Any program in the session can send one, so only a
    // dashboard page is accepted.
    public static void OpenSetupLink(string address)
    {
        if (Uri.TryCreate(address, UriKind.Absolute, out var link) && link.Scheme == Uri.UriSchemeHttps &&
            link.AbsolutePath is "/" or "/setup/start")
            Open(link.AbsoluteUri);
    }

    // Creates the management key, or asks for the passphrase of the existing one, and lets the service use it.
    public static void AllowRenewals(ServiceSnapshot service)
    {
        string data = service.DataDirectory;
        if (Quotable(data))
            Elevate(SystemProgram("cmd.exe"), $"/k \"\"{Collector}\" manage-key --data \"{data}\" && " +
                $"\"{Collector}\" service-access --management on --data \"{data}\"\"");
    }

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
