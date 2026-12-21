using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;
using static FastACME.Collector.Tray.Native;

namespace FastACME.Collector.Tray;

internal enum ServiceState
{
    NotInstalled = 0,
    Stopped = 1,
    Starting = 2,
    Stopping = 3,
    Running = 4,
    Other = 5
}

// State and settings of the collector service. The settings come from the command line that the
// service control manager stores, so the tray follows any change an administrator makes there.
internal sealed record ServiceSnapshot(ServiceState State, string DataDirectory, string DashboardAddress)
{
    public string Describe() => State switch
    {
        ServiceState.NotInstalled => "not installed",
        ServiceState.Stopped => "stopped",
        ServiceState.Starting => "starting",
        ServiceState.Stopping => "stopping",
        ServiceState.Running => "running",
        _ => "paused"
    };
}

internal static class CollectorService
{
    // Matches the service name registered by the installer.
    public const string Name = "FastACMECollector";

    private static readonly string DefaultData = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "FastACME-Collector");

    private const string DefaultDashboard = "https://127.0.0.1:9443/";

    // Any signed-in user may read the state and settings of a service.
    public static ServiceSnapshot Query()
    {
        nint manager = OpenSCManagerW(null, null, ScManagerConnect);
        if (manager == 0)
            return new(ServiceState.NotInstalled, DefaultData, DefaultDashboard);
        nint service = OpenServiceW(manager, Name, ServiceQueryStatus | ServiceQueryConfig);
        try
        {
            if (service == 0 || !QueryServiceStatus(service, out var status))
                return new(ServiceState.NotInstalled, DefaultData, DefaultDashboard);
            var state = status.CurrentState is >= 1 and <= 4 ? (ServiceState)status.CurrentState : ServiceState.Other;
            var arguments = Arguments(service);
            return new(state, Value(arguments, "--data") ?? DefaultData, Dashboard(arguments));
        }
        finally
        {
            if (service != 0) CloseServiceHandle(service);
            CloseServiceHandle(manager);
        }
    }

    // Starts, stops or restarts the service. Requires an elevated process.
    public static void Control(string action)
    {
        nint manager = OpenSCManagerW(null, null, ScManagerConnect);
        if (manager == 0)
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        nint service = OpenServiceW(manager, Name, ServiceQueryStatus | ServiceStart | ServiceStop);
        try
        {
            if (service == 0)
                throw new Win32Exception(Marshal.GetLastPInvokeError());
            if (action is "stop" or "restart")
            {
                if (!ControlService(service, ServiceControlStop, out _) &&
                    Marshal.GetLastPInvokeError() is var error and not ErrorServiceNotActive)
                    throw new Win32Exception(error);
                Wait(service, ServiceState.Stopped);
            }
            if (action is "start" or "restart")
            {
                if (!StartServiceW(service, 0, 0) &&
                    Marshal.GetLastPInvokeError() is var error and not ErrorServiceAlreadyRunning)
                    throw new Win32Exception(error);
                Wait(service, ServiceState.Running);
            }
        }
        finally
        {
            if (service != 0) CloseServiceHandle(service);
            CloseServiceHandle(manager);
        }
    }

    private static void Wait(nint service, ServiceState expected)
    {
        var deadline = DateTime.UtcNow.AddSeconds(60);
        while (QueryServiceStatus(service, out var status) && status.CurrentState != (int)expected)
        {
            // A service that stops while starting has reported its failure in the log.
            bool failed = expected == ServiceState.Running && status.CurrentState == (int)ServiceState.Stopped;
            if (failed || DateTime.UtcNow > deadline)
                throw new InvalidOperationException(expected == ServiceState.Running
                    ? "The service did not start. Check the collector log."
                    : "The service did not stop in time.");
            Thread.Sleep(200);
        }
    }

    private static string[] Arguments(nint service)
    {
        QueryServiceConfigW(service, 0, 0, out int size);
        if (Marshal.GetLastPInvokeError() != ErrorInsufficientBuffer || size <= 0)
            return [];
        nint buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (!QueryServiceConfigW(service, buffer, size, out _))
                return [];
            string? path = Marshal.PtrToStringUni(Marshal.PtrToStructure<ServiceConfig>(buffer).BinaryPath);
            return string.IsNullOrWhiteSpace(path) ? [] : Split(path);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static string[] Split(string commandLine)
    {
        nint list = CommandLineToArgvW(commandLine, out int count);
        if (list == 0)
            return [];
        try
        {
            var arguments = new string[count];
            for (int i = 0; i < count; ++i)
                arguments[i] = Marshal.PtrToStringUni(Marshal.ReadIntPtr(list, i * IntPtr.Size)) ?? "";
            return arguments;
        }
        finally
        {
            LocalFree(list);
        }
    }

    private static string? Value(string[] arguments, string option)
    {
        int index = Array.IndexOf(arguments, option);
        return index >= 0 && index + 1 < arguments.Length ? arguments[index + 1] : null;
    }

    // Built from a parsed address and port only, so the result is always a plain HTTPS address.
    private static string Dashboard(string[] arguments)
    {
        if (!IPAddress.TryParse(Value(arguments, "--web-listen") ?? "127.0.0.1", out var address))
            address = IPAddress.Loopback;
        if (!int.TryParse(Value(arguments, "--web-port") ?? "9443", out int port) || port is < 1 or > 65535)
            port = 9443;
        return $"https://{new IPEndPoint(address, port)}/";
    }
}
