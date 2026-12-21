using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace FastACME.Collector;

// Runs serve or api under the Windows service control manager. The manager starts the process,
// which connects with StartServiceCtrlDispatcher and reports its state until it stops.
internal static class WindowsService
{
    private const int StatePending = 2, StateRunning = 4, StateStopping = 3, StateStopped = 1;
    private const int ControlStop = 1, ControlInterrogate = 4, ControlShutdown = 5;
    private const int AcceptStop = 1, AcceptShutdown = 4;
    private const int OwnProcess = 0x10;
    private const int NotConnected = 1063, NotImplemented = 120, ServiceSpecificError = 1066;

    private static readonly CancellationTokenSource Stop = new();
    private static readonly object Gate = new();
    // The service control manager calls these delegates for the lifetime of the process.
    private static ServiceMainCallback? mainCallback;
    private static HandlerCallback? controlCallback;
    private static Func<Task<int>>? work;
    private static IntPtr status;
    private static int state, checkpoint, exitCode = 1;

    // Cancelled when the service control manager asks the service to stop. Never cancelled otherwise.
    public static CancellationToken Stopping => Stop.Token;

    // Reports that the listeners are ready. Does nothing outside a service.
    public static void Started()
    {
        if (OperatingSystem.IsWindows() && status != IntPtr.Zero)
            Report(StateRunning);
    }

    // Runs the work on the service thread and returns its exit code after the service has stopped.
    [SupportedOSPlatform("windows")]
    public static int Run(Func<Task<int>> service)
    {
        work = service;
        mainCallback = ServiceMain;
        controlCallback = Handle;
        // An own-process service ignores the name in the table. An empty entry ends the table.
        IntPtr name = Marshal.StringToHGlobalUni(FolderTrust.ServiceName);
        try
        {
            var table = new[]
            {
                new ServiceTableEntry { Name = name, Callback = Marshal.GetFunctionPointerForDelegate(mainCallback) },
                default
            };
            if (!StartServiceCtrlDispatcherW(table))
            {
                int error = Marshal.GetLastPInvokeError();
                throw new CollectorException(error == NotConnected
                    ? "The --windows-service option is for the service control manager. Start the installed service instead."
                    : $"Could not connect to the service control manager (error {error}).");
            }
            return exitCode;
        }
        finally
        {
            Marshal.FreeHGlobal(name);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void ServiceMain(int count, IntPtr arguments)
    {
        status = RegisterServiceCtrlHandlerExW(FolderTrust.ServiceName, controlCallback!, IntPtr.Zero);
        if (status == IntPtr.Zero)
            return;
        Report(StatePending);
        try
        {
            exitCode = work!().GetAwaiter().GetResult();
        }
        catch (Exception e)
        {
            Console.Error.WriteLine($"Collector stopped after an unexpected error ({e.GetType().Name}).");
            exitCode = 1;
        }
        Report(StateStopped);
    }

    [SupportedOSPlatform("windows")]
    private static int Handle(int control, int eventType, IntPtr eventData, IntPtr context)
    {
        switch (control)
        {
            case ControlStop or ControlShutdown:
                Report(StateStopping);
                // The handler returns at once. Listeners end on another thread.
                _ = Stop.CancelAsync();
                return 0;
            case ControlInterrogate:
                return 0;
            default:
                return NotImplemented;
        }
    }

    [SupportedOSPlatform("windows")]
    private static void Report(int next)
    {
        lock (Gate)
        {
            if (state == StateStopped || (state == StateStopping && next == StateRunning))
                return;
            state = next;
            bool pending = next is StatePending or StateStopping;
            var report = new ServiceStatus
            {
                ServiceType = OwnProcess,
                CurrentState = next,
                ControlsAccepted = next == StateRunning ? AcceptStop | AcceptShutdown : 0,
                Win32ExitCode = next == StateStopped && exitCode != 0 ? ServiceSpecificError : 0,
                ServiceSpecificExitCode = next == StateStopped ? exitCode : 0,
                CheckPoint = pending ? ++checkpoint : 0,
                WaitHint = pending ? 60_000 : 0
            };
            SetServiceStatus(status, ref report);
        }
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void ServiceMainCallback(int count, IntPtr arguments);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate int HandlerCallback(int control, int eventType, IntPtr eventData, IntPtr context);

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceTableEntry
    {
        public IntPtr Name;
        public IntPtr Callback;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public int ServiceType;
        public int CurrentState;
        public int ControlsAccepted;
        public int Win32ExitCode;
        public int ServiceSpecificExitCode;
        public int CheckPoint;
        public int WaitHint;
    }

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool StartServiceCtrlDispatcherW([In] ServiceTableEntry[] table);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr RegisterServiceCtrlHandlerExW(string name, HandlerCallback handler, IntPtr context);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool SetServiceStatus(IntPtr handle, ref ServiceStatus report);
}
