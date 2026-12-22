using System.Runtime.InteropServices;
using static FastACME.Collector.Tray.Native;

namespace FastACME.Collector.Tray;

// The menu, timer and Start menu shortcut must all update the icon when they see a new state.
internal sealed class TrayStatus(Func<ServiceSnapshot> query, Action<ServiceSnapshot> showIcon)
{
    public ServiceSnapshot Current { get; private set; } = query();

    public ServiceSnapshot Refresh(bool added)
    {
        var current = query();
        if (current != Current || !added)
        {
            Current = current;
            showIcon(current);
        }
        return current;
    }
}

// Notification area icon with a menu for the collector service. The icon belongs to a hidden
// window that receives the icon's messages, a timer and requests from later instances.
internal sealed class Tray
{
    public const string Title = "FastACME Collector";
    private const string WindowClassName = "FastACMECollectorTray";
    private const int IconMessage = WmApp + 1;
    private const int IconId = 1;
    private const nuint RefreshTimer = 1;
    private const nuint SetupLink = 1;
    private const int MaxLinkBytes = 4096;

    private enum Command
    {
        None,
        Open,
        Start,
        Stop,
        Restart,
        SetUp,
        AllowRenewals,
        PairingKey,
        Status,
        Update,
        Prompt,
        Log,
        Documentation,
        Exit
    }

    // A later instance posts this message to open the dashboard from the running one.
    private static readonly uint OpenMessage = RegisterWindowMessageW("FastACMECollector.OpenDashboard");
    // Explorer broadcasts this message after a restart, when every icon must be added again.
    private static readonly uint TaskbarCreated = RegisterWindowMessageW("TaskbarCreated");

    private readonly WindowProcedure procedure;
    private readonly nint running = LoadIcon("collector.ico");
    private readonly nint stopped = LoadIcon("collector-stopped.ico");
    private nint window;
    private readonly TrayStatus status;
    private bool added;

    private Tray()
    {
        procedure = Handle;
        status = new(CollectorService.Query, ShowIcon);
    }

    // Shows the icon until the user exits. A second instance in the same session ends at once
    // and, on request, asks the first one to open the dashboard.
    public static int Run(bool open)
    {
        using var single = new Mutex(true, @"Local\FastACMECollectorTray", out bool first);
        if (!first)
        {
            nint existing = open ? FindWindowW(WindowClassName, null) : 0;
            if (existing != 0)
                PostMessageW(existing, OpenMessage, 0, 0);
            return 0;
        }
        var tray = new Tray();
        tray.Create();
        if (open)
            Actions.OpenDashboard(tray.status.Current);
        while (GetMessageW(out var message, 0, 0, 0) > 0)
        {
            TranslateMessage(ref message);
            DispatchMessageW(ref message);
        }
        GC.KeepAlive(tray);
        return 0;
    }

    // Asks a running instance in this session to exit and waits until its icon is gone.
    public static int Exit()
    {
        nint existing = FindWindowW(WindowClassName, null);
        if (existing == 0)
            return 0;
        PostMessageW(existing, WmClose, 0, 0);
        for (int attempt = 0; attempt < 50 && FindWindowW(WindowClassName, null) != 0; ++attempt)
            Thread.Sleep(100);
        return FindWindowW(WindowClassName, null) == 0 ? 0 : 1;
    }

    // Passes the link of the setup command to the running instance, which opens it.
    public static void Send(string link)
    {
        nint existing = FindWindowW(WindowClassName, null);
        if (existing == 0)
            throw new InvalidOperationException("The tray icon is not running. Start it from the Start menu and try again.");
        nint text = Marshal.StringToHGlobalUni(link);
        try
        {
            var data = new CopyData { Kind = SetupLink, Size = link.Length * sizeof(char), Content = text };
            SendMessageW(existing, WmCopyData, 0, ref data);
        }
        finally
        {
            Marshal.FreeHGlobal(text);
        }
    }

    private void Create()
    {
        nint instance = GetModuleHandleW(null);
        var windowClass = new WindowClass
        {
            Size = Marshal.SizeOf<WindowClass>(),
            Procedure = Marshal.GetFunctionPointerForDelegate(procedure),
            Instance = instance,
            ClassName = WindowClassName
        };
        if (RegisterClassExW(ref windowClass) == 0)
            throw new InvalidOperationException("Could not register the window class.");
        // The window is never shown. A top-level window receives the TaskbarCreated broadcast.
        window = CreateWindowExW(0, WindowClassName, Title, 0, 0, 0, 0, 0, 0, 0, instance, 0);
        if (window == 0)
            throw new InvalidOperationException("Could not create the window.");
        ShowIcon(status.Current);
        SetTimer(window, RefreshTimer, 2000, 0);
    }

    private nint Handle(nint handle, uint message, nuint wParam, nint lParam)
    {
        try
        {
            switch (message)
            {
                case IconMessage:
                    // Version 4 of the icon protocol: the event is in the low word of lParam and
                    // the anchor position is in wParam.
                    int notification = (int)(lParam & 0xFFFF);
                    if (notification is WmContextMenu or NinSelect or NinKeySelect)
                        ShowMenu((short)(wParam & 0xFFFF), (short)((wParam >> 16) & 0xFFFF));
                    return 0;
                case WmTimer when wParam == RefreshTimer:
                    status.Refresh(added);
                    return 0;
                case WmCopyData:
                    var data = Marshal.PtrToStructure<CopyData>(lParam);
                    if (data is { Kind: SetupLink, Size: > 0 and <= MaxLinkBytes })
                        Actions.OpenSetupLink(Marshal.PtrToStringUni(data.Content, data.Size / sizeof(char)));
                    return 1;
                case WmClose:
                    DestroyWindow(handle);
                    return 0;
                case WmDestroy:
                    RemoveIcon();
                    PostQuitMessage(0);
                    return 0;
            }
            if (message == TaskbarCreated)
            {
                added = false;
                ShowIcon(status.Current);
                return 0;
            }
            if (message == OpenMessage)
            {
                Actions.OpenDashboard(status.Refresh(added));
                return 0;
            }
        }
        catch (Exception e)
        {
            // An exception must not cross into the Windows message dispatcher.
            Actions.Fail(e);
        }
        return DefWindowProcW(handle, message, wParam, lParam);
    }

    // Adds the icon, or updates it after a state change. Explorer may not be running yet at
    // sign-in. The timer and the TaskbarCreated broadcast repeat the attempt.
    private void ShowIcon(ServiceSnapshot service)
    {
        var data = new NotifyIconData
        {
            Size = Marshal.SizeOf<NotifyIconData>(),
            Window = window,
            Id = IconId,
            Flags = NifMessage | NifIcon | NifTip | NifShowTip,
            CallbackMessage = IconMessage,
            Icon = service.State == ServiceState.Running ? running : stopped,
            Tip = $"{Title}: {service.Describe()}",
            Info = "",
            InfoTitle = "",
            Version = NotifyIconVersion4
        };
        if (added)
        {
            Shell_NotifyIconW(NimModify, ref data);
            return;
        }
        if (!Shell_NotifyIconW(NimAdd, ref data))
            return;
        Shell_NotifyIconW(NimSetVersion, ref data);
        added = true;
    }

    private void RemoveIcon()
    {
        var data = new NotifyIconData
        {
            Size = Marshal.SizeOf<NotifyIconData>(), Window = window, Id = IconId, Tip = "", Info = "", InfoTitle = ""
        };
        Shell_NotifyIconW(NimDelete, ref data);
        added = false;
    }

    private void ShowMenu(int x, int y)
    {
        var service = status.Refresh(added);
        bool installed = service.State != ServiceState.NotInstalled;
        bool active = service.State is ServiceState.Running or ServiceState.Starting;
        nint menu = CreatePopupMenu();
        if (menu == 0)
            return;
        try
        {
            Add(menu, Command.Open, "Open dashboard");
            AppendMenuW(menu, MfSeparator, 0, null);
            AppendMenuW(menu, MfString | MfGrayed, 0, $"Service: {service.Describe()}");
            if (active)
            {
                Add(menu, Command.Restart, "Restart service");
                Add(menu, Command.Stop, "Stop service");
            }
            else
            {
                Add(menu, Command.Start, "Start service", installed);
            }
            AppendMenuW(menu, MfSeparator, 0, null);
            Add(menu, Command.SetUp, "Set up sign-in...", service.State == ServiceState.Running);
            Add(menu, Command.AllowRenewals, "Allow renewals from the browser...", installed);
            Add(menu, Command.PairingKey, "Create pairing key...", installed);
            Add(menu, Command.Status, "Show status and certificate fingerprint...", installed);
            Add(menu, Command.Update, "Check for updates...", installed);
            Add(menu, Command.Prompt, "Open command prompt...", installed);
            Add(menu, Command.Log, "View log...", installed);
            AppendMenuW(menu, MfSeparator, 0, null);
            Add(menu, Command.Documentation, "Documentation");
            Add(menu, Command.Exit, "Exit");
            SetMenuDefaultItem(menu, (uint)Command.Open, 0);

            if (x == 0 && y == 0 && GetCursorPos(out var cursor))
                (x, y) = (cursor.X, cursor.Y);
            // Without a foreground window the menu would stay open after a click elsewhere.
            SetForegroundWindow(window);
            int alignment = GetSystemMetrics(SmMenuDropAlignment) != 0 ? TpmRightAlign : 0;
            int selected = TrackPopupMenuEx(menu, alignment | TpmBottomAlign | TpmRightButton | TpmReturnCommand,
                x, y, window, 0);
            PostMessageW(window, WmNull, 0, 0);
            Run((Command)selected);
        }
        finally
        {
            DestroyMenu(menu);
        }
    }

    private static void Add(nint menu, Command command, string text, bool enabled = true) =>
        AppendMenuW(menu, MfString | (enabled ? 0 : MfGrayed), (nuint)command, text);

    private void Run(Command command)
    {
        var service = status.Current;
        switch (command)
        {
            case Command.Open: Actions.OpenDashboard(service); break;
            case Command.Start: Actions.Control("start"); break;
            case Command.Stop: Actions.Control("stop"); break;
            case Command.Restart: Actions.Control("restart"); break;
            case Command.SetUp: Actions.SetUp(); break;
            case Command.AllowRenewals: Actions.AllowRenewals(service); break;
            case Command.PairingKey: Actions.RunCommand(service, "key"); break;
            case Command.Status: Actions.RunCommand(service, "status"); break;
            case Command.Update: Actions.RunCommand(service, "update"); break;
            case Command.Prompt: Actions.Prompt(service); break;
            case Command.Log: Actions.ViewLog(service); break;
            case Command.Documentation: Actions.OpenDocumentation(); break;
            case Command.Exit: DestroyWindow(window); break;
        }
    }

    // The icon files are installed next to the executable. The stock application icon replaces a missing file.
    private static nint LoadIcon(string file)
    {
        nint icon = LoadImageW(0, Path.Combine(AppContext.BaseDirectory, file), ImageIcon,
            GetSystemMetrics(SmCxSmallIcon), GetSystemMetrics(SmCySmallIcon), LoadFromFile);
        return icon != 0 ? icon : LoadIconW(0, 32512);
    }
}
