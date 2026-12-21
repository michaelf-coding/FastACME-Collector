using System.Runtime.InteropServices;

namespace FastACME.Collector.Tray;

// Windows functions, constants and structures used by the tray application.
internal static class Native
{
    public const int WmDestroy = 0x0002, WmClose = 0x0010, WmNull = 0x0000, WmTimer = 0x0113, WmApp = 0x8000;
    public const int WmCopyData = 0x004A;
    public const int WmContextMenu = 0x007B, WmLeftButtonUp = 0x0202, NinSelect = 0x0400, NinKeySelect = 0x0401;
    public const int NimAdd = 0, NimModify = 1, NimDelete = 2, NimSetVersion = 4;
    public const int NifMessage = 1, NifIcon = 2, NifTip = 4, NifShowTip = 0x80, NotifyIconVersion4 = 4;
    public const int MfString = 0, MfGrayed = 1, MfSeparator = 0x800;
    public const int TpmRightAlign = 8, TpmBottomAlign = 0x20, TpmReturnCommand = 0x100, TpmRightButton = 2;
    public const int SmCxSmallIcon = 49, SmCySmallIcon = 50, SmMenuDropAlignment = 40;
    public const int ImageIcon = 1, LoadFromFile = 0x10;
    public const int ShowHidden = 0, ShowNormal = 1;
    public const int MbIconError = 0x10, MbIconInformation = 0x40;
    public const int ScManagerConnect = 1;
    public const int ServiceQueryConfig = 1, ServiceQueryStatus = 4, ServiceStart = 0x10, ServiceStop = 0x20;
    public const int ServiceControlStop = 1;
    public const int ErrorCancelled = 1223, ErrorServiceDoesNotExist = 1060, ErrorInsufficientBuffer = 122;
    public const int ErrorServiceAlreadyRunning = 1056, ErrorServiceNotActive = 1062;

    public delegate nint WindowProcedure(nint window, uint message, nuint wParam, nint lParam);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct WindowClass
    {
        public int Size;
        public int Style;
        public nint Procedure;
        public int ClassExtra;
        public int WindowExtra;
        public nint Instance;
        public nint Icon;
        public nint Cursor;
        public nint Background;
        public string? MenuName;
        public string ClassName;
        public nint SmallIcon;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct Point
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct Message
    {
        public nint Window;
        public uint Id;
        public nuint WParam;
        public nint LParam;
        public uint Time;
        public Point Location;
        public uint Private;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct CopyData
    {
        public nuint Kind;
        public int Size;
        public nint Content;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct NotifyIconData
    {
        public int Size;
        public nint Window;
        public int Id;
        public int Flags;
        public int CallbackMessage;
        public nint Icon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string Tip;
        public int State;
        public int StateMask;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string Info;
        public int Version;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string InfoTitle;
        public int InfoFlags;
        public Guid Item;
        public nint BalloonIcon;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct ServiceStatus
    {
        public int ServiceType;
        public int CurrentState;
        public int ControlsAccepted;
        public int Win32ExitCode;
        public int ServiceSpecificExitCode;
        public int CheckPoint;
        public int WaitHint;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct ServiceConfig
    {
        public int ServiceType;
        public int StartType;
        public int ErrorControl;
        public nint BinaryPath;
        public nint LoadOrderGroup;
        public int TagId;
        public nint Dependencies;
        public nint StartName;
        public nint DisplayName;
    }

    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern ushort RegisterClassExW(ref WindowClass windowClass);

    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern nint CreateWindowExW(int extendedStyle, string className, string title, int style,
        int x, int y, int width, int height, nint parent, nint menu, nint instance, nint parameter);

    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern nint DefWindowProcW(nint window, uint message, nuint wParam, nint lParam);

    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern bool DestroyWindow(nint window);

    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern int GetMessageW(out Message message, nint window, uint first, uint last);

    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern bool TranslateMessage(ref Message message);

    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern nint DispatchMessageW(ref Message message);

    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern void PostQuitMessage(int exitCode);

    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern bool PostMessageW(nint window, uint message, nuint wParam, nint lParam);

    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern nint SendMessageW(nint window, uint message, nuint wParam, ref CopyData data);

    [DllImport("user32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    public static extern uint RegisterWindowMessageW(string name);

    [DllImport("user32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    public static extern nint FindWindowW(string className, string? title);

    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern nuint SetTimer(nint window, nuint id, uint milliseconds, nint callback);

    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern nint CreatePopupMenu();

    [DllImport("user32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    public static extern bool AppendMenuW(nint menu, int flags, nuint id, string? text);

    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern bool SetMenuDefaultItem(nint menu, uint item, uint byPosition);

    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern int TrackPopupMenuEx(nint menu, int flags, int x, int y, nint window, nint parameters);

    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern bool DestroyMenu(nint menu);

    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern bool SetForegroundWindow(nint window);

    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern bool GetCursorPos(out Point point);

    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern int GetSystemMetrics(int index);

    [DllImport("user32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    public static extern nint LoadImageW(nint instance, string name, int type, int width, int height, int flags);

    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern nint LoadIconW(nint instance, nint name);

    [DllImport("user32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    public static extern int MessageBoxW(nint window, string text, string caption, int type);

    [DllImport("shell32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    public static extern bool Shell_NotifyIconW(int message, ref NotifyIconData data);

    [DllImport("shell32.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern nint ShellExecuteW(nint window, string? verb, string file, string? parameters,
        string? directory, int show);

    [DllImport("shell32.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern nint CommandLineToArgvW(string commandLine, out int count);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    public static extern nint LocalFree(nint memory);

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    public static extern nint GetModuleHandleW(string? name);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern nint OpenSCManagerW(string? machine, string? database, int access);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern nint OpenServiceW(nint manager, string name, int access);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    public static extern bool QueryServiceStatus(nint service, out ServiceStatus status);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    public static extern bool QueryServiceConfigW(nint service, nint buffer, int size, out int needed);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    public static extern bool StartServiceW(nint service, int count, nint arguments);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    public static extern bool ControlService(nint service, int control, out ServiceStatus status);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    public static extern bool CloseServiceHandle(nint handle);
}
