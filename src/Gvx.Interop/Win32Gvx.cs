// kernel32 calls of pkg/gvx on Windows: GlobalMemoryStatusEx for the host
// RAM (hostmem_windows.go), GetCompressedFileSizeW for the allocated size of
// a volume image (volumes_windows.go), the console mode and screen buffer
// calls of the host terminal (tty_windows.go), and MoveFileExW, which
// publishes a staged directory junction (volume_dir_link_windows.go).
//
// Why unsafe: the calls write through pointers to locals.

using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Gvx.Interop;

/// <summary>kernel32 calls of the gvx SDK.</summary>
[SupportedOSPlatform("windows")]
public static unsafe partial class Win32Gvx
{
    private const string Kernel32 = "kernel32";

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryStatusEx
    {
        public uint Length;
        public uint MemoryLoad;
        public ulong TotalPhys;
        public ulong AvailPhys;
        public ulong TotalPageFile;
        public ulong AvailPageFile;
        public ulong TotalVirtual;
        public ulong AvailVirtual;
        public ulong AvailExtendedVirtual;
    }

    /// <summary>
    /// GlobalMemoryStatusEx: the physical RAM of the host in totalPhys.
    /// Returns 0 or the Win32 error code.
    /// </summary>
    public static int TotalPhysicalMemory(out ulong totalPhys)
    {
        var st = new MemoryStatusEx { Length = (uint)sizeof(MemoryStatusEx) };
        if (GlobalMemoryStatusEx(&st) == 0)
        {
            totalPhys = 0;
            return Marshal.GetLastPInvokeError();
        }
        totalPhys = st.TotalPhys;
        return 0;
    }

    /// <summary>
    /// GetCompressedFileSizeW: the low and high words of the bytes the file
    /// system allocates for path. Returns 0, or the Win32 error code when the
    /// low word is INVALID_FILE_SIZE and the last error is set.
    /// </summary>
    public static int CompressedFileSize(string path, out uint low, out uint high)
    {
        uint h = 0;
        Marshal.SetLastPInvokeError(0);
        low = GetCompressedFileSizeW(path, &h);
        high = h;
        return low == 0xFFFFFFFF ? Marshal.GetLastPInvokeError() : 0;
    }

    /// <summary>GetConsoleMode. Returns 0 or the Win32 error code.</summary>
    public static int GetConsoleMode(nint console, out uint mode)
    {
        uint m = 0;
        int err = GetConsoleModeNative(console, &m) != 0 ? 0 : Marshal.GetLastPInvokeError();
        mode = m;
        return err;
    }

    /// <summary>SetConsoleMode. Returns 0 or the Win32 error code.</summary>
    public static int SetConsoleMode(nint console, uint mode) =>
        SetConsoleModeNative(console, mode) != 0 ? 0 : Marshal.GetLastPInvokeError();

    /// <summary>
    /// GetConsoleScreenBufferInfo: the visible window rectangle (srWindow).
    /// Returns 0 or the Win32 error code.
    /// </summary>
    public static int GetConsoleWindow(nint console, out short left, out short top, out short right, out short bottom)
    {
        // CONSOLE_SCREEN_BUFFER_INFO: dwSize, dwCursorPosition (COORD each),
        // wAttributes, srWindow (four SHORTs at byte 10), dwMaximumWindowSize.
        short* info = stackalloc short[11];
        int err = GetConsoleScreenBufferInfoNative(console, info) != 0 ? 0 : Marshal.GetLastPInvokeError();
        left = info[5];
        top = info[6];
        right = info[7];
        bottom = info[8];
        return err;
    }

    /// <summary>MoveFileExW with the given flags. Returns 0 or the Win32 error code.</summary>
    public static int MoveFile(string from, string to, uint flags) =>
        MoveFileExW(from, to, flags) != 0 ? 0 : Marshal.GetLastPInvokeError();

    [LibraryImport(Kernel32, EntryPoint = "GetConsoleMode", SetLastError = true)]
    private static partial int GetConsoleModeNative(nint console, uint* mode);

    [LibraryImport(Kernel32, EntryPoint = "SetConsoleMode", SetLastError = true)]
    private static partial int SetConsoleModeNative(nint console, uint mode);

    [LibraryImport(Kernel32, EntryPoint = "GetConsoleScreenBufferInfo", SetLastError = true)]
    private static partial int GetConsoleScreenBufferInfoNative(nint console, short* info);

    [LibraryImport(Kernel32, StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial int MoveFileExW(string existing, string target, uint flags);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int GlobalMemoryStatusEx(MemoryStatusEx* buffer);

    [LibraryImport(Kernel32, StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial uint GetCompressedFileSizeW(string fileName, uint* fileSizeHigh);
}
