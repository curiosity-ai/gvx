// kernel32 calls of pkg/gvx on Windows: GlobalMemoryStatusEx for the host
// RAM (hostmem_windows.go) and GetCompressedFileSizeW for the allocated size
// of a volume image (volumes_windows.go).
//
// Why unsafe: both calls write through pointers to locals.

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

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int GlobalMemoryStatusEx(MemoryStatusEx* buffer);

    [LibraryImport(Kernel32, StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial uint GetCompressedFileSizeW(string fileName, uint* fileSizeHigh);
}
