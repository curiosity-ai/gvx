// Windows calls of the hostfs handle backend (pkg/sentry/fsimpl/hostfs
// inode_windows.go, statfs_windows.go, punch_windows.go, filesize_windows.go,
// allocate_windows.go, meta_lock_windows.go, single_file_windows.go):
// handle-relative directory queries, volume queries, reparse and sparse
// control codes, file times, byte-range locks, and flushes.
//
// Every call returns 0 or the Win32 error code, except the Nt* calls, which
// return the NTSTATUS.
//
// Why unsafe: NtQueryDirectoryFile takes a UNICODE_STRING that points into
// pinned memory, and the Win32 calls take OVERLAPPED and FILETIME pointers.

using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Gvx.Interop;

/// <summary>Thin wrappers over kernel32 and ntdll for the Windows hostfs backend.</summary>
[SupportedOSPlatform("windows")]
public static unsafe partial class Win32Hostfs
{
    private const string Kernel32 = "kernel32";
    private const string Ntdll = "ntdll";

    private static int Err(bool ok) => ok ? 0 : Marshal.GetLastPInvokeError();

    /// <summary>
    /// NtQueryDirectoryFile on dir into buf, with an optional name filter.
    /// Returns the NTSTATUS.
    /// </summary>
    public static uint NtQueryDirectoryFile(nint dir, Span<byte> buf, int cls, bool single, string? filter, bool restart)
    {
        byte* iosb = stackalloc byte[16];
        byte* us = stackalloc byte[16];
        fixed (char* n = filter)
        fixed (byte* p = buf)
        {
            byte* name = null;
            if (filter is not null)
            {
                *(ushort*)us = (ushort)(filter.Length * 2);
                *(ushort*)(us + 2) = (ushort)(filter.Length * 2);
                *(nint*)(us + 8) = (nint)n;
                name = us;
            }
            return NtQueryDirectoryFileNative(dir, 0, 0, 0, iosb, p, (uint)buf.Length, cls, single ? (byte)1 : (byte)0, name, restart ? (byte)1 : (byte)0);
        }
    }

    /// <summary>NtQueryVolumeInformationFile into buf. Returns the NTSTATUS.</summary>
    public static uint NtQueryVolumeInformationFile(nint h, Span<byte> buf, int cls)
    {
        byte* iosb = stackalloc byte[16];
        fixed (byte* p = buf)
        {
            return NtQueryVolumeInformationFileNative(h, iosb, p, (uint)buf.Length, cls);
        }
    }

    /// <summary>DeviceIoControl without overlapped I/O.</summary>
    public static int DeviceIoControl(nint h, uint code, ReadOnlySpan<byte> input, Span<byte> output, out int returned)
    {
        uint n = 0;
        int err;
        fixed (byte* i = input)
        fixed (byte* o = output)
        {
            err = Err(DeviceIoControlNative(h, code, input.IsEmpty ? null : i, (uint)input.Length, output.IsEmpty ? null : o, (uint)output.Length, &n, null) != 0);
        }
        returned = (int)n;
        return err;
    }

    /// <summary>SetFileTime; a null time leaves that time unchanged.</summary>
    public static int SetFileTime(nint h, long? atime, long? mtime)
    {
        long a = atime ?? 0, m = mtime ?? 0;
        return Err(SetFileTimeNative(h, null, atime is null ? null : &a, mtime is null ? null : &m) != 0);
    }

    /// <summary>GetFileType; returns the type and 0, or 0 and the error.</summary>
    public static int GetFileType(nint h, out uint type)
    {
        type = GetFileTypeNative(h);
        return type == 0 ? Marshal.GetLastPInvokeError() : 0;
    }

    /// <summary>LockFileEx on len bytes at off.</summary>
    public static int LockFileEx(nint h, uint flags, ulong off, uint len)
    {
        byte* ov = stackalloc byte[32];
        new Span<byte>(ov, 32).Clear();
        *(uint*)(ov + 16) = (uint)off;
        *(uint*)(ov + 20) = (uint)(off >> 32);
        return Err(LockFileExNative(h, flags, 0, len, 0, ov) != 0);
    }

    /// <summary>UnlockFileEx on len bytes at off.</summary>
    public static int UnlockFileEx(nint h, ulong off, uint len)
    {
        byte* ov = stackalloc byte[32];
        new Span<byte>(ov, 32).Clear();
        *(uint*)(ov + 16) = (uint)off;
        *(uint*)(ov + 20) = (uint)(off >> 32);
        return Err(UnlockFileExNative(h, 0, len, 0, ov) != 0);
    }

    /// <summary>LockFileEx at offset 0 over a 64-bit length split into lenLow and lenHigh.</summary>
    public static int LockFileRange(nint h, uint flags, uint lenLow, uint lenHigh)
    {
        byte* ov = stackalloc byte[32];
        new Span<byte>(ov, 32).Clear();
        return Err(LockFileExNative(h, flags, 0, lenLow, lenHigh, ov) != 0);
    }

    /// <summary>UnlockFileEx at offset 0 over a 64-bit length split into lenLow and lenHigh.</summary>
    public static int UnlockFileRange(nint h, uint lenLow, uint lenHigh)
    {
        byte* ov = stackalloc byte[32];
        new Span<byte>(ov, 32).Clear();
        return Err(UnlockFileExNative(h, 0, lenLow, lenHigh, ov) != 0);
    }

    /// <summary>FlushFileBuffers.</summary>
    public static int FlushFileBuffers(nint h) => Err(FlushFileBuffersNative(h) != 0);

    /// <summary>GetDiskFreeSpaceExW for the directory path.</summary>
    public static int GetDiskFreeSpaceEx(string path, out ulong avail, out ulong total, out ulong free)
    {
        ulong a = 0, t = 0, f = 0;
        int err;
        fixed (char* p = path)
        {
            err = Err(GetDiskFreeSpaceExW(p, &a, &t, &f) != 0);
        }
        avail = a;
        total = t;
        free = f;
        return err;
    }

    [LibraryImport(Ntdll, EntryPoint = "NtQueryDirectoryFile")]
    private static partial uint NtQueryDirectoryFileNative(nint fileHandle, nint evt, nint apcRoutine, nint apcContext, byte* iosb, byte* buf, uint len, int cls, byte single, byte* fileName, byte restart);

    [LibraryImport(Ntdll, EntryPoint = "NtQueryVolumeInformationFile")]
    private static partial uint NtQueryVolumeInformationFileNative(nint h, byte* iosb, byte* buf, uint len, int cls);

    [LibraryImport(Kernel32, EntryPoint = "DeviceIoControl", SetLastError = true)]
    private static partial int DeviceIoControlNative(nint h, uint code, byte* inBuf, uint inLen, byte* outBuf, uint outLen, uint* returned, byte* overlapped);

    [LibraryImport(Kernel32, EntryPoint = "SetFileTime", SetLastError = true)]
    private static partial int SetFileTimeNative(nint h, long* creation, long* access, long* write);

    [LibraryImport(Kernel32, EntryPoint = "GetFileType", SetLastError = true)]
    private static partial uint GetFileTypeNative(nint h);

    [LibraryImport(Kernel32, EntryPoint = "LockFileEx", SetLastError = true)]
    private static partial int LockFileExNative(nint h, uint flags, uint reserved, uint lenLow, uint lenHigh, byte* overlapped);

    [LibraryImport(Kernel32, EntryPoint = "UnlockFileEx", SetLastError = true)]
    private static partial int UnlockFileExNative(nint h, uint reserved, uint lenLow, uint lenHigh, byte* overlapped);

    [LibraryImport(Kernel32, EntryPoint = "FlushFileBuffers", SetLastError = true)]
    private static partial int FlushFileBuffersNative(nint h);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int GetDiskFreeSpaceExW(char* path, ulong* avail, ulong* total, ulong* free);
}
