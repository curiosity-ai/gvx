// Port of pkg/sentry/fsimpl/ext4lite/storage_windows.go: the Windows tier.
// Growth extends the allocation with FileAllocationInfo and then the end of
// file; an allocate-range request writes zeros over a sparse file; a punch
// marks the file sparse once and zeroes the range with FSCTL_SET_ZERO_DATA.
// Locks are LockFileEx ranges over the whole file, and removal opens the
// file without sharing and sets its delete disposition.
//
// The host calls go through IWindowsStorageHost, so
// tests/Gvx.Tests/Ext4liteWindowsStorageTests.cs replays the scripted Go run
// of tests/golden/ext4litewin on any host. Results are 0, a Win32 error
// code (positive), or an NTSTATUS (negative as an int).

using System.Buffers.Binary;
using Gvx.Interop;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

/// <summary>The host calls of the Windows storage tier.</summary>
internal interface IWindowsStorageHost
{
    /// <summary>GetFileInformationByHandle: the attributes and the size.</summary>
    int GetFileInformation(nint h, out uint attrs, out long size);

    /// <summary>SetFileInformationByHandle with the class cls.</summary>
    int SetFileInformation(nint h, int cls, scoped ReadOnlySpan<byte> info);

    /// <summary>DeviceIoControl without output.</summary>
    int DeviceIoControl(nint h, uint code, scoped ReadOnlySpan<byte> input);

    /// <summary>LockFileEx at offset 0 over lenLow and lenHigh.</summary>
    int LockFileEx(nint h, uint flags, uint lenLow, uint lenHigh);

    /// <summary>UnlockFileEx at offset 0 over lenLow and lenHigh.</summary>
    int UnlockFileEx(nint h, uint lenLow, uint lenHigh);

    /// <summary>CreateFileW without security attributes or template.</summary>
    int CreateFile(string path, uint access, uint share, uint disposition, uint attrs, out nint h);

    /// <summary>CloseHandle.</summary>
    int CloseHandle(nint h);

    /// <summary>NtQueryVolumeInformationFile; returns the NTSTATUS.</summary>
    uint QueryVolumeInformation(nint h, scoped Span<byte> info, int cls);

    /// <summary>os.File.WriteAt: writes all of p at off.</summary>
    int WriteAt(nint h, scoped ReadOnlySpan<byte> p, long off);

    /// <summary>time.Sleep(time.Millisecond).</summary>
    void SleepMillisecond();
}

/// <summary>The real Windows host calls.</summary>
internal readonly struct WindowsStorageHost : IWindowsStorageHost
{
    public int GetFileInformation(nint h, out uint attrs, out long size)
    {
        attrs = 0;
        size = 0;
        if (!OperatingSystem.IsWindows())
        {
            return WindowsStorage.ErrorNotSupported;
        }
        int err = Win32Lockdown.GetFileInformationByHandle(h, out Win32Lockdown.ByHandleFileInformation info);
        if (err == 0)
        {
            attrs = info.FileAttributes;
            size = (long)info.FileSizeHigh << 32 | info.FileSizeLow;
        }
        return err;
    }

    public int SetFileInformation(nint h, int cls, scoped ReadOnlySpan<byte> info) =>
        OperatingSystem.IsWindows() ? Win32Lockdown.SetFileInformationByHandle(h, cls, info) : WindowsStorage.ErrorNotSupported;

    public int DeviceIoControl(nint h, uint code, scoped ReadOnlySpan<byte> input) =>
        OperatingSystem.IsWindows() ? Win32Hostfs.DeviceIoControl(h, code, input, default, out _) : WindowsStorage.ErrorNotSupported;

    public int LockFileEx(nint h, uint flags, uint lenLow, uint lenHigh) =>
        OperatingSystem.IsWindows() ? Win32Hostfs.LockFileRange(h, flags, lenLow, lenHigh) : WindowsStorage.ErrorNotSupported;

    public int UnlockFileEx(nint h, uint lenLow, uint lenHigh) =>
        OperatingSystem.IsWindows() ? Win32Hostfs.UnlockFileRange(h, lenLow, lenHigh) : WindowsStorage.ErrorNotSupported;

    public int CreateFile(string path, uint access, uint share, uint disposition, uint attrs, out nint h)
    {
        h = 0;
        return OperatingSystem.IsWindows() ? Win32.CreateFile(path, access, share, disposition, attrs, out h) : WindowsStorage.ErrorNotSupported;
    }

    public int CloseHandle(nint h) => OperatingSystem.IsWindows() ? Win32.Close(h) : WindowsStorage.ErrorNotSupported;

    public uint QueryVolumeInformation(nint h, scoped Span<byte> info, int cls) =>
        OperatingSystem.IsWindows() ? Win32Hostfs.NtQueryVolumeInformationFile(h, info, cls) : 0xC00000BB;

    public int WriteAt(nint h, scoped ReadOnlySpan<byte> p, long off) => OsHostFile.WinWriteAll(h, p, off);

    public void SleepMillisecond() => Thread.Sleep(1);
}

/// <summary>The functions of storage_windows.go over a host.</summary>
internal static class WindowsStorage
{
    internal const int ErrorInvalidFunction = 1;
    internal const int ErrorFileNotFound = 2;
    internal const int ErrorPathNotFound = 3;
    internal const int ErrorSharingViolation = 32;
    internal const int ErrorLockViolation = 33;
    internal const int ErrorHandleDiskFull = 39;
    internal const int ErrorNotSupported = 50;
    internal const int ErrorInvalidParameter = 87;

    /// <summary>ERROR_DISK_FULL, errHostDiskFull on Windows.</summary>
    internal const int ErrorDiskFull = 112;
    internal const int ErrorFileSystemLimitation = 665;
    internal const int StatusNotSupported = unchecked((int)0xC00000BB);

    /// <summary>The result that stands for errVolumeInUse.</summary>
    internal const int InUse = 0x7FFF0001;

    /// <summary>The result that stands for os.ErrNotExist.</summary>
    internal const int NotExist = 0x7FFF0002;

    internal const int FileDispositionInfo = 4;
    internal const int FileAllocationInfo = 5;
    internal const int FileEndOfFileInfo = 6;
    private const uint FileAttributeNormal = 0x80;
    private const uint FileAttributeSparseFile = 0x200;
    private const uint FsctlSetSparse = 0x0900C4;
    private const uint FsctlSetZeroData = 0x0980C8;
    private const uint LockfileFailImmediately = 0x1;
    private const uint LockfileExclusiveLock = 0x2;
    private const uint Delete = 0x00010000;
    private const uint OpenExisting = 3;
    private const int FileFsFullSizeInformationClass = 7;
    private const int ChunkSize = 256 << 10;

    /// <summary>
    /// osNativeGrow: extends the allocation to off+n with FileAllocationInfo
    /// and then moves the end of file to the same value.
    /// </summary>
    internal static int NativeGrow<THost>(ref THost host, nint h, long off, long n)
        where THost : IWindowsStorageHost, allows ref struct
    {
        Span<byte> v = stackalloc byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(v, off + n);
        int err = host.SetFileInformation(h, FileAllocationInfo, v);
        if (err != 0)
        {
            return err;
        }
        return host.SetFileInformation(h, FileEndOfFileInfo, v);
    }

    /// <summary>
    /// osNativeAllocateRange: writes zeros over [off, off+n) unless the file
    /// is not sparse and covers the range.
    /// </summary>
    internal static int NativeAllocateRange<THost>(ref THost host, nint h, long off, long n)
        where THost : IWindowsStorageHost, allows ref struct
    {
        int err = host.GetFileInformation(h, out uint attrs, out long size);
        if (err != 0)
        {
            return err;
        }
        if ((attrs & FileAttributeSparseFile) == 0 && off + n <= size)
        {
            return 0;
        }
        if (AvailBytes(ref host, h, out ulong avail) == 0 && avail < (ulong)n)
        {
            return ErrorDiskFull;
        }
        byte[] zero = new byte[(int)Math.Min(n, ChunkSize)];
        for (long pos = 0; pos < n; pos += zero.Length)
        {
            int step = (int)Math.Min(zero.Length, n - pos);
            err = host.WriteAt(h, zero.AsSpan(0, step), off + pos);
            if (err != 0)
            {
                return err;
            }
        }
        return 0;
    }

    /// <summary>
    /// osNativePunch: marks the file sparse once and zeroes [off, off+n),
    /// clipped to the file size, so NTFS releases whole sparse clusters.
    /// </summary>
    internal static int NativePunch<THost>(ref THost host, nint h, long off, long n, out long lo, out long length)
        where THost : IWindowsStorageHost, allows ref struct
    {
        lo = 0;
        length = 0;
        int err = host.GetFileInformation(h, out uint attrs, out long size);
        if (err != 0)
        {
            return err;
        }
        long end = Math.Min(off + n, size);
        if (off >= end)
        {
            return 0;
        }
        if ((attrs & FileAttributeSparseFile) == 0)
        {
            err = host.DeviceIoControl(h, FsctlSetSparse, default);
            if (err != 0)
            {
                return err;
            }
        }
        Span<byte> zero = stackalloc byte[16];
        BinaryPrimitives.WriteInt64LittleEndian(zero, off);
        BinaryPrimitives.WriteInt64LittleEndian(zero[8..], end);
        err = host.DeviceIoControl(h, FsctlSetZeroData, zero);
        if (err != 0)
        {
            return err;
        }
        lo = off;
        length = end - off;
        return 0;
    }

    /// <summary>nativeUnsupported.</summary>
    internal static bool NativeUnsupported(int err) =>
        err == ErrorNotSupported || err == ErrorInvalidParameter || err == StatusNotSupported;

    /// <summary>punchUnsupported.</summary>
    internal static bool PunchUnsupported(int err) =>
        NativeUnsupported(err) || err == ErrorInvalidFunction || err == ErrorFileSystemLimitation;

    /// <summary>lockFile: an exclusive lock, retried ten times on a lock violation.</summary>
    internal static int LockFile<THost>(ref THost host, nint h)
        where THost : IWindowsStorageHost, allows ref struct => LockRetry(ref host, h, LockfileExclusiveLock | LockfileFailImmediately);

    /// <summary>lockFileShared: a shared lock, retried ten times on a lock violation.</summary>
    internal static int LockFileShared<THost>(ref THost host, nint h)
        where THost : IWindowsStorageHost, allows ref struct => LockRetry(ref host, h, LockfileFailImmediately);

    /// <summary>tryLockExclusive.</summary>
    internal static int TryLockExclusive<THost>(ref THost host, nint h)
        where THost : IWindowsStorageHost, allows ref struct => TryLock(ref host, h, LockfileExclusiveLock | LockfileFailImmediately);

    /// <summary>tryLockShared.</summary>
    internal static int TryLockShared<THost>(ref THost host, nint h)
        where THost : IWindowsStorageHost, allows ref struct => TryLock(ref host, h, LockfileFailImmediately);

    /// <summary>unlockFile.</summary>
    internal static int UnlockFile<THost>(ref THost host, nint h)
        where THost : IWindowsStorageHost, allows ref struct => host.UnlockFileEx(h, 0xFFFFFFFF, 0xFFFFFFFF);

    /// <summary>
    /// removeVolumeFile: opens path without sharing and sets its delete
    /// disposition. The result is the disposition error (InUse or NotExist
    /// when the open fails that way); closeErr is the error of CloseHandle.
    /// </summary>
    internal static int RemoveVolumeFile<THost>(ref THost host, string path, out int closeErr)
        where THost : IWindowsStorageHost, allows ref struct
    {
        closeErr = 0;
        for (int attempt = 0; attempt < 5; attempt++)
        {
            int err = host.CreateFile(path, Delete, 0, OpenExisting, FileAttributeNormal, out nint fh);
            if (err == 0)
            {
                ReadOnlySpan<byte> remove = [1];
                int setErr = host.SetFileInformation(fh, FileDispositionInfo, remove);
                closeErr = host.CloseHandle(fh);
                return setErr;
            }
            if (err is ErrorSharingViolation or ErrorLockViolation)
            {
                if (attempt < 4)
                {
                    host.SleepMillisecond();
                    continue;
                }
                return InUse;
            }
            if (err is ErrorFileNotFound or ErrorPathNotFound)
            {
                return NotExist;
            }
            return err;
        }
        return InUse;
    }

    /// <summary>
    /// availBytes: the caller's free allocation units times the bytes per
    /// unit. Returns 0 or the NTSTATUS (as an int).
    /// </summary>
    internal static int AvailBytes<THost>(ref THost host, nint h, out ulong avail)
        where THost : IWindowsStorageHost, allows ref struct
    {
        avail = 0;
        Span<byte> info = stackalloc byte[32];
        info.Clear();
        uint st = host.QueryVolumeInformation(h, info, FileFsFullSizeInformationClass);
        if (st != 0)
        {
            return (int)st;
        }
        long caller = BinaryPrimitives.ReadInt64LittleEndian(info[8..]);
        if (caller < 0)
        {
            return 0;
        }
        avail = (ulong)caller * BinaryPrimitives.ReadUInt32LittleEndian(info[24..]) * BinaryPrimitives.ReadUInt32LittleEndian(info[28..]);
        return 0;
    }

    private static int LockRetry<THost>(ref THost host, nint h, uint flags)
        where THost : IWindowsStorageHost, allows ref struct
    {
        for (int attempt = 0; attempt < 10; attempt++)
        {
            int err = host.LockFileEx(h, flags, 0xFFFFFFFF, 0xFFFFFFFF);
            if (err == 0)
            {
                return 0;
            }
            if (err != ErrorLockViolation)
            {
                return err;
            }
            if (attempt < 9)
            {
                host.SleepMillisecond();
            }
        }
        return InUse;
    }

    private static int TryLock<THost>(ref THost host, nint h, uint flags)
        where THost : IWindowsStorageHost, allows ref struct
    {
        int err = host.LockFileEx(h, flags, 0xFFFFFFFF, 0xFFFFFFFF);
        return err == ErrorLockViolation ? InUse : err;
    }
}
