// Port of pkg/sentry/fsimpl/ext4lite/storage_darwin.go: the macOS native
// tier. Growth preallocates with fcntl(F_PREALLOCATE) and then moves the
// size with ftruncate; an allocate-range request writes zeros over a file
// with punched holes; a punch releases the 16 KiB-aligned part of a range
// through the fallocate emulation of internal/xsys/unix.
//
// The host calls go through IDarwinStorageHost, so
// tests/Gvx.Tests/Ext4liteDarwinStorageTests.cs replays the scripted Go run
// of tests/golden/ext4litedarwin on any host. Results are 0 or the negated
// Darwin errno.

using System.Buffers.Binary;
using Gvx.Interop;
using Gvx.Sentry.Fsimpl.Hostfs;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

/// <summary>The host calls of the macOS storage tier. Each returns 0 or the negated Darwin errno.</summary>
internal interface IDarwinStorageHost
{
    /// <summary>fstat(2): st_size and st_blocks.</summary>
    int Fstat(int fd, out long size, out long blocks);

    /// <summary>One fcntl(F_PREALLOCATE) with an fstore_t of flags, posmode, offset 0, and length.</summary>
    int Preallocate(int fd, uint flags, int posmode, long length);

    /// <summary>ftruncate(2).</summary>
    int Ftruncate(int fd, long size);

    /// <summary>fallocate as internal/xsys/unix emulates it on macOS.</summary>
    int Fallocate(int fd, int mode, long off, long length);

    /// <summary>unix.Getpagesize.</summary>
    long Pagesize();

    /// <summary>os.File.WriteAt: writes all of p at off.</summary>
    int WriteAt(int fd, ReadOnlySpan<byte> p, long off);

    /// <summary>availBytes (storage_unix.go): false when the query failed.</summary>
    bool AvailBytes(int fd, out ulong avail);
}

/// <summary>The real macOS host calls.</summary>
internal readonly struct DarwinStorageHost : IDarwinStorageHost
{
    public int Fstat(int fd, out long size, out long blocks)
    {
        size = 0;
        blocks = 0;
        Span<byte> st = stackalloc byte[DarwinLayout.StatBytes];
        int r = DarwinFs.Fstat(fd, st);
        if (r == 0)
        {
            size = BinaryPrimitives.ReadInt64LittleEndian(st[DarwinLayout.StatSize..]);
            blocks = BinaryPrimitives.ReadInt64LittleEndian(st[DarwinLayout.StatBlocks..]);
        }
        return r;
    }

    public int Preallocate(int fd, uint flags, int posmode, long length) => DarwinFs.Preallocate(fd, flags, length);

    public int Ftruncate(int fd, long size) => Posix.Ftruncate(fd, size);

    public int Fallocate(int fd, int mode, long off, long length) =>
        OperatingSystem.IsMacOS() ? Posix.DarwinFallocate(fd, mode, off, length) : -45 /* Darwin ENOTSUP */;

    public long Pagesize() => Environment.SystemPageSize;

    public int WriteAt(int fd, ReadOnlySpan<byte> p, long off) => OsHostFile.PwriteAll(fd, p, off);

    public bool AvailBytes(int fd, out ulong avail) => OsHostFile.DarwinAvailBytes(fd, out avail) == 0;
}

/// <summary>The functions of storage_darwin.go over a host.</summary>
internal static class DarwinStorage
{
    private const int DarwinEintr = 4;
    private const int DarwinEinval = 22;
    private const int DarwinEnospc = 28;
    private const int DarwinEnotsup = 45;
    private const int DarwinEnosys = 78;
    private const int DarwinEopnotsupp = 102;
    private const int FallocPunchKeep = 0x2 | 0x1;
    private const int ChunkSize = 256 << 10;

    /// <summary>Go: darwinMinPunchAlign.</summary>
    internal const long MinPunchAlign = 16384;

    /// <summary>platformPunchGranularity.</summary>
    internal static long PunchGranularity<THost>(ref THost host)
        where THost : IDarwinStorageHost, allows ref struct => Math.Max(host.Pagesize(), MinPunchAlign);

    /// <summary>
    /// osNativeGrow: preallocates n bytes behind the physical end of the file,
    /// contiguous first and then in any layout, and moves the size to off+n.
    /// </summary>
    internal static int NativeGrow<THost>(ref THost host, int fd, long off, long n)
        where THost : IDarwinStorageHost, allows ref struct
    {
        int r = Preallocate(ref host, fd, DarwinLayout.F_ALLOCATECONTIG | DarwinLayout.F_ALLOCATEALL, n);
        if (r != 0)
        {
            r = Preallocate(ref host, fd, DarwinLayout.F_ALLOCATEALL, n);
        }
        if (r != 0)
        {
            return r;
        }
        while (true)
        {
            r = host.Ftruncate(fd, off + n);
            if (r != -DarwinEintr)
            {
                return r;
            }
        }
    }

    /// <summary>
    /// osNativeAllocateRange: writes zeros over [off, off+n) unless the file
    /// is dense and covers the range.
    /// </summary>
    internal static int NativeAllocateRange<THost>(ref THost host, int fd, long off, long n)
        where THost : IDarwinStorageHost, allows ref struct
    {
        int r = FstatRetry(ref host, fd, out long size, out long blocks);
        if (r != 0)
        {
            return r;
        }
        if (off + n <= size && blocks * 512 >= size)
        {
            return 0;
        }
        if (host.AvailBytes(fd, out ulong avail) && avail < (ulong)n)
        {
            return -DarwinEnospc;
        }
        byte[] zero = new byte[(int)Math.Min(n, ChunkSize)];
        for (long pos = 0; pos < n; pos += zero.Length)
        {
            int step = (int)Math.Min(zero.Length, n - pos);
            r = host.WriteAt(fd, zero.AsSpan(0, step), off + pos);
            if (r != 0)
            {
                return r;
            }
        }
        return 0;
    }

    /// <summary>
    /// osNativePunch: punches the granularity-aligned part of [off, off+n),
    /// clipped to the file size. lo and length name the punched range.
    /// </summary>
    internal static int NativePunch<THost>(ref THost host, int fd, long off, long n, out long lo, out long length)
        where THost : IDarwinStorageHost, allows ref struct
    {
        lo = 0;
        length = 0;
        int r = FstatRetry(ref host, fd, out long size, out _);
        if (r != 0)
        {
            return r;
        }
        long end = Math.Min(off + n, size);
        if (off >= end)
        {
            return 0;
        }
        long align = PunchGranularity(ref host);
        long l = (off + align - 1) / align * align;
        long hi = end / align * align;
        if (l >= hi)
        {
            return 0;
        }
        while (true)
        {
            r = host.Fallocate(fd, FallocPunchKeep, l, hi - l);
            if (r != -DarwinEintr)
            {
                if (r == 0)
                {
                    lo = l;
                    length = hi - l;
                }
                return r;
            }
        }
    }

    /// <summary>nativeUnsupported: r is 0 or a negated Darwin errno.</summary>
    internal static bool NativeUnsupported(int r) => r == -DarwinEnotsup || r == -DarwinEinval;

    /// <summary>punchUnsupported: r is 0 or a negated Darwin errno.</summary>
    internal static bool PunchUnsupported(int r) =>
        r == -DarwinEnotsup || r == -DarwinEopnotsupp || r == -DarwinEinval || r == -DarwinEnosys;

    // preallocate: fcntl(F_PREALLOCATE) from the physical end of the file,
    // retried on EINTR.
    private static int Preallocate<THost>(ref THost host, int fd, uint flags, long n)
        where THost : IDarwinStorageHost, allows ref struct
    {
        while (true)
        {
            int r = host.Preallocate(fd, flags, DarwinLayout.F_PEOFPOSMODE, n);
            if (r != -DarwinEintr)
            {
                return r;
            }
        }
    }

    private static int FstatRetry<THost>(ref THost host, int fd, out long size, out long blocks)
        where THost : IDarwinStorageHost, allows ref struct
    {
        while (true)
        {
            int r = host.Fstat(fd, out size, out blocks);
            if (r != -DarwinEintr)
            {
                return r;
            }
        }
    }
}
