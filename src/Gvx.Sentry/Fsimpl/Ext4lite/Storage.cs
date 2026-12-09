// Port of pkg/sentry/fsimpl/ext4lite/storage.go, storage_unix.go, and
// storage_linux.go: the hostFile on top of an open host descriptor. The
// macOS native tier is in StorageDarwin.cs (storage_darwin.go).
//
// Host errors carry Linux errno numbers on every host (macOS numbers are
// translated). The text of a host error follows Go's *os.PathError ("op
// name: message"); the port names the file "volume" because the handle
// carries no path (docs/port/divergences.md).

using System.Buffers.Binary;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Sentry.Fsimpl.Hostfs;
using Microsoft.Win32.SafeHandles;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

/// <summary>The hostFile on top of an open host handle (Go: osHostFile).</summary>
internal sealed partial class OsHostFile : IHostFile, IPunchInfo
{
    /// <summary>The growth step of the fallback tier.</summary>
    internal const long FallbackStep = 4 << 20;

    private const int LockSh = 1;
    private const int LockEx = 2;
    private const int LockNb = 4;
    private const int LockUn = 8;
    private const int FallocFlKeepSize = 1;
    private const int FallocFlPunchHole = 2;
    private const int DarwinEintr = 4;

    private static readonly bool s_darwin = OperatingSystem.IsMacOS();

    // Serializes in-process ProbeVolumeLock calls.
    private static readonly System.Threading.Lock s_probeMu = new();

    private readonly SafeFileHandle _f;
    private readonly int _fd;

    // Makes the size check and the grow step in EnsureSize one step. EnsureSize
    // and Truncate hold it for writing; WriteAt and PunchHole for reading.
    private Gvx.Sync.RWMutex _mu;

    private int _tier;
    private int _punchDisabled;
    private int _closed;
    private Ext4Error? _closeErr;

    private OsHostFile(SafeFileHandle f, StorageTier t)
    {
        _f = f;
        _fd = (int)f.DangerousGetHandle();
        _tier = (int)t;
    }

    /// <summary>The tier that this operating system offers first (storage_unix.go, storage_windows.go).</summary>
    internal static StorageTier PlatformTier => OperatingSystem.IsWindows() ? StorageTier.Windows : StorageTier.Native;

    /// <summary>
    /// Takes the lock of the volume file f (shared when readOnly) and returns
    /// a hostFile on top of it. The caller keeps f when the call fails.
    /// </summary>
    internal static Ext4Error? OpenMode(SafeFileHandle f, bool readOnly, out IHostFile? hf) => OpenHostFile(f, PlatformTier, readOnly, out hf);

    /// <summary>Like OpenMode, but forces the tier t. Tests use it to run the fallback tier.</summary>
    internal static Ext4Error? OpenForTier(SafeFileHandle f, StorageTier t, out IHostFile? hf)
    {
        hf = null;
        if (t != StorageTier.Fallback && t != PlatformTier)
        {
            return Ext4Error.New($"ext4lite: the storage tier {GoText.Quote(Ext4lite.TierString(t))} is not available on this operating system");
        }
        return OpenHostFile(f, t, false, out hf);
    }

    /// <summary>
    /// The error of every host call on an operating system whose storage
    /// backend is not ported yet (Windows: storage_windows.go).
    /// </summary>
    internal static readonly Ext4Error ErrBackendNotPorted = Ext4Error.New("ext4lite: the storage backend of this operating system is not ported");

    private static Ext4Error? OpenHostFile(SafeFileHandle f, StorageTier t, bool readOnly, out IHostFile? hf)
    {
        hf = null;
        if (OperatingSystem.IsWindows())
        {
            return ErrBackendNotPorted;
        }
        int fd = (int)f.DangerousGetHandle();
        Ext4Error? err = readOnly ? LockFileShared(fd) : LockFile(fd);
        if (err is not null)
        {
            return err;
        }
        hf = new OsHostFile(f, t);
        return null;
    }

    // A host error of a call that returned the negated host errno.
    private static Ext4Error HostErr(string op, int negErrno)
    {
        Errno e = HostErrno.FromHost(-negErrno);
        return Ext4Error.HostErr($"{op} volume: {e.HostMessage()}", e);
    }

    // flock(2) of this host. Returns 0 or the negated Linux errno.
    private static int Flock(int fd, int op)
    {
        int r = s_darwin ? DarwinFs.Flock(fd, op) : Posix.Flock(fd, op);
        return r == 0 ? 0 : -(int)HostErrno.FromHost(-r);
    }

    private static Ext4Error FlockErr(int r) => Ext4Error.HostErr($"flock volume: {((Errno)(-r)).HostMessage()}", (Errno)(-r));

    private static Ext4Error? LockWithRetry(int fd, int op)
    {
        for (int attempt = 0; ;)
        {
            int r = Flock(fd, op | LockNb);
            if (r == 0)
            {
                if (attempt > 0 && Nlink(fd) == 0)
                {
                    _ = Flock(fd, LockUn);
                    return Ext4Error.HostErr("file does not exist", Errno.ENOENT);
                }
                return null;
            }
            if (r == -(int)Errno.EINTR)
            {
                continue;
            }
            if (r == -(int)Errno.EWOULDBLOCK)
            {
                attempt++;
                if (attempt >= 10)
                {
                    return Ext4lite.ErrVolumeInUseInternal;
                }
                Thread.Sleep(1);
                continue;
            }
            return FlockErr(r);
        }
    }

    /// <summary>Takes the exclusive advisory lock without blocking, retrying briefly.</summary>
    internal static Ext4Error? LockFile(int fd) => LockWithRetry(fd, LockEx);

    /// <summary>Takes a shared advisory lock without blocking, retrying briefly.</summary>
    internal static Ext4Error? LockFileShared(int fd) => LockWithRetry(fd, LockSh);

    private static Ext4Error? TryLock(int fd, int op)
    {
        while (true)
        {
            int r = Flock(fd, op | LockNb);
            if (r == 0)
            {
                return null;
            }
            if (r == -(int)Errno.EINTR)
            {
                continue;
            }
            if (r == -(int)Errno.EWOULDBLOCK)
            {
                return Ext4lite.ErrVolumeInUseInternal;
            }
            return FlockErr(r);
        }
    }

    private static Ext4Error? UnlockFile(int fd)
    {
        int r = Flock(fd, LockUn);
        return r == 0 ? null : FlockErr(r);
    }

    private static ulong Nlink(int fd)
    {
        Span<byte> st = stackalloc byte[256];
        if (s_darwin)
        {
            // Darwin struct stat: st_nlink is a uint16 at 6.
            return DarwinFs.Fstat(fd, st) != 0 ? 1UL : BinaryPrimitives.ReadUInt16LittleEndian(st[DarwinLayout.StatNlink..]);
        }
        if (Posix.Fstatat(fd, ""u8, st, 0x1000 /* AT_EMPTY_PATH */) != 0)
        {
            return 1;
        }
        // st_nlink: 8 bytes at 16 on x86_64; 4 bytes at 20 on arm64.
        return System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64
            ? Ext4lite.U64(st, 16)
            : Ext4lite.U32(st, 20);
    }

    /// <summary>
    /// Opens path read-only with open(2) (Go: os.Open). .NET's FileStream
    /// opens take their own flock, which conflicts with the volume lock.
    /// </summary>
    private static Ext4Error? OpenPath(string path, out SafeFileHandle? f)
    {
        f = null;
        byte[] p = System.Text.Encoding.UTF8.GetBytes(path + "\0");
        int fd = Posix.Open(p, s_darwin ? DarwinLayout.O_CLOEXEC : 0x80000 /* O_RDONLY|O_CLOEXEC */, 0);
        if (fd < 0)
        {
            Errno e = HostErrno.FromHost(-fd);
            return Ext4Error.HostErr($"open {path}: {e.HostMessage()}", e);
        }
        f = new SafeFileHandle(fd, true);
        return null;
    }

    /// <summary>Inspects the advisory lock state on path without blocking.</summary>
    internal static Ext4Error? ProbeVolumeLock(string path, out VolumeLockMode mode)
    {
        mode = VolumeLockMode.None;
        if (OperatingSystem.IsWindows())
        {
            return ErrBackendNotPorted;
        }
        lock (s_probeMu)
        {
            Ext4Error? oerr = OpenPath(path, out SafeFileHandle? f);
            if (oerr is not null)
            {
                return oerr;
            }
            using (f)
            {
                int fd = (int)f!.DangerousGetHandle();
                for (int attempt = 0; attempt < 5; attempt++)
                {
                    Ext4Error? err = TryLock(fd, LockEx);
                    if (err is null)
                    {
                        _ = UnlockFile(fd);
                        return null;
                    }
                    if (!err.Is(Ext4lite.ErrVolumeInUseInternal))
                    {
                        return err;
                    }
                    err = TryLock(fd, LockSh);
                    if (err is null)
                    {
                        _ = UnlockFile(fd);
                        mode = VolumeLockMode.Shared;
                        return null;
                    }
                    if (!err.Is(Ext4lite.ErrVolumeInUseInternal))
                    {
                        return err;
                    }
                    if (attempt < 4)
                    {
                        Thread.Sleep(TimeSpan.FromMicroseconds(300));
                    }
                }
                mode = VolumeLockMode.Exclusive;
                return null;
            }
        }
    }

    /// <summary>Acquires an exclusive lock on path, verifies the inode, and unlinks path.</summary>
    internal static Ext4Error? RemoveVolumeFile(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            return ErrBackendNotPorted;
        }
        Ext4Error? oerr = OpenPath(path, out SafeFileHandle? f);
        if (oerr is not null)
        {
            return oerr;
        }
        using (f)
        {
            int fd = (int)f!.DangerousGetHandle();
            Ext4Error? err = LockFile(fd);
            if (err is not null)
            {
                return err;
            }
            try
            {
                Span<byte> a = stackalloc byte[256];
                Span<byte> b = stackalloc byte[256];
                byte[] p = System.Text.Encoding.UTF8.GetBytes(path + "\0");
                int r = s_darwin ? DarwinFs.Fstat(fd, a) : Posix.Fstatat(fd, ""u8, a, 0x1000 /* AT_EMPTY_PATH */);
                if (r != 0)
                {
                    return HostErr("stat", r);
                }
                r = s_darwin
                    ? DarwinFs.Fstatat(DarwinLayout.AT_FDCWD, p, b, DarwinLayout.AT_SYMLINK_NOFOLLOW)
                    : Posix.Fstatat(-100 /* AT_FDCWD */, p, b, 0x100 /* AT_SYMLINK_NOFOLLOW */);
                if (r != 0)
                {
                    return HostErr("lstat", r);
                }
                // os.SameFile compares st_dev and st_ino: the first two 8-byte
                // fields on Linux, a uint32 at 0 and a uint64 at 8 on macOS.
                bool same = s_darwin
                    ? a[..4].SequenceEqual(b[..4]) && a.Slice(DarwinLayout.StatIno, 8).SequenceEqual(b.Slice(DarwinLayout.StatIno, 8))
                    : a[..16].SequenceEqual(b[..16]);
                if (!same)
                {
                    return Ext4lite.ErrVolumeInUseInternal;
                }
                try
                {
                    File.Delete(path);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    return Ext4Error.HostErr($"remove {path}: {ex.Message}", Errno.EIO);
                }
                return null;
            }
            finally
            {
                _ = UnlockFile(fd);
            }
        }
    }

    public Ext4Error? ReadAt(Span<byte> p, long off, out int n)
    {
        int done = 0;
        while (done < p.Length)
        {
            long r = Posix.Pread(_fd, p[done..], off + done);
            if (IsEintr(r))
            {
                continue;
            }
            if (r < 0)
            {
                n = done;
                return HostErr("read", (int)r);
            }
            if (r == 0)
            {
                p[done..].Clear();
                n = p.Length;
                return null;
            }
            done += (int)r;
        }
        n = done;
        return null;
    }

    public Ext4Error? WriteAt(ReadOnlySpan<byte> p, long off, out int n)
    {
        _mu.RLock();
        try
        {
            int done = 0;
            while (done < p.Length)
            {
                long r = Posix.Pwrite(_fd, p[done..], off + done);
                if (IsEintr(r))
                {
                    continue;
                }
                if (r < 0)
                {
                    n = done;
                    return HostErr("write", (int)r);
                }
                done += (int)r;
            }
            n = done;
            return null;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    public Ext4Error? Sync()
    {
        // HostSys.Fsync does what os.File.Sync does: fsync on Linux, and
        // fcntl(F_FULLFSYNC) with an fsync fallback on macOS.
        int r;
        do
        {
            r = HostSys.Fsync(_fd);
        }
        while (IsEintr(r));
        return r == 0 ? null : HostErr("sync", r);
    }

    public Ext4Error? Size(out long size)
    {
        int r = Posix.FstatSize(_fd, out size);
        return r == 0 ? null : HostErr("stat", r);
    }

    public Ext4Error? EnsureSize(long size)
    {
        if (size < 0 || size > long.MaxValue - (FallbackStep - 1))
        {
            return Ext4Error.New($"ext4lite: invalid volume size {size}");
        }
        _mu.Lock();
        try
        {
            Ext4Error? err = Size(out long cur);
            if (err is not null)
            {
                return err;
            }
            if (cur >= size)
            {
                return null;
            }
            if (Tier() != StorageTier.Fallback)
            {
                int r = NativeGrow(cur, size - cur);
                if (r == 0)
                {
                    return null;
                }
                if (!NativeUnsupported(r))
                {
                    return HostErr("fallocate", r);
                }
                Volatile.Write(ref _tier, (int)StorageTier.Fallback);
            }
            long target = (size + FallbackStep - 1) & ~(FallbackStep - 1);
            int tr = Posix.Ftruncate(_fd, target);
            return tr == 0 ? null : HostErr("truncate", tr);
        }
        finally
        {
            _mu.Unlock();
        }
    }

    public Ext4Error? Truncate(long size)
    {
        _mu.Lock();
        try
        {
            int r = Posix.Ftruncate(_fd, size);
            return r == 0 ? null : HostErr("truncate", r);
        }
        finally
        {
            _mu.Unlock();
        }
    }

    public Ext4Error? PunchHole(long off, long length)
    {
        if (length <= 0 || off < 0 || Tier() == StorageTier.Fallback || Volatile.Read(ref _punchDisabled) != 0)
        {
            return null;
        }
        _mu.RLock();
        int r = NativePunch(off, length);
        _mu.RUnlock();
        if (r == 0)
        {
            return null;
        }
        if (PunchUnsupported(r))
        {
            Volatile.Write(ref _punchDisabled, 1);
            return null;
        }
        return HostErr("fallocate", r);
    }

    public Ext4Error? EnsureRange(long off, long length)
    {
        if (length <= 0)
        {
            return null;
        }
        if (off < 0 || length > long.MaxValue - off)
        {
            return Ext4Error.New($"ext4lite: invalid range [{off}, +{length})");
        }
        Ext4Error? err;
        if (Tier() == StorageTier.Fallback)
        {
            err = EnsureSize(off + length);
            if (err is not null)
            {
                return err;
            }
            if (AvailBytes(out ulong avail) is null && avail < (ulong)length)
            {
                return DiskFull();
            }
            return null;
        }
        _mu.RLock();
        err = Size(out long cur);
        if (err is not null)
        {
            _mu.RUnlock();
            return err;
        }
        int r;
        if (off + length <= cur)
        {
            r = NativeAllocateRange(off, length);
            _mu.RUnlock();
            if (r == 0)
            {
                return null;
            }
            if (!NativeUnsupported(r))
            {
                return HostErr("fallocate", r);
            }
            Volatile.Write(ref _tier, (int)StorageTier.Fallback);
            if (AvailBytes(out ulong avail) is null && avail < (ulong)length)
            {
                return DiskFull();
            }
            return null;
        }
        _mu.RUnlock();
        err = EnsureSize(off + length);
        if (err is not null)
        {
            return err;
        }
        if (Tier() == StorageTier.Fallback)
        {
            if (AvailBytes(out ulong avail) is null && avail < (ulong)length)
            {
                return DiskFull();
            }
            return null;
        }
        _mu.RLock();
        r = NativeAllocateRange(off, length);
        _mu.RUnlock();
        if (r != 0 && !NativeUnsupported(r))
        {
            return HostErr("fallocate", r);
        }
        return null;
    }

    // errHostDiskFull (storage_unix.go): unix.ENOSPC.
    private static Ext4Error DiskFull() => Ext4Error.HostErr($"fallocate volume: {Errno.ENOSPC.HostMessage()}", Errno.ENOSPC);

    public long PunchGranularity()
    {
        if (s_darwin)
        {
            var host = default(DarwinStorageHost);
            return DarwinStorage.PunchGranularity(ref host);
        }
        return Ext4lite.BlockSize;
    }

    public bool PunchDisabled() => Tier() == StorageTier.Fallback || Volatile.Read(ref _punchDisabled) != 0;

    public Ext4Error? AvailBytes(out ulong avail)
    {
        avail = 0;
        if (s_darwin)
        {
            int dr = DarwinAvailBytes(_fd, out avail);
            return dr == 0 ? null : HostErr("fstatfs", dr);
        }
        Span<byte> st = stackalloc byte[120];
        int r;
        do
        {
            r = Posix.Fstatfs(_fd, st);
        }
        while (r == -(int)Errno.EINTR);
        if (r != 0)
        {
            return HostErr("fstatfs", r);
        }
        avail = Ext4lite.U64(st, 32) * Ext4lite.U64(st, 8);
        return null;
    }

    public StorageTier Tier() => (StorageTier)Volatile.Read(ref _tier);

    public Ext4Error? Close()
    {
        if (Interlocked.Exchange(ref _closed, 1) == 0)
        {
            _ = UnlockFile(_fd);
            _f.Dispose();
            _closeErr = null;
        }
        return _closeErr;
    }

    // Reports whether a raw result is the negated EINTR of this host.
    private static bool IsEintr(long r) => r == (s_darwin ? -DarwinEintr : -(long)Errno.EINTR);

    /// <summary>
    /// availBytes on macOS: f_bavail times f_bsize from fstatfs. Returns 0 or
    /// the negated Darwin errno.
    /// </summary>
    internal static int DarwinAvailBytes(int fd, out ulong avail)
    {
        avail = 0;
        Span<byte> st = stackalloc byte[DarwinLayout.StatfsBytes];
        int r;
        do
        {
            r = DarwinFs.Fstatfs(fd, st);
        }
        while (r == -DarwinEintr);
        if (r == 0)
        {
            avail = BinaryPrimitives.ReadUInt64LittleEndian(st[DarwinLayout.StatfsBavail..]) *
                BinaryPrimitives.ReadUInt32LittleEndian(st[DarwinLayout.StatfsBsize..]);
        }
        return r;
    }

    /// <summary>
    /// pwrite(2) until all of p is written, retrying EINTR, as os.File.WriteAt
    /// does. Returns 0 or the negated host errno.
    /// </summary>
    internal static int PwriteAll(int fd, ReadOnlySpan<byte> p, long off)
    {
        int done = 0;
        while (done < p.Length)
        {
            long r = Posix.Pwrite(fd, p[done..], off + done);
            if (IsEintr(r))
            {
                continue;
            }
            if (r < 0)
            {
                return (int)r;
            }
            done += (int)r;
        }
        return 0;
    }

    // nativeGrow. On Linux, fallocate in mode 0 allocates [off, off+n) and
    // moves the size to off+n.
    private int NativeGrow(long off, long n)
    {
        if (s_darwin)
        {
            var host = default(DarwinStorageHost);
            return DarwinStorage.NativeGrow(ref host, _fd, off, n);
        }
        int r;
        do
        {
            r = Posix.Fallocate(_fd, 0, off, n);
        }
        while (r == -(int)Errno.EINTR);
        return r;
    }

    // nativeAllocateRange. On Linux it is the same call as nativeGrow.
    private int NativeAllocateRange(long off, long n)
    {
        if (s_darwin)
        {
            var host = default(DarwinStorageHost);
            return DarwinStorage.NativeAllocateRange(ref host, _fd, off, n);
        }
        return NativeGrow(off, n);
    }

    // nativePunch: releases backing in [off, off+n) while keeping the file size.
    private int NativePunch(long off, long n)
    {
        if (s_darwin)
        {
            var host = default(DarwinStorageHost);
            return DarwinStorage.NativePunch(ref host, _fd, off, n, out _, out _);
        }
        int r = Posix.FstatSize(_fd, out long size);
        if (r != 0)
        {
            return r;
        }
        long end = Math.Min(off + n, size);
        if (off >= end)
        {
            return 0;
        }
        do
        {
            r = Posix.Fallocate(_fd, FallocFlPunchHole | FallocFlKeepSize, off, end - off);
        }
        while (r == -(int)Errno.EINTR);
        return r;
    }

    // nativeUnsupported: the host volume does not support preallocation.
    private static bool NativeUnsupported(int r) =>
        s_darwin ? DarwinStorage.NativeUnsupported(r) : r == -(int)Errno.EOPNOTSUPP || r == -(int)Errno.EINVAL || r == -(int)Errno.ENOSYS;

    // punchUnsupported. On Linux it is nativeUnsupported.
    private static bool PunchUnsupported(int r) => s_darwin ? DarwinStorage.PunchUnsupported(r) : NativeUnsupported(r);
}
