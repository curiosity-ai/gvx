// Port of pkg/sentry/fsimpl/hostfs inode_darwin.go, statfs_darwin.go,
// rename_flags_darwin.go, readdir_unix.go (darwin records),
// readdir_bufsize_darwin.go, caps_darwin.go, caps_ids_darwin.go,
// allocate_darwin.go, and the darwin parts of internal/xsys/unix
// (gvx_darwin.go copyDarwinRawStat, syscall_darwin.go Getdirentries): the
// macOS backend. HostSys sends each host call of HostRoot to Linux or to
// libSystem; DarwinLayout decodes the libSystem records.

using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using InteropTimespec = Gvx.Interop.Timespec;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>
/// The macOS records and constants that the hostfs backend uses
/// (internal/xsys/unix for darwin, identical on amd64 and arm64).
/// tests/golden/hostfsdarwin/layout.txt pins every value.
/// </summary>
internal static class DarwinLayout
{
    public const int O_NONBLOCK = 0x4;
    public const int O_APPEND = 0x8;
    public const int O_CREAT = 0x200;
    public const int O_TRUNC = 0x400;
    public const int O_EXCL = 0x800;
    public const int O_NOFOLLOW = 0x100;
    public const int O_DIRECTORY = 0x100000;
    public const int O_CLOEXEC = 0x1000000;
    public const int O_SYMLINK = 0x200000;
    public const int AT_FDCWD = -2;
    public const int AT_SYMLINK_NOFOLLOW = 0x20;
    public const int AT_REMOVEDIR = 0x80;
    public const long UTIME_OMIT = -2;
    public const uint RENAME_SWAP = 0x2;
    public const uint RENAME_EXCL = 0x4;
    public const int F_PREALLOCATE = 42;
    public const uint F_ALLOCATECONTIG = 0x2;
    public const uint F_ALLOCATEALL = 0x4;
    public const int F_PEOFPOSMODE = 3;
    public const int RLIMIT_NOFILE = 8;
    public const int F_FULLFSYNC = 51;
    public const int ENOTSUP = 45;
    public const int O_EVTONLY = 0x8000;
    public const int F_SETFD = 2;
    public const int FD_CLOEXEC = 1;

    // kqueue (watcher_darwin.go).
    public const short EVFILT_VNODE = -4;
    public const short EVFILT_USER = -10;
    public const ushort EV_ADD = 0x1;
    public const ushort EV_ENABLE = 0x4;
    public const ushort EV_CLEAR = 0x20;
    public const uint NOTE_DELETE = 0x1;
    public const uint NOTE_WRITE = 0x2;
    public const uint NOTE_EXTEND = 0x4;
    public const uint NOTE_ATTRIB = 0x8;
    public const uint NOTE_LINK = 0x10;
    public const uint NOTE_RENAME = 0x20;
    public const uint NOTE_REVOKE = 0x40;
    public const uint NOTE_TRIGGER = 0x1000000;

    /// <summary>sizeof(Kevent_t).</summary>
    public const int KeventBytes = 32;

    /// <summary>_PC_CASE_SENSITIVE of XNU (Go: pcCaseSensitive).</summary>
    public const int PcCaseSensitive = 11;

    /// <summary>The longest symbolic link target that APFS stores (Go: darwinMaxSymlinkTargetLen).</summary>
    public const int MaxSymlinkTargetLen = 1023;

    /// <summary>Go: direntBufferSize (readdir_bufsize_darwin.go).</summary>
    public const int DirentBufferSize = 64 * 1024;

    // darwinRawStat_t.
    public const int StatDev = 0;
    public const int StatMode = 4;
    public const int StatNlink = 6;
    public const int StatIno = 8;
    public const int StatUid = 16;
    public const int StatGid = 20;
    public const int StatAtim = 32;
    public const int StatMtim = 48;
    public const int StatCtim = 64;
    public const int StatBtim = 80;
    public const int StatSize = 96;
    public const int StatBlocks = 104;
    public const int StatBytes = 144;

    // Statfs_t.
    public const int StatfsBsize = 0;
    public const int StatfsBlocks = 8;
    public const int StatfsBfree = 16;
    public const int StatfsBavail = 24;
    public const int StatfsFiles = 32;
    public const int StatfsFfree = 40;
    public const int StatfsFstypename = 72;
    public const int StatfsFstypenameLen = 16;
    public const int StatfsBytes = 2168;

    // Dirent.
    public const int DirentIno = 0;
    public const int DirentReclen = 16;
    public const int DirentType = 20;
    public const int DirentName = 21;
    public const int DirentBytes = 1048;

    private static long Ts(ReadOnlySpan<byte> st, int off) =>
        BinaryPrimitives.ReadInt64LittleEndian(st[off..]) * 1_000_000_000L + BinaryPrimitives.ReadInt64LittleEndian(st[(off + 8)..]);

    /// <summary>
    /// statToHostInfo (inode_darwin.go) over copyDarwinRawStat: the identity is
    /// the device and the inode number only, and the device widens without a
    /// sign.
    /// </summary>
    public static HostInfo StatToHostInfo(ReadOnlySpan<byte> st)
    {
        uint mode = BinaryPrimitives.ReadUInt16LittleEndian(st[StatMode..]);
        ulong dev = BinaryPrimitives.ReadUInt32LittleEndian(st[StatDev..]);
        ulong ino = BinaryPrimitives.ReadUInt64LittleEndian(st[StatIno..]);
        return new HostInfo
        {
            Kind = HostRoot.KindOfMode(mode),
            Id = new HostID(dev, ino),
            Fid = new FileKey(dev, ino, 0, 0),
            FidOK = ino != 0,
            Size = BinaryPrimitives.ReadInt64LittleEndian(st[StatSize..]),
            Blocks = BinaryPrimitives.ReadInt64LittleEndian(st[StatBlocks..]),
            Nlink = BinaryPrimitives.ReadUInt16LittleEndian(st[StatNlink..]),
            Perm = mode & 0xFFF,
            Uid = BinaryPrimitives.ReadUInt32LittleEndian(st[StatUid..]),
            Gid = BinaryPrimitives.ReadUInt32LittleEndian(st[StatGid..]),
            Atime = Ts(st, StatAtim),
            Mtime = Ts(st, StatMtim),
            Ctime = Ts(st, StatCtim),
            Btime = Ts(st, StatBtim),
        };
    }

    /// <summary>statfs (statfs_darwin.go): counts in units of the block size.</summary>
    public static HostVolume StatfsToVolume(ReadOnlySpan<byte> st) => new(
        BinaryPrimitives.ReadUInt32LittleEndian(st[StatfsBsize..]),
        BinaryPrimitives.ReadUInt64LittleEndian(st[StatfsBlocks..]),
        BinaryPrimitives.ReadUInt64LittleEndian(st[StatfsBfree..]),
        BinaryPrimitives.ReadUInt64LittleEndian(st[StatfsBavail..]),
        BinaryPrimitives.ReadUInt64LittleEndian(st[StatfsFiles..]),
        BinaryPrimitives.ReadUInt64LittleEndian(st[StatfsFfree..]));

    /// <summary>fsTypeOfFD: the file system type name up to its first NUL.</summary>
    public static string FsTypeName(ReadOnlySpan<byte> st)
    {
        ReadOnlySpan<byte> n = st.Slice(StatfsFstypename, StatfsFstypenameLen);
        int z = n.IndexOf((byte)0);
        return HostRoot.FromBytes(z >= 0 ? n[..z] : n);
    }

    /// <summary>
    /// parseDirentBuffer for one darwin record: false for a removed entry, ".",
    /// "..", or an empty name.
    /// </summary>
    public static bool ParseDirent(ReadOnlySpan<byte> rec, out ulong ino, out byte type, out ReadOnlySpan<byte> name)
    {
        ino = BinaryPrimitives.ReadUInt64LittleEndian(rec[DirentIno..]);
        type = rec[DirentType];
        int reclen = Math.Min(BinaryPrimitives.ReadUInt16LittleEndian(rec[DirentReclen..]), rec.Length);
        name = reclen > DirentName ? rec[DirentName..reclen] : default;
        int z = name.IndexOf((byte)0);
        if (z >= 0)
        {
            name = name[..z];
        }
        return ino != 0 && !name.IsEmpty && !name.SequenceEqual("."u8) && !name.SequenceEqual(".."u8);
    }

    /// <summary>Linux open flags to the darwin bits (the access mode is the same on both).</summary>
    public static int OpenFlags(int linux)
    {
        int f = linux & HostRoot.O_ACCMODE;
        if ((linux & 0x40) != 0)
        {
            f |= O_CREAT;
        }
        if ((linux & 0x80) != 0)
        {
            f |= O_EXCL;
        }
        if ((linux & 0x200) != 0)
        {
            f |= O_TRUNC;
        }
        if ((linux & 0x400) != 0)
        {
            f |= O_APPEND;
        }
        return f;
    }
}

/// <summary>
/// The host calls of the backend: Linux system calls, or the libSystem calls
/// that internal/xsys/unix makes on macOS. Each returns 0 (or a count) or the
/// negated host errno; HostErrno.FromHost turns that into a Linux errno.
/// </summary>
internal static class HostSys
{
    /// <summary>The backend runs on macOS.</summary>
    [System.Runtime.Versioning.SupportedOSPlatformGuard("macos")]
    public static readonly bool Darwin = OperatingSystem.IsMacOS();

    /// <summary>The backend runs on Linux (or Android).</summary>
    public static readonly bool Linux = OperatingSystem.IsLinux() || OperatingSystem.IsAndroid();

    /// <summary>AT_FDCWD of the host.</summary>
    public static readonly int AtFdcwd = Darwin ? DarwinLayout.AT_FDCWD : -100;

    /// <summary>Converts a raw result to a Linux errno.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Errno Err(long r) => r < 0 ? HostErrno.FromHost((int)-r) : Errno.NOERRNO;

    public static int Mkdirat(int dir, ReadOnlySpan<byte> n, uint mode) =>
        Darwin ? DarwinFs.Mkdirat(dir, n, mode) : Posix.Mkdirat(dir, n, mode);

    /// <summary>unlinkat; removeDir selects AT_REMOVEDIR.</summary>
    public static int Unlinkat(int dir, ReadOnlySpan<byte> n, bool removeDir) =>
        Darwin ? DarwinFs.Unlinkat(dir, n, removeDir ? DarwinLayout.AT_REMOVEDIR : 0) : Posix.Unlinkat(dir, n, removeDir ? 0x200 : 0);

    /// <summary>
    /// renameat2 with Linux flags. macOS takes RENAME_EXCHANGE as
    /// renameatx_np(RENAME_SWAP) and RENAME_NOREPLACE as RENAME_EXCL; it has
    /// no RENAME_WHITEOUT.
    /// </summary>
    public static int Renameat2(int oldDir, ReadOnlySpan<byte> o, int newDir, ReadOnlySpan<byte> n, uint flags)
    {
        if (!Darwin)
        {
            return Posix.Renameat2(oldDir, o, newDir, n, flags);
        }
        if (flags == 0)
        {
            return DarwinFs.Renameat(oldDir, o, newDir, n);
        }
        uint df = 0;
        if ((flags & 1) != 0)
        {
            df |= DarwinLayout.RENAME_EXCL;
        }
        if ((flags & 2) != 0)
        {
            df |= DarwinLayout.RENAME_SWAP;
        }
        return (flags & ~3u) != 0 ? -22 /* EINVAL */ : DarwinFs.RenameatxNp(oldDir, o, newDir, n, df);
    }

    public static int Linkat(int oldDir, ReadOnlySpan<byte> o, int newDir, ReadOnlySpan<byte> n) =>
        Darwin ? DarwinFs.Linkat(oldDir, o, newDir, n, 0) : Posix.Linkat(oldDir, o, newDir, n, 0);

    public static int Symlinkat(ReadOnlySpan<byte> target, int dir, ReadOnlySpan<byte> n) =>
        Darwin ? DarwinFs.Symlinkat(target, dir, n) : Posix.Symlinkat(target, dir, n);

    public static long Readlinkat(int dir, ReadOnlySpan<byte> n, Span<byte> buf) =>
        Darwin ? DarwinFs.Readlinkat(dir, n, buf) : Posix.Readlinkat(dir, n, buf);

    public static int Fchmod(int fd, uint mode) => Darwin ? DarwinFs.Fchmod(fd, mode) : Posix.Fchmod(fd, mode);

    /// <summary>
    /// fsync, or on macOS what Go's os.File.Sync does: fcntl(F_FULLFSYNC),
    /// with fsync where the volume refuses it with ENOTSUP.
    /// </summary>
    public static int Fsync(int fd)
    {
        if (!Darwin)
        {
            return Posix.Fsync(fd);
        }
        int r = Posix.Fcntl(fd, DarwinLayout.F_FULLFSYNC, 0);
        return r == -DarwinLayout.ENOTSUP ? DarwinFs.Fsync(fd) : r;
    }

    public static int Flock(int fd, int op) =>
        OperatingSystem.IsWindows() ? WinHost.Flock(WinFds.Get(fd), op) : Darwin ? DarwinFs.Flock(fd, op) : Posix.Flock(fd, op);

    /// <summary>The f_type (Linux) of the volume of fd, or 0.</summary>
    public static long LinuxFsType(int fd)
    {
        Span<byte> st = stackalloc byte[120];
        return Darwin || Posix.Fstatfs(fd, st) < 0 ? 0 : BinaryPrimitives.ReadInt64LittleEndian(st);
    }

    /// <summary>fsTypeOfFD (inode_darwin.go): the type name of the volume of fd.</summary>
    public static Errno DarwinFsTypeName(int fd, out string name)
    {
        name = "";
        Span<byte> st = stackalloc byte[DarwinLayout.StatfsBytes];
        int r;
        do
        {
            r = DarwinFs.Fstatfs(fd, st);
        }
        while (r == -4);
        if (r < 0)
        {
            return Err(r);
        }
        name = DarwinLayout.FsTypeName(st);
        return Errno.NOERRNO;
    }

    /// <summary>The host's struct stat of an absolute path, as a HostInfo (os.Stat or os.Lstat).</summary>
    public static Errno StatPath(ReadOnlySpan<byte> cpath, bool follow, out HostInfo info)
    {
        info = default;
        if (OperatingSystem.IsWindows())
        {
            return WinHost.StatPath(System.Text.Encoding.UTF8.GetString(cpath[..^1]), follow, out info);
        }
        if (Darwin)
        {
            Span<byte> st = stackalloc byte[DarwinLayout.StatBytes];
            int r = DarwinFs.Fstatat(DarwinLayout.AT_FDCWD, cpath, st, follow ? 0 : DarwinLayout.AT_SYMLINK_NOFOLLOW);
            if (r < 0)
            {
                return Err(r);
            }
            info = DarwinLayout.StatToHostInfo(st);
            return Errno.NOERRNO;
        }
        Span<byte> raw = stackalloc byte[256];
        int lr = Posix.Fstatat(-100, cpath, raw, follow ? 0 : 0x100);
        if (lr < 0)
        {
            return Err(lr);
        }
        Gvx.Fsutil.Stat s = Gvx.Fsutil.Fsutil.DecodeStat(raw);
        info = new HostInfo { Kind = HostRoot.KindOfMode(s.Mode), Id = new HostID(s.Dev, s.Ino), Perm = s.Mode & 0xFFF };
        return Errno.NOERRNO;
    }

    /// <summary>The soft RLIMIT_NOFILE, or false.</summary>
    public static bool NofileSoft(out ulong cur)
    {
        cur = 0;
        if (Darwin)
        {
            return Posix.Getrlimit(DarwinLayout.RLIMIT_NOFILE, out cur, out _) == 0;
        }
        Span<byte> rl = stackalloc byte[16];
        const ulong RLIMIT_NOFILE = 7;
        long r = Posix.Syscall6(Workspace.IsX64 ? 302 : 261, 0, RLIMIT_NOFILE, 0, 0, rl);
        if (r < 0)
        {
            return false;
        }
        cur = BinaryPrimitives.ReadUInt64LittleEndian(rl);
        return true;
    }

    /// <summary>
    /// allocateNative (allocate_darwin.go): F_PREALLOCATE and ftruncate for
    /// mode 0 and KEEP_SIZE; F_PUNCHHOLE over whole host pages and zeros over
    /// the ends for a punch.
    /// </summary>
    [System.Runtime.Versioning.SupportedOSPlatform("macos")]
    public static Errno DarwinAllocate(int fd, ulong mode, long off, long length)
    {
        Span<byte> st = stackalloc byte[DarwinLayout.StatBytes];
        int r;
        do
        {
            r = DarwinFs.Fstat(fd, st);
        }
        while (r == -4);
        if (r < 0)
        {
            return Err(r);
        }
        HostInfo info = DarwinLayout.StatToHostInfo(st);
        const ulong PunchHole = 0x2, KeepSize = 0x1;
        if ((mode & PunchHole) != 0)
        {
            long end = Math.Min(off + length, info.Size);
            if (off >= end)
            {
                return Errno.NOERRNO;
            }
            long page = Environment.SystemPageSize;
            long lo = (off + page - 1) / page * page;
            long hi = end / page * page;
            if (lo >= hi)
            {
                return ZeroRange(fd, off, end - off);
            }
            int pr = Posix.DarwinFallocate(fd, (int)mode, lo, hi - lo);
            if (pr < 0)
            {
                Errno pe = Err(pr);
                return pe == Errno.EOPNOTSUPP ? ZeroRange(fd, off, end - off) : pe;
            }
            Errno ze = ZeroRange(fd, off, lo - off);
            return ze != Errno.NOERRNO ? ze : ZeroRange(fd, hi, end - hi);
        }
        long target = off + length;
        long physical = info.Blocks * 512;
        if (target > physical)
        {
            int fr = DarwinFs.Preallocate(fd, DarwinLayout.F_ALLOCATECONTIG | DarwinLayout.F_ALLOCATEALL, target - physical);
            if (fr < 0)
            {
                fr = DarwinFs.Preallocate(fd, DarwinLayout.F_ALLOCATEALL, target - physical);
            }
            if (fr < 0 && Err(fr) is not (Errno.EOPNOTSUPP or Errno.EINVAL))
            {
                return Err(fr);
            }
        }
        if ((mode & KeepSize) == 0 && target > info.Size)
        {
            do
            {
                r = Posix.Ftruncate(fd, target);
            }
            while (r == -4);
            return Err(r);
        }
        return Errno.NOERRNO;
    }

    /// <summary>zeroRange (allocate.go): writes zeros over [off, off+n).</summary>
    internal static Errno ZeroRange(int fd, long off, long n)
    {
        if (n <= 0)
        {
            return Errno.NOERRNO;
        }
        byte[] zeros = new byte[Math.Min(n, 64 << 10)];
        while (n > 0)
        {
            int chunk = (int)Math.Min(n, zeros.Length);
            Errno err = HostRoot.WriteAt(fd, zeros.AsSpan(0, chunk), off, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            off += chunk;
            n -= chunk;
        }
        return Errno.NOERRNO;
    }
}

/// <summary>
/// volumeTrust (inode_darwin.go): which devices below the workspace root give
/// their files identities that hostfs can key records on. The root's device
/// is trusted; another device keeps its identities only when it is APFS.
/// </summary>
internal sealed class VolumeTrust(ulong rootDev, Func<int, (string Name, Errno Err)> fsType)
{
    private readonly System.Threading.Lock _mu = new();
    private readonly Dictionary<ulong, bool> _apfs = [];

    public ulong RootDev => rootDev;

    /// <summary>known: the verdict for dev when one exists.</summary>
    public bool Known(ulong dev, out bool trusted)
    {
        if (dev == rootDev)
        {
            trusted = true;
            return true;
        }
        lock (_mu)
        {
            return _apfs.TryGetValue(dev, out trusted);
        }
    }

    /// <summary>trusts: a call without a verdict and without a descriptor, or with an fstatfs error, distrusts dev for this call only.</summary>
    public bool Trusts(ulong dev, int fd)
    {
        if (Known(dev, out bool trusted))
        {
            return trusted;
        }
        if (fd < 0)
        {
            return false;
        }
        (string typ, Errno err) = fsType(fd);
        if (err != Errno.NOERRNO)
        {
            return false;
        }
        lock (_mu)
        {
            _apfs[dev] = typ == "apfs";
            return _apfs[dev];
        }
    }
}

internal partial class HostRoot
{
    // vol decides per device whether an entry keeps its identity (null on Linux).
    private VolumeTrust? _vol;

    // caseFold: the volume of the root folds name case (probeCaseInsensitive).
    private bool _caseFold;

    /// <summary>
    /// newHostRootFromFile: on macOS, probes the case rule of the volume with
    /// fpathconf(_PC_CASE_SENSITIVE) and the device of the root for
    /// volumeTrust. Returns the Go error text, or null.
    /// </summary>
    internal string? ProbeVolume()
    {
        if (!HostSys.Darwin)
        {
            return null;
        }
        long r;
        do
        {
            r = DarwinFs.Fpathconf(_dir, DarwinLayout.PcCaseSensitive);
        }
        while (r == -4);
        if (r < 0)
        {
            return "hostfs: probe workspace volume case sensitivity: " + LinuxErr.HostMessage(HostSys.Err(r));
        }
        _caseFold = r == 0;
        Errno err = FstatInfo(_dir, out HostInfo info);
        if (err != Errno.NOERRNO)
        {
            return "hostfs: stat workspace root: " + LinuxErr.HostMessage(err);
        }
        _vol = new VolumeTrust(info.Id.Dev, static fd =>
        {
            Errno e = HostSys.DarwinFsTypeName(fd, out string n);
            return (n, e);
        });
        return null;
    }

    /// <summary>A test hook: gives the backend a volume trust as the macOS probe does.</summary>
    internal void SetVolumeTrustForTest(VolumeTrust vol) => _vol = vol;

    /// <summary>markVolumeFD: drops the identity of an entry on an untrusted device.</summary>
    internal HostInfo MarkVolumeFD(HostInfo info, int fd)
    {
        if (_vol is { } v && info.FidOK && !v.Trusts(info.Id.Dev, fd))
        {
            info.FidOK = false;
        }
        return info;
    }

    /// <summary>markVolumeAt: markVolumeFD for an entry that no descriptor names; it opens once with O_SYMLINK.</summary>
    internal HostInfo MarkVolumeAt(HostInfo info, int dirfd, ReadOnlySpan<byte> name)
    {
        if (_vol is not { } v || !info.FidOK)
        {
            return info;
        }
        if (v.Known(info.Id.Dev, out bool trusted))
        {
            info.FidOK = trusted;
            return info;
        }
        int fd = OpenatRetry(dirfd, name, O_RDONLY | O_NONBLOCK | O_CLOEXEC | DarwinLayout.O_SYMLINK, 0, out Errno err);
        if (err != Errno.NOERRNO)
        {
            info.FidOK = false;
            return info;
        }
        try
        {
            return MarkVolumeFD(info, fd);
        }
        finally
        {
            Posix.Close(fd);
        }
    }
}
