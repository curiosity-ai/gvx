// Port of pkg/sentry/fsimpl/hostfs host.go, host_ops.go, errors.go,
// inode_unix.go, inode_linux.go, openat_linux.go, readdir_unix.go,
// readdir_bufsize_other.go, statfs_linux.go, allocate_linux.go, and
// xattr_linux.go: the Linux host backend.
//
// Go names host files with strings, which hold bytes. The port keeps
// workspace paths in strings with one char per byte (Latin-1), so every
// host name round-trips and ordinal order equals Go's byte order.

using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using Gvx.Errors;
using Gvx.Interop;
using InteropTimespec = Gvx.Interop.Timespec;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>The kind of a host entry (Go: hostKind).</summary>
internal enum HostKind : byte
{
    None = 0,
    Regular = 1,
    Dir,
    Symlink,
    Other,
    Special,
}

/// <summary>The device and inode of a host file (Go: hostID).</summary>
internal readonly record struct HostID(ulong Dev, ulong Ino);

/// <summary>The identity that .gvx_meta records key on (Go: fileKey).</summary>
internal readonly record struct FileKey(ulong Dev, ulong Ino, ulong Ino2, long Btime)
{
    public bool IsZero => this == default;
}

/// <summary>The metadata of a host entry (Go: hostInfo). Times are Unix nanoseconds.</summary>
internal struct HostInfo
{
    public HostKind Kind;
    public HostID Id;
    public FileKey Fid;
    public bool FidOK;
    public long Size;
    public long Blocks;
    public uint Nlink;
    public uint Perm;
    public uint Uid;
    public uint Gid;
    public long Atime;
    public long Mtime;
    public long Ctime;
    public long Btime;
}

/// <summary>One entry of a host directory listing (Go: hostDirEntry).</summary>
internal readonly record struct HostDirEntry(string Name, HostKind Kind, ulong Ino);

/// <summary>The capacity of the host volume (Go: hostVolume).</summary>
internal readonly record struct HostVolume(ulong BlockSize, ulong Blocks, ulong Free, ulong Avail, ulong Files, ulong FilesFree);

/// <summary>Error sentinels and translation of pkg/sentry/fsimpl/hostfs (errors.go).</summary>
public static class HostfsErrors
{
    private const uint B = GoErr.Base + 0x7400;

    /// <summary>ErrPathTraversal: a path or link escapes the workspace.</summary>
    public const Errno ErrPathTraversal = (Errno)(B + 1);

    /// <summary>ErrReadOnly: a write to a read-only workspace.</summary>
    public const Errno ErrReadOnly = (Errno)(B + 2);

    internal const Errno ErrReservedName = (Errno)(B + 3);
    internal const Errno ErrNotEmpty = (Errno)(B + 4);
    internal const Errno ErrNotDir = (Errno)(B + 5);
    internal const Errno ErrIsDir = (Errno)(B + 6);
    internal const Errno ErrNotPermitted = (Errno)(B + 7);
    internal const Errno ErrInvalidMove = (Errno)(B + 8);
    internal const Errno ErrInvalidHostName = (Errno)(B + 9);
    internal const Errno ErrHostUnsupported = (Errno)(B + 10);
    internal const Errno ErrFileTooLarge = (Errno)(B + 11);
    internal const Errno ErrMetaFull = (Errno)(B + 12);
    internal const Errno ErrNameTooLong = (Errno)(B + 13);

    /// <summary>os.ErrClosed.</summary>
    internal const Errno ErrClosed = (Errno)(B + 14);

    /// <summary>fs.ErrNotExist without an errno.</summary>
    internal const Errno ErrNotExist = (Errno)(B + 15);

    /// <summary>fs.ErrExist without an errno.</summary>
    internal const Errno ErrExist = (Errno)(B + 16);

    /// <summary>fs.ErrInvalid without an errno.</summary>
    internal const Errno ErrInvalid = (Errno)(B + 17);

    /// <summary>errSymlinkEmpty, which wraps fs.ErrNotExist.</summary>
    internal const Errno ErrSymlinkEmpty = (Errno)(B + 18);

    /// <summary>errSymlinkNUL, which wraps fs.ErrInvalid.</summary>
    internal const Errno ErrSymlinkNUL = (Errno)(B + 19);

    internal const Errno ErrFallbackVirtual = (Errno)(B + 20);

    /// <summary>errNoIdentity: a directory without a trustworthy identity.</summary>
    internal const Errno ErrNoIdentity = (Errno)(B + 21);

    /// <summary>errNameMismatch: the host resolved a name with another case. It wraps fs.ErrNotExist.</summary>
    internal const Errno ErrNameMismatch = (Errno)(B + 22);

    /// <summary>errors.Is(err, fs.ErrNotExist).</summary>
    internal static bool IsNotExist(Errno e) => e is Errno.ENOENT or ErrNotExist or ErrSymlinkEmpty or ErrNameMismatch;

    /// <summary>isNotExist (orphans.go): a host answer that proves the absence of an entry; a name mismatch does not.</summary>
    internal static bool IsGone(Errno e) => IsNotExist(e) && e != ErrNameMismatch;

    /// <summary>errors.Is(err, fs.ErrExist): syscall.Errno maps EEXIST and ENOTEMPTY.</summary>
    internal static bool IsExist(Errno e) => e is Errno.EEXIST or Errno.ENOTEMPTY or ErrExist;

    /// <summary>Converts a workspace or host error to the errno the guest sees (Go: TranslateError).</summary>
    public static Errno TranslateError(Errno err) => TranslateHostError(err);

    internal static Errno TranslateHostError(Errno err)
    {
        switch (err)
        {
            case Errno.NOERRNO:
                return Errno.NOERRNO;
            case ErrReadOnly:
                return Errno.EROFS;
            case ErrPathTraversal:
                return Errno.EACCES;
            case ErrReservedName or ErrNotPermitted:
                return Errno.EPERM;
            case ErrNotEmpty:
                return Errno.ENOTEMPTY;
            case ErrNotDir:
                return Errno.ENOTDIR;
            case ErrIsDir:
                return Errno.EISDIR;
            case ErrInvalidMove or ErrInvalidHostName:
                return Errno.EINVAL;
            case ErrNameTooLong:
                return Errno.ENAMETOOLONG;
            case ErrHostUnsupported:
                return Errno.EOPNOTSUPP;
            case ErrFileTooLarge:
                return Errno.EFBIG;
            case ErrMetaFull:
                return Errno.ENOSPC;
            case ErrClosed:
                return Errno.EIO;
        }
        if (HostErrno(err, out Errno le))
        {
            return le;
        }
        if (IsNotExist(err))
        {
            return Errno.ENOENT;
        }
        if (IsExist(err))
        {
            return Errno.EEXIST;
        }
        if (err is ErrInvalid or ErrSymlinkNUL)
        {
            return Errno.EINVAL;
        }
        return Errno.EIO;
    }

    /// <summary>translateLookupError: a name the host cannot store does not exist.</summary>
    internal static Errno TranslateLookupError(Errno err) => err == ErrInvalidHostName ? Errno.ENOENT : TranslateHostError(err);

    /// <summary>hostErrno: the host errnos that map to themselves (EDQUOT maps to ENOSPC).</summary>
    internal static bool HostErrno(Errno e, out Errno mapped)
    {
        mapped = e;
        switch (e)
        {
            case Errno.EOPNOTSUPP:
            case Errno.ENOENT:
            case Errno.EEXIST:
            case Errno.ENOTDIR:
            case Errno.EISDIR:
            case Errno.ENOTEMPTY:
            case Errno.EACCES:
            case Errno.EPERM:
            case Errno.EXDEV:
            case Errno.EINVAL:
            case Errno.ELOOP:
            case Errno.ENAMETOOLONG:
            case Errno.ENOSPC:
            case Errno.EROFS:
            case Errno.EBUSY:
            case Errno.EMLINK:
            case Errno.EMFILE:
            case Errno.ENFILE:
            case Errno.EFBIG:
            case Errno.ENXIO:
            case Errno.ETXTBSY:
            case Errno.EIO:
            case Errno.ENOMEM:
            case Errno.EBADF:
            case Errno.ESTALE:
                return true;
            case Errno.EDQUOT:
                mapped = Errno.ENOSPC;
                return true;
        }
        return false;
    }
}

/// <summary>
/// The Linux host backend (Go: hostRoot): every call is relative to a
/// directory descriptor pinned before lockdown, and walks never follow
/// symbolic links.
/// </summary>
internal partial class HostRoot
{
    private static readonly bool s_x64 = RuntimeInformation.ProcessArchitecture == Architecture.X64;

    internal const int O_RDONLY = 0;
    internal const int O_WRONLY = 1;
    internal const int O_RDWR = 2;
    internal const int O_ACCMODE = 3;
    [System.Runtime.Versioning.SupportedOSPlatformGuard("macos")]
    private static readonly bool s_darwin = HostSys.Darwin;

    [System.Runtime.Versioning.SupportedOSPlatformGuard("windows")]
    private static readonly bool s_windows = OperatingSystem.IsWindows();

    // The open flags of the host (Linux, or macOS through DarwinLayout).
    internal static readonly int O_CREAT = s_darwin ? DarwinLayout.O_CREAT : 0x40;
    internal static readonly int O_EXCL = s_darwin ? DarwinLayout.O_EXCL : 0x80;
    internal static readonly int O_TRUNC = s_darwin ? DarwinLayout.O_TRUNC : 0x200;
    internal static readonly int O_APPEND = s_darwin ? DarwinLayout.O_APPEND : 0x400;
    internal static readonly int O_NONBLOCK = s_darwin ? DarwinLayout.O_NONBLOCK : 0x800;
    internal static readonly int O_CLOEXEC = s_darwin ? DarwinLayout.O_CLOEXEC : 0x80000;
    internal static readonly int O_DIRECTORY = s_darwin ? DarwinLayout.O_DIRECTORY : s_x64 ? 0x10000 : 0x4000;
    internal static readonly int O_NOFOLLOW = s_darwin ? DarwinLayout.O_NOFOLLOW : s_x64 ? 0x20000 : 0x8000;
    // unix.O_LARGEFILE, which x/sys/unix defines as 0 on amd64 and arm64.
    private const long O_LARGEFILE = 0;

    /// <summary>AT_FDCWD of the host.</summary>
    internal static readonly int AT_FDCWD = HostSys.AtFdcwd;

    private const int AT_SYMLINK_NOFOLLOW = 0x100;
    private const int AT_REMOVEDIR = 0x200;
    private const int AT_NO_AUTOMOUNT = 0x800;
    private const int AT_EMPTY_PATH = 0x1000;
    private const int AT_STATX_DONT_SYNC = 0x4000;
    private const ulong RESOLVE_NO_SYMLINKS = 0x04;
    private const ulong RESOLVE_BENEATH = 0x08;
    private const uint STATX_BASIC_STATS = 0x7ff;
    private const uint STATX_BTIME = 0x800;
    private const int F_SETFL = 4;
    private const int S_IFMT = 0xF000;

    /// <summary>direntBufferSize: one getdents call (readdir_bufsize_other.go).</summary>
    private static readonly int DirentBufferSize = s_darwin ? DarwinLayout.DirentBufferSize : 8 * 1024;

    private int _dir;

    /// <summary>
    /// The host name of the bound file in single-file mode, or empty (Go:
    /// singleHost). The guest path "." then names that file.
    /// </summary>
    public readonly string Single;

    public HostRoot(int dirFd, string single)
    {
        _dir = dirFd;
        Single = single;
    }

    public int RootFD => _dir;

    public Errno Close()
    {
        int fd = _dir;
        _dir = -1;
        return fd >= 0 ? CloseFd(fd) : Errno.NOERRNO;
    }

    internal static Errno FromResult(long r) => HostSys.Err(r);

    /// <summary>The bytes of a Latin-1 workspace name, NUL-terminated.</summary>
    internal static byte[] CName(string s)
    {
        byte[] b = new byte[s.Length + 1];
        Latin1(s, b);
        return b;
    }

    internal static void Latin1(string s, Span<byte> dst)
    {
        for (int i = 0; i < s.Length; i++)
        {
            dst[i] = (byte)s[i];
        }
    }

    /// <summary>Decodes host bytes to a Latin-1 workspace string.</summary>
    internal static string FromBytes(ReadOnlySpan<byte> b) => Encoding.Latin1.GetString(b);

    // retryEINTR around an int-returning call.
    private static int Retry<TState>(TState s, Func<TState, int> f)
    {
        while (true)
        {
            int r = f(s);
            if (r != -(int)Errno.EINTR)
            {
                return r;
            }
        }
    }

    /// <summary>hostOpenat: openat2 with RESOLVE_BENEATH and RESOLVE_NO_SYMLINKS, falling back to openat.</summary>
    private static int HostOpenat(int dirfd, ReadOnlySpan<byte> name, int flags, uint perm, out Errno err)
    {
        if (s_darwin)
        {
            // openat_other.go: plain openat.
            int dr = Posix.Openat(dirfd, name, flags, perm);
            err = HostSys.Err(dr);
            return dr;
        }
        ulong mode = 0;
        const int O_TMPFILE = 0x410000;
        if ((flags & O_CREAT) != 0 || (flags & O_TMPFILE) == O_TMPFILE)
        {
            mode = perm & 0xFFF;
        }
        Span<byte> how = stackalloc byte[24];
        BinaryPrimitives.WriteUInt64LittleEndian(how, (ulong)(uint)flags | (ulong)O_LARGEFILE);
        BinaryPrimitives.WriteUInt64LittleEndian(how[8..], mode);
        BinaryPrimitives.WriteUInt64LittleEndian(how[16..], RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS);
        int r = 0;
        for (int i = 0; i < 32; i++)
        {
            r = Posix.Openat2(dirfd, name, how);
            if (r != -(int)Errno.EAGAIN)
            {
                break;
            }
        }
        if (r == -(int)Errno.ENOSYS)
        {
            r = Posix.Openat(dirfd, name, flags, perm);
        }
        else if (r == -(int)Errno.EXDEV)
        {
            err = HostfsErrors.ErrPathTraversal;
            return -1;
        }
        err = r < 0 ? (Errno)(-r) : Errno.NOERRNO;
        return r;
    }

    private static int OpenatRetry(int dirfd, ReadOnlySpan<byte> name, int flags, uint perm, out Errno err)
    {
        while (true)
        {
            int fd = HostOpenat(dirfd, name, flags, perm, out err);
            if (err != Errno.EINTR)
            {
                return fd;
            }
        }
    }

    /// <summary>isLinkRefusal: O_NOFOLLOW refused a symbolic link.</summary>
    private static bool IsLinkRefusal(int dirfd, ReadOnlySpan<byte> name, Errno err)
    {
        if (err != Errno.ELOOP && err != Errno.ENOTDIR)
        {
            return false;
        }
        Span<byte> st = stackalloc byte[256];
        if (s_darwin)
        {
            return DarwinFs.Fstatat(dirfd, name, st, DarwinLayout.AT_SYMLINK_NOFOLLOW) >= 0 &&
                (BinaryPrimitives.ReadUInt16LittleEndian(st[DarwinLayout.StatMode..]) & S_IFMT) == 0xA000;
        }
        if (Posix.Fstatat(dirfd, name, st, AT_SYMLINK_NOFOLLOW) < 0)
        {
            return false;
        }
        uint m = RuntimeInformation.ProcessArchitecture == Architecture.X64
            ? BinaryPrimitives.ReadUInt32LittleEndian(st[24..])
            : BinaryPrimitives.ReadUInt32LittleEndian(st[16..]);
        return (m & S_IFMT) == 0xA000;
    }

    /// <summary>checkChildName: one plain entry name.</summary>
    internal static Errno CheckChildName(string name) =>
        name.Length == 0 || name == "." || name == ".." || name.Contains('/') ? HostfsErrors.ErrPathTraversal : Errno.NOERRNO;

    /// <summary>walkParent: opens every directory on the path to rel but the last, without following links.</summary>
    private Errno WalkParent(string rel, out int dirfd, out string name, out List<int>? opened)
    {
        dirfd = -1;
        name = "";
        opened = null;
        if (rel == ".")
        {
            dirfd = _dir;
            name = ".";
            return Errno.NOERRNO;
        }
        string[] parts = rel.Split('/');
        if (Array.IndexOf(parts, "..") >= 0)
        {
            return HostfsErrors.ErrPathTraversal;
        }
        int cur = _dir;
        opened = new List<int>(parts.Length);
        for (int i = 0; i < parts.Length - 1; i++)
        {
            byte[] comp = CName(parts[i]);
            int fd = OpenatRetry(cur, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0, out Errno err);
            if (err != Errno.NOERRNO)
            {
                bool link = IsLinkRefusal(cur, comp, err);
                Release(opened);
                opened = null;
                return link ? HostfsErrors.ErrPathTraversal : err;
            }
            opened.Add(fd);
            cur = fd;
        }
        dirfd = cur;
        name = parts[^1];
        return Errno.NOERRNO;
    }

    private static void Release(List<int>? opened)
    {
        if (opened is null)
        {
            return;
        }
        foreach (int fd in opened)
        {
            Posix.Close(fd);
        }
    }

    // statx and the conversion to HostInfo (inode_linux.go).
    private static Errno StatxInfo(int dirfd, ReadOnlySpan<byte> name, int flags, out HostInfo info)
    {
        info = default;
        Span<byte> st = stackalloc byte[256];
        int r;
        do
        {
            r = Posix.Statx(dirfd, name, flags, STATX_BASIC_STATS | STATX_BTIME, st);
        }
        while (r == -(int)Errno.EINTR);
        if (r < 0)
        {
            return HostSys.Err(r);
        }
        info = StatxToHostInfo(st);
        return Errno.NOERRNO;
    }

    private static long Ts(ReadOnlySpan<byte> st, int off) =>
        BinaryPrimitives.ReadInt64LittleEndian(st[off..]) * 1_000_000_000L + BinaryPrimitives.ReadUInt32LittleEndian(st[(off + 8)..]);

    /// <summary>unix.Mkdev: the glibc device number layout.</summary>
    internal static ulong Mkdev(uint major, uint minor) =>
        (((ulong)major & 0xfffff000) << 32) | (((ulong)major & 0xfff) << 8) | (((ulong)minor & 0xffffff00) << 12) | ((ulong)minor & 0xff);

    private static HostInfo StatxToHostInfo(ReadOnlySpan<byte> st)
    {
        uint mask = BinaryPrimitives.ReadUInt32LittleEndian(st);
        uint mode = BinaryPrimitives.ReadUInt16LittleEndian(st[28..]);
        ulong ino = BinaryPrimitives.ReadUInt64LittleEndian(st[32..]);
        ulong dev = Mkdev(BinaryPrimitives.ReadUInt32LittleEndian(st[136..]), BinaryPrimitives.ReadUInt32LittleEndian(st[140..]));
        long btime = Ts(st, 80);
        long ctime = Ts(st, 96);
        bool fidOK = (mask & STATX_BTIME) != 0 && btime != 0;
        return new HostInfo
        {
            Kind = KindOfMode(mode),
            Id = new HostID(dev, ino),
            Fid = new FileKey(dev, ino, 0, btime),
            FidOK = fidOK,
            Size = BinaryPrimitives.ReadInt64LittleEndian(st[40..]),
            Blocks = BinaryPrimitives.ReadInt64LittleEndian(st[48..]),
            Nlink = BinaryPrimitives.ReadUInt32LittleEndian(st[16..]),
            Perm = mode & 0xFFF,
            Uid = BinaryPrimitives.ReadUInt32LittleEndian(st[20..]),
            Gid = BinaryPrimitives.ReadUInt32LittleEndian(st[24..]),
            Atime = Ts(st, 64),
            Mtime = Ts(st, 112),
            Ctime = ctime,
            Btime = fidOK ? btime : ctime,
        };
    }

    /// <summary>hostKindOfMode.</summary>
    internal static HostKind KindOfMode(uint mode) => (mode & S_IFMT) switch
    {
        0x8000 => HostKind.Regular,
        0x4000 => HostKind.Dir,
        0xA000 => HostKind.Symlink,
        _ => HostKind.Other,
    };

    internal static Errno FstatInfo(int fd, out HostInfo info) =>
        s_windows ? WinHost.StatHandle(WinFds.Get(fd), out info) :
        s_darwin ? DarwinStat(fd, default, false, out info) : StatxInfo(fd, "\0"u8, AT_EMPTY_PATH, out info);

    private static Errno FstatCreatedInfo(int fd, out HostInfo info) =>
        s_darwin ? DarwinStat(fd, default, false, out info) : StatxInfo(fd, "\0"u8, AT_EMPTY_PATH | AT_STATX_DONT_SYNC, out info);

    private static Errno LstatatInfo(int dirfd, ReadOnlySpan<byte> name, out HostInfo info) =>
        s_darwin ? DarwinStat(dirfd, name, true, out info) : StatxInfo(dirfd, name, AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT, out info);

    // fstatInfo and lstatatInfo (inode_darwin.go): fstat, or fstatat without following a link.
    private static Errno DarwinStat(int fd, ReadOnlySpan<byte> name, bool at, out HostInfo info)
    {
        info = default;
        Span<byte> st = stackalloc byte[DarwinLayout.StatBytes];
        int r;
        do
        {
            r = at ? DarwinFs.Fstatat(fd, name, st, DarwinLayout.AT_SYMLINK_NOFOLLOW) : DarwinFs.Fstat(fd, st);
        }
        while (r == -(int)Errno.EINTR);
        if (r < 0)
        {
            return HostSys.Err(r);
        }
        info = DarwinLayout.StatToHostInfo(st);
        return Errno.NOERRNO;
    }

    public virtual Errno Lstat(string rel, out HostInfo info)
    {
        info = default;
        if (rel == ".")
        {
            return Single.Length != 0 ? LstatatInfo(_dir, CName(Single), out info) : FstatInfo(_dir, out info);
        }
        Errno err = WalkParent(rel, out int parent, out string name, out List<int>? opened);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            byte[] n = CName(name);
            Errno lerr = LstatatInfo(parent, n, out info);
            if (lerr == Errno.NOERRNO)
            {
                info = MarkVolumeAt(info, parent, n);
            }
            return lerr;
        }
        finally
        {
            Release(opened);
        }
    }

    public virtual Errno Fstat(int fd, out HostInfo info)
    {
        Errno err = FstatInfo(fd, out info);
        if (err == Errno.NOERRNO)
        {
            info = MarkVolumeFD(info, fd);
        }
        return err;
    }

    public virtual Errno FstatDir(int dir, out HostInfo info)
    {
        Errno err = FstatInfo(dir, out info);
        if (err == Errno.NOERRNO)
        {
            info = MarkVolumeFD(info, dir);
        }
        return err;
    }

    public virtual Errno LstatAt(int dir, string name, out HostInfo info)
    {
        info = default;
        Errno err = CheckChildName(name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        byte[] n = CName(name);
        err = LstatatInfo(dir, n, out info);
        if (err == Errno.NOERRNO)
        {
            info = MarkVolumeAt(info, dir, n);
        }
        return err;
    }

    /// <summary>openAnonAt (tmpfile_linux.go): a native unnamed file in dir.</summary>
    public virtual Errno OpenAnonAt(int dir, out int fd)
    {
        if (!HostSys.Linux)
        {
            // tmpfile_other.go: no native O_TMPFILE.
            fd = -1;
            return HostfsErrors.ErrHostUnsupported;
        }
        fd = OpenatRetry(dir, ".\0"u8, 0x400000 | O_DIRECTORY | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0x180, out Errno err);
        return err;
    }

    /// <summary>Opens the directory rel by a walk from the root that follows no link.</summary>
    public virtual Errno OpenDir(string rel, out int h)
    {
        h = -1;
        if (rel == ".")
        {
            int fd = OpenatRetry(_dir, ".\0"u8, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0, out Errno derr);
            h = fd;
            return derr;
        }
        Errno err = WalkParent(rel, out int parent, out string name, out List<int>? opened);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return OpenDirIn(parent, name, out h, out _);
        }
        finally
        {
            Release(opened);
        }
    }

    public virtual Errno OpenDirAt(int dir, string name, out int h, out HostInfo info) => OpenDirIn(dir, name, out h, out info);

    private Errno OpenDirIn(int dir, string name, out int h, out HostInfo info)
    {
        h = -1;
        info = default;
        Errno err = CheckChildName(name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        byte[] n = CName(name);
        int fd = OpenatRetry(dir, n, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0, out err);
        if (err != Errno.NOERRNO)
        {
            return IsLinkRefusal(dir, n, err) ? HostfsErrors.ErrPathTraversal : err;
        }
        err = FstatInfo(fd, out info);
        if (err != Errno.NOERRNO)
        {
            Posix.Close(fd);
            return err;
        }
        info = MarkVolumeFD(info, fd);
        h = fd;
        return Errno.NOERRNO;
    }

    /// <summary>closeDir: closes a handle that OpenDirAt or OpenDir returned.</summary>
    public virtual Errno CloseDir(int dir) => CloseDirFd(dir);

    /// <summary>Closes a directory descriptor that no backend tracks.</summary>
    internal static Errno CloseDirFd(int dir) => CloseFd(dir);

    /// <summary>caseInsensitive: the volume resolves names that differ in case to one entry (Linux: never).</summary>
    public virtual bool CaseInsensitive() => _caseFold;

    /// <summary>caseVerified: the backend itself fails a lookup whose case differs from the stored name.</summary>
    public virtual bool CaseVerified() => false;

    /// <summary>openChildAt; returns the descriptor and its metadata (Go openChildAtInfo).</summary>
    public virtual Errno OpenChildAt(int dir, string name, int flags, uint perm, out int fd, out HostInfo info)
    {
        fd = -1;
        info = default;
        Errno err = CheckChildName(name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = OpenIn(dir, CName(name), flags, perm, out fd, out info);
        if (err == Errno.NOERRNO)
        {
            info = MarkVolumeFD(info, fd);
        }
        return err;
    }

    public virtual Errno Open(string rel, int flags, uint perm, out int fd, out HostInfo info)
    {
        fd = -1;
        info = default;
        if (rel == ".")
        {
            // singleHost.open: the bound file, never created.
            return Single.Length != 0 ? OpenIn(_dir, CName(Single), flags & ~(O_CREAT | O_EXCL), perm, out fd, out info) : Errno.EISDIR;
        }
        Errno err = WalkParent(rel, out int parent, out string name, out List<int>? opened);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return OpenIn(parent, CName(name), flags, perm, out fd, out info);
        }
        finally
        {
            Release(opened);
        }
    }

    // openInInfo.
    private static Errno OpenIn(int parent, byte[] name, int flags, uint perm, out int fd, out HostInfo info)
    {
        fd = -1;
        info = default;
        if ((flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL))
        {
            return CreateIn(parent, name, flags, perm, out fd, out info);
        }
        int openFlags = (flags & (O_ACCMODE | O_CREAT | O_EXCL | O_TRUNC)) | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK;
        int h = OpenatRetry(parent, name, openFlags, perm & 0x1FF, out Errno err);
        if (err != Errno.NOERRNO)
        {
            return err == Errno.ELOOP && (flags & O_CREAT) == 0 ? HostfsErrors.ErrPathTraversal : err;
        }
        err = FstatInfo(h, out info);
        if (err != Errno.NOERRNO)
        {
            Posix.Close(h);
            return err;
        }
        switch (info.Kind)
        {
            case HostKind.Regular:
                break;
            case HostKind.Dir:
                Posix.Close(h);
                return Errno.EISDIR;
            default:
                Posix.Close(h);
                return Errno.ENXIO;
        }
        int r = Posix.Fcntl(h, F_SETFL, flags & O_ACCMODE);
        if (r < 0)
        {
            Posix.Close(h);
            return HostSys.Err(r);
        }
        fd = h;
        return Errno.NOERRNO;
    }

    private static Errno CreateIn(int parent, byte[] name, int flags, uint perm, out int fd, out HostInfo info)
    {
        fd = -1;
        info = default;
        int openFlags = (flags & (O_ACCMODE | O_CREAT | O_EXCL | O_TRUNC)) | O_NOFOLLOW | O_CLOEXEC;
        int h = OpenatRetry(parent, name, openFlags, perm & 0x1FF, out Errno err);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = FstatCreatedInfo(h, out info);
        if (err != Errno.NOERRNO)
        {
            Posix.Close(h);
            HostSys.Unlinkat(parent, name, false);
            return err;
        }
        fd = h;
        return Errno.NOERRNO;
    }

    public virtual Errno MkdirAt(int dir, string name) => MkdirIn(dir, name, 0x1C0 /* 0700 */);

    public virtual Errno MkdirModeAt(int dir, string name, uint mode) => MkdirIn(dir, name, mode);

    private Errno MkdirIn(int dir, string name, uint mode)
    {
        Errno err = CheckChildName(name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        byte[] n = CName(name);
        return FromResult(Retry((dir, n, mode & 0x7FF), static s => HostSys.Mkdirat(s.dir, s.n, s.Item3)));
    }

    public virtual Errno UnlinkAt(int dir, string name) => UnlinkIn(dir, name, false);

    public virtual Errno RmdirAt(int dir, string name) => UnlinkIn(dir, name, true);

    private static Errno UnlinkIn(int dir, string name, bool flags)
    {
        Errno err = CheckChildName(name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        byte[] n = CName(name);
        return FromResult(Retry((dir, n, flags), static s => HostSys.Unlinkat(s.dir, s.n, s.flags)));
    }

    public virtual Errno Unlink(string rel)
    {
        if (rel == ".")
        {
            return Errno.EBUSY;
        }
        Errno err = WalkParent(rel, out int parent, out string name, out List<int>? opened);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            byte[] n = CName(name);
            return FromResult(Retry((parent, n), static s => HostSys.Unlinkat(s.parent, s.n, false)));
        }
        finally
        {
            Release(opened);
        }
    }

    /// <summary>rename: renames the entry oldRel to newRel, both relative to the root (inode_unix.go).</summary>
    public virtual Errno Rename(string oldRel, string newRel) => WithTwoParents(oldRel, newRel, 0);

    /// <summary>
    /// exchange: swaps the entries oldRel and newRel with renameat2
    /// RENAME_EXCHANGE, or renameatx_np RENAME_SWAP on macOS
    /// (rename_flags_unix.go).
    /// </summary>
    public virtual Errno Exchange(string oldRel, string newRel) => WithTwoParents(oldRel, newRel, Gvx.Abi.Linux.RENAME_EXCHANGE);

    // withTwoParents: walks both parents and runs renameat2 with flags.
    private Errno WithTwoParents(string oldRel, string newRel, uint flags)
    {
        if (oldRel == "." || newRel == ".")
        {
            return Errno.EBUSY;
        }
        Errno err = WalkParent(oldRel, out int oldParent, out string oldName, out List<int>? oldOpened);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = WalkParent(newRel, out int newParent, out string newName, out List<int>? newOpened);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                byte[] o = CName(oldName), n = CName(newName);
                return FromResult(Retry((oldParent, o, newParent, n, flags), static s => HostSys.Renameat2(s.oldParent, s.o, s.newParent, s.n, s.flags)));
            }
            finally
            {
                Release(newOpened);
            }
        }
        finally
        {
            Release(oldOpened);
        }
    }

    public virtual Errno RenameAt(int oldDir, string oldName, int newDir, string newName) => Rename2At(oldDir, oldName, newDir, newName, 0);

    /// <summary>renameat2 with flags, used for RENAME_EXCHANGE.</summary>
    public virtual Errno Rename2At(int oldDir, string oldName, int newDir, string newName, uint flags)
    {
        Errno err = CheckChildName(oldName);
        if (err == Errno.NOERRNO)
        {
            err = CheckChildName(newName);
        }
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        byte[] o = CName(oldName), n = CName(newName);
        return FromResult(Retry((oldDir, o, newDir, n, flags), static s => HostSys.Renameat2(s.oldDir, s.o, s.newDir, s.n, s.flags)));
    }

    public virtual Errno LinkAt(int oldDir, string oldName, int newDir, string newName)
    {
        Errno err = CheckChildName(oldName);
        if (err == Errno.NOERRNO)
        {
            err = CheckChildName(newName);
        }
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        byte[] o = CName(oldName), n = CName(newName);
        return FromResult(Retry((oldDir, o, newDir, n), static s => HostSys.Linkat(s.oldDir, s.o, s.newDir, s.n)));
    }

    public virtual Errno SymlinkAt(int dir, string name, string target)
    {
        Errno err = CheckChildName(name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        byte[] n = CName(name), t = CName(target);
        return FromResult(Retry((dir, n, t), static s => HostSys.Symlinkat(s.t, s.dir, s.n)));
    }

    public virtual Errno Readlink(string rel, out string target)
    {
        target = "";
        if (rel == ".")
        {
            return Errno.EINVAL;
        }
        Errno err = WalkParent(rel, out int parent, out string name, out List<int>? opened);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return ReadlinkIn(parent, CName(name), out target);
        }
        finally
        {
            Release(opened);
        }
    }

    public virtual Errno ReadlinkAt(int dir, string name, out string target)
    {
        target = "";
        Errno err = CheckChildName(name);
        return err != Errno.NOERRNO ? err : ReadlinkIn(dir, CName(name), out target);
    }

    private static Errno ReadlinkIn(int parent, byte[] name, out string target)
    {
        target = "";
        for (int size = 256; ; size *= 2)
        {
            byte[] buf = new byte[size];
            long n;
            do
            {
                n = HostSys.Readlinkat(parent, name, buf);
            }
            while (n == -(long)Errno.EINTR);
            if (n < 0)
            {
                return HostSys.Err(n);
            }
            if (n < size)
            {
                target = FromBytes(buf.AsSpan(0, (int)n));
                return Errno.NOERRNO;
            }
            if (size >= 1 << 16)
            {
                return Errno.ENAMETOOLONG;
            }
        }
    }

    /// <summary>chtimesIn: a time of long.MinValue stays unchanged.</summary>
    public virtual Errno ChtimesAt(int dir, string name, long? atime, long? mtime)
    {
        if (name != ".")
        {
            Errno cerr = CheckChildName(name);
            if (cerr != Errno.NOERRNO)
            {
                return cerr;
            }
        }
        long UTIME_OMIT = s_darwin ? DarwinLayout.UTIME_OMIT : (1L << 30) - 2;
        var ts = new InteropTimespec[2];
        ts[0] = atime is { } a ? new InteropTimespec { Sec = FloorDiv(a), Nsec = a - (FloorDiv(a) * 1_000_000_000L) } : new InteropTimespec { Nsec = UTIME_OMIT };
        ts[1] = mtime is { } m ? new InteropTimespec { Sec = FloorDiv(m), Nsec = m - (FloorDiv(m) * 1_000_000_000L) } : new InteropTimespec { Nsec = UTIME_OMIT };
        if (s_darwin)
        {
            // chtimesIn (inode_unix.go): utimensat without following a link.
            byte[] dn = CName(name);
            return FromResult(Retry((dir, dn, ts), static s => DarwinFs.Utimensat(s.dir, s.dn, s.ts, DarwinLayout.AT_SYMLINK_NOFOLLOW)));
        }
        byte[] n = name == "." ? CName("") : CName(name);
        int flags = name == "." ? AT_EMPTY_PATH : AT_SYMLINK_NOFOLLOW;
        if (name == ".")
        {
            // The workspace root: utimensat on the descriptor itself.
            return FromResult(Retry((dir, ts), static s => Posix.Utimensat(s.dir, null, s.ts, 0)));
        }
        return FromResult(Retry((dir, n, ts, flags), static s => Posix.Utimensat(s.dir, s.n, s.ts, s.flags)));
    }

    private static long FloorDiv(long ns) => ns >= 0 ? ns / 1_000_000_000L : -((-ns + 999_999_999L) / 1_000_000_000L);

    /// <summary>readDirAt: lists the directory dir names through a fresh description.</summary>
    public virtual Errno ReadDirAt(int dir, out List<HostDirEntry> entries)
    {
        entries = [];
        if (Single.Length != 0)
        {
            // singleHost.readDirAt: the mount shows no sibling of the bound file.
            return Errno.NOERRNO;
        }
        int fd = OpenatRetry(dir, ".\0"u8, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0, out Errno err);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return ReadDirFile(fd, entries);
        }
        finally
        {
            Posix.Close(fd);
        }
    }

    private static Errno ReadDirFile(int fd, List<HostDirEntry> outList)
    {
        if (s_darwin)
        {
            return ReadDirDarwin(fd, outList);
        }
        byte[] buf = new byte[DirentBufferSize];
        while (true)
        {
            long n;
            do
            {
                n = Posix.Getdents64(fd, buf);
            }
            while (n == -(long)Errno.EINTR);
            if (n < 0)
            {
                return HostSys.Err(n);
            }
            if (n == 0)
            {
                return Errno.NOERRNO;
            }
            ReadOnlySpan<byte> b = buf.AsSpan(0, (int)n);
            while (b.Length > 0)
            {
                if (b.Length < 19)
                {
                    return Errno.EIO;
                }
                int reclen = BinaryPrimitives.ReadUInt16LittleEndian(b[16..]);
                if (reclen < 19 || reclen > b.Length)
                {
                    return Errno.EIO;
                }
                ReadOnlySpan<byte> rec = b[..reclen];
                b = b[reclen..];
                ulong ino = BinaryPrimitives.ReadUInt64LittleEndian(rec);
                if (ino == 0)
                {
                    continue;
                }
                ReadOnlySpan<byte> nameBytes = rec[19..];
                int z = nameBytes.IndexOf((byte)0);
                if (z >= 0)
                {
                    nameBytes = nameBytes[..z];
                }
                if (nameBytes.IsEmpty || nameBytes.SequenceEqual("."u8) || nameBytes.SequenceEqual(".."u8))
                {
                    continue;
                }
                string name = FromBytes(nameBytes);
                byte typ = rec[18];
                if (!DirentKind(typ, out HostKind kind))
                {
                    Errno serr = LstatatInfo(fd, CName(name), out HostInfo info);
                    if (serr == Errno.ENOENT)
                    {
                        continue;
                    }
                    if (serr != Errno.NOERRNO)
                    {
                        return serr;
                    }
                    outList.Add(new HostDirEntry(name, info.Kind, info.Id.Ino));
                    continue;
                }
                outList.Add(new HostDirEntry(name, kind, ino));
            }
        }
    }

    // forEachDirent over the darwin records of internal/xsys/unix Getdirentries.
    private static Errno ReadDirDarwin(int fd, List<HostDirEntry> outList)
    {
        int r = DarwinFs.ReadDir(fd, (fd, outList), static (s, rec) =>
        {
            if (!DarwinLayout.ParseDirent(rec, out ulong ino, out byte typ, out ReadOnlySpan<byte> nameBytes))
            {
                return 0;
            }
            string name = FromBytes(nameBytes);
            if (!DirentKind(typ, out HostKind kind))
            {
                Errno serr = LstatatInfo(s.fd, CName(name), out HostInfo info);
                if (serr == Errno.ENOENT)
                {
                    return 0;
                }
                if (serr != Errno.NOERRNO)
                {
                    return -(int)serr - 0x10000;
                }
                s.outList.Add(new HostDirEntry(name, info.Kind, info.Id.Ino));
                return 0;
            }
            s.outList.Add(new HostDirEntry(name, kind, ino));
            return 0;
        });
        // A visitor error carries a Linux errno below -0x10000.
        return r < -0x10000 ? (Errno)(-(r + 0x10000)) : HostSys.Err(r);
    }

    private static bool DirentKind(byte t, out HostKind kind)
    {
        switch (t)
        {
            case 8:
                kind = HostKind.Regular;
                return true;
            case 4:
                kind = HostKind.Dir;
                return true;
            case 10:
                kind = HostKind.Symlink;
                return true;
            case 0:
                kind = HostKind.None;
                return false;
        }
        kind = HostKind.Other;
        return true;
    }

    /// <summary>syncDirAt: fsync of a fresh description of dir.</summary>
    public virtual Errno SyncDirAt(int dir)
    {
        if (Single.Length != 0)
        {
            return Errno.NOERRNO;
        }
        int fd = OpenatRetry(dir, ".\0"u8, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0, out Errno err);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Errno serr = FromResult(HostSys.Fsync(fd));
        Errno cerr = FromResult(Posix.Close(fd));
        return serr != Errno.NOERRNO ? serr : cerr;
    }

    /// <summary>statfs: fstatfs of the pinned root (statfs_linux.go).</summary>
    public virtual Errno Statfs(out HostVolume v)
    {
        v = default;
        if (s_darwin)
        {
            Span<byte> dst = stackalloc byte[DarwinLayout.StatfsBytes];
            int dr;
            do
            {
                dr = DarwinFs.Fstatfs(_dir, dst);
            }
            while (dr == -(int)Errno.EINTR);
            if (dr < 0)
            {
                return HostSys.Err(dr);
            }
            v = DarwinLayout.StatfsToVolume(dst);
            return Errno.NOERRNO;
        }
        Span<byte> st = stackalloc byte[120];
        int r;
        do
        {
            r = Posix.Fstatfs(_dir, st);
        }
        while (r == -(int)Errno.EINTR);
        if (r < 0)
        {
            return HostSys.Err(r);
        }
        // struct statfs on 64-bit Linux: type, bsize, blocks, bfree, bavail,
        // files, ffree (8 bytes each), fsid (8), namelen, frsize (8 each).
        ulong bsize = BinaryPrimitives.ReadUInt64LittleEndian(st[8..]);
        ulong frsize = BinaryPrimitives.ReadUInt64LittleEndian(st[72..]);
        ulong unit = frsize != 0 ? frsize : bsize;
        v = new HostVolume(unit,
            BinaryPrimitives.ReadUInt64LittleEndian(st[16..]),
            BinaryPrimitives.ReadUInt64LittleEndian(st[24..]),
            BinaryPrimitives.ReadUInt64LittleEndian(st[32..]),
            BinaryPrimitives.ReadUInt64LittleEndian(st[40..]),
            BinaryPrimitives.ReadUInt64LittleEndian(st[48..]));
        return Errno.NOERRNO;
    }

    /// <summary>The f_type of the root volume.</summary>
    public long FsType() => HostSys.LinuxFsType(_dir);

    /// <summary>chmodAt (inode_linux.go), without the open-file form.</summary>
    /// <summary>
    /// chmodAt (inode_linux.go): an open descriptor when fd is not -1, the
    /// directory itself for ".", and fchmodat2 without following links
    /// otherwise, with the open-and-fchmod fallback of older kernels.
    /// </summary>
    public virtual Errno ChmodAt(int dir, string name, uint mode, int fd)
    {
        mode &= 0xFFF;
        if (fd >= 0)
        {
            return ChmodFd(fd, mode);
        }
        if (name == ".")
        {
            return ChmodFd(dir, mode);
        }
        Errno err = CheckChildName(name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        byte[] n = CName(name);
        if (s_darwin)
        {
            // chmodAt (inode_darwin.go).
            return FromResult(Retry((dir, n, mode), static s => DarwinFs.Fchmodat(s.dir, s.n, s.mode, DarwinLayout.AT_SYMLINK_NOFOLLOW)));
        }
        err = FromResult(Retry((dir, n, mode), static s => Posix.Fchmodat2(s.dir, s.n, s.mode, AT_SYMLINK_NOFOLLOW)));
        if (err != Errno.ENOSYS && err != Errno.EOPNOTSUPP)
        {
            return err;
        }
        int h = OpenatRetry(dir, n, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0, out err);
        if (err == Errno.EACCES)
        {
            int wh = OpenatRetry(dir, n, O_WRONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0, out Errno werr);
            if (werr != Errno.EISDIR)
            {
                h = wh;
                err = werr;
            }
        }
        if (err != Errno.NOERRNO)
        {
            return IsLinkRefusal(dir, n, err) ? HostfsErrors.ErrPathTraversal : err;
        }
        try
        {
            err = FstatInfo(h, out HostInfo info);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return info.Kind is not HostKind.Regular and not HostKind.Dir ? HostfsErrors.ErrPathTraversal : ChmodFd(h, mode);
        }
        finally
        {
            Posix.Close(h);
        }
    }

    /// <summary>chownAt (inode_linux.go): fchownat with AT_EMPTY_PATH and AT_SYMLINK_NOFOLLOW; -1 keeps an id.</summary>
    public virtual Errno ChownAt(int dir, string name, int uid, int gid, int fd)
    {
        if (s_darwin)
        {
            // chownAt (inode_darwin.go).
            if (fd >= 0 || name == ".")
            {
                int t = fd >= 0 ? fd : dir;
                return FromResult(Retry((t, uid, gid), static s => DarwinFs.Fchown(s.t, s.uid, s.gid)));
            }
            Errno derr = CheckChildName(name);
            if (derr != Errno.NOERRNO)
            {
                return derr;
            }
            byte[] dn = CName(name);
            return FromResult(Retry((dir, dn, uid, gid), static s => DarwinFs.Fchownat(s.dir, s.dn, s.uid, s.gid, DarwinLayout.AT_SYMLINK_NOFOLLOW)));
        }
        if (fd >= 0 || name == ".")
        {
            int target = fd >= 0 ? fd : dir;
            return FromResult(Retry((target, uid, gid), static s => Posix.Fchownat(s.target, "\0"u8, s.uid, s.gid, AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW)));
        }
        Errno err = CheckChildName(name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        byte[] n = CName(name);
        return FromResult(Retry((dir, n, uid, gid), static s => Posix.Fchownat(s.dir, s.n, s.uid, s.gid, AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW)));
    }

    public Errno ChmodFd(int fd, uint mode) => FromResult(Retry((fd, mode), static s => HostSys.Fchmod(s.fd, s.mode & 0xFFF)));

    // Xattr calls (xattr_linux.go).

    internal static byte[] XattrName(string name)
    {
        byte[] u = Encoding.UTF8.GetBytes(name);
        Array.Resize(ref u, u.Length + 1);
        return u;
    }

    public static Errno GetXattr(int fd, string name, out byte[] value)
    {
        value = [];
        if (!HostSys.Linux)
        {
            // xattr_other.go: the meta store keeps every attribute.
            return HostfsErrors.ErrHostUnsupported;
        }
        byte[] n = XattrName(name);
        while (true)
        {
            long size;
            do
            {
                size = Posix.Fgetxattr(fd, n, default);
            }
            while (size == -(long)Errno.EINTR);
            if (size < 0)
            {
                return (Errno)(-size);
            }
            byte[] buf = new byte[size];
            long got;
            do
            {
                got = size == 0 ? Posix.Fgetxattr(fd, n, default) : Posix.Fgetxattr(fd, n, buf);
            }
            while (got == -(long)Errno.EINTR);
            if (got == -(long)Errno.ERANGE)
            {
                continue;
            }
            if (got < 0)
            {
                return (Errno)(-got);
            }
            value = buf.AsSpan(0, (int)Math.Min(got, buf.Length)).ToArray();
            return Errno.NOERRNO;
        }
    }

    public static Errno ListXattr(int fd, List<string> names)
    {
        if (!HostSys.Linux)
        {
            // xattr_other.go: the meta store keeps every attribute.
            return HostfsErrors.ErrHostUnsupported;
        }
        while (true)
        {
            long size;
            do
            {
                size = Posix.Flistxattr(fd, default);
            }
            while (size == -(long)Errno.EINTR);
            if (size < 0)
            {
                return (Errno)(-size);
            }
            if (size == 0)
            {
                return Errno.NOERRNO;
            }
            byte[] buf = new byte[size];
            long n;
            do
            {
                n = Posix.Flistxattr(fd, buf);
            }
            while (n == -(long)Errno.EINTR);
            if (n == -(long)Errno.ERANGE)
            {
                continue;
            }
            if (n < 0)
            {
                return (Errno)(-n);
            }
            foreach (string s in Encoding.UTF8.GetString(buf, 0, (int)n).Split('\0'))
            {
                if (s.Length != 0)
                {
                    names.Add(s);
                }
            }
            return Errno.NOERRNO;
        }
    }

    public static Errno SetXattr(int fd, string name, byte[] value, uint flags)
    {
        if (!HostSys.Linux)
        {
            // xattr_other.go: the meta store keeps every attribute.
            return HostfsErrors.ErrHostUnsupported;
        }
        byte[] n = XattrName(name);
        return FromResult(Retry((fd, n, value, flags), static s => Posix.Fsetxattr(s.fd, s.n, s.value, (int)s.flags)));
    }

    public static Errno RemoveXattr(int fd, string name)
    {
        if (!HostSys.Linux)
        {
            // xattr_other.go: the meta store keeps every attribute.
            return HostfsErrors.ErrHostUnsupported;
        }
        byte[] n = XattrName(name);
        return FromResult(Retry((fd, n), static s => Posix.Fremovexattr(s.fd, s.n)));
    }

    /// <summary>nativeXattrRefused: EPERM or EOPNOTSUPP.</summary>
    internal static bool NativeXattrRefused(Errno e) => HostSys.Linux && e is Errno.EPERM or Errno.EOPNOTSUPP;

    /// <summary>nativeXattrError.</summary>
    internal static Errno NativeXattrError(Errno e) => !HostSys.Linux ? HostfsErrors.TranslateHostError(e) : e switch
    {
        Errno.ENODATA or Errno.ENOSPC or Errno.EDQUOT or Errno.E2BIG or Errno.ERANGE or Errno.EEXIST or Errno.EROFS => e,
        _ => HostfsErrors.TranslateHostError(e),
    };

    /// <summary>allocateNative: fallocate on the descriptor.</summary>
    public static Errno Fallocate(int fd, uint mode, long off, long length) => s_windows ? WinHost.Allocate(WinFds.Get(fd), mode, off, length) : s_darwin ? HostSys.DarwinAllocate(fd, mode, off, length) :
        FromResult(Retry((fd, mode, off, length), static s => Posix.Fallocate(s.fd, (int)s.mode, s.off, s.length)));

    /// <summary>setFileSize: ftruncate.</summary>
    /// <summary>Closes a descriptor that a host open returned.</summary>
    internal static Errno CloseFd(int fd)
    {
        if (s_windows)
        {
            nint h = WinFds.Remove(fd);
            return h == 0 ? Errno.EBADF : WinHost.Win(Win32.Close(h));
        }
        return FromResult(Posix.Close(fd));
    }

    /// <summary>existsByID: whether the host still holds a file with the identity key; unsupported on Unix hosts.</summary>
    public virtual Errno ExistsByID(FileKey key, out bool found)
    {
        found = false;
        return HostfsErrors.ErrHostUnsupported;
    }

    /// <summary>flushNeedsWrite: the host needs write access to flush a handle (Windows).</summary>
    internal static readonly bool FlushNeedsWrite = OperatingSystem.IsWindows();

    /// <summary>hostSeparatorIsBackslash: the host treats a backslash as a path separator (Windows).</summary>
    internal static readonly bool SeparatorIsBackslash = OperatingSystem.IsWindows();

    /// <summary>hostRenameReplacesDir: a host rename replaces an empty directory (not on Windows).</summary>
    internal static readonly bool RenameReplacesDir = !OperatingSystem.IsWindows();

    /// <summary>setFileSize (filesize_unix.go): truncates or extends the file.</summary>
    public static Errno SetFileSize(int fd, long size) => s_windows ? WinHost.SetFileSize(WinFds.Get(fd), size) : Ftruncate(fd, size);

    public static Errno Ftruncate(int fd, long size) => s_windows ? WinHost.SetFileSize(WinFds.Get(fd), size) : FromResult(Retry((fd, size), static s => Posix.Ftruncate(s.fd, s.size)));

    public static Errno Fsync(int fd) => s_windows ? WinHost.Win(Win32Hostfs.FlushFileBuffers(WinFds.Get(fd))) : FromResult(Retry(fd, static s => HostSys.Fsync(s)));

    /// <summary>File.ReadAt: reads until p is full, the end of file (GoErr.EOF), or an error.</summary>
    public static Errno ReadAt(int fd, Span<byte> p, long off, out int n)
    {
        if (s_windows)
        {
            return WinHost.ReadAt(WinFds.Get(fd), p, off, out n);
        }
        n = 0;
        while (n < p.Length)
        {
            long r = Posix.Pread(fd, p[n..], off + n);
            if (r == -(long)Errno.EINTR)
            {
                continue;
            }
            if (r < 0)
            {
                return HostSys.Err(r);
            }
            if (r == 0)
            {
                return GoErr.EOF;
            }
            n += (int)r;
        }
        return Errno.NOERRNO;
    }

    /// <summary>File.WriteAt: writes all of p or fails.</summary>
    public static Errno WriteAt(int fd, ReadOnlySpan<byte> p, long off, out int n)
    {
        if (s_windows)
        {
            return WinHost.WriteAt(WinFds.Get(fd), p, off, out n);
        }
        n = 0;
        while (n < p.Length)
        {
            long r = Posix.Pwrite(fd, p[n..], off + n);
            if (r == -(long)Errno.EINTR)
            {
                continue;
            }
            if (r < 0)
            {
                return HostSys.Err(r);
            }
            n += (int)r;
        }
        return Errno.NOERRNO;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal static void Ignore(Errno e) => _ = e;
}
