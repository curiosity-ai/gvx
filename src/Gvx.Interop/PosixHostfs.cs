// Host file system calls for pkg/sentry/fsimpl/hostfs (inode_unix.go,
// inode_linux.go, xattr_linux.go, durability.go): statx, linkat,
// symlinkat, readlinkat, flistxattr, fremovexattr, fchmod, fchmodat2,
// fchownat, and fsync. Linux only.
//
// Why unsafe: the calls take pointers to spans pinned by `fixed` for the
// length of the call. Paths and names must be NUL-terminated.

namespace Gvx.Interop;

public static unsafe partial class Posix
{
    private static readonly long s_nrStatx = IsX64 ? 332 : 291;
    private static readonly long s_nrLinkat = IsX64 ? 265 : 37;
    private static readonly long s_nrSymlinkat = IsX64 ? 266 : 36;
    private static readonly long s_nrReadlinkat = IsX64 ? 267 : 78;
    private static readonly long s_nrFlistxattr = IsX64 ? 196 : 13;
    private static readonly long s_nrFremovexattr = IsX64 ? 199 : 16;
    private static readonly long s_nrFchmod = IsX64 ? 91 : 52;
    private static readonly long s_nrFchmodat2 = 452;
    private static readonly long s_nrFchownat = IsX64 ? 260 : 54;
    private static readonly long s_nrFsync = IsX64 ? 74 : 82;

    /// <summary>statx(2) into a raw struct statx buffer of at least 256 bytes. Returns 0 or the negated errno.</summary>
    public static int Statx(int dirfd, ReadOnlySpan<byte> path, int flags, uint mask, Span<byte> statx)
    {
        if (statx.Length < 256)
        {
            throw new ArgumentException("statx needs 256 bytes", nameof(statx));
        }
        fixed (byte* p = path)
        fixed (byte* s = statx)
        {
            return (int)Ret(syscall_u(s_nrStatx, (ulong)dirfd, (ulong)p, (ulong)flags, mask, (ulong)s, 0));
        }
    }

    /// <summary>linkat(2). Returns 0 or the negated errno.</summary>
    public static int Linkat(int olddirfd, ReadOnlySpan<byte> oldName, int newdirfd, ReadOnlySpan<byte> newName, int flags)
    {
        fixed (byte* o = oldName)
        fixed (byte* n = newName)
        {
            return (int)Ret(syscall_u(s_nrLinkat, (ulong)olddirfd, (ulong)o, (ulong)newdirfd, (ulong)n, (ulong)flags, 0));
        }
    }

    /// <summary>symlinkat(2). Returns 0 or the negated errno.</summary>
    public static int Symlinkat(ReadOnlySpan<byte> target, int dirfd, ReadOnlySpan<byte> name)
    {
        fixed (byte* t = target)
        fixed (byte* n = name)
        {
            return (int)Ret(syscall_u(s_nrSymlinkat, (ulong)t, (ulong)dirfd, (ulong)n, 0, 0, 0));
        }
    }

    /// <summary>readlinkat(2). Returns the byte count or the negated errno.</summary>
    public static long Readlinkat(int dirfd, ReadOnlySpan<byte> name, Span<byte> buf)
    {
        fixed (byte* n = name)
        fixed (byte* b = buf)
        {
            return Ret(syscall_u(s_nrReadlinkat, (ulong)dirfd, (ulong)n, (ulong)b, (ulong)buf.Length, 0, 0));
        }
    }

    /// <summary>flistxattr(2). An empty list span asks for the size. Returns the size or the negated errno.</summary>
    public static long Flistxattr(int fd, Span<byte> list)
    {
        fixed (byte* l = list)
        {
            return Ret(syscall_u(s_nrFlistxattr, (ulong)fd, list.IsEmpty ? 0 : (ulong)l, (ulong)list.Length, 0, 0, 0));
        }
    }

    /// <summary>fremovexattr(2). Returns 0 or the negated errno.</summary>
    public static int Fremovexattr(int fd, ReadOnlySpan<byte> name)
    {
        fixed (byte* n = name)
        {
            return (int)Ret(syscall_u(s_nrFremovexattr, (ulong)fd, (ulong)n, 0, 0, 0, 0));
        }
    }

    /// <summary>fchmod(2). Returns 0 or the negated errno.</summary>
    public static int Fchmod(int fd, uint mode) => (int)Ret(syscall_u(s_nrFchmod, (ulong)fd, mode, 0, 0, 0, 0));

    /// <summary>fchmodat2(2). Returns 0 or the negated errno.</summary>
    public static int Fchmodat2(int dirfd, ReadOnlySpan<byte> name, uint mode, int flags)
    {
        fixed (byte* n = name)
        {
            return (int)Ret(syscall_u(s_nrFchmodat2, (ulong)dirfd, (ulong)n, mode, (ulong)flags, 0, 0));
        }
    }

    /// <summary>fchownat(2). Returns 0 or the negated errno.</summary>
    public static int Fchownat(int dirfd, ReadOnlySpan<byte> name, int uid, int gid, int flags)
    {
        fixed (byte* n = name)
        {
            return (int)Ret(syscall_u(s_nrFchownat, (ulong)dirfd, (ulong)n, (ulong)(uint)uid, (ulong)(uint)gid, (ulong)flags, 0));
        }
    }

    /// <summary>fsync(2). Returns 0 or the negated errno.</summary>
    public static int Fsync(int fd) => (int)Ret(syscall_u(s_nrFsync, (ulong)fd, 0, 0, 0, 0, 0));

    private static readonly long s_nrFlock = IsX64 ? 73 : 32;
    private static readonly long s_nrInotifyInit1 = IsX64 ? 294 : 26;
    private static readonly long s_nrInotifyAddWatch = IsX64 ? 254 : 27;
    private static readonly long s_nrInotifyRmWatch = IsX64 ? 255 : 28;

    /// <summary>flock(2). Returns 0 or the negated errno.</summary>
    public static int Flock(int fd, int op) => (int)Ret(syscall_u(s_nrFlock, (ulong)fd, (ulong)op, 0, 0, 0, 0));

    /// <summary>inotify_init1(2). Returns the descriptor or the negated errno.</summary>
    public static int InotifyInit1(int flags) => (int)Ret(syscall_u(s_nrInotifyInit1, (ulong)flags, 0, 0, 0, 0, 0));

    /// <summary>inotify_add_watch(2) on a NUL-terminated path. Returns the watch descriptor or the negated errno.</summary>
    public static int InotifyAddWatch(int fd, ReadOnlySpan<byte> path, uint mask)
    {
        fixed (byte* p = path)
        {
            return (int)Ret(syscall_u(s_nrInotifyAddWatch, (ulong)fd, (ulong)p, mask, 0, 0, 0));
        }
    }

    /// <summary>inotify_rm_watch(2). Returns 0 or the negated errno.</summary>
    public static int InotifyRmWatch(int fd, int wd) => (int)Ret(syscall_u(s_nrInotifyRmWatch, (ulong)fd, (ulong)(uint)wd, 0, 0, 0, 0));
}
