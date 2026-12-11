// Host calls for runsc/gofer/fs (lisafs.go) that the other Posix files do
// not cover: mknodat, fchmodat, the l*xattr family, connect,
// listen, accept4, the per-thread credential calls setreuid, setregid, and
// setgroups, umask, and the id getters. Linux only, except for umask and
// the id getters, which call libc on other Unix hosts.
//
// Why unsafe: the calls take pointers to spans pinned by `fixed` for the
// length of the call. Paths and names must be NUL-terminated. The
// credential calls go through syscall(2), so they change only the calling
// thread, as Go's unix.Syscall(SYS_SETREUID) does.

using System.Runtime.InteropServices;

namespace Gvx.Interop;

public static unsafe partial class Posix
{
    private static readonly long s_nrMknodat = IsX64 ? 259 : 33;
    private static readonly long s_nrFchmodat = IsX64 ? 268 : 53;
    private static readonly long s_nrLgetxattr = IsX64 ? 192 : 9;
    private static readonly long s_nrLsetxattr = IsX64 ? 189 : 6;
    private static readonly long s_nrLlistxattr = IsX64 ? 195 : 12;
    private static readonly long s_nrLremovexattr = IsX64 ? 198 : 15;
    private static readonly long s_nrListen = IsX64 ? 50 : 201;
    private static readonly long s_nrAccept4 = IsX64 ? 288 : 242;
    private static readonly long s_nrSetreuid = IsX64 ? 113 : 145;
    private static readonly long s_nrSetregid = IsX64 ? 114 : 143;
    private static readonly long s_nrSetgroups = IsX64 ? 116 : 159;
    private static readonly long s_nrUmask = IsX64 ? 95 : 166;
    private static readonly long s_nrGetuid = IsX64 ? 102 : 174;
    private static readonly long s_nrGetgid = IsX64 ? 104 : 176;
    private static readonly long s_nrGetegid = IsX64 ? 108 : 177;

    /// <summary>mknodat(2). Returns 0 or the negated errno.</summary>
    public static int Mknodat(int dirfd, ReadOnlySpan<byte> name, uint mode, ulong dev)
    {
        fixed (byte* n = name)
        {
            return (int)Ret(syscall_u(s_nrMknodat, (ulong)dirfd, (ulong)n, mode, dev, 0, 0));
        }
    }

    /// <summary>fchmodat(2) (the three-argument system call; flags must be 0). Returns 0 or the negated errno.</summary>
    public static int Fchmodat(int dirfd, ReadOnlySpan<byte> name, uint mode)
    {
        fixed (byte* n = name)
        {
            return (int)Ret(syscall_u(s_nrFchmodat, (ulong)dirfd, (ulong)n, mode, 0, 0, 0));
        }
    }

    /// <summary>lgetxattr(2). An empty value span asks for the size. Returns the size or the negated errno.</summary>
    public static long Lgetxattr(ReadOnlySpan<byte> path, ReadOnlySpan<byte> name, Span<byte> value)
    {
        fixed (byte* p = path)
        fixed (byte* n = name)
        fixed (byte* v = value)
        {
            return Ret(syscall_u(s_nrLgetxattr, (ulong)p, (ulong)n, value.IsEmpty ? 0 : (ulong)v, (ulong)value.Length, 0, 0));
        }
    }

    /// <summary>lsetxattr(2). Returns 0 or the negated errno.</summary>
    public static int Lsetxattr(ReadOnlySpan<byte> path, ReadOnlySpan<byte> name, ReadOnlySpan<byte> value, int flags)
    {
        fixed (byte* p = path)
        fixed (byte* n = name)
        fixed (byte* v = value)
        {
            return (int)Ret(syscall_u(s_nrLsetxattr, (ulong)p, (ulong)n, (ulong)v, (ulong)value.Length, (ulong)flags, 0));
        }
    }

    /// <summary>llistxattr(2). An empty list span asks for the size. Returns the size or the negated errno.</summary>
    public static long Llistxattr(ReadOnlySpan<byte> path, Span<byte> list)
    {
        fixed (byte* p = path)
        fixed (byte* l = list)
        {
            return Ret(syscall_u(s_nrLlistxattr, (ulong)p, list.IsEmpty ? 0 : (ulong)l, (ulong)list.Length, 0, 0, 0));
        }
    }

    /// <summary>lremovexattr(2). Returns 0 or the negated errno.</summary>
    public static int Lremovexattr(ReadOnlySpan<byte> path, ReadOnlySpan<byte> name)
    {
        fixed (byte* p = path)
        fixed (byte* n = name)
        {
            return (int)Ret(syscall_u(s_nrLremovexattr, (ulong)p, (ulong)n, 0, 0, 0, 0));
        }
    }

    // ConnectRaw is in PosixSockopt.cs (libc, so it also works on macOS).

    /// <summary>listen(2). Returns 0 or the negated errno.</summary>
    public static int ListenRaw(int fd, int backlog) => (int)Ret(syscall_u(s_nrListen, (ulong)fd, (ulong)(uint)backlog, 0, 0, 0, 0));

    /// <summary>accept4(2) without a peer address. Returns the new descriptor or the negated errno.</summary>
    public static int Accept4(int fd, int flags) => (int)Ret(syscall_u(s_nrAccept4, (ulong)fd, 0, 0, (ulong)flags, 0, 0));

    /// <summary>setreuid(2) for the calling thread only. -1 leaves an ID unchanged. Returns 0 or the negated errno.</summary>
    public static int SetreuidThread(int ruid, int euid) =>
        (int)Ret(syscall_u(s_nrSetreuid, (ulong)(uint)ruid, (ulong)(uint)euid, 0, 0, 0, 0));

    /// <summary>setregid(2) for the calling thread only. -1 leaves an ID unchanged. Returns 0 or the negated errno.</summary>
    public static int SetregidThread(int rgid, int egid) =>
        (int)Ret(syscall_u(s_nrSetregid, (ulong)(uint)rgid, (ulong)(uint)egid, 0, 0, 0, 0));

    /// <summary>setgroups(2) for the calling thread only (Go: unix.Setgroups). Returns 0 or the negated errno.</summary>
    public static int SetgroupsThread(ReadOnlySpan<uint> gids)
    {
        fixed (uint* g = gids)
        {
            return (int)Ret(syscall_u(s_nrSetgroups, (ulong)gids.Length, gids.IsEmpty ? 0 : (ulong)g, 0, 0, 0, 0));
        }
    }

    // The id getters and umask have no error channel, so off Linux they call
    // libc rather than fail with ENOSYS. Windows has neither: the getters
    // return -1, as Go's os.Getuid does, and Umask throws.

    /// <summary>umask(2). Returns the previous mask.</summary>
    public static uint Umask(uint mask)
    {
        if (OperatingSystem.IsLinux())
        {
            return (uint)syscall_u(s_nrUmask, mask, 0, 0, 0, 0, 0);
        }
        if (OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("umask is not supported on Windows");
        }
        return umask(mask);
    }

    /// <summary>getuid(2), or -1 on Windows.</summary>
    public static int Getuid() =>
        OperatingSystem.IsLinux() ? (int)syscall_u(s_nrGetuid, 0, 0, 0, 0, 0, 0) :
        OperatingSystem.IsWindows() ? -1 : (int)getuid();

    /// <summary>getgid(2), or -1 on Windows.</summary>
    public static int Getgid() =>
        OperatingSystem.IsLinux() ? (int)syscall_u(s_nrGetgid, 0, 0, 0, 0, 0, 0) :
        OperatingSystem.IsWindows() ? -1 : (int)getgid();

    // Geteuid is in PosixIds.cs (libc, so it also works on macOS).

    /// <summary>getegid(2), or -1 on Windows.</summary>
    public static int Getegid() =>
        OperatingSystem.IsLinux() ? (int)syscall_u(s_nrGetegid, 0, 0, 0, 0, 0, 0) :
        OperatingSystem.IsWindows() ? -1 : (int)getegid();

    [LibraryImport(Libc, EntryPoint = "umask")]
    private static partial uint umask(uint mask);

    [LibraryImport(Libc, EntryPoint = "getuid")]
    private static partial uint getuid();

    [LibraryImport(Libc, EntryPoint = "getgid")]
    private static partial uint getgid();

    [LibraryImport(Libc, EntryPoint = "getegid")]
    private static partial uint getegid();
}
