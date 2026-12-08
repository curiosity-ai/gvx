// System calls for runsc's host setup (runsc/cmd/sandboxsetup,
// runsc/container, runsc/sandbox): pivot_root, mount_setattr, move_mount,
// faccessat, chdir, capset, prctl, setuid, setgid, getuid, geteuid, getgid,
// kill, fchown, and renameat. Linux only.
//
// Why unsafe: the calls take pointers to spans pinned by `fixed` for the
// length of the call. Paths must be NUL-terminated.

using System.Runtime.InteropServices;

namespace Gvx.Interop;

public static unsafe partial class Posix
{
    private static readonly long s_nrPivotRoot = IsX64 ? 155 : 41;
    private static readonly long s_nrMountSetattr = 442;
    private static readonly long s_nrMoveMount = 429;
    private static readonly long s_nrFaccessat = IsX64 ? 269 : 48;
    private static readonly long s_nrChdir = IsX64 ? 80 : 49;
    private static readonly long s_nrCapset = IsX64 ? 126 : 91;
    private static readonly long s_nrPrctlRunsc = IsX64 ? 157 : 167;
    private static readonly long s_nrSetuid = IsX64 ? 105 : 146;
    private static readonly long s_nrSetgid = IsX64 ? 106 : 144;
    private static readonly long s_nrGetuid = IsX64 ? 102 : 174;
    private static readonly long s_nrGeteuid = IsX64 ? 107 : 175;
    private static readonly long s_nrGetgid = IsX64 ? 104 : 176;
    private static readonly long s_nrKill = IsX64 ? 62 : 129;
    private static readonly long s_nrRenameat = IsX64 ? 264 : 38;
    private static readonly long s_nrFchown = IsX64 ? 93 : 55;

    /// <summary>pivot_root(2). Returns 0 or the negated errno.</summary>
    public static int PivotRoot(ReadOnlySpan<byte> newRoot, ReadOnlySpan<byte> putOld)
    {
        fixed (byte* n = newRoot)
        fixed (byte* o = putOld)
        {
            return (int)Ret(syscall_u(s_nrPivotRoot, (ulong)n, (ulong)o, 0, 0, 0, 0));
        }
    }

    /// <summary>mount_setattr(2) with a struct mount_attr. Returns 0 or the negated errno.</summary>
    public static int MountSetattr(int dirfd, ReadOnlySpan<byte> path, uint flags, ulong attrSet, ulong attrClr, ulong propagation, ulong userns)
    {
        ulong* attr = stackalloc ulong[4];
        attr[0] = attrSet;
        attr[1] = attrClr;
        attr[2] = propagation;
        attr[3] = userns;
        fixed (byte* p = path)
        {
            return (int)Ret(syscall_u(s_nrMountSetattr, (ulong)(long)dirfd, (ulong)p, flags, (ulong)attr, 32, 0));
        }
    }

    /// <summary>move_mount(2). Returns 0 or the negated errno.</summary>
    public static int MoveMount(int fromDirfd, ReadOnlySpan<byte> fromPath, int toDirfd, ReadOnlySpan<byte> toPath, uint flags)
    {
        fixed (byte* f = fromPath)
        fixed (byte* t = toPath)
        {
            return (int)Ret(syscall_u(s_nrMoveMount, (ulong)(long)fromDirfd, (ulong)f, (ulong)(long)toDirfd, (ulong)t, flags, 0));
        }
    }

    /// <summary>faccessat(2) relative to the working directory. Returns 0 or the negated errno.</summary>
    public static int Access(ReadOnlySpan<byte> path, int mode)
    {
        fixed (byte* p = path)
        {
            return (int)Ret(syscall_u(s_nrFaccessat, unchecked((ulong)-100L), (ulong)p, (ulong)mode, 0, 0, 0));
        }
    }

    /// <summary>chdir(2). Returns 0 or the negated errno.</summary>
    public static int Chdir(ReadOnlySpan<byte> path)
    {
        fixed (byte* p = path)
        {
            return (int)Ret(syscall_u(s_nrChdir, (ulong)p, 0, 0, 0, 0, 0));
        }
    }

    /// <summary>capset(2) for the calling thread. Returns 0 or the negated errno.</summary>
    public static int Capset(ReadOnlySpan<byte> header, ReadOnlySpan<byte> data)
    {
        fixed (byte* h = header)
        fixed (byte* d = data)
        {
            return (int)Ret(syscall_u(s_nrCapset, (ulong)h, (ulong)d, 0, 0, 0, 0));
        }
    }

    /// <summary>prctl(2) with integer arguments. Returns the result or the negated errno.</summary>
    public static long Prctl(int option, ulong a2, ulong a3, ulong a4, ulong a5) =>
        Ret(syscall_u(s_nrPrctlRunsc, (ulong)option, a2, a3, a4, a5, 0));

    /// <summary>The raw setuid(2) system call: changes only the calling thread. Returns 0 or the negated errno.</summary>
    public static int SetuidThread(uint uid) => (int)Ret(syscall_u(s_nrSetuid, uid, 0, 0, 0, 0, 0));

    /// <summary>The raw setgid(2) system call: changes only the calling thread. Returns 0 or the negated errno.</summary>
    public static int SetgidThread(uint gid) => (int)Ret(syscall_u(s_nrSetgid, gid, 0, 0, 0, 0, 0));

    /// <summary>getuid(2).</summary>
    public static uint Getuid() => (uint)syscall_u(s_nrGetuid, 0, 0, 0, 0, 0, 0);

    /// <summary>geteuid(2).</summary>
    public static uint Geteuid() => (uint)syscall_u(s_nrGeteuid, 0, 0, 0, 0, 0, 0);

    /// <summary>getgid(2).</summary>
    public static uint Getgid() => (uint)syscall_u(s_nrGetgid, 0, 0, 0, 0, 0, 0);

    /// <summary>fchown(2). Returns 0 or the negated errno.</summary>
    public static int Fchown(int fd, uint uid, uint gid) => (int)Ret(syscall_u(s_nrFchown, (ulong)(long)fd, uid, gid, 0, 0, 0));

    /// <summary>renameat(2) relative to the working directory. Returns 0 or the negated errno.</summary>
    public static int Rename(ReadOnlySpan<byte> oldPath, ReadOnlySpan<byte> newPath)
    {
        fixed (byte* o = oldPath)
        fixed (byte* n = newPath)
        {
            ulong cwd = unchecked((ulong)-100L);
            return (int)Ret(syscall_u(s_nrRenameat, cwd, (ulong)o, cwd, (ulong)n, 0, 0));
        }
    }

    /// <summary>kill(2). Returns 0 or the negated errno.</summary>
    public static int Kill(int pid, int sig) => (int)Ret(syscall_u(s_nrKill, (ulong)(long)pid, (ulong)(long)sig, 0, 0, 0, 0));
}
