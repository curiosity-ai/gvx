// File system, mount, xattr, process, and bpf system calls for runsc
// (runsc/specutils and runsc/cgroup: unix.Mkdirat, Unlinkat, Mount,
// Unmount, Statfs, Fstatfs, Openat2, Fgetxattr, Fsetxattr, Wait4, Capget,
// and raw SYS_BPF and SYS_CLONE3 calls). Linux only.
//
// Why unsafe: the calls take pointers to spans pinned by `fixed` for the
// length of the call. Paths and names must be NUL-terminated.

using System.Runtime.InteropServices;

namespace Gvx.Interop;

public static unsafe partial class Posix
{
    // A property, not a field: initializers of other partial files may run first.
    private static bool IsX64 => RuntimeInformation.ProcessArchitecture == Architecture.X64;

    private static readonly long s_nrMkdirat = IsX64 ? 258 : 34;
    private static readonly long s_nrUnlinkat = IsX64 ? 263 : 35;
    private static readonly long s_nrMount = IsX64 ? 165 : 40;
    private static readonly long s_nrUmount2 = IsX64 ? 166 : 39;
    private static readonly long s_nrStatfs = IsX64 ? 137 : 43;
    private static readonly long s_nrFstatfs = IsX64 ? 138 : 44;
    private static readonly long s_nrOpenat2 = 437;
    private static readonly long s_nrFgetxattr = IsX64 ? 193 : 10;
    private static readonly long s_nrFsetxattr = IsX64 ? 190 : 7;
    private static readonly long s_nrWait4 = IsX64 ? 61 : 260;
    private static readonly long s_nrCapget = IsX64 ? 125 : 90;
    private static readonly long s_nrBpf = IsX64 ? 321 : 280;
    private static readonly long s_nrClone3 = 435;

    /// <summary>mkdirat(2). Returns 0 or the negated errno.</summary>
    public static int Mkdirat(int dirfd, ReadOnlySpan<byte> path, uint mode)
    {
        fixed (byte* p = path)
        {
            return (int)Ret(syscall_u(s_nrMkdirat, (ulong)dirfd, (ulong)p, mode, 0, 0, 0));
        }
    }

    /// <summary>unlinkat(2). Returns 0 or the negated errno.</summary>
    public static int Unlinkat(int dirfd, ReadOnlySpan<byte> path, int flags)
    {
        fixed (byte* p = path)
        {
            return (int)Ret(syscall_u(s_nrUnlinkat, (ulong)dirfd, (ulong)p, (ulong)flags, 0, 0, 0));
        }
    }

    /// <summary>mount(2). An empty data span passes NULL. Returns 0 or the negated errno.</summary>
    public static int Mount(ReadOnlySpan<byte> source, ReadOnlySpan<byte> target, ReadOnlySpan<byte> fstype, ulong flags, ReadOnlySpan<byte> data)
    {
        fixed (byte* s = source)
        fixed (byte* t = target)
        fixed (byte* f = fstype)
        fixed (byte* d = data)
        {
            return (int)Ret(syscall_u(s_nrMount, (ulong)s, (ulong)t, (ulong)f, flags, data.IsEmpty ? 0 : (ulong)d, 0));
        }
    }

    /// <summary>umount2(2). Returns 0 or the negated errno.</summary>
    public static int Umount2(ReadOnlySpan<byte> target, int flags)
    {
        fixed (byte* t = target)
        {
            return (int)Ret(syscall_u(s_nrUmount2, (ulong)t, (ulong)flags, 0, 0, 0, 0));
        }
    }

    /// <summary>statfs(2) into a raw struct statfs buffer. Returns 0 or the negated errno.</summary>
    public static int Statfs(ReadOnlySpan<byte> path, Span<byte> buf)
    {
        fixed (byte* p = path)
        fixed (byte* b = buf)
        {
            return (int)Ret(syscall_u(s_nrStatfs, (ulong)p, (ulong)b, 0, 0, 0, 0));
        }
    }

    /// <summary>fstatfs(2) into a raw struct statfs buffer. Returns 0 or the negated errno.</summary>
    public static int Fstatfs(int fd, Span<byte> buf)
    {
        fixed (byte* b = buf)
        {
            return (int)Ret(syscall_u(s_nrFstatfs, (ulong)fd, (ulong)b, 0, 0, 0, 0));
        }
    }

    /// <summary>openat2(2) with a raw struct open_how. Returns the descriptor or the negated errno.</summary>
    public static int Openat2(int dirfd, ReadOnlySpan<byte> path, ReadOnlySpan<byte> how)
    {
        fixed (byte* p = path)
        fixed (byte* h = how)
        {
            return (int)Ret(syscall_u(s_nrOpenat2, (ulong)dirfd, (ulong)p, (ulong)h, (ulong)how.Length, 0, 0));
        }
    }

    /// <summary>fgetxattr(2). An empty value span asks for the size. Returns the size or the negated errno.</summary>
    public static long Fgetxattr(int fd, ReadOnlySpan<byte> name, Span<byte> value)
    {
        fixed (byte* n = name)
        fixed (byte* v = value)
        {
            return Ret(syscall_u(s_nrFgetxattr, (ulong)fd, (ulong)n, value.IsEmpty ? 0 : (ulong)v, (ulong)value.Length, 0, 0));
        }
    }

    /// <summary>fsetxattr(2). Returns 0 or the negated errno.</summary>
    public static int Fsetxattr(int fd, ReadOnlySpan<byte> name, ReadOnlySpan<byte> value, int flags)
    {
        fixed (byte* n = name)
        fixed (byte* v = value)
        {
            return (int)Ret(syscall_u(s_nrFsetxattr, (ulong)fd, (ulong)n, (ulong)v, (ulong)value.Length, (ulong)flags, 0));
        }
    }

    /// <summary>wait4(2) without rusage. Returns the pid (0 with WNOHANG) or the negated errno.</summary>
    public static long Wait4(int pid, out int status, int options)
    {
        int s = 0;
        long r = Ret(syscall_u(s_nrWait4, (ulong)pid, (ulong)&s, (ulong)options, 0, 0, 0));
        status = s;
        return r;
    }

    /// <summary>capget(2) with raw header and data buffers. Returns 0 or the negated errno.</summary>
    public static int Capget(Span<byte> header, Span<byte> data)
    {
        fixed (byte* h = header)
        fixed (byte* d = data)
        {
            return (int)Ret(syscall_u(s_nrCapget, (ulong)h, (ulong)d, 0, 0, 0, 0));
        }
    }

    /// <summary>bpf(2) with a raw attribute buffer. Returns the result or the negated errno.</summary>
    public static long Bpf(int cmd, Span<byte> attr)
    {
        fixed (byte* a = attr)
        {
            return Ret(syscall_u(s_nrBpf, (ulong)cmd, (ulong)a, (ulong)attr.Length, 0, 0, 0));
        }
    }

    /// <summary>
    /// BPF_PROG_LOAD of a program with progType, insns, and a NUL-terminated
    /// license (Linux bpf_attr layout). Returns the program descriptor or the
    /// negated errno.
    /// </summary>
    public static long BpfProgLoad(int cmd, uint progType, ReadOnlySpan<byte> insns, int insnSize, ReadOnlySpan<byte> license)
    {
        fixed (byte* i = insns)
        fixed (byte* l = license)
        {
            Span<byte> attr = stackalloc byte[24];
            MemoryMarshal.Write(attr, progType);
            MemoryMarshal.Write(attr[4..], (uint)(insns.Length / insnSize));
            MemoryMarshal.Write(attr[8..], (ulong)i);
            MemoryMarshal.Write(attr[16..], (ulong)l);
            fixed (byte* a = attr)
            {
                return Ret(syscall_u(s_nrBpf, (ulong)cmd, (ulong)a, (ulong)attr.Length, 0, 0, 0));
            }
        }
    }

    /// <summary>
    /// BPF_OBJ_GET_INFO_BY_FD into an 8-byte info buffer (Linux bpf_attr
    /// layout). Returns 0 or the negated errno.
    /// </summary>
    public static long BpfObjGetInfo(int cmd, int fd, Span<byte> info)
    {
        fixed (byte* p = info)
        {
            Span<byte> attr = stackalloc byte[16];
            MemoryMarshal.Write(attr, (uint)fd);
            MemoryMarshal.Write(attr[4..], (uint)info.Length);
            MemoryMarshal.Write(attr[8..], (ulong)p);
            fixed (byte* a = attr)
            {
                return Ret(syscall_u(s_nrBpf, (ulong)cmd, (ulong)a, (ulong)attr.Length, 0, 0, 0));
            }
        }
    }

    /// <summary>clone3(2) with a raw struct clone_args, without a GC transition. Returns the result or the negated errno.</summary>
    public static long RawClone3(ReadOnlySpan<byte> args)
    {
        fixed (byte* a = args)
        {
            return RetRaw(syscall_raw(s_nrClone3, (ulong)a, (ulong)args.Length, 0, 0, 0, 0));
        }
    }
}
