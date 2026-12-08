// Host half of pkg/sentry/platform/ptrace: the ptrace(2) requests of
// ptrace_unsafe.go and ptrace_arm64_unsafe.go, and the fork of a stub
// process (forkStub of subprocess_linux.go). Linux only.
//
// Why unsafe: register sets, signal information, and event messages pass to
// the kernel through pointers to spans pinned by `fixed`, and the fork calls
// machine code that the platform mapped, through a function pointer.

using System.Runtime.InteropServices;

namespace Gvx.Interop;

/// <summary>ptrace(2) requests and the stub fork of the ptrace platform.</summary>
public static unsafe class PtraceHost
{
    private static readonly long s_nrPtrace = RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 101 : 117;
    private static readonly long s_nrTgkill = RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 234 : 131;

    private const long PTRACE_GETEVENTMSG = 0x4201;
    private const long PTRACE_GETSIGINFO = 0x4202;
    private const long PTRACE_GETREGSET = 0x4204;
    private const long PTRACE_SETREGSET = 0x4205;

    /// <summary>struct sock_fprog.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct SockFprog
    {
        public ushort Len;
        public byte* Filter;
    }

    /// <summary>
    /// ptrace(2) with integer arguments and no GC transition (Go:
    /// RawSyscall6(SYS_PTRACE, ...)). Returns the result or the negated errno.
    /// </summary>
    public static long Ptrace(long request, int tid, ulong addr, ulong data) =>
        Posix.RawSyscall6(s_nrPtrace, (ulong)request, (ulong)(uint)tid, addr, data, 0, 0);

    /// <summary>PTRACE_GETREGSET of regset into buf. Returns 0 or the negated errno.</summary>
    public static long GetRegSet(int tid, ulong regset, Span<byte> buf)
    {
        fixed (byte* p = buf)
        {
            var iov = new Iovec { Base = (nint)p, Len = (ulong)buf.Length };
            return Posix.RawSyscall6(s_nrPtrace, PTRACE_GETREGSET, (ulong)(uint)tid, regset, (ulong)&iov, 0, 0);
        }
    }

    /// <summary>PTRACE_SETREGSET of regset from buf. Returns 0 or the negated errno.</summary>
    public static long SetRegSet(int tid, ulong regset, ReadOnlySpan<byte> buf)
    {
        fixed (byte* p = buf)
        {
            var iov = new Iovec { Base = (nint)p, Len = (ulong)buf.Length };
            return Posix.RawSyscall6(s_nrPtrace, PTRACE_SETREGSET, (ulong)(uint)tid, regset, (ulong)&iov, 0, 0);
        }
    }

    /// <summary>PTRACE_GETSIGINFO into si (128 bytes). Returns 0 or the negated errno.</summary>
    public static long GetSigInfo(int tid, Span<byte> si)
    {
        if (si.Length < 128)
        {
            throw new ArgumentException("siginfo buffer is shorter than 128 bytes", nameof(si));
        }
        fixed (byte* p = si)
        {
            return Posix.RawSyscall6(s_nrPtrace, PTRACE_GETSIGINFO, (ulong)(uint)tid, 0, (ulong)p, 0, 0);
        }
    }

    /// <summary>PTRACE_GETEVENTMSG. Returns 0 or the negated errno.</summary>
    public static long GetEventMsg(int tid, out ulong msg)
    {
        ulong m = 0;
        long r = Posix.RawSyscall6(s_nrPtrace, PTRACE_GETEVENTMSG, (ulong)(uint)tid, 0, (ulong)&m, 0, 0);
        msg = m;
        return r;
    }

    /// <summary>tgkill(2). Returns 0 or the negated errno.</summary>
    public static long Tgkill(int tgid, int tid, int sig) =>
        Posix.RawSyscall6(s_nrTgkill, (ulong)(uint)tgid, (ulong)(uint)tid, (ulong)(uint)sig, 0, 0, 0);

    /// <summary>
    /// Calls the fork trampoline at entry, machine code that the caller
    /// mapped executable. The trampoline blocks signals, clones with flags,
    /// and returns the child pid, or the negated errno, in the parent. The
    /// child unregisters the rseq area that it inherits from the calling
    /// thread (rseqArea and rseqLen, as RseqHost.Thread reports them; 0 for
    /// none), installs the len instructions of filter with seccomp(2), sets
    /// the stub's register arguments from ppid, and jumps to stub. It never
    /// runs managed code.
    /// </summary>
    /// <remarks>
    /// The child is a copy of this process, so the pinned filter and the
    /// sock_fprog on this stack stay valid in it at the same addresses.
    /// </remarks>
    public static long ForkStub(nint entry, ulong flags, ReadOnlySpan<byte> filter, ushort len, ulong ppid, nint stub, ulong rseqArea, ulong rseqLen)
    {
        if (filter.Length < len * 8)
        {
            throw new ArgumentException("filter is shorter than len instructions", nameof(filter));
        }
        fixed (byte* p = filter)
        {
            var prog = new SockFprog { Len = len, Filter = p };
            var fn = (delegate* unmanaged<ulong, nint, ulong, nint, ulong, ulong, long>)entry;
            return fn(flags, (nint)(&prog), ppid, stub, rseqArea, rseqLen);
        }
    }
}
