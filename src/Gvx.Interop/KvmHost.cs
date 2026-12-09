// Host calls of the KVM platform (pkg/sentry/platform/kvm): ioctl(2) on the
// /dev/kvm, VM, and vCPU descriptors with an integer or a pointer argument,
// and the thread state calls the engine makes around a vCPU (sigaltstack,
// arch_prctl, rt_sigprocmask, rt_sigtimedwait). Every call goes through
// syscall(2) and returns the result or the negated errno.

using System.Runtime.InteropServices;

namespace Gvx.Interop;

/// <summary>System calls of the KVM engine on Linux.</summary>
public static unsafe partial class KvmHost
{
    private static long Ret(long r) => r < 0 ? -Marshal.GetLastPInvokeError() : r;

    [LibraryImport("libc", EntryPoint = "syscall", SetLastError = true)]
    private static partial long syscall6(long nr, ulong a1, ulong a2, ulong a3, ulong a4, ulong a5, ulong a6);

    private static long NrIoctl => RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 16 : 29;

    /// <summary>ioctl(fd, request, arg) with an integer argument.</summary>
    public static long Ioctl(int fd, ulong request, ulong arg) => Ret(syscall6(NrIoctl, (ulong)fd, request, arg, 0, 0, 0));

    /// <summary>ioctl(fd, request, buf); buf is pinned for the call, and the kernel may write it.</summary>
    public static long IoctlBuf(int fd, ulong request, Span<byte> buf)
    {
        fixed (byte* p = buf)
        {
            return Ret(syscall6(NrIoctl, (ulong)fd, request, (ulong)p, 0, 0, 0));
        }
    }

    /// <summary>sigaltstack(NULL, old): reads the alternate signal stack of this thread into old (24 bytes).</summary>
    public static long Sigaltstack(Span<byte> old)
    {
        if (old.Length < 24)
        {
            throw new ArgumentException("stack_t needs 24 bytes", nameof(old));
        }
        long nr = RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 131 : 132;
        fixed (byte* p = old)
        {
            return Ret(syscall6(nr, 0, (ulong)p, 0, 0, 0, 0));
        }
    }

    /// <summary>arch_prctl(code, &amp;value) for ARCH_GET_FS and ARCH_GET_GS (amd64 only).</summary>
    public static long ArchPrctlGet(int code, out ulong value)
    {
        ulong v = 0;
        long r = Ret(syscall6(158, (ulong)code, (ulong)&v, 0, 0, 0, 0));
        value = v;
        return r;
    }

    /// <summary>rt_sigprocmask(how, &amp;mask, NULL, 8) on this thread.</summary>
    public static long Sigprocmask(int how, ulong mask)
    {
        long nr = RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 14 : 135;
        return Ret(syscall6(nr, (ulong)how, (ulong)&mask, 0, 8, 0, 0));
    }

    /// <summary>rt_sigtimedwait(&amp;mask, NULL, &amp;zero, 8): takes a pending signal of mask without waiting.</summary>
    public static long SigTimedWait(ulong mask)
    {
        long nr = RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 128 : 137;
        long* timeout = stackalloc long[2];
        timeout[0] = 0;
        timeout[1] = 0;
        return Ret(syscall6(nr, (ulong)&mask, 0, (ulong)timeout, 8, 0, 0));
    }

    /// <summary>tgkill(pid, tid, sig).</summary>
    public static long Tgkill(int pid, int tid, int sig)
    {
        long nr = RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 234 : 131;
        return Ret(syscall6(nr, (ulong)pid, (ulong)tid, (ulong)sig, 0, 0, 0));
    }

    /// <summary>exit_group(code).</summary>
    public static void ExitGroup(int code)
    {
        long nr = RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 231 : 94;
        _ = syscall6(nr, (ulong)code, 0, 0, 0, 0, 0);
    }

    /// <summary>sched_yield().</summary>
    public static void SchedYield()
    {
        long nr = RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 24 : 124;
        _ = syscall6(nr, 0, 0, 0, 0, 0, 0);
    }
}
