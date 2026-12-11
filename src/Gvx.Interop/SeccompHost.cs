// Host half of pkg/seccomp/seccomp_unsafe.go: prctl(PR_SET_NO_NEW_PRIVS)
// and seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC).
//
// SetFilterInChild (for fork()ed children in Go's runtime) is not ported;
// .NET does not run managed code between fork and exec.

using System.Runtime.InteropServices;

namespace Gvx.Interop;

/// <summary>Installs seccomp-bpf filters on Linux.</summary>
public static partial class SeccompHost
{
    private const int PR_SET_NO_NEW_PRIVS = 38;
    private const uint SECCOMP_SET_MODE_FILTER = 1;
    private const uint SECCOMP_FILTER_FLAG_TSYNC = 1;

    /// <summary>struct sock_fprog.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct SockFprog
    {
        public ushort Len;
        public byte* Filter;
    }

    /// <summary>
    /// Sets no_new_privs, then installs bytecode (len instructions of 8
    /// bytes) on every thread. Returns 0 or an errno. tid is the thread that
    /// failed to synchronize, as seccomp(2) reports it, or 0.
    /// </summary>
    /// <remarks>
    /// No managed code runs between the two calls, so both happen on the same
    /// OS thread, as Go's runtime.LockOSThread ensures.
    /// </remarks>
    public static unsafe int SetFilter(ReadOnlySpan<byte> bytecode, ushort len, ulong sysSeccomp, out long tid)
    {
        tid = 0;
        if (bytecode.Length < len * 8)
        {
            throw new ArgumentException("bytecode is shorter than len instructions", nameof(bytecode));
        }
        if (!ThisHost.IsLinux)
        {
            return LinuxSys.Enosys;
        }
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        {
            return Marshal.GetLastPInvokeError();
        }
        fixed (byte* p = bytecode)
        {
            var prog = new SockFprog { Len = len, Filter = p };
            long r = syscall((long)sysSeccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, (nint)(&prog));
            if (r < 0)
            {
                return Marshal.GetLastPInvokeError();
            }
            tid = r;
        }
        return 0;
    }

    [LibraryImport("libc", SetLastError = true)]
    private static partial int prctl(int option, ulong arg2, ulong arg3, ulong arg4, ulong arg5);

    // syscall(3) with a Linux number, through the LinuxSys guard.
    private static long syscall(long number, ulong a1, ulong a2, nint a3) =>
        LinuxSys.Syscall(number, a1, a2, (ulong)a3, 0, 0, 0);
}
