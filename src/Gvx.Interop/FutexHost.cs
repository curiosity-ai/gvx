// Futex calls on shared memory for pkg/flipcall (futex_linux.go). Other hosts
// have no futex; flipcall spins and yields there, as its Go darwin and
// windows builds do.

using System.Runtime.InteropServices;

namespace Gvx.Interop;

/// <summary>FUTEX_WAIT and FUTEX_WAKE on a 32-bit word in a shared mapping.</summary>
public static partial class FutexHost
{
    private const int FutexWait = 0;
    private const int FutexWake = 1;

    private static readonly long s_futexNr = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? 98 : 202;
    private static readonly long s_schedYieldNr = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? 124 : 24;

    /// <summary>Whether the host has futexes (Linux only).</summary>
    public static bool IsSupported => OperatingSystem.IsLinux();

    /// <summary>FUTEX_WAKE on addr for up to count waiters; returns 0 or an errno.</summary>
    public static int Wake(nint addr, int count)
    {
        long r = syscall(s_futexNr, addr, FutexWake, count, 0, 0, 0);
        return r == -1 ? Marshal.GetLastPInvokeError() : 0;
    }

    /// <summary>
    /// FUTEX_WAIT on addr while it holds val, without a timeout; returns 0 or
    /// an errno (EAGAIN when the value already changed, EINTR on a signal).
    /// </summary>
    public static int Wait(nint addr, uint val)
    {
        long r = syscall(s_futexNr, addr, FutexWait, (long)val, 0, 0, 0);
        return r == -1 ? Marshal.GetLastPInvokeError() : 0;
    }

    /// <summary>sched_yield(2) on Linux; a thread yield elsewhere.</summary>
    public static void Yield()
    {
        if (IsSupported)
        {
            syscall(s_schedYieldNr, 0, 0, 0, 0, 0, 0);
        }
        Thread.Yield();
    }

    // syscall(2) is variadic; on x86-64 and arm64 Linux, integer arguments
    // pass in the same registers as for a fixed signature.
    [LibraryImport("libc", SetLastError = true)]
    private static partial long syscall(long nr, nint a1, long a2, long a3, long a4, long a5, long a6);
}
