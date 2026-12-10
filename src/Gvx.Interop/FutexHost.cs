// Futex calls on host memory. Wait and Wake serve pkg/flipcall
// (futex_linux.go) on shared mappings; other hosts have no shared futex, so
// flipcall spins and yields there, as its Go darwin and windows builds do.
// The private calls serve pkg/sync's futex API: futex_linux_xplat.go on
// Linux, WaitOnAddress on Windows (futex_windows.go), and __ulock_wait on
// macOS (futex_darwin.go).
//
// Why unsafe: WaitOnAddress takes the address of the compare value.

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Gvx.Interop;

/// <summary>Futex-style waits and wakes on a 32-bit word at a host address.</summary>
public static unsafe partial class FutexHost
{
    private const int FutexWaitOp = 0;
    private const int FutexWakeOp = 1;
    private const int FutexPrivateFlag = 128;

    private static readonly long s_futexNr = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? 98 : 202;
    private static readonly long s_schedYieldNr = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? 124 : 24;

    /// <summary>Whether the host has futexes (Linux only).</summary>
    public static bool IsSupported => OperatingSystem.IsLinux();

    /// <summary>FUTEX_WAKE on addr for up to count waiters; returns 0 or an errno.</summary>
    public static int Wake(nint addr, int count)
    {
        long r = syscall(s_futexNr, addr, FutexWakeOp, count, 0, 0, 0);
        return r == -1 ? Marshal.GetLastPInvokeError() : 0;
    }

    /// <summary>
    /// FUTEX_WAIT on addr while it holds val, without a timeout; returns 0 or
    /// an errno (EAGAIN when the value already changed, EINTR on a signal).
    /// </summary>
    public static int Wait(nint addr, uint val)
    {
        long r = syscall(s_futexNr, addr, FutexWaitOp, (long)val, 0, 0, 0);
        return r == -1 ? Marshal.GetLastPInvokeError() : 0;
    }

    /// <summary>
    /// FUTEX_WAIT_PRIVATE with a relative timeout in nanoseconds, or none when
    /// timeoutNs is negative. Returns 0 or a Linux errno.
    /// </summary>
    [SupportedOSPlatform("linux")]
    public static int WaitPrivate(nint addr, uint val, long timeoutNs)
    {
        Timespec ts = new() { Sec = timeoutNs / 1_000_000_000, Nsec = timeoutNs % 1_000_000_000 };
        long r = syscall(s_futexNr, addr, FutexWaitOp | FutexPrivateFlag, (long)val, timeoutNs < 0 ? 0 : (nint)(&ts), 0, 0);
        return r == -1 ? Marshal.GetLastPInvokeError() : 0;
    }

    /// <summary>FUTEX_WAKE_PRIVATE; returns the number woken or the negated errno.</summary>
    [SupportedOSPlatform("linux")]
    public static long WakePrivate(nint addr, int count)
    {
        long r = syscall(s_futexNr, addr, FutexWakeOp | FutexPrivateFlag, count, 0, 0, 0);
        return r == -1 ? -Marshal.GetLastPInvokeError() : r;
    }

    /// <summary>
    /// WaitOnAddress on a 32-bit word. Returns 0 when woken (possibly
    /// spuriously) or the Win32 error code (ERROR_TIMEOUT is 1460).
    /// </summary>
    [SupportedOSPlatform("windows")]
    public static int WaitOnAddress(nint addr, uint compare, uint millis)
    {
        uint c = compare;
        return WaitOnAddressNative(addr, &c, 4, millis) != 0 ? 0 : Marshal.GetLastPInvokeError();
    }

    /// <summary>WakeByAddressSingle.</summary>
    [SupportedOSPlatform("windows")]
    public static void WakeByAddressSingle(nint addr) => WakeByAddressSingleNative(addr);

    /// <summary>WakeByAddressAll.</summary>
    [SupportedOSPlatform("windows")]
    public static void WakeByAddressAll(nint addr) => WakeByAddressAllNative(addr);

    /// <summary>
    /// __ulock_wait(op, addr, value, timeout in microseconds; 0 means none).
    /// Returns a non-negative count or the negated Darwin errno.
    /// </summary>
    [SupportedOSPlatform("macos")]
    public static int UlockWait(uint op, nint addr, ulong value, uint timeoutMicros)
    {
        int r = __ulock_wait(op, addr, value, timeoutMicros);
        return r < 0 ? -Marshal.GetLastPInvokeError() : r;
    }

    /// <summary>__ulock_wake(op, addr, 0). Returns 0 or the negated Darwin errno.</summary>
    [SupportedOSPlatform("macos")]
    public static int UlockWake(uint op, nint addr)
    {
        int r = __ulock_wake(op, addr, 0);
        return r < 0 ? -Marshal.GetLastPInvokeError() : r;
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

    // syscall(3) with Linux numbers, through the LinuxSys guard: off Linux it
    // returns -1 with ENOSYS as the last P/Invoke error.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static long syscall(long nr, nint a1, long a2, long a3, nint a4, long a5, long a6) =>
        LinuxSys.Syscall(nr, (ulong)a1, (ulong)a2, (ulong)a3, (ulong)a4, (ulong)a5, (ulong)a6);

    [LibraryImport("api-ms-win-core-synch-l1-2-0", EntryPoint = "WaitOnAddress", SetLastError = true)]
    private static partial int WaitOnAddressNative(nint addr, uint* compare, nuint size, uint millis);

    [LibraryImport("api-ms-win-core-synch-l1-2-0", EntryPoint = "WakeByAddressSingle")]
    private static partial void WakeByAddressSingleNative(nint addr);

    [LibraryImport("api-ms-win-core-synch-l1-2-0", EntryPoint = "WakeByAddressAll")]
    private static partial void WakeByAddressAllNative(nint addr);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int __ulock_wait(uint op, nint addr, ulong value, uint timeout);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int __ulock_wake(uint op, nint addr, ulong wakeValue);
}
