// The guard for libc syscall(3) with Linux system call numbers.
//
// A Linux number names another call, or no call, on macOS: a CI run on macOS
// arm64 died with SIGILL inside such a call, which kills the whole process.
// Apple's syscall(3) is also variadic, so its arguments do not even land in
// the registers that a fixed signature uses. Windows has no libc at all.
//
// Every Interop wrapper that passes a Linux number reaches syscall(3) through
// LinuxSys (ForkExec alone keeps its own import, because its child may run
// no managed helpers; its entry points check the host instead). Off Linux,
// LinuxSys skips the call and reports the host's ENOSYS through the libc
// convention the wrappers already read: a result of -1 with errno set.
//
// OperatingSystem.IsLinux() is a constant for the JIT and for Native AOT, so
// on Linux the guard folds away and the wrappers compile as before. Tests run
// the non-Linux branch on Linux through the NotLinuxHost type argument.
//
// Why unsafe: none; the native imports take integers.

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Gvx.Interop;

/// <summary>Says whether syscall(3) takes Linux system call numbers.</summary>
internal interface IHostOs
{
    /// <summary>True on hosts with a Linux kernel.</summary>
    static abstract bool IsLinux { get; }
}

/// <summary>The running host. Its answer is a JIT-time constant.</summary>
internal readonly struct ThisHost : IHostOs
{
    public static bool IsLinux
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => OperatingSystem.IsLinux() || OperatingSystem.IsAndroid();
    }
}

/// <summary>A host without a Linux kernel, for tests of the guard on Linux.</summary>
internal readonly struct NotLinuxHost : IHostOs
{
    public static bool IsLinux => false;
}

/// <summary>syscall(3) with Linux numbers, issued only on Linux.</summary>
internal static partial class LinuxSys
{
    /// <summary>The host's ENOSYS number: 78 on Apple hosts and FreeBSD, 38 elsewhere.</summary>
    internal static int Enosys =>
        OperatingSystem.IsMacOS() || OperatingSystem.IsMacCatalyst() || OperatingSystem.IsIOS() ||
        OperatingSystem.IsTvOS() || OperatingSystem.IsFreeBSD() ? 78 : 38;

    /// <summary>
    /// syscall(3) with a GC transition. Returns the C result: -1 with the
    /// last P/Invoke error set on failure. Off Linux the error is ENOSYS.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static long Syscall(long nr, ulong a1, ulong a2, ulong a3, ulong a4, ulong a5, ulong a6) =>
        Syscall<ThisHost>(nr, a1, a2, a3, a4, a5, a6);

    /// <summary>Syscall for the host THost; tests pass NotLinuxHost.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static long Syscall<THost>(long nr, ulong a1, ulong a2, ulong a3, ulong a4, ulong a5, ulong a6)
        where THost : struct, IHostOs
    {
        if (THost.IsLinux)
        {
            return syscall_native(nr, a1, a2, a3, a4, a5, a6);
        }
        return NotLinux();
    }

    /// <summary>
    /// syscall(3) without a GC transition. Returns the C result: -1 with errno
    /// (the last system error) set on failure. Off Linux the error is ENOSYS.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static long RawSyscall(long nr, ulong a1, ulong a2, ulong a3, ulong a4, ulong a5, ulong a6) =>
        RawSyscall<ThisHost>(nr, a1, a2, a3, a4, a5, a6);

    /// <summary>RawSyscall for the host THost; tests pass NotLinuxHost.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static long RawSyscall<THost>(long nr, ulong a1, ulong a2, ulong a3, ulong a4, ulong a5, ulong a6)
        where THost : struct, IHostOs
    {
        if (THost.IsLinux)
        {
            return syscall_raw_native(nr, a1, a2, a3, a4, a5, a6);
        }
        return NotLinuxRaw();
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static long NotLinux()
    {
        Marshal.SetLastPInvokeError(Enosys);
        return -1;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static long NotLinuxRaw()
    {
        Marshal.SetLastSystemError(Enosys);
        return -1;
    }

    // syscall(3) is variadic; on x86-64 and arm64 Linux, integer arguments
    // pass in the same registers as for a fixed signature.
    [LibraryImport("libc", EntryPoint = "syscall", SetLastError = true)]
    private static partial long syscall_native(long nr, ulong a1, ulong a2, ulong a3, ulong a4, ulong a5, ulong a6);

    [LibraryImport("libc", EntryPoint = "syscall")]
    [SuppressGCTransition]
    private static partial long syscall_raw_native(long nr, ulong a1, ulong a2, ulong a3, ulong a4, ulong a5, ulong a6);
}
