// libSystem calls that only macOS has (Go: unix.SysctlUint32 and the
// pthread_cpu_number_np trampoline of pkg/sentry/hostcpu/getcpu_darwin.go),
// and _NSGetArgv for Go's os.Args[0].
//
// Why unsafe: sysctlbyname and pthread_cpu_number_np write through pointers
// to locals.

using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Gvx.Interop;

public static unsafe partial class Posix
{
    /// <summary>
    /// sysctlbyname(name) read as a uint32 (Go: unix.SysctlUint32). Returns 0
    /// or the negated Darwin errno; a value of another size gives EIO (5), as
    /// in Go.
    /// </summary>
    [SupportedOSPlatform("macos")]
    public static int SysctlUint32(string name, out uint value)
    {
        uint v = 0;
        nuint len = 4;
        int r = sysctlbyname(name, &v, &len, null, 0);
        value = v;
        if (r == -1)
        {
            return -Marshal.GetLastPInvokeError();
        }
        return len == 4 ? 0 : -5;
    }

    /// <summary>
    /// sysctlbyname(name) read as a uint64 (Go: unix.SysctlUint64). Returns 0
    /// or the negated Darwin errno; a value of another size gives EIO (5).
    /// </summary>
    [SupportedOSPlatform("macos")]
    public static int SysctlUint64(string name, out ulong value)
    {
        ulong v = 0;
        nuint len = 8;
        int r = sysctlbyname(name, &v, &len, null, 0);
        value = v;
        if (r == -1)
        {
            return -Marshal.GetLastPInvokeError();
        }
        return len == 8 ? 0 : -5;
    }

    /// <summary>pthread_cpu_number_np: the CPU number of the calling thread. Returns 0 or a Darwin errno.</summary>
    [SupportedOSPlatform("macos")]
    public static int PthreadCpuNumber(out ulong cpu)
    {
        nuint c = 0;
        int r = pthread_cpu_number_np(&c);
        cpu = c;
        return r;
    }

    /// <summary>task_self_trap: the task port of this process, or 0 (MACH_PORT_NULL).</summary>
    [SupportedOSPlatform("macos")]
    public static uint TaskSelfTrap() => task_self_trap();

    /// <summary>
    /// mach_vm_remap(task, &amp;target, size, 0, VM_FLAGS_ANYWHERE, task, src,
    /// FALSE, &amp;cur, &amp;max, VM_INHERIT_SHARE): a shared alias of
    /// [src, src+size) at a new address. Returns the kern_return_t.
    /// </summary>
    [SupportedOSPlatform("macos")]
    public static int MachVmRemapAlias(uint task, nint src, ulong size, out ulong target)
    {
        ulong t = 0;
        int cur = 0, max = 0;
        int rc = mach_vm_remap(task, &t, size, 0, 1, task, (ulong)src, 0, &cur, &max, 0);
        target = t;
        return rc;
    }

    [LibraryImport(Libc)]
    private static partial uint task_self_trap();

    [LibraryImport(Libc)]
    private static partial int mach_vm_remap(uint targetTask, ulong* targetAddress, ulong size, ulong mask, int flags,
        uint srcTask, ulong srcAddress, int copy, int* curProtection, int* maxProtection, uint inheritance);

    /// <summary>
    /// argv[0] as the process was started (Go's os.Args[0] on darwin), read
    /// through _NSGetArgv. Null when it is unavailable.
    /// </summary>
    [SupportedOSPlatform("macos")]
    public static string? DarwinArgv0()
    {
        byte*** argvp = _NSGetArgv();
        if (argvp == null || *argvp == null || **argvp == null)
        {
            return null;
        }
        return Marshal.PtrToStringUTF8((nint)(**argvp));
    }

    [LibraryImport(Libc)]
    private static partial byte*** _NSGetArgv();

    [LibraryImport(Libc, SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int sysctlbyname(string name, void* oldp, nuint* oldlenp, void* newp, nuint newlen);

    [LibraryImport(Libc)]
    private static partial int pthread_cpu_number_np(nuint* cpu);
}
