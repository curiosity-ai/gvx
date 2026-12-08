// libSystem calls that only macOS has (Go: unix.SysctlUint32 and the
// pthread_cpu_number_np trampoline of pkg/sentry/hostcpu/getcpu_darwin.go).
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

    /// <summary>pthread_cpu_number_np: the CPU number of the calling thread. Returns 0 or a Darwin errno.</summary>
    [SupportedOSPlatform("macos")]
    public static int PthreadCpuNumber(out ulong cpu)
    {
        nuint c = 0;
        int r = pthread_cpu_number_np(&c);
        cpu = c;
        return r;
    }

    [LibraryImport(Libc, SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int sysctlbyname(string name, void* oldp, nuint* oldlenp, void* newp, nuint newlen);

    [LibraryImport(Libc)]
    private static partial int pthread_cpu_number_np(nuint* cpu);
}
