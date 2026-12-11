// Port of pkg/hosttid (Current) and pkg/goid (Get).

using System.Runtime.InteropServices;

namespace Gvx.Interop;

/// <summary>Thread identifiers.</summary>
public static partial class HostThread
{
    [ThreadStatic]
    private static ulong t_tid;

    /// <summary>
    /// The host OS thread id of the caller (Go: hosttid.Current, which reads
    /// the runtime's m.procid). Cached per thread; managed threads never move
    /// between OS threads.
    /// </summary>
    public static ulong Current()
    {
        ulong tid = t_tid;
        if (tid == 0)
        {
            t_tid = tid = Query();
        }
        return tid;
    }

    private static ulong Query()
    {
        if (OperatingSystem.IsLinux() || OperatingSystem.IsAndroid())
        {
            return (ulong)gettid();
        }
        if (OperatingSystem.IsWindows())
        {
            return GetCurrentThreadId();
        }
        if (OperatingSystem.IsMacOS())
        {
            _ = pthread_threadid_np(0, out ulong id);
            return id;
        }
        throw new PlatformNotSupportedException();
    }

    /// <summary>
    /// A unique id for the calling thread (Go: goid.Get, the goroutine id).
    /// Managed thread ids stand in for goroutine ids.
    /// </summary>
    public static long ManagedId() => Environment.CurrentManagedThreadId;

    [LibraryImport("libc", SetLastError = false)]
    private static partial int gettid();

    [LibraryImport("kernel32")]
    private static partial uint GetCurrentThreadId();

    [LibraryImport("libSystem.dylib")]
    private static partial int pthread_threadid_np(nint thread, out ulong id);
}
