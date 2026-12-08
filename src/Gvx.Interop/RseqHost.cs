// Host side of pkg/sentry/platform/systrap/rseqarea/rseqarea_cgo_xplat.go.

using System.Runtime.InteropServices;

namespace Gvx.Interop;

/// <summary>Finds the rseq area that glibc registered for the calling thread.</summary>
public static partial class RseqHost
{
    private static readonly nint s_offsetSym;
    private static readonly nint s_sizeSym;
    private static readonly nint s_pthreadSizeSym;

    static RseqHost()
    {
        if (!OperatingSystem.IsLinux() || !NativeLibrary.TryLoad("libc.so.6", out nint libc))
        {
            return;
        }
        // glibc 2.35 and later export these; other C libraries do not.
        if (NativeLibrary.TryGetExport(libc, "__rseq_offset", out nint off) &&
            NativeLibrary.TryGetExport(libc, "__rseq_size", out nint size))
        {
            s_offsetSym = off;
            s_sizeSym = size;
        }
        // libthread_db reads sizeof(struct pthread) from this symbol.
        if (NativeLibrary.TryGetExport(libc, "_thread_db_sizeof_pthread", out nint ps))
        {
            s_pthreadSizeSym = ps;
        }
    }

    /// <summary>
    /// Returns the address and size of the calling thread's rseq area, or
    /// (0, 0) when the C library registers none. Like Go's cgo version, this
    /// adds __rseq_offset to the thread pointer.
    /// </summary>
    /// <remarks>
    /// .NET cannot read the thread pointer register. glibc's thread pointer is
    /// pthread_self() on x86-64, where the TCB comes first, and
    /// pthread_self() + sizeof(struct pthread) on arm64, where it comes last.
    /// </remarks>
    public static (ulong Area, uint Size) Thread()
    {
        if (s_sizeSym == 0)
        {
            return (0, 0);
        }
        uint size = (uint)Marshal.ReadInt32(s_sizeSym);
        if (size == 0)
        {
            return (0, 0);
        }
        long offset = Marshal.ReadInt64(s_offsetSym);
        ulong tp = (ulong)pthread_self();
        switch (RuntimeInformation.ProcessArchitecture)
        {
            case Architecture.X64:
                break;
            case Architecture.Arm64 when s_pthreadSizeSym != 0:
                tp += (uint)Marshal.ReadInt32(s_pthreadSizeSym);
                break;
            default:
                return (0, 0);
        }
        return ((ulong)((long)tp + offset), size);
    }

    [LibraryImport("libc", EntryPoint = "pthread_self")]
    private static partial nint pthread_self();
}
