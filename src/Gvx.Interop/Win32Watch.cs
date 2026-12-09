// Windows calls of the hostfs ReadDirectoryChangesW watcher
// (pkg/sentry/fsimpl/hostfs/watcher_windows.go): a private I/O completion
// port, overlapped ReadDirectoryChangesW calls, and the native memory that
// the kernel owns while a call is outstanding.
//
// Every call returns 0 or the Win32 error code.
//
// Why unsafe: ReadDirectoryChangesW writes into a buffer and an OVERLAPPED
// record until its completion packet arrives, after the call returns, so
// both live in native memory at fixed addresses; GetQueuedCompletionStatus
// returns the OVERLAPPED pointer of the packet.

using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Gvx.Interop;

/// <summary>Thin wrappers over kernel32 for the Windows hostfs watcher.</summary>
[SupportedOSPlatform("windows")]
public static unsafe partial class Win32Watch
{
    private const string Kernel32 = "kernel32";

    /// <summary>The size of an OVERLAPPED record.</summary>
    public const int OverlappedSize = 32;

    private static int Err(bool ok) => ok ? 0 : Marshal.GetLastPInvokeError();

    /// <summary>A new completion port for one concurrent thread.</summary>
    public static int CreatePort(out nint port)
    {
        nint p = CreateIoCompletionPort(-1, 0, 0, 1);
        port = p;
        return p == 0 ? Marshal.GetLastPInvokeError() : 0;
    }

    /// <summary>Associates handle with port under key.</summary>
    public static int Associate(nint handle, nint port, nuint key) =>
        Err(CreateIoCompletionPort(handle, port, key, 0) != 0);

    /// <summary>
    /// GetQueuedCompletionStatus with an infinite wait. overlapped is 0 when
    /// no packet was dequeued; err is the error of the packet or of the call.
    /// </summary>
    public static int Dequeue(nint port, out uint count, out nuint key, out nint overlapped)
    {
        uint n = 0;
        nuint k = 0;
        void* ov = null;
        int err = Err(GetQueuedCompletionStatus(port, &n, &k, &ov, 0xFFFFFFFF) != 0);
        count = n;
        key = k;
        overlapped = (nint)ov;
        return err;
    }

    /// <summary>Posts an empty packet that wakes a dequeuing thread.</summary>
    public static int PostEmpty(nint port) => Err(PostQueuedCompletionStatus(port, 0, 0, null) != 0);

    /// <summary>Allocates zeroed native memory that the kernel may own across calls.</summary>
    public static nint Alloc(int size) => (nint)NativeMemory.AllocZeroed((nuint)size);

    /// <summary>Frees memory from Alloc.</summary>
    public static void Free(nint p) => NativeMemory.Free((void*)p);

    /// <summary>Zeroes an OVERLAPPED record from Alloc.</summary>
    public static void ClearOverlapped(nint ov) => new Span<byte>((void*)ov, OverlappedSize).Clear();

    /// <summary>ReadDirectoryChangesW on h, overlapped, without the subtree, into buf.</summary>
    public static int ReadDirectoryChanges(nint h, nint buf, uint size, uint filter, nint overlapped) =>
        Err(ReadDirectoryChangesW(h, (void*)buf, size, 0, filter, null, (void*)overlapped, null) != 0);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial nint CreateIoCompletionPort(nint handle, nint existing, nuint key, uint threads);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int GetQueuedCompletionStatus(nint port, uint* count, nuint* key, void** overlapped, uint timeout);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int PostQueuedCompletionStatus(nint port, uint count, nuint key, void* overlapped);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int ReadDirectoryChangesW(nint h, void* buf, uint size, int subtree, uint filter, uint* returned, void* overlapped, void* completion);
}
