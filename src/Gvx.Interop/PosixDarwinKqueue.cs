// libSystem kqueue calls for the macOS watcher backend of
// pkg/sentry/fsimpl/hostfs (watcher_darwin.go), as internal/xsys/unix makes
// them on darwin: kqueue(2) and kevent(2).
//
// Why unsafe: kevent takes pointers to the change and event arrays and to the
// timeout; the spans are pinned by `fixed` for the length of the call. Every
// call returns a descriptor or a count, or the negated Darwin errno.

using System.Runtime.InteropServices;

namespace Gvx.Interop;

/// <summary>The darwin struct kevent (Go: unix.Kevent_t), 32 bytes on 64-bit hosts.</summary>
[StructLayout(LayoutKind.Sequential)]
public struct KeventT
{
    public ulong Ident;
    public short Filter;
    public ushort Flags;
    public uint Fflags;
    public long Data;
    public nint Udata;
}

/// <summary>The macOS kqueue calls. Callers check for macOS first.</summary>
public static unsafe partial class DarwinKqueue
{
    private const string Libc = "libc";

    private static int Ret(int r) => r == -1 ? -Marshal.GetLastPInvokeError() : r;

    /// <summary>kqueue(2).</summary>
    public static int Kqueue() => Ret(kqueue());

    /// <summary>
    /// kevent(2): applies changes, then waits for up to events.Length events.
    /// A negative timeoutNs waits without a bound.
    /// </summary>
    public static int Kevent(int kq, ReadOnlySpan<KeventT> changes, Span<KeventT> events, long timeoutNs)
    {
        Timespec ts = new() { Sec = timeoutNs / 1_000_000_000, Nsec = timeoutNs % 1_000_000_000 };
        fixed (KeventT* c = changes)
        fixed (KeventT* e = events)
        {
            return Ret(kevent(kq, c, changes.Length, e, events.Length, timeoutNs < 0 ? null : &ts));
        }
    }

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int kqueue();

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int kevent(int kq, KeventT* changes, int nchanges, KeventT* events, int nevents, Timespec* timeout);
}
