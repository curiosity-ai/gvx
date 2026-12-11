// Vectored positional I/O for pkg/sentry/hostfd and pkg/aio (Go: raw
// SYS_PREADV2 and SYS_PWRITEV2 calls through internal/xsys/unix).
//
// Linux issues the system call directly. Other hosts emulate it as gvx's
// xsys/unix does on macOS: flags other than zero fail with ENOTSUP, and an
// offset of -1 uses readv(2) or writev(2).
//
// Why unsafe: the calls take a pointer to an iovec span pinned by `fixed`.

using System.Runtime.InteropServices;

namespace Gvx.Interop;

public static unsafe partial class Posix
{
    private static readonly bool s_linux = OperatingSystem.IsLinux() || OperatingSystem.IsAndroid();
    // Computed here, not from s_x64: static initializers in other partial
    // files may not have run yet.
    private static readonly long s_nrPreadv2 = RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 327 : 286;
    private static readonly long s_nrPwritev2 = RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 328 : 287;

    // ENOTSUP in macOS numbering; Gvx.Host translates it.
    private const int DarwinEnotsup = 45;

    /// <summary>
    /// preadv2(2). The iovecs must point at pinned memory. An offset of -1
    /// reads at the file offset. Returns the count or the negated errno.
    /// </summary>
    public static long Preadv2(int fd, ReadOnlySpan<Iovec> iov, long off, int flags) => Rwv2(false, fd, iov, off, flags);

    /// <summary>pwritev2(2). See the matching Preadv2 overload.</summary>
    public static long Pwritev2(int fd, ReadOnlySpan<Iovec> iov, long off, int flags) => Rwv2(true, fd, iov, off, flags);

    /// <summary>
    /// preadv2(2) where the entries flagged in inArray hold offsets into
    /// array instead of addresses. It pins array with `fixed` for the call,
    /// which costs less than a GCHandle, and rewrites those entries to
    /// addresses.
    /// </summary>
    public static long Preadv2(int fd, Span<Iovec> iov, ReadOnlySpan<bool> inArray, byte[]? array, long off, int flags) =>
        Rwv2(false, fd, iov, inArray, array, off, flags);

    /// <summary>pwritev2(2) with array-relative entries. See the matching Preadv2 overload.</summary>
    public static long Pwritev2(int fd, Span<Iovec> iov, ReadOnlySpan<bool> inArray, byte[]? array, long off, int flags) =>
        Rwv2(true, fd, iov, inArray, array, off, flags);

    private static long Rwv2(bool write, int fd, Span<Iovec> iov, ReadOnlySpan<bool> inArray, byte[]? array, long off, int flags)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(inArray.Length, iov.Length, nameof(inArray));
        fixed (byte* a = array)
        {
            if (array is not null)
            {
                for (int i = 0; i < iov.Length; i++)
                {
                    if (inArray[i])
                    {
                        iov[i].Base += (nint)a;
                    }
                }
            }
            return Rwv2(write, fd, iov, off, flags);
        }
    }

    private static long Rwv2(bool write, int fd, ReadOnlySpan<Iovec> iov, long off, int flags)
    {
        fixed (Iovec* p = iov)
        {
            if (s_linux)
            {
                // The high half of the offset (pos_h) is unused on 64-bit hosts.
                return Ret(syscall_u(write ? s_nrPwritev2 : s_nrPreadv2, (ulong)fd, (ulong)p, (ulong)iov.Length, (ulong)off, 0, (ulong)(uint)flags));
            }
            if (flags != 0)
            {
                return -DarwinEnotsup;
            }
            if (off == -1)
            {
                return write ? Ret(writev(fd, p, iov.Length)) : Ret(readv(fd, p, iov.Length));
            }
            return write ? Ret(pwritev(fd, p, iov.Length, off)) : Ret(preadv(fd, p, iov.Length, off));
        }
    }

    [LibraryImport(Libc, SetLastError = true)]
    private static partial nint preadv(int fd, Iovec* iov, int cnt, long off);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial nint pwritev(int fd, Iovec* iov, int cnt, long off);
}
