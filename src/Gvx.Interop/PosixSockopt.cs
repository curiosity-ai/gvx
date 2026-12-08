// libc socket option and socket name calls for the host-backed link
// endpoints (pkg/tcpip/link/fdbased and tun). Results are the call result or
// the negated errno, as elsewhere in Posix.

using System.Runtime.InteropServices;

namespace Gvx.Interop;

public static unsafe partial class Posix
{
    /// <summary>setsockopt(2) with val as the option bytes.</summary>
    public static int Setsockopt(int fd, int level, int name, ReadOnlySpan<byte> val)
    {
        fixed (byte* p = val)
        {
            return (int)Ret(setsockopt(fd, level, name, p, (uint)val.Length));
        }
    }

    /// <summary>getsockopt(2). On success len holds the option length.</summary>
    public static int Getsockopt(int fd, int level, int name, Span<byte> val, out int len)
    {
        uint l = (uint)val.Length;
        int r;
        fixed (byte* p = val)
        {
            r = (int)Ret(getsockopt(fd, level, name, p, &l));
        }
        len = (int)l;
        return r;
    }

    /// <summary>getsockname(2). On success len holds the address length, which may exceed addr.</summary>
    public static int Getsockname(int fd, Span<byte> addr, out int len)
    {
        uint l = (uint)addr.Length;
        int r;
        fixed (byte* p = addr)
        {
            r = (int)Ret(getsockname(fd, p, &l));
        }
        len = (int)l;
        return r;
    }

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int setsockopt(int fd, int level, int name, byte* val, uint len);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int getsockopt(int fd, int level, int name, byte* val, uint* len);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int getsockname(int fd, byte* addr, uint* len);
}
