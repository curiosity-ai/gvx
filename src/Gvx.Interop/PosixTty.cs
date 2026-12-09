// fcntl(2) with a buffer argument, for F_GETPATH of the macOS host terminal
// (pkg/gvx/tty_darwin.go).
//
// Why unsafe: the call takes the address of a fixed span.

namespace Gvx.Interop;

public static unsafe partial class Posix
{
    /// <summary>
    /// fcntl(2) whose argument points to buf, such as F_GETPATH with a
    /// PATH_MAX buffer on macOS. Returns the result or the negated errno.
    /// </summary>
    public static int FcntlBuffer(int fd, int cmd, Span<byte> buf)
    {
        fixed (byte* p = buf)
        {
            return Fcntl(fd, cmd, (long)(nint)p);
        }
    }
}
