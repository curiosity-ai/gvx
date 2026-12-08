// The macOS fallocate emulation of internal/xsys/unix (gvx_darwin.go
// Fallocate), which pgalloc and hostfs use on disk-backed files: mode 0 grows
// the file with ftruncate, and FALLOC_FL_PUNCH_HOLE|FALLOC_FL_KEEP_SIZE calls
// fcntl(F_PUNCHHOLE) on whole host pages.
//
// Why unsafe: fcntl(F_PUNCHHOLE) takes a pointer to a stack struct.

using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Gvx.Interop;

public static unsafe partial class Posix
{
    internal const int DarwinEinval = 22;
    internal const int DarwinFPunchhole = 0x63;
    private const int FallocPunchKeep = 0x2 | 0x1;

    [StructLayout(LayoutKind.Sequential)]
    private struct Fpunchhole
    {
        public uint Flags;
        public uint Reserved;
        public long Offset;
        public long Length;
    }

    /// <summary>
    /// fallocate as internal/xsys/unix emulates it on macOS. Returns 0 or the
    /// negated Darwin errno. Mode 0 extends the file to off+length and never
    /// shrinks it. A hole must cover whole host pages; other ranges and modes
    /// give ENOTSUP, and the caller zeroes the range itself.
    /// </summary>
    [SupportedOSPlatform("macos")]
    public static int DarwinFallocate(int fd, int mode, long off, long length)
    {
        if (off < 0 || length <= 0)
        {
            return -DarwinEinval;
        }
        switch (mode)
        {
            case 0:
            {
                if (FstatSize(fd, out long size) is var r && r < 0)
                {
                    return r;
                }
                return off + length > size ? Ftruncate(fd, off + length) : 0;
            }
            case FallocPunchKeep:
            {
                // The page cache works on whole host pages; a partial hole
                // would discard live data of neighbouring 4 KB pages.
                long hostPage = Environment.SystemPageSize;
                if (off % hostPage != 0 || (off + length) % hostPage != 0)
                {
                    return -DarwinEnotsup;
                }
                if (FstatSize(fd, out long size) is var r && r < 0)
                {
                    return r;
                }
                if (off >= size)
                {
                    return 0;
                }
                // F_PUNCHHOLE past the end of the file must not extend it.
                var arg = new Fpunchhole { Offset = off, Length = Math.Min(length, size - off) };
                int fr = Fcntl(fd, DarwinFPunchhole, (long)(nint)(&arg));
                return fr < 0 ? fr : 0;
            }
            default:
                return -DarwinEnotsup;
        }
    }
}
