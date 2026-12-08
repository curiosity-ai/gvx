// fstat(2) for the size of a descriptor's file on Linux and macOS, as Go's
// unix.Fstat gives st_size (pkg/gvx/shm import_linux.go and import_darwin.go).
//
// Why unsafe: the call writes the host struct stat into a stackalloc buffer.

using System.Runtime.InteropServices;

namespace Gvx.Interop;

public static unsafe partial class Posix
{
    /// <summary>
    /// The st_size of fd from fstat(2). Returns 0 or the negated host errno.
    /// Linux uses fstatat with AT_EMPTY_PATH; macOS uses fstat (fstat$INODE64
    /// on x64, as Go's 64-bit inode build does).
    /// </summary>
    public static int FstatSize(int fd, out long size)
    {
        size = 0;
        byte* st = stackalloc byte[256];
        if (OperatingSystem.IsMacOS())
        {
            int r = (int)Ret(RuntimeInformation.ProcessArchitecture == Architecture.X64 ? fstat_inode64(fd, st) : fstat_darwin(fd, st));
            if (r == 0)
            {
                // Darwin struct stat64: st_size follows dev, mode, nlink, ino,
                // uid, gid, rdev, padding, and four timespecs.
                size = *(long*)(st + 96);
            }
            return r;
        }
        const int atEmptyPath = 0x1000;
        int lr = Fstatat(fd, "\0"u8, new Span<byte>(st, 256), atEmptyPath);
        if (lr == 0)
        {
            // st_size is at offset 48 in both the amd64 and the arm64 layout.
            size = *(long*)(st + 48);
        }
        return lr;
    }

    [LibraryImport(Libc, EntryPoint = "fstat", SetLastError = true)]
    private static partial int fstat_darwin(int fd, byte* buf);

    [LibraryImport(Libc, EntryPoint = "fstat$INODE64", SetLastError = true)]
    private static partial int fstat_inode64(int fd, byte* buf);
}
