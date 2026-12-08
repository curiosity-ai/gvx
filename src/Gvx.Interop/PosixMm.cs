// Memory management system calls for pgalloc, hostmm, and usage (Go:
// unix.Fallocate, unix.Fstat, and raw SYS_MINCORE, SYS_MADVISE, SYS_MLOCK,
// SYS_MUNLOCK, and SYS_MEMBARRIER calls).
//
// Why unsafe: the calls take raw addresses of host mappings and pointers to
// spans pinned by `fixed` for the length of the call.

using System.Runtime.InteropServices;

namespace Gvx.Interop;

public static unsafe partial class Posix
{
    /// <summary>fallocate(2) (Linux).</summary>
    public static int Fallocate(int fd, int mode, long off, long len) => (int)Ret(fallocate(fd, mode, off, len));

    /// <summary>mincore(2): one byte per host page of [addr, addr+length) into vec.</summary>
    public static int Mincore(nint addr, ulong length, Span<byte> vec)
    {
        fixed (byte* v = vec)
        {
            return (int)Ret(mincore(addr, (nuint)length, v));
        }
    }

    /// <summary>madvise(2).</summary>
    public static int Madvise(nint addr, ulong length, int advice) => (int)Ret(madvise(addr, (nuint)length, advice));

    /// <summary>mlock(2).</summary>
    public static int Mlock(nint addr, ulong length) => (int)Ret(mlock(addr, (nuint)length));

    /// <summary>munlock(2).</summary>
    public static int Munlock(nint addr, ulong length) => (int)Ret(munlock(addr, (nuint)length));

    /// <summary>membarrier(2) (Linux). Returns the result or the negated errno.</summary>
    public static long Membarrier(int cmd, uint flags) => Ret(syscall(MembarrierNr, cmd, (nint)flags, 0, 0, 0, 0));

    /// <summary>Returns st_blocks of fd (512-byte units), or the negated errno (Linux and Darwin struct stat layouts).</summary>
    public static long FstatBlocks(int fd)
    {
        if (OperatingSystem.IsMacOS())
        {
            byte* dst = stackalloc byte[256];
            int r0 = (int)Ret(RuntimeInformation.ProcessArchitecture == Architecture.X64 ? fstat_inode64(fd, dst) : fstat_darwin(fd, dst));
            // Darwin struct stat64: st_blocks follows st_size at offset 96.
            return r0 < 0 ? r0 : *(long*)(dst + 104);
        }
        Span<byte> st = stackalloc byte[256];
        int r = Fstatat(fd, "\0"u8, st, AtEmptyPath);
        if (r < 0)
        {
            return r;
        }
        // st_blocks is at offset 64 on both linux/amd64 and linux/arm64.
        return MemoryMarshal.Read<long>(st[64..]);
    }

    private const int AtEmptyPath = 0x1000;

    private static readonly long MembarrierNr = RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 324 : 283;

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int fallocate(int fd, int mode, long off, long len);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int mincore(nint addr, nuint length, byte* vec);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int madvise(nint addr, nuint length, int advice);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int mlock(nint addr, nuint length);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int munlock(nint addr, nuint length);
}
