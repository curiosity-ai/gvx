// System calls for pkg/hostlockdown on Linux and macOS: syscall(2) with a
// pointer as its first argument (execve and landlock_create_ruleset), the
// file type from stat(2) or lstat(2), and setrlimit(2).
//
// Why unsafe: the calls take pointers to spans pinned by `fixed` for the
// length of the call. Paths must be NUL-terminated.

using System.Runtime.InteropServices;

namespace Gvx.Interop;

public static unsafe partial class Posix
{
    /// <summary>syscall(2) with a pointer as the first argument. Returns the result or the negated errno.</summary>
    public static long SyscallPtr1(long nr, ReadOnlySpan<byte> a1, ulong a2, ulong a3)
    {
        fixed (byte* p = a1)
        {
            return Ret(syscall_u(nr, (ulong)p, a2, a3, 0, 0, 0));
        }
    }

    /// <summary>syscall(2) with pointers as the first and second arguments of six.</summary>
    public static long SyscallPtr1(long nr, ReadOnlySpan<byte> a1, ReadOnlySpan<byte> a2)
    {
        fixed (byte* p1 = a1)
        fixed (byte* p2 = a2)
        {
            return Ret(syscall_u(nr, (ulong)p1, (ulong)p2, 0, 0, 0, 0));
        }
    }

    /// <summary>
    /// The st_mode of path from stat(2), or lstat(2) when noFollow is set.
    /// Returns 0 or the negated host errno. Linux and macOS.
    /// </summary>
    public static int StatMode(ReadOnlySpan<byte> path, bool noFollow, out uint mode)
    {
        mode = 0;
        Span<byte> st = stackalloc byte[256];
        int r;
        if (OperatingSystem.IsMacOS())
        {
            fixed (byte* p = path)
            fixed (byte* s = st)
            {
                const int atFdcwd = -2, atSymlinkNofollow = 0x20;
                r = (int)Ret(RuntimeInformation.ProcessArchitecture == Architecture.X64
                    ? fstatat_inode64(atFdcwd, p, s, noFollow ? atSymlinkNofollow : 0)
                    : fstatat_darwin(atFdcwd, p, s, noFollow ? atSymlinkNofollow : 0));
            }
            // Darwin struct stat: dev_t st_dev (4 bytes), mode_t st_mode (2 bytes).
            mode = (uint)(st[4] | (st[5] << 8));
            return r;
        }
        const int linuxAtFdcwd = -100, linuxNofollow = 0x100;
        r = Fstatat(linuxAtFdcwd, path, st, noFollow ? linuxNofollow : 0);
        // st_mode follows st_dev and st_ino on amd64 (offset 24) and st_dev,
        // st_ino on arm64 (offset 16, before st_nlink).
        int off = IsX64 ? 24 : 16;
        mode = (uint)(st[off] | (st[off + 1] << 8) | (st[off + 2] << 16) | (st[off + 3] << 24));
        return r;
    }

    /// <summary>setrlimit(2) with equal soft and hard limits. Returns 0 or the negated errno.</summary>
    public static int Setrlimit(int resource, ulong cur, ulong max)
    {
        ulong* lim = stackalloc ulong[2];
        lim[0] = cur;
        lim[1] = max;
        return (int)Ret(setrlimit(resource, lim));
    }

    [LibraryImport(Libc, EntryPoint = "fstatat", SetLastError = true)]
    private static partial int fstatat_darwin(int dirfd, byte* path, byte* buf, int flags);

    [LibraryImport(Libc, EntryPoint = "fstatat$INODE64", SetLastError = true)]
    private static partial int fstatat_inode64(int dirfd, byte* path, byte* buf, int flags);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int setrlimit(int resource, ulong* rlim);
}
