// libSystem file calls for the macOS backend of pkg/sentry/fsimpl/hostfs
// (inode_unix.go, inode_darwin.go, readdir_unix.go, statfs_darwin.go,
// rename_flags_darwin.go, meta_lock_unix.go), as internal/xsys/unix makes
// them on darwin: fstatat, fstat, and fstatfs with 64-bit inodes (the
// $INODE64 symbols on x64), the *at calls, renameatx_np, fpathconf, flock,
// and directory reads through fdopendir and readdir_r.
//
// Why unsafe: the calls take pointers to spans pinned by `fixed` for the
// length of the call, and readdir_r fills a stack dirent. Paths and names
// must be NUL-terminated. Every call returns 0 (or a count) or the negated
// Darwin errno.

using System.Runtime.InteropServices;

namespace Gvx.Interop;

/// <summary>The macOS file calls of the hostfs backend. Callers check for macOS first.</summary>
public static unsafe partial class DarwinFs
{
    private const string Libc = "libc";

    private static readonly bool s_x64 = RuntimeInformation.ProcessArchitecture == Architecture.X64;

    /// <summary>sizeof(struct stat) with 64-bit inodes.</summary>
    public const int StatSize = 144;

    /// <summary>sizeof(struct statfs) with 64-bit inodes.</summary>
    public const int StatfsSize = 2168;

    /// <summary>sizeof(struct dirent) with 64-bit inodes.</summary>
    public const int DirentSize = 1048;

    private static int Ret(int r) => r == -1 ? -Marshal.GetLastPInvokeError() : r;

    private static long Ret(long r) => r == -1 ? -Marshal.GetLastPInvokeError() : r;

    /// <summary>fstatat(2) into a struct stat buffer of StatSize bytes.</summary>
    public static int Fstatat(int dirfd, ReadOnlySpan<byte> name, Span<byte> st, int flags)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(st.Length, StatSize);
        fixed (byte* n = name)
        fixed (byte* s = st)
        {
            return Ret(s_x64 ? fstatat64(dirfd, n, s, flags) : fstatat(dirfd, n, s, flags));
        }
    }

    /// <summary>fstat(2) into a struct stat buffer of StatSize bytes.</summary>
    public static int Fstat(int fd, Span<byte> st)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(st.Length, StatSize);
        fixed (byte* s = st)
        {
            return Ret(s_x64 ? fstat64(fd, s) : fstat(fd, s));
        }
    }

    /// <summary>fstatfs(2) into a struct statfs buffer of StatfsSize bytes.</summary>
    public static int Fstatfs(int fd, Span<byte> st)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(st.Length, StatfsSize);
        fixed (byte* s = st)
        {
            return Ret(s_x64 ? fstatfs64(fd, s) : fstatfs(fd, s));
        }
    }

    /// <summary>mkdirat(2).</summary>
    public static int Mkdirat(int dirfd, ReadOnlySpan<byte> name, uint mode)
    {
        fixed (byte* n = name)
        {
            return Ret(mkdirat(dirfd, n, (ushort)mode));
        }
    }

    /// <summary>unlinkat(2).</summary>
    public static int Unlinkat(int dirfd, ReadOnlySpan<byte> name, int flags)
    {
        fixed (byte* n = name)
        {
            return Ret(unlinkat(dirfd, n, flags));
        }
    }

    /// <summary>renameat(2).</summary>
    public static int Renameat(int oldDir, ReadOnlySpan<byte> oldName, int newDir, ReadOnlySpan<byte> newName)
    {
        fixed (byte* o = oldName)
        fixed (byte* n = newName)
        {
            return Ret(renameat(oldDir, o, newDir, n));
        }
    }

    /// <summary>renameatx_np(2) with RENAME_SWAP or RENAME_EXCL flags.</summary>
    public static int RenameatxNp(int oldDir, ReadOnlySpan<byte> oldName, int newDir, ReadOnlySpan<byte> newName, uint flags)
    {
        fixed (byte* o = oldName)
        fixed (byte* n = newName)
        {
            return Ret(renameatx_np(oldDir, o, newDir, n, flags));
        }
    }

    /// <summary>linkat(2).</summary>
    public static int Linkat(int oldDir, ReadOnlySpan<byte> oldName, int newDir, ReadOnlySpan<byte> newName, int flags)
    {
        fixed (byte* o = oldName)
        fixed (byte* n = newName)
        {
            return Ret(linkat(oldDir, o, newDir, n, flags));
        }
    }

    /// <summary>symlinkat(2).</summary>
    public static int Symlinkat(ReadOnlySpan<byte> target, int dirfd, ReadOnlySpan<byte> name)
    {
        fixed (byte* t = target)
        fixed (byte* n = name)
        {
            return Ret(symlinkat(t, dirfd, n));
        }
    }

    /// <summary>readlinkat(2). Returns the byte count.</summary>
    public static long Readlinkat(int dirfd, ReadOnlySpan<byte> name, Span<byte> buf)
    {
        fixed (byte* n = name)
        fixed (byte* b = buf)
        {
            return Ret((long)readlinkat(dirfd, n, b, (nuint)buf.Length));
        }
    }

    /// <summary>fchmod(2).</summary>
    public static int Fchmod(int fd, uint mode) => Ret(fchmod(fd, (ushort)mode));

    /// <summary>fchmodat(2).</summary>
    public static int Fchmodat(int dirfd, ReadOnlySpan<byte> name, uint mode, int flags)
    {
        fixed (byte* n = name)
        {
            return Ret(fchmodat(dirfd, n, (ushort)mode, flags));
        }
    }

    /// <summary>fchown(2); -1 keeps an id.</summary>
    public static int Fchown(int fd, int uid, int gid) => Ret(fchown(fd, uid, gid));

    /// <summary>fchownat(2); -1 keeps an id.</summary>
    public static int Fchownat(int dirfd, ReadOnlySpan<byte> name, int uid, int gid, int flags)
    {
        fixed (byte* n = name)
        {
            return Ret(fchownat(dirfd, n, uid, gid, flags));
        }
    }

    /// <summary>fsync(2).</summary>
    public static int Fsync(int fd) => Ret(fsync(fd));

    /// <summary>flock(2).</summary>
    public static int Flock(int fd, int op) => Ret(flock(fd, op));

    /// <summary>fpathconf(2). Returns the value or the negated errno.</summary>
    public static long Fpathconf(int fd, int name) => Ret((long)fpathconf(fd, name));

    /// <summary>utimensat(2) with a two-element timespec array.</summary>
    public static int Utimensat(int dirfd, ReadOnlySpan<byte> name, ReadOnlySpan<Timespec> times, int flags)
    {
        fixed (byte* n = name)
        fixed (Timespec* t = times)
        {
            return Ret(utimensat(dirfd, name.IsEmpty ? null : n, t, flags));
        }
    }

    /// <summary>
    /// fcntl(F_PREALLOCATE) with an fstore_t of flags, F_PEOFPOSMODE, and n
    /// bytes from the physical end of the file (allocate_darwin.go fstore).
    /// </summary>
    public static int Preallocate(int fd, uint flags, long n)
    {
        long* arg = stackalloc long[4];
        ((uint*)arg)[0] = flags;
        ((int*)arg)[1] = 3; // F_PEOFPOSMODE
        arg[1] = 0;
        arg[2] = n;
        arg[3] = 0;
        int r;
        do
        {
            r = Posix.Fcntl(fd, 42 /* F_PREALLOCATE */, (long)(nint)arg);
        }
        while (r == -4);
        return r;
    }

    /// <summary>
    /// Lists the directory fd as internal/xsys/unix Getdirentries does: a
    /// fresh descriptor from openat(fd, "."), fdopendir, and readdir_r. visit
    /// receives each raw struct dirent. fd stays open.
    /// </summary>
    public static int ReadDir<TState>(int fd, TState state, DirentVisitor<TState> visit)
    {
        int fd2 = Posix.Openat(fd, ".\0"u8, 0 /* O_RDONLY */, 0);
        if (fd2 < 0)
        {
            return fd2;
        }
        nint d = fdopendir(fd2);
        if (d == 0)
        {
            int e = -Marshal.GetLastPInvokeError();
            Posix.Close(fd2);
            return e;
        }
        try
        {
            byte* entry = stackalloc byte[DirentSize];
            while (true)
            {
                byte* result = null;
                int e = s_x64 ? readdir_r64(d, entry, &result) : readdir_r(d, entry, &result);
                if (e != 0)
                {
                    return -e;
                }
                if (result == null)
                {
                    return 0;
                }
                int r = visit(state, new ReadOnlySpan<byte>(entry, DirentSize));
                if (r != 0)
                {
                    return r;
                }
            }
        }
        finally
        {
            closedir(d);
        }
    }

    /// <summary>
    /// pthread_fchdir_np: sets the working directory of the calling thread
    /// to fd, or back to the process directory for -1. Returns 0 or the
    /// errno (internal/xsys/unix PthreadFchdir).
    /// </summary>
    public static int PthreadFchdirNp(int fd) => pthread_fchdir_np(fd) == 0 ? 0 : Marshal.GetLastPInvokeError();

    [LibraryImport(Libc, EntryPoint = "pthread_fchdir_np", SetLastError = true)]
    private static partial int pthread_fchdir_np(int fd);

    /// <summary>Receives one struct dirent; a nonzero result ends the listing with that result.</summary>
    public delegate int DirentVisitor<TState>(TState state, ReadOnlySpan<byte> dirent);

    [LibraryImport(Libc, EntryPoint = "fstatat", SetLastError = true)]
    private static partial int fstatat(int dirfd, byte* path, byte* buf, int flags);

    [LibraryImport(Libc, EntryPoint = "fstatat64", SetLastError = true)]
    private static partial int fstatat64(int dirfd, byte* path, byte* buf, int flags);

    [LibraryImport(Libc, EntryPoint = "fstat", SetLastError = true)]
    private static partial int fstat(int fd, byte* buf);

    [LibraryImport(Libc, EntryPoint = "fstat64", SetLastError = true)]
    private static partial int fstat64(int fd, byte* buf);

    [LibraryImport(Libc, EntryPoint = "fstatfs", SetLastError = true)]
    private static partial int fstatfs(int fd, byte* buf);

    [LibraryImport(Libc, EntryPoint = "fstatfs64", SetLastError = true)]
    private static partial int fstatfs64(int fd, byte* buf);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int mkdirat(int dirfd, byte* path, ushort mode);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int unlinkat(int dirfd, byte* path, int flags);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int renameat(int fromfd, byte* from, int tofd, byte* to);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int renameatx_np(int fromfd, byte* from, int tofd, byte* to, uint flags);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int linkat(int fromfd, byte* from, int tofd, byte* to, int flags);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int symlinkat(byte* target, int dirfd, byte* path);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial nint readlinkat(int dirfd, byte* path, byte* buf, nuint size);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int fchmod(int fd, ushort mode);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int fchmodat(int dirfd, byte* path, ushort mode, int flags);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int fchown(int fd, int uid, int gid);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int fchownat(int dirfd, byte* path, int uid, int gid, int flags);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int fsync(int fd);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int flock(int fd, int op);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial nint fpathconf(int fd, int name);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial int utimensat(int dirfd, byte* path, Timespec* times, int flags);

    [LibraryImport(Libc, SetLastError = true)]
    private static partial nint fdopendir(int fd);

    [LibraryImport(Libc, EntryPoint = "readdir_r")]
    private static partial int readdir_r(nint dir, byte* entry, byte** result);

    [LibraryImport(Libc, EntryPoint = "readdir_r$INODE64")]
    private static partial int readdir_r64(nint dir, byte* entry, byte** result);

    [LibraryImport(Libc)]
    private static partial int closedir(nint dir);
}
