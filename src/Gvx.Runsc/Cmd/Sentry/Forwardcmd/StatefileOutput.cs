// Ports the output file handling of runsc/cmd/sentry/forwardcmd/statefile.go
// (writeOutputFile and its helpers): "statefile --output" resolves the
// output path one component at a time without following a final symlink
// it cannot vouch for, refuses to overwrite the input, writes regular files
// through a temporary file renamed into place, and writes other files
// (devices, pipes, /proc entries) directly.

using System.Runtime.InteropServices;
using System.Text;
using Gvx.Errors;
using Gvx.Interop;
using LinuxAbi = Gvx.Abi.Linux;

namespace Gvx.Runsc.Cmd.Sentry.Forwardcmd;

/// <summary>The fields of struct stat that the output checks use.</summary>
internal readonly record struct StatefileStat(ulong Dev, ulong Ino, uint Mode, uint Uid)
{
    public bool Same(StatefileStat o) => Dev == o.Dev && Ino == o.Ino;
}

/// <summary>Go: writeOutputFile and its helpers.</summary>
internal static class StatefileOutput
{
    private const int MaxSymlinkHops = 40;
    private const int AtFdcwd = -100;
    private const uint S_IFMT = 0xF000, S_IFLNK = 0xA000, S_IFREG = 0x8000, S_IFDIR = 0x4000, S_ISVTX = 0x200;
    private const long PROC_SUPER_MAGIC = 0x9fa0;

    // Paths inside this class hold one char per byte, so link targets that
    // are not UTF-8 survive the walk as Go strings do.
    private static byte[] Z(string s)
    {
        byte[] b = new byte[s.Length + 1];
        Encoding.Latin1.GetBytes(s, b);
        return b;
    }

    private static StatefileStat Parse(ReadOnlySpan<byte> st)
    {
        bool x64 = RuntimeInformation.ProcessArchitecture == Architecture.X64;
        return new StatefileStat(MemoryMarshal.Read<ulong>(st), MemoryMarshal.Read<ulong>(st[8..]),
            MemoryMarshal.Read<uint>(st[(x64 ? 24 : 16)..]), MemoryMarshal.Read<uint>(st[(x64 ? 28 : 24)..]));
    }

    private static Errno E(long r) => Gvx.Host.HostErrno.FromResult(r);

    /// <summary>fstat with EINTR retries.</summary>
    internal static Errno Fstat(int fd, out StatefileStat st) => Fstatat(fd, "", out st, 0x1000 /* AT_EMPTY_PATH */);

    private static Errno Fstatat(int dirfd, string path, out StatefileStat st, int flags)
    {
        Span<byte> b = stackalloc byte[256];
        byte[] p = Z(path);
        while (true)
        {
            int r = Posix.Fstatat(dirfd, p, b, flags);
            if (r == -(int)Errno.EINTR)
            {
                continue;
            }
            st = r < 0 ? default : Parse(b);
            return r < 0 ? E(r) : Errno.NOERRNO;
        }
    }

    private static int Openat(int dirfd, string path, int flags, uint mode)
    {
        byte[] p = Z(path);
        while (true)
        {
            int fd = Posix.Openat(dirfd, p, flags, mode);
            if (fd != -(int)Errno.EINTR)
            {
                return fd;
            }
        }
    }

    // Go: splitParentAndBase.
    private static (string Parent, string Base, bool HasParent, bool TrailingSlash) Split(string p)
    {
        if (p.EndsWith('/'))
        {
            return ("", "", false, true);
        }
        int idx = p.LastIndexOf('/');
        if (idx < 0)
        {
            return ("", p, false, false);
        }
        return idx == 0 ? ("/", p[1..], true, false) : (p[..idx], p[(idx + 1)..], true, false);
    }

    // Go: checkStickyDirOwnership.
    private static Errno CheckSticky(StatefileStat dir, uint entryUID, int euid)
    {
        if (euid < 0)
        {
            return Errno.EACCES;
        }
        if ((dir.Mode & (S_ISVTX | 0x2)) == (S_ISVTX | 0x2) && entryUID != (uint)euid && entryUID != dir.Uid)
        {
            return Errno.EACCES;
        }
        return Errno.NOERRNO;
    }

    // Go: readlinkFD.
    private static Errno ReadlinkFD(int pathFD, out string target)
    {
        for (int size = 128; ; size *= 2)
        {
            byte[] buf = new byte[size];
            long n;
            while ((n = Posix.Readlinkat(pathFD, "\0"u8, buf)) == -(long)Errno.EINTR)
            {
            }
            if (n < 0)
            {
                target = "";
                return E(n);
            }
            if (n < size)
            {
                target = Encoding.Latin1.GetString(buf, 0, (int)n);
                return Errno.NOERRNO;
            }
        }
    }

    /// <summary>Stats path, following symbolic links (Go: os.Open then fstat).</summary>
    internal static Errno Stat(string path, out StatefileStat st) => Fstatat(AtFdcwd, Encoding.Latin1.GetString(Encoding.UTF8.GetBytes(path)), out st, 0);

    /// <summary>
    /// Writes the output to outPath (Go: writeOutputFile). writeFn writes to
    /// the open file and returns an error text or null. Returns the error
    /// text, or null on success.
    /// </summary>
    internal static string? Write(string outPath, StatefileStat inStat, Func<Stream, string?> writeFn)
    {
        int dirFD = AtFdcwd;
        Span<byte> sfs = stackalloc byte[120];
        try
        {
            string cur = Encoding.Latin1.GetString(Encoding.UTF8.GetBytes(outPath));
            for (int hop = 0; hop < MaxSymlinkHops; hop++)
            {
                (string parent, string @base, bool hasParent, bool trailingSlash) = Split(cur);
                if (trailingSlash || @base.Length == 0 || @base == "." || @base == "..")
                {
                    int fd = Openat(dirFD, cur, LinuxAbi.O_WRONLY | LinuxAbi.O_NOFOLLOW | LinuxAbi.O_CLOEXEC, 0);
                    if (fd < 0)
                    {
                        return $"error opening output: {E(fd).HostMessage()}";
                    }
                    Posix.Close(fd);
                    return $"error opening output: {Errno.EISDIR.HostMessage()}";
                }
                if (hasParent || dirFD == AtFdcwd)
                {
                    string lookupDir = hasParent ? parent : ".";
                    int next = Openat(dirFD, lookupDir, LinuxAbi.O_PATH | LinuxAbi.O_DIRECTORY | LinuxAbi.O_CLOEXEC, 0);
                    if (next < 0)
                    {
                        return $"error resolving output: {E(next).HostMessage()}";
                    }
                    if (dirFD != AtFdcwd)
                    {
                        Posix.Close(dirFD);
                    }
                    dirFD = next;
                }
                if (Fstat(dirFD, out StatefileStat dirStat) is var de && de != Errno.NOERRNO)
                {
                    return $"error statting output directory: {de.HostMessage()}";
                }
                int fr;
                while ((fr = Posix.Fstatfs(dirFD, sfs)) == -(int)Errno.EINTR)
                {
                }
                if (fr >= 0 && MemoryMarshal.Read<long>(sfs) == PROC_SUPER_MAGIC)
                {
                    return WriteDirect(dirFD, @base, 0, outPath, inStat, false, writeFn);
                }
                int pathFD = Openat(dirFD, @base, LinuxAbi.O_PATH | LinuxAbi.O_NOFOLLOW | LinuxAbi.O_CLOEXEC, 0);
                if (pathFD < 0)
                {
                    Errno pe = E(pathFD);
                    return pe == Errno.ENOENT ? WriteStagedNew(dirFD, @base, writeFn) : $"error opening output: {pe.HostMessage()}";
                }
                if (Fstat(pathFD, out StatefileStat lst) is var le && le != Errno.NOERRNO)
                {
                    Posix.Close(pathFD);
                    return $"error statting output: {le.HostMessage()}";
                }
                switch (lst.Mode & S_IFMT)
                {
                    case S_IFLNK:
                    {
                        if (CheckSticky(dirStat, lst.Uid, (int)Posix.Geteuid()) is var ce && ce != Errno.NOERRNO)
                        {
                            Posix.Close(pathFD);
                            return $"error resolving output: {ce.HostMessage()}";
                        }
                        if (Fstatat(dirFD, @base, out _, 0) is var fe && fe != Errno.NOERRNO && fe != Errno.ENOENT)
                        {
                            Posix.Close(pathFD);
                            return $"error resolving output: {fe.HostMessage()}";
                        }
                        Errno re = ReadlinkFD(pathFD, out string linkDest);
                        Posix.Close(pathFD);
                        if (re != Errno.NOERRNO)
                        {
                            return $"error reading output symlink: {re.HostMessage()}";
                        }
                        if (linkDest.Length == 0)
                        {
                            return $"error resolving output: {Errno.ENOENT.HostMessage()}";
                        }
                        cur = linkDest;
                        continue;
                    }
                    case S_IFREG:
                        Posix.Close(pathFD);
                        if (inStat.Same(lst))
                        {
                            return $"error: input and output refer to the same file: {outPath}";
                        }
                        if (CheckSticky(dirStat, lst.Uid, (int)Posix.Geteuid()) is var se && se != Errno.NOERRNO)
                        {
                            return $"error opening output: {se.HostMessage()}";
                        }
                        return WriteStagedExisting(dirFD, @base, outPath, inStat, lst, writeFn);
                    case S_IFDIR:
                        Posix.Close(pathFD);
                        return $"error opening output: {Errno.EISDIR.HostMessage()}";
                    default:
                        Posix.Close(pathFD);
                        return WriteDirect(dirFD, @base, LinuxAbi.O_NOFOLLOW, outPath, inStat, true, writeFn);
                }
            }
            return $"error resolving output: {Errno.ELOOP.HostMessage()}";
        }
        finally
        {
            if (dirFD != AtFdcwd)
            {
                Posix.Close(dirFD);
            }
        }
    }

    private static FileStream Wrap(int fd) => new(new Microsoft.Win32.SafeHandles.SafeFileHandle(fd, ownsHandle: true), FileAccess.Write, bufferSize: 0);

    // Go: writeDirectOpenat.
    private static string? WriteDirect(int dirFD, string @base, int extraFlags, string outPath, StatefileStat inStat, bool requireNonRegular, Func<Stream, string?> writeFn)
    {
        int outFD = Openat(dirFD, @base, LinuxAbi.O_WRONLY | LinuxAbi.O_CLOEXEC | extraFlags, 0);
        if (outFD < 0)
        {
            return $"error opening output: {E(outFD).HostMessage()}";
        }
        if (Fstat(outFD, out StatefileStat outStat) is var e && e != Errno.NOERRNO)
        {
            Posix.Close(outFD);
            return $"error statting output: {e.HostMessage()}";
        }
        if (inStat.Same(outStat))
        {
            Posix.Close(outFD);
            return $"error: input and output refer to the same file: {outPath}";
        }
        if (requireNonRegular && (outStat.Mode & S_IFMT) == S_IFREG)
        {
            Posix.Close(outFD);
            return $"error: output changed file type during open: {outPath}";
        }
        using FileStream f = Wrap(outFD);
        return writeFn(f);
    }

    // Go: createTempOutputAt.
    private static (FileStream? File, string Name, Errno Err) CreateTemp(int dirFD, uint mode)
    {
        for (int i = 0; i < 256; i++)
        {
            string name = ".statefile-" + Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(8));
            int fd = Openat(dirFD, name, LinuxAbi.O_CREAT | LinuxAbi.O_EXCL | LinuxAbi.O_WRONLY | LinuxAbi.O_NOFOLLOW | LinuxAbi.O_CLOEXEC, mode);
            if (fd == -(int)Errno.EEXIST)
            {
                continue;
            }
            if (fd < 0)
            {
                return (null, "", E(fd));
            }
            return (Wrap(fd), name, Errno.NOERRNO);
        }
        return (null, "", Errno.EEXIST);
    }

    // Go: writeStagedNewFile.
    private static string? WriteStagedNew(int dirFD, string @base, Func<Stream, string?> writeFn)
    {
        (FileStream? tmp, string tmpName, Errno ce) = CreateTemp(dirFD, 0x1A4 /* 0644 */);
        if (tmp is null)
        {
            return $"error creating temporary output: {(ce == Errno.EEXIST ? "file already exists" : ce.HostMessage())}";
        }
        bool keep = false;
        try
        {
            string? werr;
            using (tmp)
            {
                werr = writeFn(tmp);
            }
            if (werr is not null)
            {
                return werr;
            }
            Errno re = CommitNoReplace(dirFD, tmpName, @base);
            if (re != Errno.NOERRNO)
            {
                return $"error renaming output: {re.HostMessage()}";
            }
            keep = true;
            return null;
        }
        finally
        {
            if (!keep)
            {
                Posix.Unlinkat(dirFD, Z(tmpName), 0);
            }
        }
    }

    // Go: commitNewFileNoReplace.
    private static Errno CommitNoReplace(int dirFD, string tmpName, string @base)
    {
        byte[] t = Z(tmpName), b = Z(@base);
        int r = Posix.Renameat2(dirFD, t, dirFD, b, 1 /* RENAME_NOREPLACE */);
        if (r == 0)
        {
            return Errno.NOERRNO;
        }
        Errno e = E(r);
        if (e != Errno.ENOSYS && e != Errno.EINVAL)
        {
            return e;
        }
        int lr = Posix.Linkat(dirFD, t, dirFD, b, 0);
        if (lr == 0)
        {
            Posix.Unlinkat(dirFD, t, 0);
            return Errno.NOERRNO;
        }
        Errno le = E(lr);
        if (le != Errno.EPERM && le != Errno.EOPNOTSUPP && le != Errno.EXDEV)
        {
            return le;
        }
        Errno se = Fstatat(dirFD, @base, out _, 0x100 /* AT_SYMLINK_NOFOLLOW */);
        if (se == Errno.NOERRNO)
        {
            return Errno.EEXIST;
        }
        if (se != Errno.ENOENT)
        {
            return se;
        }
        r = Posix.Renameat2(dirFD, t, dirFD, b, 0);
        return r == 0 ? Errno.NOERRNO : E(r);
    }

    // Go: writeStagedExistingFile.
    private static string? WriteStagedExisting(int dirFD, string @base, string outPath, StatefileStat inStat, StatefileStat origStat, Func<Stream, string?> writeFn)
    {
        int probeFD = Openat(dirFD, @base, LinuxAbi.O_WRONLY | LinuxAbi.O_CREAT | LinuxAbi.O_NOFOLLOW | LinuxAbi.O_CLOEXEC, 0x1A4 /* 0644 */);
        if (probeFD < 0)
        {
            return $"error opening output: {E(probeFD).HostMessage()}";
        }
        try
        {
            if (Fstat(probeFD, out StatefileStat probe) is var pe && pe != Errno.NOERRNO)
            {
                return $"error statting output: {pe.HostMessage()}";
            }
            if ((probe.Mode & S_IFMT) != S_IFREG || !origStat.Same(probe))
            {
                return $"error: output changed during open: {outPath}";
            }
            if (inStat.Same(probe))
            {
                return $"error: input and output refer to the same file: {outPath}";
            }
            (FileStream? tmp, string tmpName, Errno ce) = CreateTemp(dirFD, 0x180 /* 0600 */);
            if (tmp is null)
            {
                return $"error creating temporary output: {(ce == Errno.EEXIST ? "file already exists" : ce.HostMessage())}";
            }
            bool keep = false;
            try
            {
                string? werr;
                using (tmp)
                {
                    int cr = Posix.Fchmod((int)tmp.SafeFileHandle.DangerousGetHandle(), probe.Mode & 0x1FF);
                    if (cr < 0)
                    {
                        return $"error setting temporary output permissions: {E(cr).HostMessage()}";
                    }
                    werr = writeFn(tmp);
                }
                if (werr is not null)
                {
                    return werr;
                }
                if (Fstatat(dirFD, @base, out StatefileStat curStat, 0x100 /* AT_SYMLINK_NOFOLLOW */) is var ve && ve != Errno.NOERRNO)
                {
                    return $"error verifying output before rename: {ve.HostMessage()}";
                }
                if (!probe.Same(curStat))
                {
                    return $"error: output changed before commit: {outPath}";
                }
                int r = Posix.Renameat2(dirFD, Z(tmpName), dirFD, Z(@base), 0);
                if (r < 0)
                {
                    return $"error renaming output: {E(r).HostMessage()}";
                }
                keep = true;
                return null;
            }
            finally
            {
                if (!keep)
                {
                    Posix.Unlinkat(dirFD, Z(tmpName), 0);
                }
            }
        }
        finally
        {
            Posix.Close(probeFD);
        }
    }
}
