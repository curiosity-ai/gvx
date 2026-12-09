// The subset of Go's os.Root that pkg/rungvx/mount_cmd.go and mount_watch.go
// use. Go resolves each component with openat and O_NOFOLLOW; the port
// resolves components by path with lstat and readlink, following in-root
// symbolic links and refusing escapes, then acts on the resolved path. A
// concurrent rename can race the check (see docs/port/divergences.md).

using System.Runtime.InteropServices;
using System.Text;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Runsc;
using Gvx.Sdk;

namespace Gvx.Rungvx;

/// <summary>The os.FileInfo facts the rpcfs server and watcher read.</summary>
internal readonly record struct HostStat(
    bool IsDir,
    bool IsSymlink,
    bool IsRegular,
    uint Perm,
    bool Setuid,
    bool Setgid,
    bool Sticky,
    long Size,
    long MtimeNs,
    long CtimeNs,
    ulong Dev,
    ulong Ino);

/// <summary>os.Root.</summary>
internal sealed class HostRoot : IDisposable
{
    private const int MaxSymlinks = 40;

    private HostRoot(string dir) => Dir = dir;

    /// <summary>The root directory.</summary>
    public string Dir { get; }

    /// <summary>os.OpenRoot.</summary>
    public static HostRoot Open(string dir)
    {
        HostStat st = StatPath("openat", dir, dir, true);
        if (!st.IsDir)
        {
            throw new GoPathError("openat", dir, Errno.ENOTDIR);
        }
        return new HostRoot(dir);
    }

    public void Dispose()
    {
    }

    private string Full(List<string> parts) => parts.Count == 0 ? Dir : Path.Join(Dir, string.Join(Path.DirectorySeparatorChar, parts));

    /// <summary>
    /// Resolves rel inside the root. With followFinal false the last
    /// component is not followed. Throws for escapes and missing parents.
    /// </summary>
    private string Resolve(string op, string rel, bool followFinal)
    {
        var queue = new List<string>();
        foreach (string p in rel.Replace('\\', '/').Split('/'))
        {
            if (p is not "" and not ".")
            {
                queue.Add(p);
            }
        }
        if (rel.StartsWith('/') || (OperatingSystem.IsWindows() && Rungvx.HasWindowsDriveDesignator(rel)))
        {
            throw new IOException($"{op} {rel}: path escapes from parent");
        }
        var parts = new List<string>();
        int links = 0;
        while (queue.Count > 0)
        {
            string name = queue[0];
            queue.RemoveAt(0);
            if (name == "..")
            {
                if (parts.Count == 0)
                {
                    throw new IOException($"{op} {rel}: path escapes from parent");
                }
                parts.RemoveAt(parts.Count - 1);
                continue;
            }
            bool last = queue.Count == 0;
            parts.Add(name);
            if (last && !followFinal)
            {
                break;
            }
            string full = Full(parts);
            HostStat st;
            try
            {
                st = StatPath(op, rel, full, false);
            }
            catch (GoPathError e) when (e.Err == Errno.ENOENT && last)
            {
                break;
            }
            if (st.IsSymlink)
            {
                if (++links > MaxSymlinks)
                {
                    throw new GoPathError(op, rel, Errno.ELOOP);
                }
                string target = ReadlinkPath(op, rel, full);
                if (target.StartsWith('/') || (OperatingSystem.IsWindows() && (target.StartsWith('\\') || Rungvx.HasWindowsDriveDesignator(target))))
                {
                    throw new IOException($"{op} {rel}: path escapes from parent");
                }
                parts.RemoveAt(parts.Count - 1);
                var spliced = new List<string>();
                foreach (string p in target.Replace('\\', '/').Split('/'))
                {
                    if (p is not "" and not ".")
                    {
                        spliced.Add(p);
                    }
                }
                queue.InsertRange(0, spliced);
                continue;
            }
            if (!last && !st.IsDir)
            {
                throw new GoPathError(op, rel, Errno.ENOTDIR);
            }
        }
        return Full(parts);
    }

    private static byte[] Z(string s) => Encoding.UTF8.GetBytes(s + "\0");

    private static void Check(string op, string name, long r)
    {
        if (r < 0)
        {
            throw new GoPathError(op, name, Gvx.Host.HostErrno.FromResult((int)r));
        }
    }

    // Unix struct stat: st_ino at 8 everywhere; st_ctim follows st_mtim.
    private static HostStat StatPath(string op, string name, string full, bool follow)
    {
        if (OperatingSystem.IsWindows())
        {
            return WinStat(op, name, full, follow);
        }
        UnixHostAbi abi = UnixHostAbi.Host;
        Span<byte> st = stackalloc byte[UnixHostAbi.StatBufferSize];
        Check(op, name, abi.Fstatat(abi.AtFdcwd, Z(full), st, follow ? 0 : abi.AtSymlinkNofollow));
        uint m = abi.Mode(st);
        uint fmt = m & 0xF000;
        ulong dev = abi.Darwin ? (ulong)(long)MemoryMarshal.Read<int>(st) : MemoryMarshal.Read<ulong>(st);
        return new HostStat(fmt == 0x4000, fmt == 0xA000, fmt == 0x8000, m & 0x1FF, (m & 0x800) != 0, (m & 0x400) != 0, (m & 0x200) != 0,
            MemoryMarshal.Read<long>(st[abi.SizeOffset..]), Ns(st, abi.MtimOffset), Ns(st, abi.MtimOffset + 16), dev, MemoryMarshal.Read<ulong>(st[8..]));
    }

    private static long Ns(ReadOnlySpan<byte> st, int off) =>
        MemoryMarshal.Read<long>(st[off..]) * 1_000_000_000 + MemoryMarshal.Read<long>(st[(off + 8)..]);

    private static HostStat WinStat(string op, string name, string full, bool follow)
    {
        FileSystemInfo fi = Directory.Exists(full) ? new DirectoryInfo(full) : new FileInfo(full);
        if (!fi.Exists && fi.LinkTarget is null)
        {
            throw new GoPathError(op, name, Errno.ENOENT);
        }
        if (follow && fi.LinkTarget is not null)
        {
            fi = fi.ResolveLinkTarget(true) ?? fi;
        }
        bool link = fi.LinkTarget is not null;
        bool dir = !link && (fi.Attributes & FileAttributes.Directory) != 0;
        uint perm = link ? 0x1FFu : (fi.Attributes & FileAttributes.ReadOnly) != 0 ? 0x124u : 0x1B6u;
        if (dir)
        {
            perm |= 0x49;
        }
        long mt = (fi.LastWriteTimeUtc - DateTime.UnixEpoch).Ticks * 100;
        long size = fi is FileInfo f && !link && !dir ? f.Length : 0;
        return new HostStat(dir, link, !dir && !link, perm, false, false, false, size, mt, mt, 0, 0);
    }

    private static string ReadlinkPath(string op, string name, string full)
    {
        if (OperatingSystem.IsWindows())
        {
            return new FileInfo(full).LinkTarget ?? throw new GoPathError(op, name, Errno.EINVAL);
        }
        byte[] buf = new byte[4096];
        long n = OperatingSystem.IsMacOS() ? DarwinFs.Readlinkat(-2, Z(full), buf) : Posix.Readlinkat(-100, Z(full), buf);
        Check("readlinkat", name, n);
        return Encoding.UTF8.GetString(buf, 0, (int)n);
    }

    /// <summary>Root.Lstat.</summary>
    public HostStat Lstat(string rel) => StatPath("statat", rel, Resolve("statat", rel, false), false);

    /// <summary>Root.Readlink.</summary>
    public string Readlink(string rel) => ReadlinkPath("readlinkat", rel, Resolve("readlinkat", rel, false));

    /// <summary>The names in directory rel (Root.Open plus File.ReadDir).</summary>
    public List<string> ReadDirNames(string rel)
    {
        string full = Resolve("openat", rel, true);
        HostStat st = StatPath("openat", rel, full, true);
        if (!st.IsDir)
        {
            throw new GoPathError("readdirent", rel, Errno.ENOTDIR);
        }
        var names = new List<string>();
        try
        {
            foreach (string e in Directory.EnumerateFileSystemEntries(full))
            {
                names.Add(Path.GetFileName(e));
            }
        }
        catch (UnauthorizedAccessException)
        {
            throw new GoPathError("openat", rel, Errno.EACCES);
        }
        return names;
    }

    /// <summary>Root.Open plus ReadAt: the bytes read and whether the read hit end of file.</summary>
    public int ReadAt(string rel, Span<byte> buf, long off, out bool eof)
    {
        string full = Resolve("openat", rel, true);
        using FileStream f = OpenStream(rel, full, FileMode.Open, FileAccess.Read, 0);
        int n = 0;
        eof = false;
        while (n < buf.Length)
        {
            int k = RandomAccess.Read(f.SafeFileHandle, buf[n..], off + n);
            if (k == 0)
            {
                eof = true;
                break;
            }
            n += k;
        }
        return n;
    }

    /// <summary>Root.OpenFile(O_WRONLY) plus WriteAt.</summary>
    public long WriteAt(string rel, ReadOnlySpan<byte> data, long off)
    {
        string full = Resolve("openat", rel, true);
        using FileStream f = OpenStream(rel, full, FileMode.Open, FileAccess.Write, 0);
        RandomAccess.Write(f.SafeFileHandle, data, off);
        return data.Length;
    }

    /// <summary>Root.OpenFile(O_WRONLY) plus Truncate.</summary>
    public void Truncate(string rel, long size)
    {
        string full = Resolve("openat", rel, true);
        using FileStream f = OpenStream(rel, full, FileMode.Open, FileAccess.Write, 0);
        if (size < 0)
        {
            throw new GoPathError("truncate", rel, Errno.EINVAL);
        }
        f.SetLength(size);
    }

    /// <summary>Root.OpenFile(O_CREATE|O_RDWR[|O_EXCL], perm) and Close.</summary>
    public void Create(string rel, bool excl, uint perm)
    {
        string full = Resolve("openat", rel, !excl);
        using FileStream f = OpenStream(rel, full, excl ? FileMode.CreateNew : FileMode.OpenOrCreate, FileAccess.ReadWrite, perm);
    }

    private static FileStream OpenStream(string rel, string full, FileMode mode, FileAccess access, uint perm)
    {
        if (!OperatingSystem.IsWindows())
        {
            UnixHostAbi abi = UnixHostAbi.Host;
            int flags = (access == FileAccess.Read ? abi.ORdonly : access == FileAccess.Write ? 1 : abi.ORdwr) | abi.OCloexec;
            if (mode is FileMode.CreateNew or FileMode.OpenOrCreate)
            {
                flags |= abi.OCreat;
            }
            if (mode == FileMode.CreateNew)
            {
                flags |= abi.OExcl;
            }
            int fd = Posix.Openat(abi.AtFdcwd, Z(full), flags, perm);
            Check("openat", rel, fd);
            var h = new Microsoft.Win32.SafeHandles.SafeFileHandle(fd, true);
            try
            {
                return new FileStream(h, access, 1);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
            {
                h.Dispose();
                throw new GoPathError("read", rel, Errno.EISDIR);
            }
        }
        try
        {
            return new FileStream(full, mode, access, FileShare.ReadWrite | FileShare.Delete, 1);
        }
        catch (FileNotFoundException)
        {
            throw new GoPathError("openat", rel, Errno.ENOENT);
        }
        catch (DirectoryNotFoundException)
        {
            throw new GoPathError("openat", rel, Errno.ENOENT);
        }
    }

    /// <summary>Root.OpenFile(O_CREATE|O_WRONLY|O_TRUNC, perm).</summary>
    public FileStream OpenTruncWrite(string rel, uint perm)
    {
        string full = Resolve("openat", rel, true);
        FileStream f = OpenStream(rel, full, FileMode.OpenOrCreate, FileAccess.Write, perm);
        f.SetLength(0);
        return f;
    }

    /// <summary>Root.Link.</summary>
    public void Link(string oldRel, string newRel)
    {
        string from = Resolve("linkat", oldRel, false);
        string to = Resolve("linkat", newRel, false);
        if (OperatingSystem.IsWindows())
        {
            throw new GoPathError("linkat", oldRel, Errno.EOPNOTSUPP);
        }
        Check("linkat", oldRel, OperatingSystem.IsMacOS() ? DarwinFs.Linkat(-2, Z(from), -2, Z(to), 0) : Posix.Linkat(-100, Z(from), -100, Z(to), 0));
    }

    /// <summary>Root.Mkdir.</summary>
    public void Mkdir(string rel, uint perm)
    {
        string full = Resolve("mkdirat", rel, false);
        if (OperatingSystem.IsWindows())
        {
            if (Path.Exists(full))
            {
                throw new GoPathError("mkdirat", rel, Errno.EEXIST);
            }
            Directory.CreateDirectory(full);
            return;
        }
        Check("mkdirat", rel, OperatingSystem.IsMacOS() ? DarwinFs.Mkdirat(-2, Z(full), perm) : Posix.Mkdirat(-100, Z(full), perm));
    }

    /// <summary>Root.Remove: unlink, then rmdir, keeping the unlink error unless rmdir says more.</summary>
    public void Remove(string rel)
    {
        string full = Resolve("unlinkat", rel, false);
        if (OperatingSystem.IsWindows())
        {
            if (Directory.Exists(full) && new DirectoryInfo(full).LinkTarget is null)
            {
                if (Directory.EnumerateFileSystemEntries(full).Any())
                {
                    throw new GoPathError("unlinkat", rel, Errno.ENOTEMPTY);
                }
                Directory.Delete(full);
            }
            else if (File.Exists(full) || new FileInfo(full).LinkTarget is not null)
            {
                File.Delete(full);
            }
            else
            {
                throw new GoPathError("unlinkat", rel, Errno.ENOENT);
            }
            return;
        }
        UnixHostAbi abi = UnixHostAbi.Host;
        byte[] z = Z(full);
        int e = abi.Unlinkat(abi.AtFdcwd, z, 0);
        if (e == 0)
        {
            return;
        }
        int removeDir = abi.Darwin ? 0x80 : 0x200;
        int e1 = abi.Unlinkat(abi.AtFdcwd, z, removeDir);
        if (e1 == 0)
        {
            return;
        }
        if (Gvx.Host.HostErrno.FromResult(e1) != Errno.ENOTDIR)
        {
            e = e1;
        }
        Check("unlinkat", rel, e);
    }

    /// <summary>Root.Rename.</summary>
    public void Rename(string oldRel, string newRel)
    {
        string from = Resolve("renameat", oldRel, false);
        string to = Resolve("renameat", newRel, false);
        if (OperatingSystem.IsWindows())
        {
            if (Directory.Exists(from))
            {
                Directory.Move(from, to);
            }
            else
            {
                File.Move(from, to, true);
            }
            return;
        }
        Check("renameat", oldRel, OperatingSystem.IsMacOS() ? DarwinFs.Renameat(-2, Z(from), -2, Z(to)) : Posix.Renameat2(-100, Z(from), -100, Z(to), 0));
    }

    /// <summary>Root.Chmod (follows symbolic links).</summary>
    public void Chmod(string rel, uint mode)
    {
        string full = Resolve("fchmodat", rel, true);
        if (OperatingSystem.IsWindows())
        {
            var fi = new FileInfo(full);
            fi.Attributes = (mode & 0x80) == 0 ? fi.Attributes | FileAttributes.ReadOnly : fi.Attributes & ~FileAttributes.ReadOnly;
            return;
        }
        Check("fchmodat", rel, OperatingSystem.IsMacOS() ? DarwinFs.Fchmodat(-2, Z(full), mode, 0) : Posix.Fchmodat(-100, Z(full), mode));
    }

    /// <summary>Root.Chtimes; a null time leaves that time unchanged (UTIME_OMIT).</summary>
    public void Chtimes(string rel, long? atimeNs, long? mtimeNs)
    {
        string full = Resolve("utimensat", rel, true);
        if (OperatingSystem.IsWindows())
        {
            if (atimeNs is long a)
            {
                File.SetLastAccessTimeUtc(full, DateTime.UnixEpoch.AddTicks(a / 100));
            }
            if (mtimeNs is long m)
            {
                File.SetLastWriteTimeUtc(full, DateTime.UnixEpoch.AddTicks(m / 100));
            }
            return;
        }
        const long utimeOmit = (1L << 30) - 2;
        Span<Timespec> ts = stackalloc Timespec[2];
        ts[0] = atimeNs is long at ? Ts(at) : new Timespec { Nsec = utimeOmit };
        ts[1] = mtimeNs is long mt ? Ts(mt) : new Timespec { Nsec = utimeOmit };
        Check("utimensat", rel, OperatingSystem.IsMacOS() ? DarwinFs.Utimensat(-2, Z(full), ts, 0) : Posix.Utimensat(-100, Z(full), ts, 0));
    }

    private static Timespec Ts(long ns)
    {
        long sec = Math.DivRem(ns, 1_000_000_000, out long rem);
        if (rem < 0)
        {
            sec--;
            rem += 1_000_000_000;
        }
        return new Timespec { Sec = sec, Nsec = rem };
    }

    /// <summary>Root.Symlink.</summary>
    public void Symlink(string target, string rel)
    {
        string full = Resolve("symlinkat", rel, false);
        if (OperatingSystem.IsWindows())
        {
            File.CreateSymbolicLink(full, target);
            return;
        }
        Check("symlinkat", rel, OperatingSystem.IsMacOS() ? DarwinFs.Symlinkat(Z(target), -2, Z(full)) : Posix.Symlinkat(Z(target), -100, Z(full)));
    }
}
