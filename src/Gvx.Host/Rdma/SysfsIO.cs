// The os and path/filepath calls of pkg/rdma (os.ReadFile, os.ReadDir,
// os.Stat, os.Lstat, os.Readlink, filepath.EvalSymlinks), with Go's
// *os.PathError text. Errors keep their errno so callers can test it the
// way Go uses errors.Is.

using System.Buffers;
using System.Runtime.InteropServices;
using System.Text;
using Gvx.Errors;
using Gvx.Interop;

namespace Gvx.Rdma;

/// <summary>An *os.PathError: "op path: errno text".</summary>
public sealed class RdmaPathException(string op, string path, Errno errno)
    : IOException($"{op} {path}: {errno.HostMessage()}")
{
    /// <summary>The errno.</summary>
    public Errno Errno { get; } = errno;
}

/// <summary>A bare syscall.Errno error.</summary>
public sealed class RdmaErrnoException(Errno errno) : IOException(errno.HostMessage())
{
    /// <summary>The errno.</summary>
    public Errno Errno { get; } = errno;
}

/// <summary>An error of pkg/rdma; wrapped errors are inner exceptions, as Go's %w.</summary>
public sealed class RdmaException(string message, Exception? inner = null) : IOException(message, inner)
{
    /// <summary>Reports whether e or an error it wraps carries errno (errors.Is).</summary>
    public static bool Is(Exception? e, Errno errno)
    {
        for (; e is not null; e = e.InnerException)
        {
            if (e is RdmaPathException { } p && p.Errno == errno)
            {
                return true;
            }
            if (e is RdmaErrnoException { } b && b.Errno == errno)
            {
                return true;
            }
        }
        return false;
    }
}

internal static class SysfsIO
{
    private const int AT_FDCWD = -100;
    private const int AT_SYMLINK_NOFOLLOW = 0x100;
    private const int O_CLOEXEC = 0x80000;
    private const uint S_IFMT = 0xf000;
    private const uint S_IFDIR = 0x4000;
    private const uint S_IFLNK = 0xa000;
    private static readonly int s_modeOffset = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? 16 : 24;

    private static byte[] CString(string s)
    {
        int n = Encoding.UTF8.GetByteCount(s);
        byte[] b = new byte[n + 1];
        Encoding.UTF8.GetBytes(s, b);
        return b;
    }

    private static Errno Err(long r) => r < 0 ? (Errno)(uint)(-r) : Errno.NOERRNO;

    private static int Open(string path)
    {
        byte[] p = CString(path);
        while (true)
        {
            int fd = Posix.Open(p, O_CLOEXEC, 0);
            if (fd >= 0)
            {
                return fd;
            }
            if (Err(fd) != Errno.EINTR)
            {
                throw new RdmaPathException("open", path, Err(fd));
            }
        }
    }

    /// <summary>os.ReadFile.</summary>
    public static byte[] ReadFile(string path)
    {
        int fd = Open(path);
        try
        {
            var w = new ArrayBufferWriter<byte>(512);
            while (true)
            {
                long n = Posix.Read(fd, w.GetSpan(4096));
                if (n < 0)
                {
                    if (Err(n) == Errno.EINTR)
                    {
                        continue;
                    }
                    throw new RdmaPathException("read", path, Err(n));
                }
                if (n == 0)
                {
                    return w.WrittenSpan.ToArray();
                }
                w.Advance((int)n);
            }
        }
        finally
        {
            Posix.Close(fd);
        }
    }

    /// <summary>os.ReadDir: the entry names, sorted.</summary>
    public static List<string> ReadDir(string dir)
    {
        int fd = Open(dir);
        try
        {
            var names = new List<string>();
            byte[] buf = new byte[8192];
            while (true)
            {
                long n = Posix.Getdents64(fd, buf);
                if (n < 0)
                {
                    if (Err(n) == Errno.EINTR)
                    {
                        continue;
                    }
                    throw new RdmaPathException("readdirent", dir, Err(n));
                }
                if (n == 0)
                {
                    break;
                }
                for (int off = 0; off < n;)
                {
                    int reclen = BitConverter.ToUInt16(buf, off + 16);
                    int nameEnd = Array.IndexOf(buf, (byte)0, off + 19, reclen - 19);
                    string name = Encoding.UTF8.GetString(buf, off + 19, nameEnd - (off + 19));
                    if (name is not "." and not "..")
                    {
                        names.Add(name);
                    }
                    off += reclen;
                }
            }
            names.Sort(GoText.CompareUtf8);
            return names;
        }
        finally
        {
            Posix.Close(fd);
        }
    }

    /// <summary>os.Stat (follow) or os.Lstat; returns the mode or throws a PathError.</summary>
    public static uint Stat(string path, bool follow)
    {
        Span<byte> st = stackalloc byte[256];
        int r = Posix.Fstatat(AT_FDCWD, CString(path), st, follow ? 0 : AT_SYMLINK_NOFOLLOW);
        if (r < 0)
        {
            throw new RdmaPathException(follow ? "stat" : "lstat", path, Err(r));
        }
        return MemoryMarshal.Read<uint>(st[s_modeOffset..]);
    }

    /// <summary>os.Readlink.</summary>
    public static string Readlink(string path)
    {
        byte[] p = CString(path);
        for (int size = 128; ; size *= 2)
        {
            byte[] buf = new byte[size];
            long n = Posix.Readlink(p, buf);
            if (n < 0)
            {
                throw new RdmaPathException("readlink", path, Err(n));
            }
            if (n < size)
            {
                return Encoding.UTF8.GetString(buf, 0, (int)n);
            }
        }
    }

    /// <summary>filepath.EvalSymlinks on Unix (walkSymlinks).</summary>
    public static string EvalSymlinks(string path)
    {
        int volLen = 0;
        if (volLen < path.Length && path[volLen] == '/')
        {
            volLen++;
        }
        string vol = path[..volLen];
        string dest = vol;
        int linksWalked = 0;
        for (int start = volLen, end = volLen; start < path.Length; start = end)
        {
            while (start < path.Length && path[start] == '/')
            {
                start++;
            }
            end = start;
            while (end < path.Length && path[end] != '/')
            {
                end++;
            }
            if (end == start)
            {
                break;
            }
            string comp = path[start..end];
            if (comp == ".")
            {
                continue;
            }
            if (comp == "..")
            {
                int r;
                for (r = dest.Length - 1; r >= volLen; r--)
                {
                    if (dest[r] == '/')
                    {
                        break;
                    }
                }
                if (r < volLen || dest[(r + 1)..] == "..")
                {
                    if (dest.Length > volLen)
                    {
                        dest += "/";
                    }
                    dest += "..";
                }
                else
                {
                    dest = dest[..r];
                }
                continue;
            }
            if (dest.Length > 0 && dest[^1] != '/')
            {
                dest += "/";
            }
            dest += comp;
            uint mode = Stat(dest, follow: false);
            if ((mode & S_IFMT) != S_IFLNK)
            {
                if ((mode & S_IFMT) != S_IFDIR && end < path.Length)
                {
                    throw new RdmaErrnoException(Errno.ENOTDIR);
                }
                continue;
            }
            linksWalked++;
            if (linksWalked > 255)
            {
                throw new RdmaException("EvalSymlinks: too many links");
            }
            string link = Readlink(dest);
            path = link + path[end..];
            if (link.Length > 0 && link[0] == '/')
            {
                dest = "/";
                end = 1;
                vol = "/";
                volLen = 1;
            }
            else
            {
                int r;
                for (r = dest.Length - 1; r >= volLen; r--)
                {
                    if (dest[r] == '/')
                    {
                        break;
                    }
                }
                dest = r < volLen ? vol : dest[..r];
                end = 0;
            }
        }
        return GoPath.Clean(dest);
    }
}
