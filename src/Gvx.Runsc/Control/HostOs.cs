// The parts of Go's os and path/filepath packages that pkg/gvx/control uses,
// on Linux, macOS, and Windows: environment lookups, os.UserCacheDir,
// os.TempDir, os.Geteuid, host path rules, and the Unix file calls of
// endpoint_unix.go with Go's *PathError text.

using System.Text;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Runsc;

namespace Gvx.GvxControl;

/// <summary>Go os helpers for the control endpoint code.</summary>
internal static class HostOs
{
    public static string Getenv(string key) => Environment.GetEnvironmentVariable(key) ?? "";

    /// <summary>os.Geteuid (-1 on Windows).</summary>
    public static int Geteuid() => Posix.Geteuid();

    /// <summary>os.UserCacheDir on the host.</summary>
    public static string UserCacheDir()
    {
        string dir;
        if (OperatingSystem.IsWindows())
        {
            dir = Getenv("LocalAppData");
            if (dir.Length == 0)
            {
                throw new RunscException("%LocalAppData% is not defined");
            }
            return dir;
        }
        if (OperatingSystem.IsMacOS() || OperatingSystem.IsIOS())
        {
            dir = Getenv("HOME");
            if (dir.Length == 0)
            {
                throw new RunscException("$HOME is not defined");
            }
            return dir + "/Library/Caches";
        }
        dir = Getenv("XDG_CACHE_HOME");
        if (dir.Length == 0)
        {
            dir = Getenv("HOME");
            if (dir.Length == 0)
            {
                throw new RunscException("neither $XDG_CACHE_HOME nor $HOME are defined");
            }
            return dir + "/.cache";
        }
        if (!dir.StartsWith('/'))
        {
            throw new RunscException("path in $XDG_CACHE_HOME is relative");
        }
        return dir;
    }

    /// <summary>os.TempDir on the host.</summary>
    public static string TempDir()
    {
        if (OperatingSystem.IsWindows())
        {
            string d = Path.GetTempPath();
            if (d.Length > 3 && d[^1] == '\\' && d[^2] != ':')
            {
                d = d[..^1];
            }
            return d;
        }
        string dir = Getenv("TMPDIR");
        if (dir.Length == 0)
        {
            dir = OperatingSystem.IsAndroid() ? "/data/local/tmp" : "/tmp";
        }
        return dir;
    }

    /// <summary>filepath.Join on the host.</summary>
    public static string Join(params ReadOnlySpan<string> elems) =>
        OperatingSystem.IsWindows() ? GoPathWindows.Join(elems) : GoPath.Join(elems);

    /// <summary>filepath.Clean on the host.</summary>
    public static string Clean(string p) => OperatingSystem.IsWindows() ? GoPathWindows.Clean(p) : GoPath.Clean(p);

    /// <summary>filepath.Dir on the host.</summary>
    public static string Dir(string p) => OperatingSystem.IsWindows() ? GoPathWindows.Dir(p) : FilepathDirUnix(p);

    // filepath.Dir on Unix: the path up to the last separator, cleaned.
    private static string FilepathDirUnix(string p)
    {
        int i = p.LastIndexOf('/');
        string dir = GoPath.Clean(p[..(i + 1)]);
        return dir;
    }

    public static byte[] CString(string s)
    {
        int n = Encoding.UTF8.GetByteCount(s);
        byte[] b = new byte[n + 1];
        Encoding.UTF8.GetBytes(s, b);
        return b;
    }


    /// <summary>The text of a host errno as Go's syscall.Errno prints it.</summary>
    public static string ErrText(int hostErrno) => HostErrno.FromHost(hostErrno).HostMessage();

    /// <summary>A Go *os.PathError.</summary>
    public static RunscException PathError(string op, string path, int hostErrno) =>
        Wrap(new GoPathError(op, path, HostErrno.FromHost(hostErrno)));

    private static RunscException Wrap(GoPathError pe) => new(pe.Message, pe);

    /// <summary>File type and permission bits of Go's os.FileMode, from st_mode.</summary>
    public readonly record struct UnixInfo(uint StMode, uint Uid)
    {
        public bool IsDir => (StMode & 0xF000) == 0x4000;

        public bool IsSymlink => (StMode & 0xF000) == 0xA000;

        public bool IsSocket => (StMode & 0xF000) == 0xC000;

        public bool Sticky => (StMode & 0x200) != 0;

        public uint Perm => StMode & 0x1FF;
    }

    /// <summary>os.Lstat or os.Stat on Unix; returns 0 or the host errno.</summary>
    public static int Stat(string path, bool follow, out UnixInfo info)
    {
        int r = Posix.StatOwner(CString(path), !follow, out uint mode, out uint uid);
        info = new UnixInfo(mode, uid);
        return r < 0 ? -r : 0;
    }

    /// <summary>os.MkdirAll on Unix.</summary>
    public static void MkdirAll(string path, uint perm)
    {
        if (Stat(path, true, out UnixInfo dir) == 0)
        {
            if (dir.IsDir)
            {
                return;
            }
            throw Wrap(new GoPathError("mkdir", path, Errno.ENOTDIR));
        }
        int i = path.Length;
        while (i > 0 && path[i - 1] == '/')
        {
            i--;
        }
        int j = i;
        while (j > 0 && path[j - 1] != '/')
        {
            j--;
        }
        if (j > 1)
        {
            MkdirAll(path[..(j - 1)], perm);
        }
        int r = Posix.MkdirPath(CString(path), perm);
        if (r < 0)
        {
            if (Stat(path, false, out UnixInfo d) == 0 && d.IsDir)
            {
                return;
            }
            throw PathError("mkdir", path, -r);
        }
    }

    /// <summary>os.Remove on Unix: unlink, then rmdir, with Go's choice of error.</summary>
    public static RunscException? Remove(string path)
    {
        byte[] p = CString(path);
        int e = Posix.UnlinkPath(p);
        if (e >= 0)
        {
            return null;
        }
        int e1 = Posix.RmdirPath(p);
        if (e1 >= 0)
        {
            return null;
        }
        int chosen = HostErrno.FromHost(-e1) != Errno.ENOTDIR ? -e1 : -e;
        return PathError("remove", path, chosen);
    }

    /// <summary>Whether e is a missing-file error (errors.Is(err, os.ErrNotExist)).</summary>
    public static bool IsNotExist(Exception? e) => RunscException.ErrnoOf(e) == Errno.ENOENT || e is FileNotFoundException or DirectoryNotFoundException ||
        (e?.InnerException is { } inner && IsNotExist(inner));

    /// <summary>os.Chmod on Unix.</summary>
    public static RunscException? Chmod(string path, uint mode)
    {
        int r = Posix.ChmodPath(CString(path), mode);
        return r < 0 ? PathError("chmod", path, -r) : null;
    }

    /// <summary>os.OpenFile(path, O_WRONLY|O_CREATE|O_EXCL, perm) on Unix; returns the descriptor.</summary>
    public static int CreateExclusive(string path, uint perm)
    {
        int flags = OperatingSystem.IsMacOS()
            ? 0x1 | 0x200 | 0x800 | 0x1000000 // O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC
            : 0x1 | 0x40 | 0x80 | 0x80000;
        int fd = Posix.Open(CString(path), flags, perm);
        if (fd < 0)
        {
            throw PathError("open", path, -fd);
        }
        return fd;
    }

    /// <summary>File.WriteString on a descriptor.</summary>
    public static void WriteAll(int fd, string path, ReadOnlySpan<byte> data)
    {
        while (!data.IsEmpty)
        {
            long n = Posix.Write(fd, data);
            if (n < 0)
            {
                if (-n == 4)
                {
                    continue;
                }
                throw PathError("write", path, (int)-n);
            }
            data = data[(int)n..];
        }
    }
}
