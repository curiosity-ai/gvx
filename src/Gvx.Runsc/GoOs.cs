// The parts of Go's os package that runsc/cgroup and runsc/specutils use on
// Linux (os.ReadFile, os.OpenFile, os.Stat, os.Lstat, os.Mkdir,
// os.MkdirAll, os.Readlink, unix.Rmdir), with Go's error text: an
// *os.PathError prints "op path: errno text", where the errno text is Go's
// syscall.Errno string.

using System.Buffers;
using System.Runtime.InteropServices;
using System.Text;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using LinuxAbi = Gvx.Abi.Linux;

namespace Gvx.Runsc;

/// <summary>A Go error with a message and an optional wrapped cause (fmt.Errorf with %w).</summary>
public class RunscException(string message, Exception? inner = null) : Exception(message, inner)
{
    /// <summary>errors.Is: whether e or an error it wraps is target.</summary>
    public static bool Is(Exception? e, Exception target)
    {
        for (; e is not null; e = e.InnerException)
        {
            if (ReferenceEquals(e, target))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>The errno that e or an error it wraps carries, or NOERRNO.</summary>
    public static Errno ErrnoOf(Exception? e)
    {
        for (; e is not null; e = e.InnerException)
        {
            switch (e)
            {
                case GoPathError p:
                    return p.Err;
                case GoSyscallError s:
                    return s.Err;
            }
        }
        return Errno.NOERRNO;
    }
}

/// <summary>An *os.PathError.</summary>
public sealed class GoPathError(string op, string path, Errno err) : IOException($"{op} {path}: {err.HostMessage()}")
{
    public string Op { get; } = op;

    public string Path { get; } = path;

    public Errno Err { get; } = err;
}

/// <summary>A bare syscall.Errno error.</summary>
public sealed class GoSyscallError(Errno err) : IOException(err.HostMessage())
{
    public Errno Err { get; } = err;
}

/// <summary>File information from stat(2).</summary>
public readonly record struct GoFileInfo(uint Mode, ulong Ino)
{
    private const uint S_IFMT = 0xf000;

    public bool IsDir => (Mode & S_IFMT) == 0x4000;

    public bool IsSymlink => (Mode & S_IFMT) == 0xa000;
}

/// <summary>
/// An *os.File: a stream over a descriptor that remembers the name it was
/// opened with, as Go's File.Name reports it.
/// </summary>
public sealed class GoFile(int fd, string name, FileAccess access = FileAccess.ReadWrite, bool ownsHandle = true)
    : FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle(fd, ownsHandle), access, bufferSize: 0)
{
    /// <summary>The name the file was opened or created with.</summary>
    public override string Name { get; } = name;

    /// <summary>
    /// The descriptor number (Go: File.Fd). It is cached: FileStream's
    /// SafeFileHandle getter moves the file offset to the stream's own
    /// position, which would undo direct reads and writes.
    /// </summary>
    public int Fd { get; } = fd;

    /// <summary>The descriptor of f, without touching its offset when f is a GoFile.</summary>
    public static int FdOf(FileStream f) => f is GoFile g ? g.Fd : (int)f.SafeFileHandle.DangerousGetHandle();

    /// <summary>Go: os.NewFile. Takes ownership of fd.</summary>
    public static GoFile NewFile(int fd, string name) => new(fd, name);

    /// <summary>os.Stdin, os.Stdout, and os.Stderr: files over descriptors 0 to 2 that are never closed.</summary>
    public static GoFile Stdio(int fd) => new(fd, fd switch { 0 => "/dev/stdin", 1 => "/dev/stdout", _ => "/dev/stderr" }, fd == 0 ? FileAccess.Read : FileAccess.Write, ownsHandle: false);
}

/// <summary>Go os functions over Posix calls.</summary>
public static class GoOs
{
    private static readonly int s_modeOffset = RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 24 : 16;

    /// <summary>os.IsNotExist.</summary>
    public static bool IsNotExist(Exception? e) => RunscException.ErrnoOf(e) == Errno.ENOENT;

    /// <summary>os.IsExist.</summary>
    public static bool IsExist(Exception? e) => RunscException.ErrnoOf(e) is Errno.EEXIST or Errno.ENOTEMPTY;

    /// <summary>errors.Is(e, os.ErrPermission).</summary>
    public static bool IsPermission(Exception? e) => RunscException.ErrnoOf(e) is Errno.EACCES or Errno.EPERM;

    /// <summary>A NUL-terminated UTF-8 copy of s.</summary>
    public static byte[] CString(string s)
    {
        byte[] b = new byte[Encoding.UTF8.GetByteCount(s) + 1];
        Encoding.UTF8.GetBytes(s, b);
        return b;
    }

    private static Errno Err(long r) => HostErrno.FromResult(r);

    /// <summary>os.OpenFile: returns the descriptor or throws a PathError with op "open".</summary>
    public static int Open(string path, int flags, uint perm)
    {
        byte[] p = CString(path);
        while (true)
        {
            int fd = Posix.Open(p, flags | LinuxAbi.O_CLOEXEC, perm);
            if (fd >= 0)
            {
                return fd;
            }
            Errno e = Err(fd);
            if (e != Errno.EINTR)
            {
                throw new GoPathError("open", path, e);
            }
        }
    }

    /// <summary>os.ReadFile.</summary>
    public static byte[] ReadFile(string path)
    {
        int fd = Open(path, 0, 0);
        try
        {
            var w = new ArrayBufferWriter<byte>(512);
            while (true)
            {
                Span<byte> buf = w.GetSpan(4096);
                long n = Posix.Read(fd, buf);
                if (n < 0)
                {
                    Errno e = Err(n);
                    if (e == Errno.EINTR)
                    {
                        continue;
                    }
                    throw new GoPathError("read", path, e);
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

    /// <summary>io.ReadAll of fd; a failure throws a PathError with op "read".</summary>
    public static byte[] ReadAll(int fd, string path)
    {
        var w = new ArrayBufferWriter<byte>(512);
        while (true)
        {
            Span<byte> buf = w.GetSpan(4096);
            long n = Posix.Read(fd, buf);
            if (n < 0)
            {
                Errno e = Err(n);
                if (e == Errno.EINTR)
                {
                    continue;
                }
                throw new GoPathError("read", path, e);
            }
            if (n == 0)
            {
                return w.WrittenSpan.ToArray();
            }
            w.Advance((int)n);
        }
    }

    /// <summary>Writes all of data to fd; a failure throws a PathError with op "write".</summary>
    public static void WriteAll(int fd, string path, ReadOnlySpan<byte> data)
    {
        while (!data.IsEmpty)
        {
            long n = Posix.Write(fd, data);
            if (n < 0)
            {
                Errno e = Err(n);
                if (e == Errno.EINTR)
                {
                    continue;
                }
                throw new GoPathError("write", path, e);
            }
            data = data[(int)n..];
        }
    }

    /// <summary>os.OpenFile returning a file; throws a PathError with op "open".</summary>
    public static GoFile OpenFile(string path, int flags, uint perm)
    {
        int fd = Open(path, flags, perm);
        int acc = flags & 3;
        return new GoFile(fd, path, acc == LinuxAbi.O_WRONLY ? FileAccess.Write : acc == LinuxAbi.O_RDONLY ? FileAccess.Read : FileAccess.ReadWrite);
    }

    /// <summary>
    /// log.OpenFile with Go's open flags and error text. Returns null for
    /// an empty pattern.
    /// </summary>
    public static GoFile? OpenLogFile(string logPattern, int flags, ILogFileOpts opts)
    {
        if (logPattern.Length == 0)
        {
            return null;
        }
        string logPath = opts.Build(logPattern);
        string dir = GoPath.Dir(logPath);
        try
        {
            MkdirAll(dir, 0x1ed /* 0o755 */);
        }
        catch (GoPathError e)
        {
            throw new RunscException($"error creating dir {GoText.Quote(dir)}: {e.Message}", e);
        }
        try
        {
            return OpenFile(logPath, flags, 0x1a4 /* 0o644 */);
        }
        catch (GoPathError e)
        {
            throw new RunscException($"error opening file {GoText.Quote(logPath)}: {e.Message}", e);
        }
    }

    /// <summary>os.WriteFile: creates or truncates path and writes data.</summary>
    public static void WriteFile(string path, ReadOnlySpan<byte> data, uint perm)
    {
        // Go: O_WRONLY | O_CREATE | O_TRUNC.
        int fd = Open(path, LinuxAbi.O_WRONLY | LinuxAbi.O_CREAT | LinuxAbi.O_TRUNC, perm);
        try
        {
            WriteAll(fd, path, data);
        }
        finally
        {
            Posix.Close(fd);
        }
    }

    /// <summary>os.Stat (follow is true) or os.Lstat. Throws a PathError with op "stat" or "lstat".</summary>
    public static GoFileInfo Stat(string path, bool follow = true)
    {
        Span<byte> st = stackalloc byte[256];
        int r = Posix.Fstatat(LinuxAbi.AT_FDCWD, CString(path), st, follow ? 0 : LinuxAbi.AT_SYMLINK_NOFOLLOW);
        if (r < 0)
        {
            throw new GoPathError(follow ? "stat" : "lstat", path, Err(r));
        }
        return new GoFileInfo(MemoryMarshal.Read<uint>(st[s_modeOffset..]), MemoryMarshal.Read<ulong>(st[8..]));
    }

    /// <summary>os.Stat that reports the errno instead of throwing.</summary>
    public static Errno TryStat(string path, out GoFileInfo info, bool follow = true)
    {
        Span<byte> st = stackalloc byte[256];
        int r = Posix.Fstatat(LinuxAbi.AT_FDCWD, CString(path), st, follow ? 0 : LinuxAbi.AT_SYMLINK_NOFOLLOW);
        info = r < 0 ? default : new GoFileInfo(MemoryMarshal.Read<uint>(st[s_modeOffset..]), MemoryMarshal.Read<ulong>(st[8..]));
        return Err(r);
    }

    /// <summary>os.Mkdir.</summary>
    public static void Mkdir(string path, uint perm)
    {
        int r = Posix.Mkdirat(LinuxAbi.AT_FDCWD, CString(path), perm & 0x1ff);
        if (r < 0)
        {
            throw new GoPathError("mkdir", path, Err(r));
        }
    }

    /// <summary>os.MkdirAll.</summary>
    public static void MkdirAll(string path, uint perm)
    {
        if (TryStat(path, out GoFileInfo dir) == Errno.NOERRNO)
        {
            if (dir.IsDir)
            {
                return;
            }
            throw new GoPathError("mkdir", path, Errno.ENOTDIR);
        }
        int i = path.Length - 1;
        while (i >= 0 && path[i] == '/')
        {
            i--;
        }
        while (i >= 0 && path[i] != '/')
        {
            i--;
        }
        if (i < 0)
        {
            i = 0;
        }
        if (i > 0)
        {
            MkdirAll(path[..i], perm);
        }
        try
        {
            Mkdir(path, perm);
        }
        catch (GoPathError)
        {
            if (TryStat(path, out GoFileInfo d, follow: false) == Errno.NOERRNO && d.IsDir)
            {
                return;
            }
            throw;
        }
    }

    /// <summary>unix.Rmdir: returns the bare errno.</summary>
    public static Errno Rmdir(string path) => Err(Posix.Unlinkat(LinuxAbi.AT_FDCWD, CString(path), LinuxAbi.AT_REMOVEDIR));

    /// <summary>filepath.EvalSymlinks on Unix, with Go's errors (a port of walkSymlinks).</summary>
    public static string EvalSymlinks(string path)
    {
        int volLen = path.Length > 0 && path[0] == '/' ? 1 : 0;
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
            GoFileInfo fi = Stat(dest, follow: false);
            if (!fi.IsSymlink)
            {
                if (!fi.IsDir && end < path.Length)
                {
                    throw new GoSyscallError(Errno.ENOTDIR);
                }
                continue;
            }
            if (++linksWalked > 255)
            {
                throw new RunscException("EvalSymlinks: too many links");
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

    /// <summary>
    /// os.Environ: the environment as KEY=VALUE strings. .NET keeps no
    /// order, so the keys are sorted.
    /// </summary>
    public static List<string> Environ()
    {
        var env = new List<string>();
        foreach (System.Collections.DictionaryEntry e in Environment.GetEnvironmentVariables())
        {
            env.Add($"{e.Key}={e.Value}");
        }
        env.Sort(StringComparer.Ordinal);
        return env;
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
                throw new GoPathError("readlink", path, Err(n));
            }
            if (n < size)
            {
                return Encoding.UTF8.GetString(buf, 0, (int)n);
            }
        }
    }
}
