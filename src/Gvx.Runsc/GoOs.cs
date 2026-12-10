// The parts of Go's os package that runsc/cgroup and runsc/specutils use on
// Linux (os.ReadFile, os.OpenFile, os.Stat, os.Lstat, os.Mkdir,
// os.MkdirAll, os.Readlink, unix.Rmdir), with Go's error text: an
// *os.PathError prints "op path: errno text", where the errno text is Go's
// syscall.Errno string. On macOS the calls go through libSystem with
// Darwin flags and struct stat; on Windows the file calls that pkg/gvx and
// the webhook reach use .NET files, with Go's Windows error text.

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
public sealed class GoPathError(string op, string path, Errno err, string? errText = null) : IOException($"{op} {path}: {errText ?? err.HostMessage()}")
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

    private static readonly bool s_darwin = OperatingSystem.IsMacOS();

    private static readonly bool s_windows = OperatingSystem.IsWindows();

    // Darwin's AT_FDCWD, AT_SYMLINK_NOFOLLOW, and AT_REMOVEDIR.
    private const int DarwinAtFdcwd = -2, DarwinAtSymlinkNofollow = 0x20, DarwinAtRemovedir = 0x80;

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

    /// <summary>Linux open flags in the host's encoding (Darwin's on macOS).</summary>
    private static int HostOpenFlags(int flags)
    {
        if (!s_darwin)
        {
            return flags;
        }
        int f = flags & 3;
        f |= (flags & LinuxAbi.O_CREAT) != 0 ? 0x200 : 0;
        f |= (flags & LinuxAbi.O_TRUNC) != 0 ? 0x400 : 0;
        f |= (flags & LinuxAbi.O_EXCL) != 0 ? 0x800 : 0;
        f |= (flags & LinuxAbi.O_APPEND) != 0 ? 0x8 : 0;
        f |= (flags & LinuxAbi.O_NONBLOCK) != 0 ? 0x4 : 0;
        f |= (flags & LinuxAbi.O_NOFOLLOW) != 0 ? 0x100 : 0;
        f |= (flags & LinuxAbi.O_DIRECTORY) != 0 ? 0x100000 : 0;
        f |= (flags & LinuxAbi.O_CLOEXEC) != 0 ? 0x1000000 : 0;
        return f;
    }

    /// <summary>
    /// The PathError that Go's Windows os package returns for a .NET file
    /// exception: the Win32 code as an errno, with FormatMessage text.
    /// </summary>
    private static GoPathError WinPathError(string op, string path, Exception e)
    {
        uint code = e switch
        {
            _ when ((uint)e.HResult & 0xFFFF0000) == 0x80070000 => (uint)e.HResult & 0xFFFF,
            FileNotFoundException => 2,
            DirectoryNotFoundException => 3,
            UnauthorizedAccessException => 5,
            _ => 0,
        };
        if (code == 0)
        {
            return new GoPathError(op, path, Errno.EIO, e.Message);
        }
        return new GoPathError(op, path, HostErrno.FromWindows((int)code), Win32.ErrorText(code));
    }

    // os.OpenFile on Windows. The result is the file's handle value, which
    // callers wrap in a SafeFileHandle as they wrap a descriptor on Unix;
    // Windows handle values fit in 32 bits.
    private static int WinOpen(string path, int flags)
    {
        int acc = flags & 3;
        FileAccess access = acc == LinuxAbi.O_WRONLY ? FileAccess.Write : acc == LinuxAbi.O_RDWR ? FileAccess.ReadWrite : FileAccess.Read;
        bool creat = (flags & LinuxAbi.O_CREAT) != 0;
        bool excl = (flags & LinuxAbi.O_EXCL) != 0;
        bool trunc = (flags & LinuxAbi.O_TRUNC) != 0;
        FileMode mode = creat && excl ? FileMode.CreateNew : creat && trunc ? FileMode.Create : creat ? FileMode.OpenOrCreate : trunc ? FileMode.Truncate : FileMode.Open;
        Microsoft.Win32.SafeHandles.SafeFileHandle h;
        try
        {
            h = File.OpenHandle(path, mode, access, FileShare.ReadWrite | FileShare.Delete);
        }
        catch (Exception e) when (IsFileException(e))
        {
            throw WinPathError("open", path, e);
        }
        int fd = (int)h.DangerousGetHandle();
        h.SetHandleAsInvalid();
        return fd;
    }

    private static bool IsFileException(Exception e) => e is IOException or UnauthorizedAccessException;

    // os.Stat and os.Lstat on Windows, as far as GoFileInfo goes.
    private static Errno WinStat(string path, bool follow, out GoFileInfo info, out GoPathError? err)
    {
        info = default;
        err = null;
        try
        {
            FileSystemInfo fi = new FileInfo(path);
            if (!fi.Exists)
            {
                fi = new DirectoryInfo(path);
            }
            if (!fi.Exists)
            {
                err = new GoPathError("CreateFile", path, Errno.ENOENT, Win32.ErrorText(2));
                return Errno.ENOENT;
            }
            if (!follow && fi.LinkTarget is not null)
            {
                info = new GoFileInfo(0xa000 | 0x1b6, 0);
                return Errno.NOERRNO;
            }
            bool dir = (fi.Attributes & FileAttributes.Directory) != 0;
            uint perm = (fi.Attributes & FileAttributes.ReadOnly) != 0 ? 0x124u : 0x1b6u;
            info = new GoFileInfo(dir ? 0x4000 | perm | 0x49 : 0x8000 | perm, 0);
            return Errno.NOERRNO;
        }
        catch (Exception e) when (IsFileException(e))
        {
            err = WinPathError("CreateFile", path, e);
            return err.Err;
        }
    }

    /// <summary>os.OpenFile: returns the descriptor or throws a PathError with op "open".</summary>
    public static int Open(string path, int flags, uint perm)
    {
        if (s_windows)
        {
            return WinOpen(path, flags);
        }
        byte[] p = CString(path);
        while (true)
        {
            int fd = Posix.Open(p, HostOpenFlags(flags | LinuxAbi.O_CLOEXEC), perm);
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
        if (s_windows)
        {
            try
            {
                return File.ReadAllBytes(path);
            }
            catch (Exception e) when (IsFileException(e))
            {
                throw WinPathError("open", path, e);
            }
        }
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
        if (s_windows)
        {
            FileStream f;
            try
            {
                f = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete, bufferSize: 0);
            }
            catch (Exception e) when (IsFileException(e))
            {
                throw WinPathError("open", path, e);
            }
            using (f)
            {
                try
                {
                    f.Write(data);
                }
                catch (Exception e) when (IsFileException(e))
                {
                    throw WinPathError("write", path, e);
                }
            }
            return;
        }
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
        if (s_windows || s_darwin)
        {
            if (TryStatHost(path, follow, out GoFileInfo hi, out GoPathError? herr) != Errno.NOERRNO)
            {
                throw herr!;
            }
            return hi;
        }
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
        if (s_windows || s_darwin)
        {
            return TryStatHost(path, follow, out info, out _);
        }
        Span<byte> st = stackalloc byte[256];
        int r = Posix.Fstatat(LinuxAbi.AT_FDCWD, CString(path), st, follow ? 0 : LinuxAbi.AT_SYMLINK_NOFOLLOW);
        info = r < 0 ? default : new GoFileInfo(MemoryMarshal.Read<uint>(st[s_modeOffset..]), MemoryMarshal.Read<ulong>(st[8..]));
        return Err(r);
    }

    // os.Stat and os.Lstat on macOS (struct stat with 64-bit inodes:
    // st_mode is a uint16 at 4, st_ino a uint64 at 8) and on Windows.
    private static Errno TryStatHost(string path, bool follow, out GoFileInfo info, out GoPathError? err)
    {
        if (s_windows)
        {
            return WinStat(path, follow, out info, out err);
        }
        Span<byte> st = stackalloc byte[DarwinFs.StatSize];
        int r = DarwinFs.Fstatat(DarwinAtFdcwd, CString(path), st, follow ? 0 : DarwinAtSymlinkNofollow);
        if (r < 0)
        {
            info = default;
            err = new GoPathError(follow ? "stat" : "lstat", path, Err(r));
            return err.Err;
        }
        info = new GoFileInfo(MemoryMarshal.Read<ushort>(st[4..]), MemoryMarshal.Read<ulong>(st[8..]));
        err = null;
        return Errno.NOERRNO;
    }

    /// <summary>os.Mkdir.</summary>
    public static void Mkdir(string path, uint perm)
    {
        if (s_windows)
        {
            if (TryStat(path, out _, follow: false) == Errno.NOERRNO)
            {
                throw new GoPathError("mkdir", path, Errno.EEXIST, Win32.ErrorText(183));
            }
            string? parent = Path.GetDirectoryName(Path.GetFullPath(path));
            if (parent is not null && !Directory.Exists(parent))
            {
                throw new GoPathError("mkdir", path, Errno.ENOENT, Win32.ErrorText(3));
            }
            try
            {
                Directory.CreateDirectory(path);
            }
            catch (Exception e) when (IsFileException(e))
            {
                throw WinPathError("mkdir", path, e);
            }
            return;
        }
        int r = s_darwin ? DarwinFs.Mkdirat(DarwinAtFdcwd, CString(path), perm & 0x1ff) : Posix.Mkdirat(LinuxAbi.AT_FDCWD, CString(path), perm & 0x1ff);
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
        while (i >= 0 && IsSep(path[i]))
        {
            i--;
        }
        while (i >= 0 && !IsSep(path[i]))
        {
            i--;
        }
        if (s_windows && i > 0 && i <= VolumeLength(path))
        {
            // Go stops at the volume name.
            i = 0;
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

    private static bool IsSep(char c) => c == '/' || (s_windows && c == '\\');

    private static int VolumeLength(string path) => path.Length >= 2 && path[1] == ':' ? 2 : 0;

    /// <summary>unix.Rmdir: returns the bare errno.</summary>
    public static Errno Rmdir(string path)
    {
        if (s_windows)
        {
            try
            {
                Directory.Delete(path);
                return Errno.NOERRNO;
            }
            catch (Exception e) when (IsFileException(e))
            {
                return WinPathError("rmdir", path, e).Err;
            }
        }
        return Err(s_darwin
            ? DarwinFs.Unlinkat(DarwinAtFdcwd, CString(path), DarwinAtRemovedir)
            : Posix.Unlinkat(LinuxAbi.AT_FDCWD, CString(path), LinuxAbi.AT_REMOVEDIR));
    }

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
        if (s_windows)
        {
            string? target;
            try
            {
                target = new FileInfo(path).LinkTarget ?? new DirectoryInfo(path).LinkTarget;
            }
            catch (Exception e) when (IsFileException(e))
            {
                throw WinPathError("readlink", path, e);
            }
            return target ?? throw new GoPathError("readlink", path, Errno.EINVAL, Win32.ErrorText(4390));
        }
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
