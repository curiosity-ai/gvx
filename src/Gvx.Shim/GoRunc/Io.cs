// The parts of github.com/containerd/go-runc v1.1.0 that pkg/shim/v1/proc
// uses: pipe and null IO (io.go, io_unix.go), the console socket
// (console.go), and ReadPidFile (utils.go). The shim's ends of the pipes are
// pollable files, as Go's os.Pipe ends are; the child's ends are plain
// blocking files, as exec.Cmd leaves them after File.Fd.

using System.Globalization;
using Gvx.Containerd;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Runsc;

namespace Gvx.Shim.GoRunc;

/// <summary>Which streams NewPipeIO opens (Go: IOOption).</summary>
public sealed class IOOption
{
    public bool OpenStdin = true;
    public bool OpenStdout = true;
    public bool OpenStderr = true;
}

/// <summary>The go-runc IO constructors and helpers.</summary>
public static class RuncIO
{
    /// <summary>
    /// Creates pipes for the requested streams and gives the child's ends to
    /// uid and gid (Go: NewPipeIO). Throws on failure.
    /// </summary>
    public static IIO NewPipeIO(long uid, long gid, Action<IOOption>? opt = null)
    {
        var option = new IOOption();
        opt?.Invoke(option);
        var pipes = new List<RuncPipe>();
        try
        {
            RuncPipe? stdin = null, stdout = null, stderr = null;
            if (option.OpenStdin)
            {
                stdin = RuncPipe.New(childReads: true);
                pipes.Add(stdin);
                Chown(stdin.ChildFd, uid, gid, "stdin");
            }
            if (option.OpenStdout)
            {
                stdout = RuncPipe.New(childReads: false);
                pipes.Add(stdout);
                Chown(stdout.ChildFd, uid, gid, "stdout");
            }
            if (option.OpenStderr)
            {
                stderr = RuncPipe.New(childReads: false);
                pipes.Add(stderr);
                Chown(stderr.ChildFd, uid, gid, "stderr");
            }
            return new PipeIO(stdin, stdout, stderr);
        }
        catch
        {
            foreach (RuncPipe p in pipes)
            {
                p.Close();
            }
            throw;
        }
    }

    private static void Chown(int fd, long uid, long gid, string name)
    {
        int r = Posix.Fchown(fd, (uint)uid, (uint)gid);
        if (r < 0)
        {
            Errno e = HostErrno.FromResult(r);
            throw new RunscException($"failed to chown {name}: {e.HostMessage()}", new GoSyscallError(e));
        }
    }

    /// <summary>An IO that sends output to /dev/null (Go: NewNullIO). Throws on failure.</summary>
    public static IIO NewNullIO() => new NullIO(GoOs.OpenFile("/dev/null", 0, 0));

    /// <summary>
    /// Reads a pid file (Go: ReadPidFile). Throws the read error, or the
    /// strconv.Atoi error for bad contents.
    /// </summary>
    public static long ReadPidFile(string path)
    {
        byte[] data = GoOs.ReadFile(path);
        string s = System.Text.Encoding.UTF8.GetString(data);
        if (!GoText.TryAtoi(s, out long pid, out string? err))
        {
            throw new RunscException(err!);
        }
        return pid;
    }
}

// Go: pipe. Exactly one end goes to the child.
internal sealed class RuncPipe
{
    public required Stream Shim { get; init; }

    public required GoFile Child { get; init; }

    public int ChildFd => Child.Fd;

    public static RuncPipe New(bool childReads)
    {
        int ret = Posix.Pipe2(0x80000 /* O_CLOEXEC */, out int rfd, out int wfd);
        if (ret < 0)
        {
            throw new RunscException($"pipe: {HostErrno.FromResult(ret).HostMessage()}");
        }
        return childReads
            ? new RuncPipe { Child = new GoFile(rfd, "|0", FileAccess.Read), Shim = new PollFile(wfd, "|1", false, true) }
            : new RuncPipe { Child = new GoFile(wfd, "|1", FileAccess.Write), Shim = new PollFile(rfd, "|0", true, false) };
    }

    public void Close()
    {
        Child.Dispose();
        Shim.Dispose();
    }
}

// Go: pipeIO.
internal sealed class PipeIO(RuncPipe? stdin, RuncPipe? stdout, RuncPipe? stderr) : IIO, IStartCloser
{
    public Stream? Stdin() => stdin?.Shim;

    public Stream? Stdout() => stdout?.Shim;

    public Stream? Stderr() => stderr?.Shim;

    public void Set(ExecCommand cmd)
    {
        if (stdin is not null)
        {
            cmd.Stdin = stdin.Child;
        }
        if (stdout is not null)
        {
            cmd.Stdout = stdout.Child;
        }
        if (stderr is not null)
        {
            cmd.Stderr = stderr.Child;
        }
    }

    public void CloseAfterStart()
    {
        stdout?.Child.Dispose();
        stderr?.Child.Dispose();
    }

    public void Dispose()
    {
        stdin?.Close();
        stdout?.Close();
        stderr?.Close();
    }
}

// Go: nullIO.
internal sealed class NullIO(GoFile devNull) : IIO, IStartCloser
{
    public Stream? Stdin() => null;

    public Stream? Stdout() => null;

    public Stream? Stderr() => null;

    public void Set(ExecCommand cmd)
    {
        cmd.Stdout = devNull;
        cmd.Stderr = devNull;
    }

    public void CloseAfterStart() => devNull.Dispose();

    public void Dispose() => devNull.Dispose();
}

/// <summary>A listening socket that receives a pty master from runsc (Go: runc.Socket).</summary>
public sealed class ConsoleSocket : IConsoleSocket, IDisposable
{
    private readonly int _fd;
    private readonly string _path;
    private readonly bool _rmdir;
    private int _closed;

    private ConsoleSocket(int fd, string path, bool rmdir)
    {
        _fd = fd;
        _path = path;
        _rmdir = rmdir;
    }

    /// <summary>Replaces XDG_RUNTIME_DIR for NewTemp in tests.</summary>
    internal static string? RuntimeDirForTest { get; set; }

    /// <summary>The socket path (Go: Path).</summary>
    public string Path() => _path;

    /// <summary>
    /// Listens on pty.sock in a new temporary directory under
    /// XDG_RUNTIME_DIR (Go: NewTempConsoleSocket). Throws on failure.
    /// </summary>
    public static ConsoleSocket NewTemp()
    {
        string runtimeDir = RuntimeDirForTest ?? Environment.GetEnvironmentVariable("XDG_RUNTIME_DIR") ?? "";
        string dir = MkdirTemp(runtimeDir, "pty");
        string abs = Gvx.GoPath.Join(dir, "pty.sock");
        int fd = Listen(abs);
        if (runtimeDir.Length != 0)
        {
            int r = Posix.ChmodPath(GoOs.CString(abs), 0x1ED /* 0755 */ | 0x200 /* sticky */);
            if (r < 0)
            {
                UnixSocket.Close(fd);
                throw new GoPathError("chmod", abs, HostErrno.FromResult(r));
            }
        }
        return new ConsoleSocket(fd, abs, rmdir: true);
    }

    private static int Listen(string path)
    {
        int e = UnixSocket.Socket(false, out int fd);
        if (e != 0)
        {
            throw new RunscException($"listen unix {path}: socket: {((Errno)e).HostMessage()}");
        }
        _ = Posix.Fcntl(fd, 2 /* F_SETFD */, 1 /* FD_CLOEXEC */);
        e = UnixSocket.Bind(fd, path);
        if (e == 0)
        {
            e = UnixSocket.Listen(fd, 4096);
        }
        if (e != 0)
        {
            UnixSocket.Close(fd);
            throw new RunscException($"listen unix {path}: bind: {((Errno)e).HostMessage()}");
        }
        return fd;
    }

    // Go: os.MkdirTemp(dir, pattern) with dir "" meaning os.TempDir().
    private static string MkdirTemp(string dir, string pattern)
    {
        if (dir.Length == 0)
        {
            dir = Environment.GetEnvironmentVariable("TMPDIR") is { Length: > 0 } t ? t : "/tmp";
        }
        for (int i = 0; i < 10000; i++)
        {
            string name = Gvx.GoPath.Join(dir, pattern + ((uint)Random.Shared.Next()).ToString(CultureInfo.InvariantCulture));
            int r = Posix.MkdirPath(GoOs.CString(name), 0x1C0 /* 0700 */);
            if (r == 0)
            {
                return name;
            }
            Errno err = HostErrno.FromResult(r);
            if (err != Errno.EEXIST)
            {
                throw new GoPathError("mkdirtemp", Gvx.GoPath.Join(dir, pattern + "*"), err);
            }
        }
        throw new GoPathError("mkdirtemp", Gvx.GoPath.Join(dir, pattern + "*"), Errno.EEXIST);
    }

    /// <summary>
    /// Accepts one connection and receives the pty master it sends (Go:
    /// ReceiveMaster). Throws on failure.
    /// </summary>
    public Gvx.Containerd.Console ReceiveMaster()
    {
        int e;
        int conn;
        while ((e = UnixSocket.Accept(_fd, out conn)) == (int)Errno.EINTR)
        {
        }
        if (e != 0)
        {
            throw new RunscException($"accept unix {_path}: {((Errno)e).HostMessage()}");
        }
        try
        {
            GoFile f = RecvFd(conn);
            try
            {
                return Gvx.Containerd.Console.FromFile(f);
            }
            catch
            {
                f.Dispose();
                throw;
            }
        }
        finally
        {
            UnixSocket.Close(conn);
        }
    }

    // Go: recvFd.
    private static GoFile RecvFd(int conn)
    {
        const int MaxNameLen = 4096;
        int oobSpace = (int)UnixSocket.CmsgSpace(4);
        byte[] name = new byte[MaxNameLen];
        byte[] oob = new byte[oobSpace];
        int e;
        long n;
        int oobn;
        while ((e = UnixSocket.RecvMsg(conn, name, oob, out n, out oobn)) == (int)Errno.EINTR)
        {
        }
        if (e != 0)
        {
            throw new RunscException($"read unix {"@"}->: {((Errno)e).HostMessage()}");
        }
        if (n >= MaxNameLen || oobn != oobSpace)
        {
            throw new RunscException($"recvfd: incorrect number of bytes read (n={n} oobn={oobn})");
        }
        var fds = new List<int>();
        e = UnixSocket.ParseUnixRights(oob.AsSpan(0, oobn), fds);
        if (e != 0)
        {
            foreach (int fd in fds)
            {
                Posix.Close(fd);
            }
            throw new GoSyscallError((Errno)e);
        }
        if (fds.Count != 1)
        {
            foreach (int fd in fds)
            {
                Posix.Close(fd);
            }
            throw new RunscException($"recvfd: number of fds is not 1: {fds.Count}");
        }
        _ = Posix.Fcntl(fds[0], 2 /* F_SETFD */, 1 /* FD_CLOEXEC */);
        return new GoFile(fds[0], System.Text.Encoding.UTF8.GetString(name, 0, (int)n));
    }

    /// <summary>Closes the listener and removes the temporary directory (Go: Close).</summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0)
        {
            return;
        }
        UnixSocket.Close(_fd);
        if (_rmdir)
        {
            try
            {
                Directory.Delete(Gvx.GoPath.Dir(_path), recursive: true);
            }
            catch (IOException)
            {
            }
        }
        else
        {
            File.Delete(_path);
        }
    }
}
