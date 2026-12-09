// The subset of github.com/containerd/console v1.0.4 that the shim uses:
// the pty master console (console.go, console_unix.go, tc_unix.go) and the
// edge-triggered epoll wrapper (console_linux.go). Linux only.

using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Runsc;
using Gvx.Shim.V1.Extension;

namespace Gvx.Containerd;

/// <summary>A terminal (Go: console.Console). Read and Write throw IOException with Go's text.</summary>
public abstract class Console : Stream
{
    /// <summary>Go: console.ErrNotAConsole.</summary>
    public static readonly RunscException ErrNotAConsole = new("provided file is not a console");

    private const ulong TCGETS = 0x5401;
    private const ulong TIOCGWINSZ = 0x5413;
    private const ulong TIOCSWINSZ = 0x5414;

    /// <summary>The descriptor (Go: Fd).</summary>
    public abstract int Fd { get; }

    /// <summary>The file name (Go: Name).</summary>
    public abstract string Name { get; }

    /// <summary>Sets the window size (Go: Resize). Throws on failure.</summary>
    public virtual void Resize(WinSize ws)
    {
        Span<byte> b = stackalloc byte[8];
        BitConverter.TryWriteBytes(b, ws.Height);
        BitConverter.TryWriteBytes(b[2..], ws.Width);
        BitConverter.TryWriteBytes(b[4..], ws.X);
        BitConverter.TryWriteBytes(b[6..], ws.Y);
        int r = Posix.Ioctl(Fd, TIOCSWINSZ, b);
        if (r < 0)
        {
            throw new GoSyscallError(HostErrno.FromResult(r));
        }
    }

    /// <summary>The window size (Go: Size). Throws on failure.</summary>
    public virtual WinSize Size()
    {
        Span<byte> b = stackalloc byte[8];
        int r = Posix.Ioctl(Fd, TIOCGWINSZ, b);
        if (r < 0)
        {
            throw new GoSyscallError(HostErrno.FromResult(r));
        }
        return new WinSize(BitConverter.ToUInt16(b), BitConverter.ToUInt16(b[2..]), BitConverter.ToUInt16(b[4..]), BitConverter.ToUInt16(b[6..]));
    }

    /// <summary>
    /// Wraps a file that must be a terminal (Go: ConsoleFromFile). Takes
    /// ownership of f. Throws ErrNotAConsole otherwise.
    /// </summary>
    public static Console FromFile(GoFile f)
    {
        Span<byte> termios = stackalloc byte[64];
        if (Posix.Ioctl(f.Fd, TCGETS, termios) < 0)
        {
            throw ErrNotAConsole;
        }
        return new Master(f);
    }

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    /// <summary>One read(2): the count, 0 at end of file, or a negative errno.</summary>
    internal long RawRead(Span<byte> b) => Posix.Read(Fd, b);

    /// <summary>One write(2): the count or a negative errno.</summary>
    internal long RawWrite(ReadOnlySpan<byte> b) => Posix.Write(Fd, b);
}

/// <summary>A pty master (Go: console.master).</summary>
internal sealed class Master(GoFile f) : Console
{
    private bool _closed;

    public override int Fd => f.Fd;

    public override string Name => f.Name;

    public override int Read(Span<byte> buffer)
    {
        while (true)
        {
            long n = RawRead(buffer);
            if (n >= 0)
            {
                return (int)n;
            }
            Errno e = HostErrno.FromResult(n);
            if (e != Errno.EINTR)
            {
                throw new GoPathError("read", Name, e);
            }
        }
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        while (buffer.Length > 0)
        {
            long n = RawWrite(buffer);
            if (n < 0)
            {
                Errno e = HostErrno.FromResult(n);
                if (e == Errno.EINTR)
                {
                    continue;
                }
                throw new GoPathError("write", Name, e);
            }
            buffer = buffer[(int)n..];
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && !_closed)
        {
            _closed = true;
            f.Dispose();
        }
        base.Dispose(disposing);
    }
}

/// <summary>
/// Monitors consoles with edge-triggered epoll and wakes their blocked reads
/// and writes (Go: console.Epoller).
/// </summary>
public sealed class Epoller
{
    private const int MaxEvents = 128;
    private const uint EPOLLIN = 0x1;
    private const uint EPOLLOUT = 0x4;
    private const uint EPOLLERR = 0x8;
    private const uint EPOLLHUP = 0x10;
    private const uint EPOLLRDHUP = 0x2000;
    private const uint EPOLLET = 0x80000000;
    private const int EPOLL_CLOEXEC = 0x80000;

    private readonly int _efd;
    private readonly Lock _mu = new();
    private readonly Dictionary<int, EpollConsole> _fdMapping = [];
    private int _closed;

    private Epoller(int efd) => _efd = efd;

    /// <summary>Go: NewEpoller. Throws on failure.</summary>
    public static Epoller New()
    {
        int efd = Posix.EpollCreate1(EPOLL_CLOEXEC);
        if (efd < 0)
        {
            throw new GoSyscallError(HostErrno.FromResult(efd));
        }
        return new Epoller(efd);
    }

    /// <summary>Makes console non-blocking and registers it (Go: Add).</summary>
    public EpollConsole Add(Console console)
    {
        int sysfd = console.Fd;
        int r = UnixSocket.SetNonblock(sysfd);
        if (r < 0)
        {
            throw new GoSyscallError(HostErrno.FromResult(r));
        }
        r = Posix.EpollCtl(_efd, 1 /* EPOLL_CTL_ADD */, sysfd, EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET, (ulong)(uint)sysfd);
        if (r < 0)
        {
            throw new GoSyscallError(HostErrno.FromResult(r));
        }
        var ef = new EpollConsole(console, sysfd);
        lock (_mu)
        {
            _fdMapping[sysfd] = ef;
        }
        return ef;
    }

    /// <summary>Delivers events until the epoll descriptor fails (Go: Wait). Returns the failure.</summary>
    public Errno Wait()
    {
        byte[] events = new byte[MaxEvents * Posix.EpollEventSize];
        while (true)
        {
            int n = Posix.EpollPwait(_efd, events, -1);
            if (n < 0)
            {
                Errno e = HostErrno.FromResult(n);
                if (e == Errno.EINTR)
                {
                    continue;
                }
                return e;
            }
            for (int i = 0; i < n; i++)
            {
                Posix.EpollEventAt(events, i, out uint ev, out ulong data);
                int fd = (int)(uint)data;
                if ((ev & (EPOLLIN | EPOLLHUP | EPOLLERR)) != 0)
                {
                    GetConsole(fd)?.SignalRead();
                }
                if ((ev & (EPOLLOUT | EPOLLHUP | EPOLLERR)) != 0)
                {
                    GetConsole(fd)?.SignalWrite();
                }
            }
        }
    }

    /// <summary>Unregisters fd (Go: CloseConsole). Throws on failure.</summary>
    public void CloseConsole(int fd)
    {
        lock (_mu)
        {
            _fdMapping.Remove(fd);
            int r = Posix.EpollCtlDel(_efd, 2 /* EPOLL_CTL_DEL */, fd);
            if (r < 0)
            {
                throw new GoSyscallError(HostErrno.FromResult(r));
            }
        }
    }

    private EpollConsole? GetConsole(int fd)
    {
        lock (_mu)
        {
            return _fdMapping.GetValueOrDefault(fd);
        }
    }

    /// <summary>Closes the epoll descriptor once (Go: Close). A second call throws "file already closed".</summary>
    public void Close()
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0)
        {
            throw new RunscException("file already closed");
        }
        int r = Posix.Close(_efd);
        if (r < 0)
        {
            throw new GoSyscallError(HostErrno.FromResult(r));
        }
    }
}

/// <summary>
/// A console whose reads and writes wait for epoll readiness instead of
/// failing with EAGAIN or EIO (Go: console.EpollConsole).
/// </summary>
public sealed class EpollConsole : Console
{
    private readonly Console _console;
    private readonly int _sysfd;
    private readonly object _readMu = new();
    private readonly object _writeMu = new();
    private bool _closed;

    internal EpollConsole(Console console, int sysfd)
    {
        _console = console;
        _sysfd = sysfd;
    }

    public override int Fd => _console.Fd;

    public override string Name => _console.Name;

    public override void Resize(WinSize ws) => _console.Resize(ws);

    public override WinSize Size() => _console.Size();

    /// <summary>
    /// Reads, waiting for readiness on EAGAIN or EIO until the console is
    /// shut down (Go: Read). Returns 0 at the end.
    /// </summary>
    public override int Read(Span<byte> p)
    {
        lock (_readMu)
        {
            int n = 0;
            while (true)
            {
                long r = _console.RawRead(p[n..]);
                if (r > 0)
                {
                    n += (int)r;
                    break;
                }
                if (r == 0)
                {
                    break;
                }
                Errno e = HostErrno.FromResult(r);
                if (e == Errno.EINTR)
                {
                    continue;
                }
                bool hangup = e is Errno.EAGAIN or Errno.EIO;
                if (hangup && !(n == 0 && p.Length > 0 && _closed))
                {
                    Monitor.Wait(_readMu);
                    continue;
                }
                Monitor.Pulse(_readMu);
                throw new GoPathError("read", Name, e);
            }
            Monitor.Pulse(_readMu);
            return n;
        }
    }

    /// <summary>Writes all of p, waiting for readiness on EAGAIN or EIO (Go: Write).</summary>
    public override void Write(ReadOnlySpan<byte> p)
    {
        lock (_writeMu)
        {
            int n = 0;
            while (n < p.Length)
            {
                long r = _console.RawWrite(p[n..]);
                if (r >= 0)
                {
                    n += (int)r;
                    continue;
                }
                Errno e = HostErrno.FromResult(r);
                if (e == Errno.EINTR)
                {
                    continue;
                }
                if (e is Errno.EAGAIN or Errno.EIO)
                {
                    Monitor.Wait(_writeMu);
                    continue;
                }
                Monitor.Pulse(_writeMu);
                throw new GoPathError("write", Name, e);
            }
            Monitor.Pulse(_writeMu);
        }
    }

    /// <summary>Wakes blocked reads and writes and unregisters the console (Go: Shutdown).</summary>
    public void Shutdown(Action<int> close)
    {
        lock (_readMu)
        {
            lock (_writeMu)
            {
                Monitor.PulseAll(_readMu);
                Monitor.PulseAll(_writeMu);
                _closed = true;
                close(_sysfd);
            }
        }
    }

    internal void SignalRead()
    {
        lock (_readMu)
        {
            Monitor.Pulse(_readMu);
        }
    }

    internal void SignalWrite()
    {
        lock (_writeMu)
        {
            Monitor.Pulse(_writeMu);
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _console.Dispose();
        }
        base.Dispose(disposing);
    }
}
