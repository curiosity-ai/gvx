// The net.Conn and net.Listener surface that pkg/gvx/control uses: blocking
// reads and writes, deadlines, the remote address, and the Unix socket
// descriptor for SCM_RIGHTS and peer credentials.
//
// A deadline in Go fails pending and later I/O with a timeout. Every use in
// the package closes the connection after that failure, so an expired
// deadline here shuts the socket down and later I/O reports "i/o timeout".

using System.Net;
using System.Net.Sockets;
using Gvx.Runsc;
using IoStream = System.IO.Stream;

namespace Gvx.GvxControl;

/// <summary>A connection (Go: net.Conn) as a blocking byte stream.</summary>
public abstract class NetConn : IoStream
{
    private readonly Lock _deadlineMu = new();
    private Timer? _deadline;
    private volatile bool _timedOut;
    private int _closed;

    /// <summary>The network name of the local side ("unix", "tcp", or "pipe").</summary>
    public abstract string Network { get; }

    /// <summary>RemoteAddr().String().</summary>
    public abstract string RemoteAddr { get; }

    /// <summary>The socket, for *net.UnixConn and *net.TCPConn.</summary>
    public virtual Socket? Socket => null;

    /// <summary>Whether the connection is a *net.UnixConn.</summary>
    public bool IsUnix => Socket is { AddressFamily: AddressFamily.Unix };

    /// <summary>Whether the deadline expired.</summary>
    protected bool TimedOut => _timedOut;

    /// <summary>Whether Close ran.</summary>
    public bool Closed => Volatile.Read(ref _closed) != 0;

    /// <summary>SetDeadline: null clears the deadline.</summary>
    public void SetDeadline(DateTime? deadlineUtc)
    {
        lock (_deadlineMu)
        {
            _deadline?.Dispose();
            _deadline = null;
            if (deadlineUtc is null)
            {
                return;
            }
            TimeSpan due = deadlineUtc.Value - DateTime.UtcNow;
            if (due <= TimeSpan.Zero)
            {
                Expire();
                return;
            }
            _deadline = new Timer(static s => ((NetConn)s!).Expire(), this, due, Timeout.InfiniteTimeSpan);
        }
    }

    private void Expire()
    {
        _timedOut = true;
        Abort();
    }

    /// <summary>Wakes blocked I/O without releasing the descriptor.</summary>
    protected abstract void Abort();

    /// <summary>Releases the connection.</summary>
    protected abstract void CloseCore();

    /// <summary>Close: the first call releases the connection.</summary>
    public override void Close()
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0)
        {
            return;
        }
        lock (_deadlineMu)
        {
            _deadline?.Dispose();
            _deadline = null;
        }
        CloseCore();
        base.Close();
    }

    /// <summary>The error for I/O after the deadline or close.</summary>
    protected RunscException IoError(string op, Exception? inner)
    {
        if (_timedOut)
        {
            return new RunscException($"{op} {Network} {RemoteAddr}: i/o timeout", inner);
        }
        if (Closed)
        {
            return new RunscException($"{op} {Network} {RemoteAddr}: use of closed network connection", inner);
        }
        return new RunscException($"{op} {Network} {RemoteAddr}: {inner?.Message}", inner);
    }

    public override bool CanRead => true;

    public override bool CanWrite => true;

    public override bool CanSeek => false;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Flush()
    {
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    /// <summary>Wraps a connected socket.</summary>
    public static NetConn FromSocket(Socket s) => new SocketConn(s);

    /// <summary>Wraps any duplex stream as a "pipe" connection (Go: net.Pipe or a named pipe).</summary>
    public static NetConn FromStream(IoStream s) => new StreamConn(s);
}

internal sealed class SocketConn(Socket s) : NetConn
{
    public override Socket Socket => s;

    public override string Network => s.AddressFamily == AddressFamily.Unix ? "unix" : "tcp";

    public override string RemoteAddr
    {
        get
        {
            try
            {
                return s.RemoteEndPoint switch
                {
                    IPEndPoint ip => GoNet.JoinHostPort(ip.Address.ToString(), ip.Port.ToString(System.Globalization.CultureInfo.InvariantCulture)),
                    UnixDomainSocketEndPoint u => u.ToString() is { } t && t.Length != 0 ? t : "@",
                    _ => "",
                };
            }
            catch (SocketException)
            {
                return "";
            }
            catch (ObjectDisposedException)
            {
                return "";
            }
        }
    }

    public override int Read(Span<byte> buffer)
    {
        if (TimedOut || Closed)
        {
            throw IoError("read", null);
        }
        try
        {
            int n = s.Receive(buffer);
            if (n == 0 && buffer.Length != 0 && (TimedOut || Closed))
            {
                throw IoError("read", null);
            }
            return n;
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            throw IoError("read", e);
        }
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        if (TimedOut || Closed)
        {
            throw IoError("write", null);
        }
        try
        {
            while (!buffer.IsEmpty)
            {
                int n = s.Send(buffer);
                buffer = buffer[n..];
            }
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            throw IoError("write", e);
        }
    }

    protected override void Abort()
    {
        try
        {
            s.Shutdown(SocketShutdown.Both);
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
        }
    }

    protected override void CloseCore()
    {
        Abort();
        s.Dispose();
    }
}

internal sealed class StreamConn(IoStream inner) : NetConn
{
    public override string Network => "pipe";

    public override string RemoteAddr => "pipe";

    public override int Read(Span<byte> buffer)
    {
        if (TimedOut || Closed)
        {
            throw IoError("read", null);
        }
        try
        {
            return inner.Read(buffer);
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException)
        {
            throw IoError("read", e);
        }
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        if (TimedOut || Closed)
        {
            throw IoError("write", null);
        }
        try
        {
            inner.Write(buffer);
            inner.Flush();
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException)
        {
            throw IoError("write", e);
        }
    }

    protected override void Abort() => inner.Dispose();

    protected override void CloseCore() => inner.Dispose();
}

/// <summary>A listener (Go: net.Listener) over a socket.</summary>
public sealed class NetListener : IDisposable
{
    private readonly Socket _s;
    private int _closed;

    private readonly string _addr;

    /// <summary>Wraps a bound, listening socket.</summary>
    public NetListener(Socket s)
    {
        _s = s;
        _addr = s.LocalEndPoint switch
        {
            IPEndPoint ip => GoNet.JoinHostPort(ip.Address.ToString(), ip.Port.ToString(System.Globalization.CultureInfo.InvariantCulture)),
            { } ep => ep.ToString() ?? "",
            _ => "",
        };
    }

    /// <summary>The listening socket.</summary>
    public Socket Socket => _s;

    /// <summary>"unix" or "tcp".</summary>
    public string Network => _s.AddressFamily == AddressFamily.Unix ? "unix" : "tcp";

    /// <summary>Addr().String().</summary>
    public string Addr => _addr;

    /// <summary>Whether Close ran (Go: errors.Is(err, net.ErrClosed) after Accept).</summary>
    public bool Closed => Volatile.Read(ref _closed) != 0;

    /// <summary>Accept: blocks for the next connection; throws once closed.</summary>
    public NetConn Accept()
    {
        try
        {
            return NetConn.FromSocket(_s.Accept());
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            throw new RunscException($"accept {Network} {Addr}: {(Closed ? "use of closed network connection" : e.Message)}", e);
        }
    }

    /// <summary>Close stops Accept. Go's control listeners never unlink their socket file.</summary>
    public void Close()
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0)
        {
            return;
        }
        try
        {
            // Linux needs shutdown(2) to wake a thread blocked in accept(2).
            _s.Shutdown(SocketShutdown.Both);
        }
        catch (SocketException)
        {
        }
        _s.Dispose();
    }

    public void Dispose() => Close();
}
