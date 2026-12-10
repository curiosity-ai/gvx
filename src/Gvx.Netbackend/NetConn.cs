// Go's net.Conn as pkg/netbackend uses it: stream and datagram connections
// with deadlines and half-close, and the errors the relays test with
// errors.Is (net.ErrClosed, io.EOF, and net.Error timeouts).
//
// The netstack adapters (gonet) and .NET sockets report failures with
// exceptions; the adapters here turn them into GoError values so the relay
// loops keep Go's control flow.

using System.Net;
using System.Net.Sockets;
using Gvx.Errors;
using Gvx.Tcpip.Adapters.Gonet;

namespace Gvx.Netbackend;

/// <summary>A failed network operation; Timeout matches Go's net.Error.Timeout.</summary>
public class NetError : GoError
{
    /// <summary>An error with Go's text, an optional timeout flag, and the exception it came from.</summary>
    public NetError(string message, bool timeout = false, Exception? exception = null, GoError? wrapped = null)
        : base(message, wrapped!)
    {
        Timeout = timeout;
        Exception = exception;
    }

    /// <summary>The operation hit a deadline (net.Error.Timeout).</summary>
    public bool Timeout { get; }

    /// <summary>The .NET exception the error came from, if any.</summary>
    public Exception? Exception { get; }
}

/// <summary>A Go net.Conn: a stream or a connected datagram socket.</summary>
public interface INetConn
{
    /// <summary>Reads into b. A stream returns GoError.EOF at its end; a datagram read returns one datagram.</summary>
    GoError? Read(Span<byte> b, out int n);

    /// <summary>Writes all of b (one datagram for a packet socket).</summary>
    GoError? Write(ReadOnlySpan<byte> b, out int n);

    /// <summary>Closes the connection. Later operations fail with NetConns.ErrClosed.</summary>
    GoError? Close();

    /// <summary>Shuts down the write side; NetConns.ErrUnsupported when the connection cannot half-close.</summary>
    GoError? CloseWrite();

    /// <summary>Sets the read deadline in UTC; default clears it.</summary>
    GoError? SetReadDeadline(DateTime t);

    /// <summary>Sets the write deadline in UTC; default clears it.</summary>
    GoError? SetWriteDeadline(DateTime t);

    /// <summary>The remote address, or null.</summary>
    EndPoint? RemoteEndPoint { get; }
}

/// <summary>Helpers and sentinels for INetConn (the parts of package net the relays use).</summary>
public static class NetConns
{
    /// <summary>net.ErrClosed.</summary>
    public static readonly GoError ErrClosed = Bandwidth.ErrClosed;

    /// <summary>errors.ErrUnsupported.</summary>
    public static readonly GoError ErrUnsupported = new("unsupported operation");

    /// <summary>isTimeout: whether err or an error it wraps is a timeout.</summary>
    public static bool IsTimeout(GoError? err)
    {
        for (GoError? e = err; e is not null; e = e.Wrapped)
        {
            if (e is NetError { Timeout: true } || ReferenceEquals(e, GoContext.DeadlineExceeded))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Sets both deadlines (SetDeadline).</summary>
    public static GoError? SetDeadline(this INetConn c, DateTime t) => c.SetReadDeadline(t) ?? c.SetWriteDeadline(t);

    /// <summary>io.ReadFull over a connection.</summary>
    public static GoError? ReadFull(this INetConn c, Span<byte> b, out int n)
    {
        n = 0;
        while (n < b.Length)
        {
            GoError? err = c.Read(b[n..], out int m);
            n += m;
            if (err is not null)
            {
                if (n >= b.Length)
                {
                    return null;
                }
                return n > 0 && ReferenceEquals(err, GoError.EOF) ? GoError.ErrUnexpectedEOF : err;
            }
        }
        return null;
    }

    /// <summary>io.Copy between two stream connections. Returns null at the end of src.</summary>
    public static GoError? Copy(INetConn dst, INetConn src)
    {
        byte[] buf = System.Buffers.ArrayPool<byte>.Shared.Rent(32 * 1024);
        try
        {
            // gonet connections take heap memory without the copy their span overloads make.
            var gsrc = src as GonetTcpNetConn;
            var gdst = dst as GonetTcpNetConn;
            while (true)
            {
                int n;
                GoError? rerr = gsrc is not null ? gsrc.Read(buf.AsMemory(0, 32 * 1024), out n) : src.Read(buf.AsSpan(0, 32 * 1024), out n);
                if (n > 0)
                {
                    int w;
                    GoError? werr = gdst is not null ? gdst.Write(buf.AsMemory(0, n), out w) : dst.Write(buf.AsSpan(0, n), out w);
                    if (werr is not null)
                    {
                        return werr;
                    }
                    if (w != n)
                    {
                        return GoError.ErrShortWrite;
                    }
                }
                if (rerr is not null)
                {
                    return ReferenceEquals(rerr, GoError.EOF) ? null : rerr;
                }
            }
        }
        finally
        {
            System.Buffers.ArrayPool<byte>.Shared.Return(buf);
        }
    }

    /// <summary>Converts an exception from a gonet or socket operation to a Go error.</summary>
    public static GoError FromException(Exception e) => e switch
    {
        ObjectDisposedException => ErrClosed,
        EndOfStreamException => GoError.EOF,
        GonetException g => new NetError(g.Message, g.Timeout, g),
        SocketException { SocketErrorCode: SocketError.TimedOut or SocketError.WouldBlock } s => new NetError(s.Message, true, s),
        SocketException { SocketErrorCode: SocketError.OperationAborted or SocketError.Shutdown or SocketError.NotSocket } => ErrClosed,
        SocketException s => new NetError(s.Message, false, s),
        IOException { InnerException: SocketException inner } => FromException(inner),
        TimeoutException t => new NetError("i/o timeout", true, t),
        _ => new NetError(e.Message, false, e),
    };

    /// <summary>A Stream over a stream connection, for the bandwidth shaper's Copy.</summary>
    public static Stream AsStream(this INetConn c) => c as Stream ?? new NetConnStream(c);

    private sealed class NetConnStream(INetConn c) : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            GoError? err = c.Read(buffer, out int n);
            if (n > 0 || err is null)
            {
                return n;
            }
            if (ReferenceEquals(err, GoError.EOF))
            {
                return 0;
            }
            throw new IOException(err.Message);
        }

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            GoError? err = c.Write(buffer, out int n);
            if (err is not null)
            {
                throw new IOException(err.Message);
            }
            if (n != buffer.Length)
            {
                throw new IOException(GoError.ErrShortWrite.Message);
            }
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }
}

/// <summary>A gonet TCP connection as a net.Conn.</summary>
public sealed class GonetTcpNetConn(TcpConn conn) : INetConn
{
    /// <summary>The wrapped connection.</summary>
    public TcpConn Conn => conn;

    public EndPoint? RemoteEndPoint => conn.RemoteEndPoint;

    public GoError? Read(Span<byte> b, out int n)
    {
        try
        {
            n = conn.Read(b);
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException)
        {
            n = 0;
            return NetConns.FromException(e);
        }
        return n == 0 && b.Length != 0 ? GoError.EOF : null;
    }

    /// <summary>Reads into heap memory without a copy.</summary>
    public GoError? Read(Memory<byte> b, out int n)
    {
        try
        {
            n = conn.Read(b);
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException)
        {
            n = 0;
            return NetConns.FromException(e);
        }
        return n == 0 && b.Length != 0 ? GoError.EOF : null;
    }

    /// <summary>Writes heap memory without a copy.</summary>
    public GoError? Write(ReadOnlyMemory<byte> b, out int n)
    {
        try
        {
            conn.Write(b);
            n = b.Length;
            return null;
        }
        catch (GonetException e)
        {
            n = (int)e.BytesTransferred;
            return NetConns.FromException(e);
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException)
        {
            n = 0;
            return NetConns.FromException(e);
        }
    }

    public GoError? Write(ReadOnlySpan<byte> b, out int n)
    {
        try
        {
            conn.Write(b);
            n = b.Length;
            return null;
        }
        catch (GonetException e)
        {
            n = (int)e.BytesTransferred;
            return NetConns.FromException(e);
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException)
        {
            n = 0;
            return NetConns.FromException(e);
        }
    }

    public GoError? Close()
    {
        conn.Close();
        return null;
    }

    public GoError? CloseWrite()
    {
        try
        {
            conn.CloseWrite();
            return null;
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException)
        {
            return NetConns.FromException(e);
        }
    }

    public GoError? SetReadDeadline(DateTime t)
    {
        conn.SetReadDeadline(t);
        return null;
    }

    public GoError? SetWriteDeadline(DateTime t)
    {
        conn.SetWriteDeadline(t);
        return null;
    }
}

/// <summary>A gonet UDP connection as a net.Conn.</summary>
public sealed class GonetUdpNetConn(UdpConn conn) : INetConn
{
    /// <summary>The wrapped connection.</summary>
    public UdpConn Conn => conn;

    public EndPoint? RemoteEndPoint => conn.RemoteEndPoint;

    public GoError? Read(Span<byte> b, out int n)
    {
        byte[] tmp = System.Buffers.ArrayPool<byte>.Shared.Rent(Math.Max(b.Length, 1));
        try
        {
            n = conn.Read(tmp.AsMemory(0, b.Length));
            tmp.AsSpan(0, n).CopyTo(b);
            return null;
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException)
        {
            n = 0;
            return NetConns.FromException(e);
        }
        finally
        {
            System.Buffers.ArrayPool<byte>.Shared.Return(tmp);
        }
    }

    /// <summary>Reads into a heap buffer without a copy.</summary>
    public GoError? Read(Memory<byte> b, out int n)
    {
        try
        {
            n = conn.Read(b);
            return null;
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException)
        {
            n = 0;
            return NetConns.FromException(e);
        }
    }

    public GoError? Write(ReadOnlySpan<byte> b, out int n)
    {
        byte[] tmp = System.Buffers.ArrayPool<byte>.Shared.Rent(Math.Max(b.Length, 1));
        try
        {
            b.CopyTo(tmp);
            return Write(tmp.AsMemory(0, b.Length), out n);
        }
        finally
        {
            System.Buffers.ArrayPool<byte>.Shared.Return(tmp);
        }
    }

    /// <summary>Writes a heap buffer without a copy.</summary>
    public GoError? Write(ReadOnlyMemory<byte> b, out int n)
    {
        try
        {
            n = conn.Write(b);
            return null;
        }
        catch (GonetException e)
        {
            n = (int)e.BytesTransferred;
            return NetConns.FromException(e);
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException)
        {
            n = 0;
            return NetConns.FromException(e);
        }
    }

    public GoError? Close()
    {
        conn.Close();
        return null;
    }

    public GoError? CloseWrite() => NetConns.ErrUnsupported;

    public GoError? SetReadDeadline(DateTime t)
    {
        conn.SetReadDeadline(t);
        return null;
    }

    public GoError? SetWriteDeadline(DateTime t)
    {
        conn.SetWriteDeadline(t);
        return null;
    }
}

/// <summary>
/// A connected host socket as a net.Conn (*net.TCPConn or *net.UDPConn).
/// Deadlines become socket timeouts measured from each call, as .NET has no
/// absolute socket deadlines.
/// </summary>
public sealed class SocketNetConn : INetConn
{
    private readonly Socket _s;
    private readonly bool _stream;
    private long _readDeadlineTicks;
    private long _writeDeadlineTicks;
    private int _closed;
    private int _recvMs;
    private int _sendMs;

    /// <summary>Wraps a connected socket. The connection owns it.</summary>
    public SocketNetConn(Socket s)
    {
        _s = s;
        _stream = s.SocketType == SocketType.Stream;
    }

    /// <summary>The wrapped socket.</summary>
    public Socket Socket => _s;

    public EndPoint? RemoteEndPoint
    {
        get
        {
            try
            {
                return _s.RemoteEndPoint;
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException)
            {
                return null;
            }
        }
    }

    // Applies an absolute deadline as a relative socket timeout. Reports false when it passed.
    private static bool Timeout(long deadlineTicks, out int ms)
    {
        ms = 0;
        if (deadlineTicks == 0)
        {
            return true;
        }
        long left = deadlineTicks - DateTime.UtcNow.Ticks;
        if (left <= 0)
        {
            return false;
        }
        ms = (int)Math.Clamp((left + TimeSpan.TicksPerMillisecond - 1) / TimeSpan.TicksPerMillisecond, 1, int.MaxValue);
        return true;
    }

    private GoError ClosedOr(Exception e) => Volatile.Read(ref _closed) != 0 ? NetConns.ErrClosed : NetConns.FromException(e);

    public GoError? Read(Span<byte> b, out int n)
    {
        n = 0;
        if (Volatile.Read(ref _closed) != 0)
        {
            return NetConns.ErrClosed;
        }
        if (!Timeout(Volatile.Read(ref _readDeadlineTicks), out int ms))
        {
            return new NetError("i/o timeout", true);
        }
        try
        {
            if (ms != _recvMs)
            {
                // A setsockopt per read is a syscall; skip it when nothing changed.
                _s.ReceiveTimeout = ms;
                _recvMs = ms;
            }
            n = _s.Receive(b);
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            return ClosedOr(e);
        }
        return _stream && n == 0 && b.Length != 0 ? GoError.EOF : null;
    }

    public GoError? Write(ReadOnlySpan<byte> b, out int n)
    {
        n = 0;
        if (Volatile.Read(ref _closed) != 0)
        {
            return NetConns.ErrClosed;
        }
        if (!Timeout(Volatile.Read(ref _writeDeadlineTicks), out int ms))
        {
            return new NetError("i/o timeout", true);
        }
        try
        {
            if (ms != _sendMs)
            {
                _s.SendTimeout = ms;
                _sendMs = ms;
            }
            while (n < b.Length || (n == 0 && b.Length == 0))
            {
                int m = _s.Send(b[n..]);
                n += m;
                if (!_stream || b.Length == 0)
                {
                    break;
                }
            }
            return null;
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            return ClosedOr(e);
        }
    }

    public GoError? Close()
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0)
        {
            return NetConns.ErrClosed;
        }
        try
        {
            // Wake blocked readers and writers, as Go's Close does.
            _s.Shutdown(SocketShutdown.Both);
        }
        catch (SocketException)
        {
        }
        _s.Dispose();
        return null;
    }

    public GoError? CloseWrite()
    {
        if (!_stream)
        {
            return NetConns.ErrUnsupported;
        }
        try
        {
            _s.Shutdown(SocketShutdown.Send);
            return null;
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            return ClosedOr(e);
        }
    }

    public GoError? SetReadDeadline(DateTime t)
    {
        Volatile.Write(ref _readDeadlineTicks, t == default ? 0 : t.ToUniversalTime().Ticks);
        return null;
    }

    public GoError? SetWriteDeadline(DateTime t)
    {
        Volatile.Write(ref _writeDeadlineTicks, t == default ? 0 : t.ToUniversalTime().Ticks);
        return null;
    }
}

/// <summary>The default host dialer (net.Dialer.DialContext).</summary>
public static class HostDialer
{
    /// <summary>
    /// Dials network ("tcp", "tcp4", "tcp6", "udp", "udp4", "udp6") at a
    /// numeric "host:port" address. ctx cancels a TCP connect.
    /// </summary>
    public static GoError? DialContext(GoContext ctx, string network, string address, out INetConn? conn)
    {
        conn = null;
        if (!IPEndPoint.TryParse(address, out IPEndPoint? ep))
        {
            return new NetError($"dial {network} {address}: address {address}: missing port in address");
        }
        bool stream = network.StartsWith("tcp", StringComparison.Ordinal);
        if (ep.Address.IsIPv4MappedToIPv6)
        {
            ep = new IPEndPoint(ep.Address.MapToIPv4(), ep.Port);
        }
        if (OperatingSystem.IsLinux())
        {
            // Raw system calls as Go's runtime makes them: the host lockdown's
            // seccomp program kills or refuses the calls of a .NET Socket.
            byte[] ab = ep.Address.GetAddressBytes();
            Gvx.Tcpip.Address a = ab.Length == 4 ? Gvx.Tcpip.Address.AddrFrom4(ab) : Gvx.Tcpip.Address.AddrFrom16(ab);
            long timeout = ctx.Deadline(out DateTime d) ? Math.Max(1, (d.ToUniversalTime() - DateTime.UtcNow).Ticks * 100) : 0;
            (conn, GoError? rerr) = HostRawConn.Dial(network, address, a, (ushort)ep.Port, timeout, 15 * Gvx.Time.Duration.SecondNs, ctx.Done);
            return rerr;
        }
        var s = new Socket(ep.AddressFamily, stream ? SocketType.Stream : SocketType.Dgram, stream ? ProtocolType.Tcp : ProtocolType.Udp);
        try
        {
            if (stream)
            {
                s.NoDelay = true;
                s.ConnectAsync(ep, ctx.Done).AsTask().GetAwaiter().GetResult();
            }
            else
            {
                s.Connect(ep);
            }
        }
        catch (Exception e) when (e is SocketException or OperationCanceledException or ObjectDisposedException)
        {
            s.Dispose();
            GoError? cerr = ctx.Err();
            if (e is OperationCanceledException && cerr is not null)
            {
                return new NetError($"dial {network} {address}: {(ReferenceEquals(cerr, GoContext.DeadlineExceeded) ? "i/o timeout" : "operation was canceled")}", ReferenceEquals(cerr, GoContext.DeadlineExceeded), e, cerr);
            }
            return new NetError($"dial {network} {address}: {e.Message}", false, e);
        }
        conn = new SocketNetConn(s);
        return null;
    }
}
