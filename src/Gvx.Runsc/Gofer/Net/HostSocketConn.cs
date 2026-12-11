// The host sockets of netgofer's proxy mode: Go's net.Dialer and
// net.TCPConn/net.UDPConn as runsc/gofer/net/netgofer.go uses them. The
// sockets are made and driven with raw system calls (socket with
// SOCK_NONBLOCK|SOCK_CLOEXEC, connect, ppoll, read, write, setsockopt), the
// calls Go's runtime makes and the netgofer seccomp filter allows. A .NET
// Socket would make calls the filter kills the process for.

using System.Buffers.Binary;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Netbackend;
using Gvx.Tcpip;

namespace Gvx.Runsc.Gofer.Net;

/// <summary>A connected host TCP or UDP socket as a net.Conn.</summary>
internal sealed class HostSocketConn : INetConn
{
    private const int AF_INET = 2, AF_INET6 = 10;
    private const int SOCK_STREAM = 1, SOCK_DGRAM = 2, SOCK_NONBLOCK = 0x800, SOCK_CLOEXEC = 0x80000;
    private const int SOL_SOCKET = 1, SO_ERROR = 4, SO_BROADCAST = 6, SO_KEEPALIVE = 9;
    private const int IPPROTO_TCP = 6, IPPROTO_IPV6 = 41, IPV6_V6ONLY = 26;
    private const int TCP_NODELAY = 1, TCP_KEEPIDLE = 4, TCP_KEEPINTVL = 5, TCP_KEEPCNT = 6;
    private const short POLLIN = 0x1, POLLOUT = 0x4;

    // The longest single ppoll wait, so Close and deadline changes are seen.
    private const long PollSliceNs = 200 * Gvx.Time.Duration.MillisecondNs;

    private readonly int _fd;
    private readonly bool _stream;
    private readonly string _network;
    private readonly string _address;
    private readonly System.Threading.Lock _mu = new();
    private int _ops;
    private bool _closed;
    private bool _fdClosed;
    private long _readDeadlineTicks;
    private long _writeDeadlineTicks;

    private HostSocketConn(int fd, bool stream, string network, string address)
    {
        _fd = fd;
        _stream = stream;
        _network = network;
        _address = address;
    }

    public System.Net.EndPoint? RemoteEndPoint => null;

    /// <summary>
    /// Dials network ("tcp" or "udp") at addr:port, as net.Dialer does with
    /// Timeout timeoutNs and, for TCP, KeepAlive keepAliveNs. UDP sockets get
    /// SO_BROADCAST off (Go: disableUDPBroadcastControl).
    /// </summary>
    public static (INetConn? Conn, GoError? Err) Dial(string network, string address, Address addr, ushort port, long timeoutNs, long keepAliveNs, CancellationToken ct)
    {
        bool stream = network.StartsWith("tcp", StringComparison.Ordinal);
        bool v4 = addr.Len() == 4;
        int fd = Posix.Socket(v4 ? AF_INET : AF_INET6, (stream ? SOCK_STREAM : SOCK_DGRAM) | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0)
        {
            return (null, OpError("dial", network, address, Gvx.Host.HostErrno.FromResult(fd), "socket"));
        }
        var c = new HostSocketConn(fd, stream, network, address);
        GoError? err = c.Connect(v4, addr, port, timeoutNs, keepAliveNs, ct);
        if (err is not null)
        {
            c.Close();
            return (null, err);
        }
        return (c, null);
    }

    private GoError? Connect(bool v4, Address addr, ushort port, long timeoutNs, long keepAliveNs, CancellationToken ct)
    {
        if (!v4 && SetInt(IPPROTO_IPV6, IPV6_V6ONLY, 0) is { } e6)
        {
            return OpError("dial", _network, _address, e6, "setsockopt");
        }
        if (!_stream && SetInt(SOL_SOCKET, SO_BROADCAST, 0) is { } eb)
        {
            return OpError("dial", _network, _address, eb, "setsockopt");
        }
        Span<byte> sa = stackalloc byte[v4 ? 16 : 28];
        sa.Clear();
        BinaryPrimitives.WriteUInt16LittleEndian(sa, (ushort)(v4 ? AF_INET : AF_INET6));
        BinaryPrimitives.WriteUInt16BigEndian(sa[2..], port);
        addr.AsSlice().CopyTo(sa[(v4 ? 4 : 8)..]);
        int r = Posix.ConnectRaw(_fd, sa);
        if (r < 0)
        {
            Errno e = Gvx.Host.HostErrno.FromResult(r);
            if (e != Errno.EINPROGRESS && e != Errno.EINTR)
            {
                return OpError("dial", _network, _address, e, null);
            }
            long deadline = timeoutNs > 0 ? Environment.TickCount64 * Gvx.Time.Duration.MillisecondNs + timeoutNs : long.MaxValue;
            while (true)
            {
                if (ct.IsCancellationRequested)
                {
                    return new NetError($"dial {_network} {_address}: operation was canceled");
                }
                long left = deadline - Environment.TickCount64 * Gvx.Time.Duration.MillisecondNs;
                if (left <= 0)
                {
                    return new NetError($"dial {_network} {_address}: i/o timeout", true);
                }
                int pr = PollOnce(POLLOUT, Math.Min(left, PollSliceNs));
                if (pr < 0 && Gvx.Host.HostErrno.FromResult(pr) != Errno.EINTR)
                {
                    return OpError("dial", _network, _address, Gvx.Host.HostErrno.FromResult(pr), null);
                }
                if (pr > 0)
                {
                    break;
                }
            }
            Span<byte> v = stackalloc byte[4];
            if (Posix.Getsockopt(_fd, SOL_SOCKET, SO_ERROR, v, out _) is var gr && gr < 0)
            {
                return OpError("dial", _network, _address, Gvx.Host.HostErrno.FromResult(gr), "getsockopt");
            }
            int soErr = BinaryPrimitives.ReadInt32LittleEndian(v);
            if (soErr != 0)
            {
                return OpError("dial", _network, _address, (Errno)soErr, null);
            }
        }
        if (_stream)
        {
            // Go sets TCP_NODELAY on every TCP connection, then the dialer's
            // keepalive: idle and interval of KeepAlive, and 9 probes.
            SetInt(IPPROTO_TCP, TCP_NODELAY, 1);
            if (keepAliveNs > 0)
            {
                int secs = (int)((keepAliveNs + Gvx.Time.Duration.SecondNs - 1) / Gvx.Time.Duration.SecondNs);
                SetInt(SOL_SOCKET, SO_KEEPALIVE, 1);
                SetInt(IPPROTO_TCP, TCP_KEEPIDLE, secs);
                SetInt(IPPROTO_TCP, TCP_KEEPINTVL, secs);
                SetInt(IPPROTO_TCP, TCP_KEEPCNT, 9);
            }
        }
        return null;
    }

    private Errno? SetInt(int level, int name, int value)
    {
        Span<byte> v = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(v, value);
        int r = Posix.Setsockopt(_fd, level, name, v);
        return r < 0 ? Gvx.Host.HostErrno.FromResult(r) : null;
    }

    private static NetError OpError(string op, string network, string address, Errno e, string? syscall) =>
        new(syscall is null ? $"{op} {network} {address}: {e.HostMessage()}" : $"{op} {network} {address}: {syscall}: {e.HostMessage()}");

    // ppoll on the socket for events, for at most timeoutNs.
    private int PollOnce(short events, long timeoutNs)
    {
        Span<PollEvent> pfd = [new PollEvent { FD = _fd, Events = events }];
        ReadOnlySpan<Timespec> ts = [new Timespec { Sec = timeoutNs / Gvx.Time.Duration.SecondNs, Nsec = timeoutNs % Gvx.Time.Duration.SecondNs }];
        return Posix.Ppoll(pfd, ts);
    }

    private bool Enter()
    {
        lock (_mu)
        {
            if (_closed)
            {
                return false;
            }
            _ops++;
            return true;
        }
    }

    private void Leave()
    {
        lock (_mu)
        {
            if (--_ops == 0 && _closed && !_fdClosed)
            {
                _fdClosed = true;
                Posix.Close(_fd);
            }
        }
    }

    // Waits until the socket is ready for events or the deadline passes.
    // Returns null when ready, or the error to report.
    private GoError? Wait(short events, ref long deadlineTicks, string op)
    {
        while (true)
        {
            lock (_mu)
            {
                if (_closed)
                {
                    return NetConns.ErrClosed;
                }
            }
            long dl = Volatile.Read(ref deadlineTicks);
            long sliceNs = PollSliceNs;
            if (dl != 0)
            {
                long leftNs = (dl - DateTime.UtcNow.Ticks) * 100;
                if (leftNs <= 0)
                {
                    return new NetError($"{op} {_network} {_address}: i/o timeout", true);
                }
                sliceNs = Math.Min(sliceNs, leftNs);
            }
            int pr = PollOnce(events, sliceNs);
            if (pr > 0)
            {
                return null;
            }
            if (pr < 0 && Gvx.Host.HostErrno.FromResult(pr) != Errno.EINTR)
            {
                return OpError(op, _network, _address, Gvx.Host.HostErrno.FromResult(pr), null);
            }
        }
    }

    public GoError? Read(Span<byte> b, out int n)
    {
        n = 0;
        if (!Enter())
        {
            return NetConns.ErrClosed;
        }
        try
        {
            while (true)
            {
                long r = Posix.Read(_fd, b);
                if (r >= 0)
                {
                    n = (int)r;
                    if (r == 0 && _stream && b.Length > 0)
                    {
                        return GoError.EOF;
                    }
                    return null;
                }
                Errno e = Gvx.Host.HostErrno.FromResult(r);
                if (e == Errno.EINTR)
                {
                    continue;
                }
                if (e != Errno.EAGAIN)
                {
                    lock (_mu)
                    {
                        if (_closed)
                        {
                            return NetConns.ErrClosed;
                        }
                    }
                    return OpError("read", _network, _address, e, null);
                }
                if (Wait(POLLIN, ref _readDeadlineTicks, "read") is { } werr)
                {
                    return werr;
                }
            }
        }
        finally
        {
            Leave();
        }
    }

    public GoError? Write(ReadOnlySpan<byte> b, out int n)
    {
        n = 0;
        if (!Enter())
        {
            return NetConns.ErrClosed;
        }
        try
        {
            while (true)
            {
                long r = Posix.Write(_fd, b[n..]);
                if (r >= 0)
                {
                    n += (int)r;
                    // A datagram goes out whole; a stream write continues.
                    if (n >= b.Length || !_stream)
                    {
                        return null;
                    }
                    continue;
                }
                Errno e = Gvx.Host.HostErrno.FromResult(r);
                if (e == Errno.EINTR)
                {
                    continue;
                }
                if (e != Errno.EAGAIN)
                {
                    return OpError("write", _network, _address, e, null);
                }
                if (Wait(POLLOUT, ref _writeDeadlineTicks, "write") is { } werr)
                {
                    return werr;
                }
            }
        }
        finally
        {
            Leave();
        }
    }

    public GoError? Close()
    {
        lock (_mu)
        {
            if (_closed)
            {
                return NetConns.ErrClosed;
            }
            _closed = true;
            if (_ops == 0)
            {
                _fdClosed = true;
                Posix.Close(_fd);
                return null;
            }
        }
        // Wake operations blocked in ppoll; the last one closes the descriptor.
        Posix.Shutdown(_fd, 2 /* SHUT_RDWR */);
        return null;
    }

    public GoError? CloseWrite()
    {
        if (!_stream)
        {
            return NetConns.ErrUnsupported;
        }
        if (!Enter())
        {
            return NetConns.ErrClosed;
        }
        try
        {
            int r = Posix.Shutdown(_fd, 1 /* SHUT_WR */);
            return r < 0 ? OpError("shutdown", _network, _address, Gvx.Host.HostErrno.FromResult(r), null) : null;
        }
        finally
        {
            Leave();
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
