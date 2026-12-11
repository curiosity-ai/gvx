// Port of pkg/tcpip/adapters/gonet/gonet.go.
//
// Go's net.Conn, net.Listener, and net.PacketConn become .NET types:
// TcpConn is a Stream, TcpListener and UdpConn are IDisposable classes.
// Go's *net.OpError becomes GonetException (an IOException) with the same
// message; io.EOF becomes a zero-byte Stream read (TCP) or an
// EndOfStreamException (UDP). Deadlines are absolute DateTime values
// measured on the stack's clock. See docs/port/divergences.md.

using System.Globalization;
using System.Net;
using Gvx.Tcpip.Transport.Tcp;
using Gvx.Tcpip.Transport.Udp;
using Gvx.Waiter;
using StackT = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Tcpip.Adapters.Gonet;

/// <summary>
/// A failed network operation (Go: *net.OpError). The message is Go's
/// OpError text, such as "read tcp 10.0.0.1:80->10.0.0.2:1234: i/o timeout".
/// </summary>
public sealed class GonetException : IOException
{
    internal GonetException(string op, string net, string? source, string? addr, string err, bool timeout, long bytesTransferred)
        : base(Format(op, net, source, addr, err))
    {
        Op = op;
        Net = net;
        SourceAddr = source;
        Addr = addr;
        Error = err;
        Timeout = timeout;
        BytesTransferred = bytesTransferred;
    }

    /// <summary>The operation: "read", "write", "accept", "connect", "bind", "listen", or "close".</summary>
    public string Op { get; }

    /// <summary>The network: "tcp" or "udp".</summary>
    public string Net { get; }

    /// <summary>The local address in Go's host:port form, or null (Go: OpError.Source).</summary>
    public string? SourceAddr { get; }

    /// <summary>The remote address in Go's host:port form, or null.</summary>
    public string? Addr { get; }

    /// <summary>The text of the underlying error.</summary>
    public string Error { get; }

    /// <summary>The operation hit its deadline (Go: net.Error.Timeout).</summary>
    public bool Timeout { get; }

    /// <summary>The bytes written before the failure (Go returns them with the error).</summary>
    public long BytesTransferred { get; }

    // net.OpError.Error.
    private static string Format(string op, string net, string? source, string? addr, string err)
    {
        string s = op;
        if (net.Length != 0)
        {
            s += " " + net;
        }
        if (source is not null)
        {
            s += " " + source;
        }
        if (addr is not null)
        {
            s += source is not null ? "->" : " ";
            s += addr;
        }
        return s + ": " + err;
    }
}

/// <summary>Package-level functions of gonet: listening and dialing.</summary>
public static class Gonet
{
    /// <summary>
    /// The listen backlog. Go's net package reads /proc/sys/net/core/somaxconn;
    /// this matches the common Linux default.
    /// </summary>
    internal const int MaxListenBacklog = 4096;

    internal const string TimeoutText = "i/o timeout";

    /// <summary>Creates a TcpListener bound to addr (Go: ListenTCP).</summary>
    public static TcpListener ListenTCP(StackT s, FullAddress addr, NetworkProtocolNumber network)
    {
        var wq = new Queue();
        Error? err = s.NewEndpoint(Tcp.ProtocolNumber, network, wq, out IEndpoint? ep);
        if (err is not null)
        {
            throw new IOException(err.ToString());
        }
        err = ep!.Bind(addr);
        if (err is not null)
        {
            ep.Close();
            throw new GonetException("bind", "tcp", null, AddrString(addr), err.ToString(), false, 0);
        }
        err = ep.Listen(MaxListenBacklog);
        if (err is not null)
        {
            ep.Close();
            throw new GonetException("listen", "tcp", null, AddrString(addr), err.ToString(), false, 0);
        }
        return new TcpListener(s, wq, ep);
    }

    /// <summary>Creates a TcpConn connected to addr (Go: DialTCP).</summary>
    public static TcpConn DialTCP(StackT s, FullAddress addr, NetworkProtocolNumber network) =>
        DialTCPWithBind(s, default, addr, network, CancellationToken.None);

    /// <summary>Like DialTCP, but ct cancels the connection attempt (Go: DialContextTCP).</summary>
    public static TcpConn DialContextTCP(StackT s, FullAddress addr, NetworkProtocolNumber network, CancellationToken ct) =>
        DialTCPWithBind(s, default, addr, network, ct);

    /// <summary>
    /// Creates a TcpConn connected to remoteAddr, bound first to localAddr
    /// unless it is the zero address (Go: DialTCPWithBind). Cancellation
    /// throws OperationCanceledException.
    /// </summary>
    public static TcpConn DialTCPWithBind(StackT s, FullAddress localAddr, FullAddress remoteAddr, NetworkProtocolNumber network, CancellationToken ct = default)
    {
        var wq = new Queue();
        Error? err = s.NewEndpoint(Tcp.ProtocolNumber, network, wq, out IEndpoint? ep);
        if (err is not null)
        {
            throw new IOException(err.ToString());
        }

        // Connect always reports an error, so register unconditionally.
        var w = new Waker();
        w.Entry.Init(w, EventMask.WritableEvents);
        wq.EventRegister(w.Entry);
        try
        {
            // As in Go, the endpoint is not closed on this path or after a
            // failed Bind.
            ct.ThrowIfCancellationRequested();

            if (localAddr != default)
            {
                err = ep!.Bind(localAddr);
                if (err is not null)
                {
                    throw new IOException($"ep.Bind({FullAddressPlusV(localAddr)}) = {err}");
                }
            }

            err = ep!.Connect(remoteAddr);
            if (err is ErrConnectStarted)
            {
                if (!w.Select(ct))
                {
                    ep.Close();
                    ct.ThrowIfCancellationRequested();
                }
                err = ep.LastError();
            }
            if (err is not null)
            {
                ep.Close();
                throw new GonetException("connect", "tcp", null, AddrString(remoteAddr), err.ToString(), false, 0);
            }
            return new TcpConn(s.Clock(), wq, ep);
        }
        finally
        {
            wq.EventUnregister(w.Entry);
        }
    }

    /// <summary>
    /// Creates a UdpConn (Go: DialUDP). A null laddr picks a local address
    /// on first use; a null raddr leaves the connection unconnected.
    /// </summary>
    public static UdpConn DialUDP(StackT s, FullAddress? laddr, FullAddress? raddr, NetworkProtocolNumber network)
    {
        var wq = new Queue();
        Error? err = s.NewEndpoint(Udp.ProtocolNumber, network, wq, out IEndpoint? ep);
        if (err is not null)
        {
            throw new IOException(err.ToString());
        }
        if (laddr is { } la)
        {
            err = ep!.Bind(la);
            if (err is not null)
            {
                ep.Close();
                throw new GonetException("bind", "udp", null, AddrString(la), err.ToString(), false, 0);
            }
        }
        var c = new UdpConn(s.Clock(), wq, ep!);
        if (raddr is { } ra)
        {
            err = ep!.Connect(ra);
            if (err is not null)
            {
                ep.Close();
                throw new GonetException("connect", "udp", null, AddrString(ra), err.ToString(), false, 0);
            }
        }
        return c;
    }

    /// <summary>
    /// Formats an address as Go's net.TCPAddr and net.UDPAddr String do: an
    /// empty IP prints as "", IPv4 and IPv4-mapped addresses as dotted quads,
    /// and IPv6 addresses in brackets.
    /// </summary>
    internal static string AddrString(FullAddress a)
    {
        string ip = IPString(a.Addr);
        string port = a.Port.ToString(CultureInfo.InvariantCulture);
        return ip.Contains(':', StringComparison.Ordinal) ? "[" + ip + "]:" + port : ip + ":" + port;
    }

    // net.IP.String through ipEmptyString.
    private static string IPString(Address addr)
    {
        ReadOnlySpan<byte> b = addr.AsSlice();
        if (b.Length == 0)
        {
            return "";
        }
        if (b.Length == 16 && b[..10].IndexOfAnyExcept((byte)0) < 0 && b[10] == 0xff && b[11] == 0xff)
        {
            return Address.AddrFrom4(b[12..]).ToString();
        }
        return addr.ToString();
    }

    // Go's %+v of a tcpip.FullAddress.
    private static string FullAddressPlusV(FullAddress a) =>
        string.Create(CultureInfo.InvariantCulture, $"{{NIC:{(int)a.NIC} Addr:{a.Addr} Port:{a.Port} LinkAddr:{a.LinkAddr}}}");

    /// <summary>Converts an address to an IPEndPoint; an empty IP becomes the unspecified address.</summary>
    internal static IPEndPoint ToEndPoint(FullAddress a)
    {
        ReadOnlySpan<byte> b = a.Addr.AsSlice();
        IPAddress ip = b.Length is 4 or 16 ? new IPAddress(b) : IPAddress.Any;
        return new IPEndPoint(ip, a.Port);
    }

    internal static FullAddress FromEndPoint(IPEndPoint ep) => new()
    {
        Addr = Address.AddrFromSlice(ep.Address.GetAddressBytes()),
        Port = (ushort)ep.Port,
    };

    internal static string EndPointString(IPEndPoint ep) => AddrString(FromEndPoint(ep));

    /// <summary>
    /// The read loop shared by TcpConn.Read and UdpConn.ReadFrom (Go:
    /// commonRead). Returns the byte count, or -1 for io.EOF.
    /// </summary>
    internal static long CommonRead(MemoryWriter w, IEndpoint ep, Queue wq, CancelChannel deadline, bool needAddr, out FullAddress addr, IOpErrorer errorer, ref Waker? waker)
    {
        addr = default;
        if (deadline.IsClosed)
        {
            throw errorer.NewOpError("read", TimeoutText, true, 0);
        }

        var opts = new ReadOptions { NeedRemoteAddr = needAddr };
        Error? err = ep.Read(w, opts, out ReadResult res);

        if (err is ErrWouldBlock)
        {
            err = WaitRead(w, ep, wq, deadline, opts, errorer, ref waker, out res);
        }

        if (err is ErrClosedForReceive)
        {
            return -1;
        }
        if (err is not null)
        {
            throw errorer.NewOpError("read", err.ToString(), false, 0);
        }
        addr = res.RemoteAddr;
        return res.Count;
    }

    // The blocking part of CommonRead, out of line so the fast path stays small.
    private static Error? WaitRead(MemoryWriter w, IEndpoint ep, Queue wq, CancelChannel deadline, ReadOptions opts, IOpErrorer errorer, ref Waker? waker, out ReadResult res)
    {
        Waker wk = waker ??= new Waker();
        wk.Clear();
        wk.Entry.Init(wk, EventMask.ReadableEvents);
        wq.EventRegister(wk.Entry);
        errorer.SetBlocked(wk, true);
        try
        {
            while (true)
            {
                Error? err = ep.Read(w, opts, out res);
                if (err is not ErrWouldBlock)
                {
                    return err;
                }
                if (!wk.Select(deadline))
                {
                    throw errorer.NewOpError("read", TimeoutText, true, 0);
                }
            }
        }
        finally
        {
            errorer.SetBlocked(wk, false);
            wq.EventUnregister(wk.Entry);
        }
    }
}

/// <summary>Builds operation errors with an object's addresses (Go: opErrorer).</summary>
internal interface IOpErrorer
{
    GonetException NewOpError(string op, string err, bool timeout, long n);

    /// <summary>Records which waker a blocked read uses, for tests.</summary>
    void SetBlocked(Waker w, bool blocked);
}

/// <summary>A listening TCP endpoint (Go: gonet.TCPListener, a net.Listener).</summary>
public sealed class TcpListener : IDisposable
{
    private readonly StackT _stack;
    private readonly IEndpoint _ep;
    private readonly Queue _wq;
    private readonly CancelChannel _cancel = new();

    /// <summary>Wraps a listening endpoint (Go: NewTCPListener).</summary>
    public TcpListener(StackT s, Queue wq, IEndpoint ep)
    {
        _stack = s;
        _wq = wq;
        _ep = ep;
    }

    /// <summary>The waker of a blocked Accept, for tests.</summary>
    internal Waker? AcceptWaker { get; private set; }

    /// <summary>Closes the endpoint (Go: Close, which always returns nil).</summary>
    public void Close() => _ep.Close();

    public void Dispose() => Close();

    /// <summary>Shuts the endpoint down and cancels blocked Accept calls.</summary>
    public void Shutdown()
    {
        _ep.Shutdown(ShutdownFlags.ShutdownWrite | ShutdownFlags.ShutdownRead);
        _cancel.Close();
    }

    /// <summary>The bound address, or null.</summary>
    public IPEndPoint? LocalEndPoint => _ep.GetLocalAddress(out FullAddress a) is null ? Gonet.ToEndPoint(a) : null;

    internal string? AddrString() => _ep.GetLocalAddress(out FullAddress a) is null ? Gonet.AddrString(a) : null;

    /// <summary>
    /// Waits for and returns the next connection. Throws
    /// OperationCanceledException ("operation canceled") after Shutdown, or
    /// GonetException.
    /// </summary>
    public TcpConn Accept()
    {
        Error? err = _ep.Accept(out _, out IEndpoint? n, out Queue? wq);

        if (err is ErrWouldBlock)
        {
            var w = new Waker();
            w.Entry.Init(w, EventMask.ReadableEvents);
            _wq.EventRegister(w.Entry);
            AcceptWaker = w;
            try
            {
                while (true)
                {
                    err = _ep.Accept(out _, out n, out wq);
                    if (err is not ErrWouldBlock)
                    {
                        break;
                    }
                    if (!w.Select(_cancel))
                    {
                        throw new OperationCanceledException("operation canceled");
                    }
                }
            }
            finally
            {
                AcceptWaker = null;
                _wq.EventUnregister(w.Entry);
            }
        }

        if (err is not null)
        {
            throw new GonetException("accept", "tcp", null, AddrString(), err.ToString(), false, 0);
        }
        return new TcpConn(_stack.Clock(), wq!, n!);
    }
}

/// <summary>
/// A TCP connection as a Stream (Go: gonet.TCPConn, a net.Conn). Read
/// returns 0 at end of stream. Failures throw GonetException; a Write that
/// fails part way reports the bytes written in BytesTransferred.
/// </summary>
public sealed class TcpConn : Stream, IOpErrorer
{
    private readonly DeadlineTimer _deadlines;
    private readonly Queue _wq;
    private readonly IEndpoint _ep;

    // Serializes reads. Lock order: _readMu before the deadline lock.
    private readonly Lock _readMu = new();

    // Guarded by _readMu.
    private readonly MemoryWriter _reader = new();
    private Waker? _readWaker;

    private MemoryPayloader? _payloader = new();
    private Waker? _writeWakerCache;

    /// <summary>Wraps a connected endpoint (Go: NewTCPConn). Deadlines use clock.</summary>
    public TcpConn(IClock clock, Queue wq, IEndpoint ep)
    {
        _deadlines = new DeadlineTimer(clock);
        _wq = wq;
        _ep = ep;
    }

    /// <summary>The waker of a blocked Read, for tests.</summary>
    internal Waker? ReadWaker { get; private set; }

    /// <summary>The waker of a blocked Write, for tests.</summary>
    internal Waker? WriteWaker { get; private set; }

    public override bool CanRead => true;

    public override bool CanWrite => true;

    public override bool CanSeek => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Flush()
    {
    }

    /// <summary>Sets the read and write deadlines; default(DateTime) clears them.</summary>
    public void SetDeadline(DateTime t) => _deadlines.SetDeadline(t);

    /// <summary>Sets the read deadline; default(DateTime) clears it.</summary>
    public void SetReadDeadline(DateTime t) => _deadlines.SetReadDeadline(t);

    /// <summary>Sets the write deadline; default(DateTime) clears it.</summary>
    public void SetWriteDeadline(DateTime t) => _deadlines.SetWriteDeadline(t);

    public override int Read(byte[] buffer, int offset, int count) => Read(new Memory<byte>(buffer, offset, count));

    public override int Read(Span<byte> buffer)
    {
        byte[] tmp = System.Buffers.ArrayPool<byte>.Shared.Rent(buffer.Length);
        try
        {
            int n = Read(tmp.AsMemory(0, buffer.Length));
            tmp.AsSpan(0, n).CopyTo(buffer);
            return n;
        }
        finally
        {
            System.Buffers.ArrayPool<byte>.Shared.Return(tmp);
        }
    }

    /// <summary>Reads into b. Returns 0 at end of stream (Go: io.EOF).</summary>
    public int Read(Memory<byte> b)
    {
        lock (_readMu)
        {
            CancelChannel deadline = _deadlines.ReadCancel();
            _reader.Reset(b);
            long n = Gonet.CommonRead(_reader, _ep, _wq, deadline, false, out _, this, ref _readWaker);
            if (n > 0)
            {
                _ep.ModerateRecvBuf(n);
            }
            return n < 0 ? 0 : (int)n;
        }
    }

    public override void Write(byte[] buffer, int offset, int count) => Write(new ReadOnlyMemory<byte>(buffer, offset, count));

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        byte[] tmp = System.Buffers.ArrayPool<byte>.Shared.Rent(buffer.Length);
        try
        {
            buffer.CopyTo(tmp);
            Write(tmp.AsMemory(0, buffer.Length));
        }
        finally
        {
            System.Buffers.ArrayPool<byte>.Shared.Return(tmp);
        }
    }

    /// <summary>Writes all of b, waiting for buffer space as needed.</summary>
    public void Write(ReadOnlyMemory<byte> b)
    {
        CancelChannel deadline = _deadlines.WriteCancel();

        // Has the deadline already expired?
        if (deadline.IsClosed)
        {
            throw NewOpError("write", Gonet.TimeoutText, true, 0);
        }

        // Two soft failures can interleave in any order: Write may write
        // nothing and return ErrWouldBlock, so wait for a notification; or it
        // may write part of the data without error, so write the rest.
        MemoryPayloader r = Interlocked.Exchange(ref _payloader, null) ?? new MemoryPayloader();
        Waker? w = null;
        long nbytes = 0;
        try
        {
            while (nbytes != b.Length)
            {
                r.Reset(b[(int)nbytes..]);
                Error? err = _ep.Write(r, default, out long n);
                nbytes += n;
                switch (err)
                {
                    case null:
                        break;
                    case ErrWouldBlock:
                        if (w is null)
                        {
                            // Retry right after registering, in case space
                            // appeared before the notification was set up.
                            w = RegisterWriteWaker();
                        }
                        else if (!w.Select(deadline))
                        {
                            throw NewOpError("write", Gonet.TimeoutText, true, nbytes);
                        }
                        break;
                    default:
                        throw NewOpError("write", err.ToString(), false, nbytes);
                }
            }
        }
        finally
        {
            if (w is not null)
            {
                WriteWaker = null;
                _wq.EventUnregister(w.Entry);
                _writeWakerCache = w;
            }
            r.Reset(default);
            _payloader = r;
        }
    }

    private Waker RegisterWriteWaker()
    {
        Waker w = Interlocked.Exchange(ref _writeWakerCache, null) ?? new Waker();
        w.Clear();
        w.Entry.Init(w, EventMask.WritableEvents);
        _wq.EventRegister(w.Entry);
        WriteWaker = w;
        return w;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _ep.Close();
        }
        base.Dispose(disposing);
    }

    /// <summary>Shuts down the reading side (a TCP half-close). Most callers should Dispose.</summary>
    public void CloseRead()
    {
        Error? err = _ep.Shutdown(ShutdownFlags.ShutdownRead);
        if (err is not null)
        {
            throw NewOpError("close", err.ToString(), false, 0);
        }
    }

    /// <summary>Shuts down the writing side (a TCP half-close). Most callers should Dispose.</summary>
    public void CloseWrite()
    {
        Error? err = _ep.Shutdown(ShutdownFlags.ShutdownWrite);
        if (err is not null)
        {
            throw NewOpError("close", err.ToString(), false, 0);
        }
    }

    /// <summary>The local address, or null.</summary>
    public IPEndPoint? LocalEndPoint => _ep.GetLocalAddress(out FullAddress a) is null ? Gonet.ToEndPoint(a) : null;

    /// <summary>The remote address, or null.</summary>
    public IPEndPoint? RemoteEndPoint => _ep.GetRemoteAddress(out FullAddress a) is null ? Gonet.ToEndPoint(a) : null;

    internal string? LocalAddrString() => _ep.GetLocalAddress(out FullAddress a) is null ? Gonet.AddrString(a) : null;

    internal string? RemoteAddrString() => _ep.GetRemoteAddress(out FullAddress a) is null ? Gonet.AddrString(a) : null;

    GonetException IOpErrorer.NewOpError(string op, string err, bool timeout, long n) => NewOpError(op, err, timeout, n);

    void IOpErrorer.SetBlocked(Waker w, bool blocked) => ReadWaker = blocked ? w : null;

    private GonetException NewOpError(string op, string err, bool timeout, long n) =>
        new(op, "tcp", LocalAddrString(), RemoteAddrString(), err, timeout, n);
}

/// <summary>
/// A UDP endpoint (Go: gonet.UDPConn, a net.Conn and net.PacketConn).
/// Reads at end of stream throw EndOfStreamException (Go: io.EOF), since a
/// zero-length datagram is valid. Failures throw GonetException.
/// </summary>
public sealed class UdpConn : IDisposable, IOpErrorer
{
    private readonly DeadlineTimer _deadlines;
    private readonly IEndpoint _ep;
    private readonly Queue _wq;
    private MemoryWriter? _writerCache = new();
    private MemoryPayloader? _payloaderCache = new();

    /// <summary>Wraps a UDP endpoint (Go: NewUDPConn). Deadlines use clock.</summary>
    public UdpConn(IClock clock, Queue wq, IEndpoint ep)
    {
        _deadlines = new DeadlineTimer(clock);
        _ep = ep;
        _wq = wq;
    }

    /// <summary>The waker of a blocked read, for tests.</summary>
    internal Waker? ReadWaker { get; private set; }

    /// <summary>The waker of a blocked write, for tests.</summary>
    internal Waker? WriteWaker { get; private set; }

    /// <summary>Sets the read and write deadlines; default(DateTime) clears them.</summary>
    public void SetDeadline(DateTime t) => _deadlines.SetDeadline(t);

    /// <summary>Sets the read deadline; default(DateTime) clears it.</summary>
    public void SetReadDeadline(DateTime t) => _deadlines.SetReadDeadline(t);

    /// <summary>Sets the write deadline; default(DateTime) clears it.</summary>
    public void SetWriteDeadline(DateTime t) => _deadlines.SetWriteDeadline(t);

    /// <summary>The remote address, or null.</summary>
    public IPEndPoint? RemoteEndPoint => _ep.GetRemoteAddress(out FullAddress a) is null ? Gonet.ToEndPoint(a) : null;

    /// <summary>The local address, or null.</summary>
    public IPEndPoint? LocalEndPoint => _ep.GetLocalAddress(out FullAddress a) is null ? Gonet.ToEndPoint(a) : null;

    internal string? LocalAddrString() => _ep.GetLocalAddress(out FullAddress a) is null ? Gonet.AddrString(a) : null;

    internal string? RemoteAddrString() => _ep.GetRemoteAddress(out FullAddress a) is null ? Gonet.AddrString(a) : null;

    /// <summary>Reads one datagram into b (Go: Read).</summary>
    public int Read(Memory<byte> b) => ReadFromCore(b, out _);

    /// <summary>Reads one datagram into b and reports its sender (Go: ReadFrom).</summary>
    public int ReadFrom(Memory<byte> b, out IPEndPoint? from)
    {
        int n = ReadFromCore(b, out FullAddress addr);
        from = Gonet.ToEndPoint(addr);
        return n;
    }

    internal int ReadFromCore(Memory<byte> b, out FullAddress addr)
    {
        CancelChannel deadline = _deadlines.ReadCancel();
        MemoryWriter w = Interlocked.Exchange(ref _writerCache, null) ?? new MemoryWriter();
        Waker? waker = null;
        try
        {
            w.Reset(b);
            long n = Gonet.CommonRead(w, _ep, _wq, deadline, true, out addr, this, ref waker);
            if (n < 0)
            {
                throw new EndOfStreamException("EOF");
            }
            return (int)n;
        }
        finally
        {
            w.Reset(default);
            _writerCache = w;
        }
    }

    /// <summary>Sends b to the connected peer (Go: Write).</summary>
    public int Write(ReadOnlyMemory<byte> b) => WriteTo(b, null);

    /// <summary>Sends b to addr, or to the connected peer if addr is null (Go: WriteTo).</summary>
    public int WriteTo(ReadOnlyMemory<byte> b, IPEndPoint? addr)
    {
        CancelChannel deadline = _deadlines.WriteCancel();
        string? remote = addr is null ? null : Gonet.EndPointString(addr);

        // Has the deadline already expired?
        if (deadline.IsClosed)
        {
            throw NewRemoteOpError("write", remote, Gonet.TimeoutText, true, 0);
        }

        var writeOptions = default(WriteOptions);
        if (addr is not null)
        {
            writeOptions.To = Gonet.FromEndPoint(addr);
        }

        MemoryPayloader r = Interlocked.Exchange(ref _payloaderCache, null) ?? new MemoryPayloader();
        try
        {
            r.Reset(b);
            Error? err = _ep.Write(r, writeOptions, out long n);
            if (err is ErrWouldBlock)
            {
                var w = new Waker();
                w.Entry.Init(w, EventMask.WritableEvents);
                _wq.EventRegister(w.Entry);
                WriteWaker = w;
                try
                {
                    while (true)
                    {
                        if (!w.Select(deadline))
                        {
                            throw NewRemoteOpError("write", remote, Gonet.TimeoutText, true, n);
                        }
                        err = _ep.Write(r, writeOptions, out n);
                        if (err is not ErrWouldBlock)
                        {
                            break;
                        }
                    }
                }
                finally
                {
                    WriteWaker = null;
                    _wq.EventUnregister(w.Entry);
                }
            }
            if (err is null)
            {
                return (int)n;
            }
            throw NewRemoteOpError("write", remote, err.ToString(), false, n);
        }
        finally
        {
            r.Reset(default);
            _payloaderCache = r;
        }
    }

    /// <summary>Closes the endpoint (Go: Close, which always returns nil).</summary>
    public void Close() => _ep.Close();

    public void Dispose() => Close();

    GonetException IOpErrorer.NewOpError(string op, string err, bool timeout, long n) => NewRemoteOpError(op, null, err, timeout, n);

    void IOpErrorer.SetBlocked(Waker w, bool blocked) => ReadWaker = blocked ? w : null;

    private GonetException NewRemoteOpError(string op, string? remote, string err, bool timeout, long n) =>
        new(op, "udp", LocalAddrString(), remote, err, timeout, n);
}
