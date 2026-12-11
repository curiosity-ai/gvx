// Port of pkg/sentry/socket/netlink/genetlink/wireguard/bind.go: the UDP side
// of a guest wireguard link, a conn.Bind over UDP endpoints of the network
// stack that created the link.

using System.Net;
using Gvx.Tcpip;
using Gvx.Tcpip.Adapters.Gonet;
using Gvx.Wireguard.Conn;
using H = Gvx.Tcpip.Header.Header;
using SysErr = Gvx.Syserr.Error;
using TcpipEndpoint = Gvx.Tcpip.IEndpoint;
using TcpipStack = Gvx.Tcpip.Stack.Stack;
using WaiterQueue = Gvx.Waiter.Queue;
using WgEndpoint = Gvx.Wireguard.Conn.IEndpoint;
using WgtunPkg = Gvx.Tcpip.Link.Wgtun.Wgtun;

namespace Gvx.Sentry.Socket.Netlink.Genetlink.Wireguard;

/// <summary>
/// The errno of a failed UDP bind for the netlink handler, and the error of
/// the stack for a link-up request (Go: bindError).
/// </summary>
internal sealed class BindException(SysErr err, Error? terr) : Exception("wireguard: " + err.ToString())
{
    public SysErr Err { get; } = err;

    public Error? TErr { get; } = terr;

    public static BindException FromTcpip(Error terr) => new(SyserrNetstack.TranslateNetstackError(terr)!, terr);
}

/// <summary>One generation of UDP endpoints (Go: bindSession).</summary>
internal sealed class BindSession
{
    public UdpConn V4 = null!;
    public UdpConn? V6;
    public List<TcpipEndpoint> Eps = [];
    public ushort Port;
    private int _closed;

    public bool Closed => Volatile.Read(ref _closed) != 0;

    public void Close()
    {
        Volatile.Write(ref _closed, 1);
        V4.Close();
        V6?.Close();
    }
}

/// <summary>
/// A conn.Bind over UDP endpoints of a network stack (Go: netBind). It keeps
/// the port and the mark of the device, as struct wg_device does in Linux.
/// </summary>
internal sealed partial class NetBind : IBind
{
    /// <summary>The retries to find one port free for both families (wg_socket_init).</summary>
    private const int PortRetries = 100;

    /// <summary>The error of a device whose creating namespace ended: ENONET.</summary>
    internal static readonly BindException ErrBirthplaceEnded = new(SyserrNetstack.ErrNoNet, ErrNoNet.Instance);

    public readonly TcpipStack? Stack;
    private readonly Lock _mu = new();
    private BindSession? _session;
    private BindSession? _pending;
    private ushort _incoming;
    private uint _mark;
    private bool _gone;

    public NetBind(TcpipStack? s) => Stack = s;

    /// <summary>Whether the creating namespace ended (Go: gone).</summary>
    public bool Gone
    {
        get
        {
            lock (_mu)
            {
                return _gone;
            }
        }
    }

    /// <summary>Whether a generation of sockets is open, for tests.</summary>
    internal bool HasSession
    {
        get
        {
            lock (_mu)
            {
                return _session is not null;
            }
        }
    }

    public void ClosePending()
    {
        BindSession? p;
        lock (_mu)
        {
            p = _pending;
            _pending = null;
        }
        p?.Close();
    }

    /// <inheritdoc/>
    public Exception? Open(ushort port, out ReceiveFunc[] fns, out ushort actualPort)
    {
        fns = [];
        actualPort = 0;
        lock (_mu)
        {
            if (_session is not null)
            {
                return Conn.ErrBindAlreadyOpen;
            }
            if (_gone)
            {
                return ErrBirthplaceEnded;
            }
            BindSession? s = _pending;
            _pending = null;
            if (s is null)
            {
                Exception? err = OpenLocked(_incoming, out s);
                if (err is not null)
                {
                    return err;
                }
            }
            _session = s!;
            _incoming = s!.Port;
            fns = s.V6 is null ? [Receive(s, s.V4)] : [Receive(s, s.V4), Receive(s, s.V6)];
            actualPort = s.Port;
            return null;
        }
    }

    // Go: openLocked. With port 0 the IPv4 endpoint selects the port, and a
    // retry runs when another socket owns the IPv6 side of it.
    private Exception? OpenLocked(ushort port, out BindSession? session)
    {
        session = null;
        bool hasV6 = Stack!.CheckNetworkProtocol(H.IPv6ProtocolNumber);
        for (int attempt = 0; ; attempt++)
        {
            var s = new BindSession();
            Exception? err = Listen(H.IPv4ProtocolNumber, port, out UdpConn? v4, out TcpipEndpoint? ep4, out ushort actual);
            if (err is not null)
            {
                return err;
            }
            s.V4 = v4!;
            s.Port = actual;
            s.Eps.Add(ep4!);
            if (hasV6)
            {
                err = Listen(H.IPv6ProtocolNumber, actual, out UdpConn? v6, out TcpipEndpoint? ep6, out _);
                if (err is not null)
                {
                    v4!.Close();
                    if (port != 0 || attempt >= PortRetries || err is not BindException be || !ReferenceEquals(be.Err, SyserrNetstack.ErrPortInUse))
                    {
                        return err;
                    }
                    continue;
                }
                s.V6 = v6;
                s.Eps.Add(ep6!);
            }
            foreach (TcpipEndpoint ep in s.Eps)
            {
                ep.SocketOptions().SetMark(_mark);
            }
            session = s;
            return null;
        }
    }

    public ushort IncomingPort()
    {
        lock (_mu)
        {
            return _incoming;
        }
    }

    /// <summary>Stores the port for the next Open; changes no socket (Go: setIncoming).</summary>
    public void SetIncoming(ushort port)
    {
        lock (_mu)
        {
            _incoming = port;
        }
    }

    /// <summary>
    /// Binds the sockets of port for the next Open. A failure keeps the open
    /// sockets and the stored port (Go: prepare).
    /// </summary>
    public Exception? Prepare(ushort port)
    {
        lock (_mu)
        {
            if (_gone)
            {
                return ErrBirthplaceEnded;
            }
            Exception? err = OpenLocked(port, out BindSession? s);
            if (err is not null)
            {
                return err;
            }
            _pending?.Close();
            _pending = s;
            return null;
        }
    }

    /// <summary>Stores the mark and gives it to the open sockets (Go: setMark).</summary>
    public void SetMarkValue(uint mark)
    {
        lock (_mu)
        {
            _mark = mark;
            foreach (BindSession? s in (ReadOnlySpan<BindSession?>)[_session, _pending])
            {
                if (s is null)
                {
                    continue;
                }
                foreach (TcpipEndpoint ep in s.Eps)
                {
                    ep.SocketOptions().SetMark(mark);
                }
            }
        }
    }

    /// <summary>Closes the sockets and refuses every later Open (Go: birthplaceEnded).</summary>
    public void BirthplaceEnded()
    {
        BindSession? s, p;
        lock (_mu)
        {
            _gone = true;
            s = _session;
            p = _pending;
            _session = null;
            _pending = null;
        }
        s?.Close();
        p?.Close();
    }

    // Go: listen. One UDP endpoint of one family on the wildcard address.
    private Exception? Listen(NetworkProtocolNumber proto, ushort port, out UdpConn? conn, out TcpipEndpoint? endpoint, out ushort localPort)
    {
        conn = null;
        endpoint = null;
        localPort = 0;
        var wq = new WaiterQueue();
        Error? terr = Stack!.NewEndpoint(Gvx.Tcpip.Transport.Udp.Udp.ProtocolNumber, proto, wq, out TcpipEndpoint? ep);
        if (terr is not null)
        {
            return BindException.FromTcpip(terr);
        }
        if (proto == H.IPv6ProtocolNumber)
        {
            ep!.SocketOptions().SetV6Only(true);
        }
        terr = ep!.Bind(new FullAddress { Port = port });
        if (terr is not null)
        {
            ep.Close();
            return BindException.FromTcpip(terr);
        }
        terr = ep.GetLocalAddress(out FullAddress local);
        if (terr is not null)
        {
            ep.Close();
            return BindException.FromTcpip(terr);
        }
        conn = new UdpConn(Stack.Clock(), wq, ep);
        endpoint = ep;
        localPort = local.Port;
        return null;
    }

    private static ReceiveFunc Receive(BindSession s, UdpConn c) =>
        (ReadOnlySpan<Memory<byte>> bufs, Span<int> sizes, Span<WgEndpoint?> eps, out int n) => ReceiveOne(s, c, bufs, sizes, eps, out n);

    private static Exception? ReceiveOne(BindSession s, UdpConn c, ReadOnlySpan<Memory<byte>> bufs, Span<int> sizes, Span<WgEndpoint?> eps, out int n)
    {
        n = 0;
        if (bufs.Length == 0 || sizes.Length < bufs.Length || eps.Length < bufs.Length)
        {
            return new InvalidOperationException($"wireguard: receive needs {bufs.Length} sizes and endpoints, got {sizes.Length} and {eps.Length}");
        }
        int got;
        FullAddress from;
        try
        {
            got = c.ReadFromCore(bufs[0], out from);
        }
        catch (EndOfStreamException)
        {
            return Conn.ErrClosed;
        }
        catch (GonetException e)
        {
            // A closed endpoint reads as end of file.
            return s.Closed ? Conn.ErrClosed : e;
        }
        sizes[0] = got;
        Address fromAddr = from.Addr;
        ReadOnlySpan<byte> ip = fromAddr.AsSlice();
        GoNetip.Addr addr = ip.Length switch
        {
            4 => GoNetip.Addr.From4(ip),
            16 => GoNetip.Addr.From16(ip),
            _ => default,
        };
        if (!addr.IsValid)
        {
            return new InvalidOperationException($"wireguard: invalid sender address {from.Addr}");
        }
        eps[0] = WgtunPkg.NewEndpoint(new GoNetip.AddrPort(addr, from.Port));
        n = 1;
        return null;
    }

    /// <summary>Closes the UDP endpoints; the stored port stays (Go: Close).</summary>
    public Exception? Close()
    {
        BindSession? s;
        lock (_mu)
        {
            s = _session;
            _session = null;
        }
        s?.Close();
        return null;
    }

    /// <inheritdoc/>
    public Exception? SetMark(uint mark)
    {
        SetMarkValue(mark);
        return null;
    }

    /// <inheritdoc/>
    public Exception? Send(ReadOnlySpan<ReadOnlyMemory<byte>> bufs, WgEndpoint ep)
    {
        if (ep is not StdNetEndpoint dst)
        {
            return Conn.ErrWrongEndpointType;
        }
        BindSession? s;
        lock (_mu)
        {
            s = _session;
        }
        if (s is null)
        {
            return Conn.ErrClosed;
        }
        GoNetip.Addr ip = dst.AddrPort.Addr.Unmap();
        UdpConn? c = ip.Is4 ? s.V4 : s.V6;
        if (c is null)
        {
            return new IOException("address family not supported by protocol");
        }
        var to = new IPEndPoint(new IPAddress(ip.AsSlice()), dst.AddrPort.Port);
        foreach (ReadOnlyMemory<byte> buf in bufs)
        {
            try
            {
                c.WriteTo(buf, to);
            }
            catch (GonetException e)
            {
                return e;
            }
        }
        return null;
    }

    /// <inheritdoc/>
    public WgEndpoint ParseEndpoint(string s) => WgtunPkg.ParseEndpoint(s);

    /// <summary>One datagram at a time (Go: BatchSize).</summary>
    public int BatchSize() => 1;
}
