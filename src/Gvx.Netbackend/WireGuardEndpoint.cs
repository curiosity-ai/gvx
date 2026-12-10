// Port of the data path of pkg/netbackend/wireguard_endpoint.go
// (WireGuardEndpoint, wgLinkEndpoint, wgDNSLinkEndpoint), wireguard_bind.go
// (preboundBind), wireguard_tun.go, and the WireGuard half of dns_relay.go
// (serveUDPDNS, serveTCPDNSListener, dnsRelay, dialStackDNS).

using System.Net;
using System.Net.Sockets;
using Gvx.Errors;
using Gvx.Tcpip;
using Gvx.Tcpip.Adapters.Gonet;
using Gvx.Tcpip.Network.Ipv4;
using Gvx.Tcpip.Network.Ipv6;
using Gvx.Tcpip.Stack;
using Gvx.Wireguard;
using Gvx.Wireguard.Conn;
using SockFamily = System.Net.Sockets.AddressFamily;
using WgEndpoint = Gvx.Wireguard.Conn.IEndpoint;
using static Gvx.Tcpip.Header.Header;
using AddrPort = Gvx.GoNetip.AddrPort;
using ChannelEP = Gvx.Tcpip.Link.Channel.Endpoint;
using IpAddr = Gvx.GoNetip.Addr;
using NestedEP = Gvx.Tcpip.Link.Nested.Endpoint;
using NetStack = Gvx.Tcpip.Stack.Stack;
using TcpipRoute = Gvx.Tcpip.Route;
using TuningKeys = Gvx.Tuning.Tuning;
using WgDevice = Gvx.Wireguard.Device;
using WgtunDevice = Gvx.Tcpip.Link.Wgtun.Device;

namespace Gvx.Netbackend;

/// <summary>
/// A conn.Bind over one pre-bound host UDP socket (preboundBind). The
/// socket outlives Open and Close: Close stops the reader, and the next Open
/// reads again.
/// </summary>
public sealed class PreboundBind : IBind
{
    /// <summary>errMarkUnsupported.</summary>
    public static readonly Exception ErrMarkUnsupported = new InvalidOperationException("netbackend: socket marks are not supported on the pre-bound WireGuard socket");

    // The reader wakes this often to notice Close (Go sets a past read deadline).
    private const int ReadPollMs = 200;

    private readonly Socket _sock;
    private readonly Lock _mu = new();
    private Session? _session;

    // The send path caches the socket address of the last destination.
    private readonly Lock _sendMu = new();
    private StdNetEndpoint? _lastDst;
    private byte[]? _lastDstAddr;

    private sealed class Session
    {
        public volatile bool Closed;
        // The sender's struct sockaddr_in or sockaddr_in6, as recvfrom(2)
        // writes it.
        public readonly byte[] From = new byte[28];
        public StdNetEndpoint? LastFrom;
    }

    /// <summary>Wraps a bound UDP socket (newPreboundBind).</summary>
    public PreboundBind(Socket sock)
    {
        if (sock.SocketType != SocketType.Dgram || sock.ProtocolType != ProtocolType.Udp)
        {
            throw new ArgumentException($"netbackend: WireGuard socket is {sock.SocketType}/{sock.ProtocolType}, want a UDP socket");
        }
        _sock = sock;
    }

    /// <inheritdoc/>
    public Exception? Open(ushort port, out ReceiveFunc[] fns, out ushort actualPort)
    {
        lock (_mu)
        {
            fns = [];
            actualPort = 0;
            if (_session is not null)
            {
                return Conn.ErrBindAlreadyOpen;
            }
            if (_sock.LocalEndPoint is not IPEndPoint local)
            {
                return new InvalidOperationException($"netbackend: WireGuard socket local address is {_sock.LocalEndPoint?.GetType().Name ?? "nil"}, want *net.UDPAddr");
            }
            // The receive and send calls are recvfrom(2) and sendto(2) on the
            // descriptor, the calls that Go's net package makes and that the
            // host lockdown allows for this mode. SO_RCVTIMEO bounds a
            // blocking receive, so Close takes effect within ReadPollMs.
            _sock.Blocking = true;
            _sock.ReceiveTimeout = ReadPollMs;
            var s = new Session();
            _session = s;
            fns = [(ReadOnlySpan<Memory<byte>> bufs, Span<int> sizes, Span<WgEndpoint?> eps, out int n) => Receive(s, bufs, sizes, eps, out n)];
            actualPort = (ushort)local.Port;
            return null;
        }
    }

    private Exception? Receive(Session s, ReadOnlySpan<Memory<byte>> bufs, Span<int> sizes, Span<WgEndpoint?> eps, out int n)
    {
        n = 0;
        if (bufs.Length == 0 || sizes.Length < bufs.Length || eps.Length < bufs.Length)
        {
            return new ArgumentException($"netbackend: receive needs {bufs.Length} sizes and endpoints, got {sizes.Length} and {eps.Length}");
        }
        if (!OperatingSystem.IsLinux())
        {
            return ReceiveManaged(s, bufs[0], sizes, eps, out n);
        }
        while (true)
        {
            if (s.Closed)
            {
                return Conn.ErrClosed;
            }
            int fd;
            try
            {
                fd = (int)_sock.SafeHandle.DangerousGetHandle();
            }
            catch (ObjectDisposedException)
            {
                return Conn.ErrClosed;
            }
            // A datagram larger than the buffer is read truncated, as in Go.
            long r = Gvx.Interop.Posix.Recvfrom(fd, bufs[0].Span, 0, s.From, out _);
            if (r < 0)
            {
                long errno = -r;
                if (errno is 4 or 11)
                {
                    // EINTR, or EAGAIN when SO_RCVTIMEO expires.
                    continue;
                }
                if (s.Closed || errno == 9)
                {
                    return Conn.ErrClosed;
                }
                return new IOException(((Errno)errno).HostMessage());
            }
            int got = (int)r;
            sizes[0] = got;
            n = 1;
            if (got == 0)
            {
                return null;
            }
            // A dual-stack socket reports IPv4 peers as IPv4-mapped IPv6
            // addresses; unmap them so the endpoint equals the configured peer.
            StdNetEndpoint? last = s.LastFrom;
            AddrPort from = ToAddrPort(s.From);
            if (last is null || last.AddrPort != from)
            {
                last = Gvx.Tcpip.Link.Wgtun.Wgtun.NewEndpoint(from);
                s.LastFrom = last;
            }
            eps[0] = last;
            return null;
        }
    }

    // The receive path on macOS and Windows: Go's ReadFromUDPAddrPort through
    // the .NET socket, whose sockaddr layouts and error codes are the host's.
    private Exception? ReceiveManaged(Session s, Memory<byte> buf, Span<int> sizes, Span<WgEndpoint?> eps, out int n)
    {
        n = 0;
        EndPoint anyEp = _sock.AddressFamily == SockFamily.InterNetworkV6 ? new IPEndPoint(IPAddress.IPv6Any, 0) : new IPEndPoint(IPAddress.Any, 0);
        while (true)
        {
            if (s.Closed)
            {
                return Conn.ErrClosed;
            }
            int got;
            EndPoint remote = anyEp;
            try
            {
                got = _sock.ReceiveFrom(buf.Span, SocketFlags.None, ref remote);
            }
            catch (ObjectDisposedException)
            {
                return Conn.ErrClosed;
            }
            catch (SocketException e) when (e.SocketErrorCode is SocketError.TimedOut or SocketError.WouldBlock or SocketError.Interrupted)
            {
                continue;
            }
            catch (SocketException e) when (e.SocketErrorCode == SocketError.MessageSize)
            {
                // Windows reports a truncated datagram as an error; Go reads it truncated.
                got = buf.Length;
            }
            catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionReset)
            {
                // Windows reports an ICMP port unreachable for an earlier send on the next receive.
                continue;
            }
            catch (SocketException e)
            {
                if (s.Closed || e.SocketErrorCode is SocketError.OperationAborted or SocketError.Shutdown or SocketError.NotSocket)
                {
                    return Conn.ErrClosed;
                }
                return new IOException(e.Message, e);
            }
            sizes[0] = got;
            n = 1;
            if (got == 0 || remote is not IPEndPoint ip)
            {
                return null;
            }
            IPAddress a = ip.Address.IsIPv4MappedToIPv6 ? ip.Address.MapToIPv4() : ip.Address;
            byte[] ab = a.GetAddressBytes();
            AddrPort from = new(ab.Length == 4 ? IpAddr.From4(ab) : IpAddr.From16(ab), (ushort)ip.Port);
            StdNetEndpoint? last = s.LastFrom;
            if (last is null || last.AddrPort != from)
            {
                last = Gvx.Tcpip.Link.Wgtun.Wgtun.NewEndpoint(from);
                s.LastFrom = last;
            }
            eps[0] = last;
            return null;
        }
    }

    private static AddrPort ToAddrPort(ReadOnlySpan<byte> b)
    {
        ushort port = (ushort)((b[2] << 8) | b[3]);
        if ((b[0] | (b[1] << 8)) == 2)
        {
            return new AddrPort(IpAddr.From4(b.Slice(4, 4)), port);
        }
        return new AddrPort(IpAddr.From16(b.Slice(8, 16)), port);
    }

    /// <inheritdoc/>
    public Exception? Close()
    {
        lock (_mu)
        {
            if (_session is null)
            {
                return null;
            }
            _session.Closed = true;
            _session = null;
            return null;
        }
    }

    /// <inheritdoc/>
    public Exception? SetMark(uint mark) => mark != 0 ? ErrMarkUnsupported : null;

    /// <inheritdoc/>
    public Exception? Send(ReadOnlySpan<ReadOnlyMemory<byte>> bufs, WgEndpoint ep)
    {
        if (ep is not StdNetEndpoint dst)
        {
            return Conn.ErrWrongEndpointType;
        }
        bool open;
        lock (_mu)
        {
            open = _session is not null;
        }
        if (!open)
        {
            return Conn.ErrClosed;
        }
        if (!OperatingSystem.IsLinux())
        {
            return SendManaged(bufs, dst);
        }
        lock (_sendMu)
        {
            if (!ReferenceEquals(dst, _lastDst))
            {
                _lastDstAddr = ToSocketAddress(dst.AddrPort);
                _lastDst = dst;
            }
            int fd;
            try
            {
                fd = (int)_sock.SafeHandle.DangerousGetHandle();
            }
            catch (ObjectDisposedException)
            {
                return Conn.ErrClosed;
            }
            foreach (ReadOnlyMemory<byte> buf in bufs)
            {
                long r;
                do
                {
                    r = Gvx.Interop.Posix.Sendto(fd, buf.Span, 0, _lastDstAddr);
                }
                while (r == -4);
                if (r < 0)
                {
                    return new IOException(((Errno)(-r)).HostMessage());
                }
            }
        }
        return null;
    }

    // The send path on macOS and Windows: Go's WriteToUDPAddrPort through the .NET socket.
    private Exception? SendManaged(ReadOnlySpan<ReadOnlyMemory<byte>> bufs, StdNetEndpoint dst)
    {
        AddrPort ap = dst.AddrPort;
        IPAddress a = new(ap.Addr.Is4 ? ap.Addr.As4() : ap.Addr.As16());
        if (_sock.AddressFamily == SockFamily.InterNetworkV6 && a.AddressFamily == SockFamily.InterNetwork)
        {
            a = a.MapToIPv6();
        }
        var to = new IPEndPoint(a, ap.Port);
        lock (_sendMu)
        {
            foreach (ReadOnlyMemory<byte> buf in bufs)
            {
                try
                {
                    _sock.SendTo(buf.Span, SocketFlags.None, to);
                }
                catch (ObjectDisposedException)
                {
                    return Conn.ErrClosed;
                }
                catch (SocketException e)
                {
                    return new IOException(e.Message, e);
                }
            }
        }
        return null;
    }

    // A struct sockaddr_in or sockaddr_in6 for sendto(2); an IPv4 address
    // on an IPv6 socket is mapped.
    private byte[] ToSocketAddress(AddrPort ap)
    {
        bool v6 = _sock.AddressFamily == SockFamily.InterNetworkV6;
        byte[] b = new byte[v6 ? 28 : 16];
        b[0] = (byte)(v6 ? 10 : 2);
        b[2] = (byte)(ap.Port >> 8);
        b[3] = (byte)ap.Port;
        if (!v6)
        {
            ap.Addr.As4().CopyTo(b, 4);
        }
        else if (ap.Addr.Is4)
        {
            b[18] = 0xff;
            b[19] = 0xff;
            ap.Addr.As4().CopyTo(b, 20);
        }
        else
        {
            ap.Addr.As16().CopyTo(b, 8);
        }
        return b;
    }

    /// <inheritdoc/>
    public WgEndpoint ParseEndpoint(string s) => Gvx.Tcpip.Link.Wgtun.Wgtun.ParseEndpoint(s);

    /// <inheritdoc/>
    public int BatchSize() => 1;
}

/// <summary>
/// The L3 WireGuard network mode (WireGuardEndpoint): a guest stack whose
/// eth0 is a wgtun device attached to an in-process WireGuard device over one
/// pre-bound host UDP socket, plus the virtual DNS relay at 10.0.2.3.
/// </summary>
public sealed class WireGuardEndpoint
{
    private readonly WireGuardConfig _cfg;
    private readonly AddrPort _peerEndpoint;
    private readonly string[] _upstreamDNS;
    private readonly string[] _dnsSearch;
    private readonly string[] _dnsOptions;
    private SemaphoreSlim? _dnsSem;

    private readonly Lock _mu = new();
    private Socket? _udpConn;
    private NetStack? _stack;
    private ChannelEP? _channelEP;
    private WgDevice? _dev;
    private NetStack? _dnsStack;
    private WgDNSLinkEndpoint? _dnsLink;
    private Action? _dnsCancel;
    private UdpConn? _dnsUDP;
    private Gvx.Tcpip.Adapters.Gonet.TcpListener? _dnsTCP;
    private readonly CountdownEvent _dnsWG = new(1);
    private bool _closed;

    /// <summary>The device options of new devices; tests replace the clock.</summary>
    internal DeviceOptions? DeviceOptionsForTest;

    private WireGuardEndpoint(WireGuardConfig cfg, AddrPort peer, string[] upstream, string[] search, string[] options)
    {
        _cfg = cfg;
        _peerEndpoint = peer;
        _upstreamDNS = upstream;
        _dnsSearch = search;
        _dnsOptions = options;
        _dnsSem = new SemaphoreSlim(DnsRelay.MaxConcurrentDNS);
    }

    /// <summary>Validates cfg and resolves the peer; binds nothing yet (NewWireGuardEndpoint).</summary>
    public static GoError? NewWireGuardEndpoint(WireGuardConfig config, out WireGuardEndpoint? ep)
    {
        ep = null;
        WireGuardConfig cfg = config.Clone();
        if (cfg.MTU == 0)
        {
            cfg.MTU = WireGuard.DefaultWireGuardMTU;
        }
        if (!cfg.GuestIPv4.IsValid)
        {
            cfg.GuestIPv4 = GoNetip.ParsePrefix("10.0.2.15/24");
        }
        if (cfg.ListenUDPAddr.Length == 0)
        {
            cfg.ListenUDPAddr = WireGuard.DefaultWireGuardListenAddr;
        }
        if (cfg.AllowedIPs.Count == 0)
        {
            cfg.AllowedIPs = [GoNetip.ParsePrefix("0.0.0.0/0"), GoNetip.ParsePrefix("::/0")];
        }
        GoError? err = WireGuard.ValidateWireGuardConfig(cfg);
        if (err is not null)
        {
            return err;
        }
        err = WireGuard.NormalizeDNSServers(cfg.DNSServers, false, out string[] upstream);
        if (err is not null)
        {
            return new GoError($"netbackend: {err.Message}", err);
        }
        cfg.DNSServers = [.. upstream];
        err = WireGuard.NormalizeDNSServers(cfg.HostDNSServers, false, out string[] hostDNS);
        if (err is not null)
        {
            return new GoError($"netbackend: host DNS servers: {err.Message}", err);
        }
        cfg.HostDNSServers = [.. hostDNS];
        upstream = DnsConfig.DedupeStrings(upstream);
        string[] search = [];
        string[] options = [];
        if (upstream.Length == 0)
        {
            upstream = DnsConfig.DedupeStrings(hostDNS);
        }
        if (upstream.Length == 0)
        {
            HostDNSConfig host = DnsConfig.DiscoverHostDNSConfig();
            upstream = host.Servers;
            search = host.Search;
            options = host.Options;
        }
        GoContext ctx = GoContext.WithTimeout(GoContext.Background, cfg.Tuning.Duration(TuningKeys.WGResolveTimeout), out Action cancel);
        try
        {
            err = WireGuard.ResolveWireGuardPeerEndpoint(ctx, cfg.PeerEndpoint, LookupNetIP, out AddrPort peer);
            if (err is not null)
            {
                return err;
            }
            ep = new WireGuardEndpoint(cfg, peer, upstream, search, options);
            return null;
        }
        finally
        {
            cancel();
        }
    }

    // net.DefaultResolver.LookupNetIP.
    private static (IReadOnlyList<IpAddr> Addrs, GoError? Err) LookupNetIP(GoContext ctx, string network, string host)
    {
        try
        {
            IPAddress[] addrs = Dns.GetHostAddresses(host);
            var list = new List<IpAddr>(addrs.Length);
            foreach (IPAddress a in addrs)
            {
                if (network == "ip4" && a.AddressFamily != SockFamily.InterNetwork)
                {
                    continue;
                }
                if (network == "ip6" && a.AddressFamily != SockFamily.InterNetworkV6)
                {
                    continue;
                }
                byte[] b = a.GetAddressBytes();
                list.Add(b.Length == 4 ? IpAddr.From4(b) : IpAddr.From16(b));
            }
            return (list, null);
        }
        catch (SocketException e)
        {
            return ([], new GoError($"lookup {host}: {e.Message}"));
        }
    }

    /// <summary>Binds the host UDP socket now, before host lockdown (PreBindUDP).</summary>
    public GoError? PreBindUDP()
    {
        lock (_mu)
        {
            return PreBindLocked();
        }
    }

    private GoError? PreBindLocked()
    {
        if (_closed)
        {
            return new GoError("netbackend: WireGuardEndpoint is closed");
        }
        if (_udpConn is not null)
        {
            return null;
        }
        GoError? err = HostSockets.ListenUDP("udp", _cfg.ListenUDPAddr, out IUdpPacketConn? pc);
        Socket? sock = (pc as SocketUdpConn)?.Socket;
        if (err is not null)
        {
            return new GoError($"netbackend: bind WireGuard UDP socket {GoText.Quote(_cfg.ListenUDPAddr)}: {err.Message}");
        }
        UdpRelay.WidenUDPSend(sock!);
        _udpConn = sock;
        return null;
    }

    /// <summary>The bound local UDP address, or null before PreBindUDP (LocalUDPAddr).</summary>
    public IPEndPoint? LocalUDPAddr()
    {
        lock (_mu)
        {
            return _udpConn?.LocalEndPoint as IPEndPoint;
        }
    }

    private WgDevice NewDevice(WgtunDevice tn, PreboundBind bind) =>
        new(tn, bind, NewWireGuardLogger(), DeviceOptionsForTest);

    /// <summary>Builds the guest stack and starts the device and the DNS relay (Start).</summary>
    public GoError? Start(out NetStack? stack)
    {
        lock (_mu)
        {
            stack = null;
            GoError? err = PreBindLocked();
            if (err is not null)
            {
                return err;
            }
            if (_stack is not null)
            {
                stack = _stack;
                return null;
            }
            err = Netbackend.NewLoopbackStack(_cfg.Stack, out NetStack? s);
            if (err is not null)
            {
                return err;
            }
            err = ConfigureEth0Locked(s!, out WgtunDevice? tn);
            if (err is not null)
            {
                s!.Close();
                return err;
            }
            ChannelEP chEP = tn!.Endpoint();
            var bind = new PreboundBind(_udpConn!);
            WgDevice dev = NewDevice(tn, bind);
            Exception? derr = dev.IpcSet(WireGuard.WireGuardIPCConfig(_cfg, _peerEndpoint));
            if (derr is not null)
            {
                dev.Close();
                s!.Close();
                chEP.Close();
                return new GoError($"netbackend: configure WireGuard device: {derr.Message}");
            }
            derr = dev.Up();
            if (derr is not null)
            {
                dev.Close();
                s!.Close();
                chEP.Close();
                return new GoError($"netbackend: bring up WireGuard device: {derr.Message}");
            }
            err = StartDNSRelayLocked();
            if (err is not null)
            {
                dev.Close();
                s!.Close();
                chEP.Close();
                return err;
            }
            _stack = s;
            _channelEP = chEP;
            _dev = dev;
            stack = s;
            return null;
        }
    }

    private Logger NewWireGuardLogger()
    {
        if (_cfg.Logger is null && _cfg.DebugLogger is null)
        {
            return Logger.Discard;
        }
        return new Logger { Verbosef = _cfg.DebugLogger, Errorf = _cfg.Logger };
    }

    private GoError? StartDNSRelayLocked()
    {
        IpAddr dnsAddr = GoNetip.ParseAddr(Netbackend.HostDNSIPv4);
        if (_cfg.GuestIPv4.Addr == dnsAddr || _dnsLink is null)
        {
            return null;
        }
        NetStack dnsStack = NetStack.New(new Gvx.Tcpip.Stack.Options
        {
            NetworkProtocols = [Ipv4.NewProtocol],
            TransportProtocols = [Gvx.Tcpip.Transport.Tcp.Tcp.NewProtocol, Gvx.Tcpip.Transport.Udp.Udp.NewProtocol],
        });
        Error? terr = dnsStack.CreateNIC((NICID)Netbackend.Eth0NICID, _dnsLink);
        if (terr is not null)
        {
            dnsStack.Close();
            return new GoError($"netbackend: create WireGuard virtual DNS NIC: {terr}");
        }
        Address dns4 = Address.AddrFrom4(dnsAddr.As4());
        terr = dnsStack.AddProtocolAddress((NICID)Netbackend.Eth0NICID, new ProtocolAddress
        {
            Protocol = Ipv4.ProtocolNumber,
            AddressWithPrefix = new AddressWithPrefix(dns4, 32),
        }, default);
        if (terr is not null)
        {
            dnsStack.Close();
            return new GoError($"netbackend: add WireGuard virtual DNS address: {terr}");
        }
        dnsStack.SetRouteTable([new TcpipRoute { Destination = IPv4EmptySubnet, NIC = (NICID)Netbackend.Eth0NICID }]);
        var full = new FullAddress { NIC = (NICID)Netbackend.Eth0NICID, Addr = dns4, Port = DnsRelay.DefaultDNSPort };
        UdpConn udp;
        try
        {
            udp = Gonet.DialUDP(dnsStack, full, null, Ipv4.ProtocolNumber);
        }
        catch (Exception e)
        {
            dnsStack.Close();
            return new GoError($"netbackend: listen WireGuard virtual UDP DNS: {e.Message}");
        }
        Gvx.Tcpip.Adapters.Gonet.TcpListener tcp;
        try
        {
            tcp = Gonet.ListenTCP(dnsStack, full, Ipv4.ProtocolNumber);
        }
        catch (Exception e)
        {
            udp.Dispose();
            dnsStack.Close();
            return new GoError($"netbackend: listen WireGuard virtual TCP DNS: {e.Message}");
        }
        GoContext ctx = GoContext.WithCancel(GoContext.Background, out Action cancel);
        _dnsSem ??= new SemaphoreSlim(DnsRelay.MaxConcurrentDNS);
        _dnsStack = dnsStack;
        _dnsCancel = cancel;
        _dnsUDP = udp;
        _dnsTCP = tcp;
        DnsAdd(2);
        StartThread("wg-dns-udp", () =>
        {
            try
            {
                ServeUDPDNS(ctx, udp);
            }
            finally
            {
                _dnsWG.Signal();
            }
        });
        StartThread("wg-dns-tcp", () =>
        {
            try
            {
                ServeTCPDNSListener(ctx, tcp);
            }
            finally
            {
                _dnsWG.Signal();
            }
        });
        return null;
    }

    private static void StartThread(string name, Action body) => new Thread(() => body()) { IsBackground = true, Name = name }.Start();

    private void DnsAdd(int n) => _dnsWG.AddCount(n);

    private void DnsWait()
    {
        // The count starts at 1 so AddCount works; drop it, wait, restore it.
        _dnsWG.Signal();
        _dnsWG.Wait();
        _dnsWG.Reset(1);
    }

    /// <summary>The relay settings of one query (dnsRelay).</summary>
    private DnsRelay NewDnsRelay()
    {
        List<IpAddr> gvx = [_cfg.GuestIPv4.Addr];
        if (_cfg.GuestIPv6.IsValid)
        {
            gvx.Add(_cfg.GuestIPv6.Addr);
        }
        DialFunc stackDial = (GoContext dctx, string network, string server, out INetConn? conn) => DialStackDNS(dctx, _stack, network, server, out conn);
        DialFunc[] dials = [HostDialer.DialContext, stackDial];
        if (_cfg.DNSServers.Count > 0)
        {
            dials = [stackDial, HostDialer.DialContext];
        }
        return new DnsRelay
        {
            GvxAddrs = [.. gvx],
            Ipv6Enabled = _cfg.GuestIPv6.IsValid,
            LookupHost = _cfg.LookupHost is { } lh ? (GoContext c, string h, out IpAddr[] addrs) =>
            {
                addrs = [.. lh(c, h)];
                return null;
            }
            : null,
            Servers = _upstreamDNS,
            Dials = dials,
            Timeout = _cfg.Tuning.Duration(TuningKeys.DNSTimeout),
            UpstreamTimeout = _cfg.Tuning.Duration(TuningKeys.DNSUpstreamTimeout),
        };
    }

    // dialStackDNS: a UDP or TCP connection to server through the guest stack.
    private static GoError? DialStackDNS(GoContext ctx, NetStack? s, string network, string server, out INetConn? conn)
    {
        conn = null;
        if (s is null)
        {
            return new GoError("netbackend: WireGuard stack is not running");
        }
        GoError? err = WireGuard.ParseDNSServerAddrPort(server, out AddrPort ap);
        if (err is not null)
        {
            return err;
        }
        IpAddr addr = ap.Addr.Unmap();
        var full = new FullAddress { NIC = (NICID)Netbackend.Eth0NICID, Port = ap.Port };
        NetworkProtocolNumber proto = Ipv4.ProtocolNumber;
        if (addr.Is6)
        {
            full.Addr = Address.AddrFrom16(addr.As16());
            proto = Ipv6.ProtocolNumber;
        }
        else
        {
            full.Addr = Address.AddrFrom4(addr.As4());
        }
        try
        {
            if (network == "tcp")
            {
                using var cts = new CancellationTokenSource();
                Func<bool> stop = ctx.AfterFunc(cts.Cancel);
                try
                {
                    conn = new GonetTcpNetConn(Gonet.DialContextTCP(s, full, proto, cts.Token));
                }
                finally
                {
                    stop();
                }
                return null;
            }
            conn = new GonetUdpNetConn(Gonet.DialUDP(s, null, full, proto));
            return null;
        }
        catch (Exception e)
        {
            return new GoError(e.Message);
        }
    }

    private void ServeUDPDNS(GoContext ctx, UdpConn conn)
    {
        Func<bool> stop = ctx.AfterFunc(conn.Dispose);
        var writeMu = new Lock();
        byte[] buf = new byte[4096];
        try
        {
            while (true)
            {
                int n;
                IPEndPoint? addr;
                try
                {
                    n = conn.ReadFrom(buf, out addr);
                }
                catch (Exception)
                {
                    return;
                }
                byte[] req = buf.AsSpan(0, n).ToArray();
                if (!AcquireDns(ctx))
                {
                    return;
                }
                DnsAdd(1);
                ThreadPool.QueueUserWorkItem(_ =>
                {
                    try
                    {
                        byte[]? resp = NewDnsRelay().AnswerQuery(ctx, req, false);
                        if (resp is { Length: > 0 })
                        {
                            lock (writeMu)
                            {
                                try
                                {
                                    conn.SetWriteDeadline(DnsRelay.After(_cfg.Tuning.Duration(TuningKeys.DNSTimeout)));
                                    conn.WriteTo(resp, addr);
                                    conn.SetWriteDeadline(default);
                                }
                                catch (Exception)
                                {
                                }
                            }
                        }
                    }
                    finally
                    {
                        _dnsSem!.Release();
                        _dnsWG.Signal();
                    }
                });
            }
        }
        finally
        {
            stop();
            conn.Dispose();
        }
    }

    private bool AcquireDns(GoContext ctx)
    {
        SemaphoreSlim sem = _dnsSem!;
        while (!sem.Wait(50))
        {
            if (ctx.Err() is not null)
            {
                return false;
            }
        }
        return true;
    }

    private void ServeTCPDNSListener(GoContext ctx, Gvx.Tcpip.Adapters.Gonet.TcpListener ln)
    {
        Func<bool> stop = ctx.AfterFunc(ln.Close);
        try
        {
            DnsReply Answer(GoContext qctx, byte[] req)
            {
                if (!AcquireDns(qctx))
                {
                    return default;
                }
                try
                {
                    return NewDnsRelay().Reply(qctx, req, true);
                }
                finally
                {
                    _dnsSem!.Release();
                }
            }
            while (true)
            {
                TcpConn c;
                try
                {
                    c = ln.Accept();
                }
                catch (Exception)
                {
                    return;
                }
                DnsAdd(1);
                StartThread("wg-dns-tcp-conn", () =>
                {
                    try
                    {
                        DnsRelay.ServeTCPDNSConn(ctx, new GonetTcpNetConn(c), _cfg.Tuning.Duration(TuningKeys.DNSTimeout), null, Answer);
                    }
                    finally
                    {
                        _dnsWG.Signal();
                    }
                });
            }
        }
        finally
        {
            stop();
        }
    }

    /// <summary>The guest's resolv.conf text (GuestResolvConf).</summary>
    public string GuestResolvConf() => DnsConfig.FormatGuestResolvConf(Netbackend.HostDNSIPv4, _dnsSearch, _dnsOptions);

    private GoError? ConfigureEth0Locked(NetStack s, out WgtunDevice? tun)
    {
        tun = null;
        ChannelEP chEP = Gvx.Tcpip.Link.Channel.Channel.New(_cfg.Tuning.Int(TuningKeys.WGQueueLength), _cfg.MTU, default);
        WgtunDevice tn = Gvx.Tcpip.Link.Wgtun.Wgtun.New(chEP, WgTUNName);
        IpAddr dnsAddr = GoNetip.ParseAddr(Netbackend.HostDNSIPv4);
        var linkEP = new WgLinkEndpoint(chEP, tn);
        if (_cfg.GuestIPv4.Addr != dnsAddr)
        {
            linkEP.DnsAddr = Address.AddrFrom4(dnsAddr.As4());
            linkEP.DnsLink = new WgDNSLinkEndpoint(chEP, _cfg.MTU);
            _dnsLink = linkEP.DnsLink;
        }
        else
        {
            _dnsLink = null;
        }
        GoError? Fail(GoError err)
        {
            chEP.Close();
            tn.Close();
            return err;
        }
        GoError? err = StackSetup.CreateNamedNICWithMTURange(s, (NICID)Netbackend.Eth0NICID, Netbackend.Eth0NICName, linkEP, IPv4MinimumMTU, (uint)WgDevice.MaxContentSize);
        if (err is not null)
        {
            return Fail(err);
        }
        Error? terr = s.AddProtocolAddress((NICID)Netbackend.Eth0NICID, new ProtocolAddress
        {
            Protocol = Ipv4.ProtocolNumber,
            AddressWithPrefix = new AddressWithPrefix(Address.AddrFrom4(_cfg.GuestIPv4.Addr.As4()), _cfg.GuestIPv4.Bits),
        }, default);
        if (terr is not null)
        {
            return Fail(new GoError($"netbackend: add WireGuard guest IPv4 address: {terr}"));
        }
        List<TcpipRoute> routes =
        [
            new TcpipRoute { Destination = IPv4LoopbackSubnet, NIC = (NICID)Netbackend.LoopbackNICID },
            new TcpipRoute { Destination = IPv4EmptySubnet, NIC = (NICID)Netbackend.Eth0NICID },
        ];
        if (_cfg.GuestIPv6.IsValid)
        {
            terr = s.AddProtocolAddress((NICID)Netbackend.Eth0NICID, new ProtocolAddress
            {
                Protocol = Ipv6.ProtocolNumber,
                AddressWithPrefix = new AddressWithPrefix(Address.AddrFrom16(_cfg.GuestIPv6.Addr.As16()), _cfg.GuestIPv6.Bits),
            }, default);
            if (terr is not null)
            {
                return Fail(new GoError($"netbackend: add WireGuard guest IPv6 address: {terr}"));
            }
            routes.Add(new TcpipRoute { Destination = IPv6EmptySubnet, NIC = (NICID)Netbackend.Eth0NICID });
        }
        s.SetRouteTable([.. routes]);
        tun = tn;
        return null;
    }

    /// <summary>The name the wgtun device reports (wgTUNName).</summary>
    public const string WgTUNName = "gvx-wg0";

    /// <summary>
    /// Rebuilds eth0 on a restored stack and starts a new device and DNS relay
    /// on the pre-bound socket (AttachRestoredStack).
    /// </summary>
    public GoError? AttachRestoredStack(NetStack? restored)
    {
        if (restored is null)
        {
            return new GoError("netbackend: restored stack is nil");
        }
        Action? dnsCancel;
        UdpConn? dnsUDP;
        Gvx.Tcpip.Adapters.Gonet.TcpListener? dnsTCP;
        NetStack? dnsStack, oldStack;
        WgDevice? oldDev;
        ChannelEP? oldChEP;
        lock (_mu)
        {
            GoError? perr = PreBindLocked();
            if (perr is not null)
            {
                return perr;
            }
            (dnsCancel, dnsUDP, dnsTCP, dnsStack) = (_dnsCancel, _dnsUDP, _dnsTCP, _dnsStack);
            (oldDev, oldStack, oldChEP) = (_dev, _stack, _channelEP);
            (_dnsCancel, _dnsUDP, _dnsTCP, _dnsStack, _dnsLink) = (null, null, null, null, null);
            (_dev, _stack, _channelEP) = (null, null, null);
        }
        dnsCancel?.Invoke();
        dnsUDP?.Dispose();
        dnsTCP?.Close();
        DnsWait();
        dnsStack?.Close();
        oldDev?.Close();
        if (oldStack is not null && oldStack != restored)
        {
            oldStack.Close();
        }
        oldChEP?.Close();

        lock (_mu)
        {
            if (_closed)
            {
                return new GoError("netbackend: WireGuard endpoint is closed");
            }
            restored.ResetConfig();
            GoError? err = Netbackend.ConfigureLoopbackNIC(restored, (NICID)Netbackend.LoopbackNICID);
            if (err is not null)
            {
                return err;
            }
            err = ConfigureEth0Locked(restored, out WgtunDevice? tn);
            if (err is not null)
            {
                return err;
            }
            ChannelEP chEP = tn!.Endpoint();
            restored.Restore();
            WgDevice dev = NewDevice(tn, new PreboundBind(_udpConn!));
            Exception? derr = dev.IpcSet(WireGuard.WireGuardIPCConfig(_cfg, _peerEndpoint));
            if (derr is not null)
            {
                dev.Close();
                chEP.Close();
                return new GoError($"netbackend: configure WireGuard device: {derr.Message}");
            }
            derr = dev.Up();
            if (derr is not null)
            {
                dev.Close();
                chEP.Close();
                return new GoError($"netbackend: bring up WireGuard device: {derr.Message}");
            }
            err = StartDNSRelayLocked();
            if (err is not null)
            {
                dev.Close();
                chEP.Close();
                return err;
            }
            _stack = restored;
            _channelEP = chEP;
            _dev = dev;
            return null;
        }
    }

    /// <summary>The restore hook of a network backend (RebindRestore).</summary>
    public GoError? RebindRestore(NetStack? restored) => AttachRestoredStack(restored);

    /// <summary>Stops the device for a checkpoint (QuiesceForSave).</summary>
    public void QuiesceForSave()
    {
        WgDevice? dev;
        lock (_mu)
        {
            dev = _dev;
        }
        dev?.Down();
    }

    /// <summary>Restarts the device after a checkpoint (ResumeAfterSave).</summary>
    public GoError? ResumeAfterSave()
    {
        WgDevice? dev;
        lock (_mu)
        {
            dev = _dev;
        }
        if (dev is null)
        {
            return null;
        }
        Exception? err = dev.Up();
        return err is null ? null : new GoError($"netbackend: resume WireGuard device after save: {err.Message}");
    }

    /// <summary>The channel endpoint of eth0, or null before Start (ChannelEndpoint).</summary>
    public ChannelEP? ChannelEndpoint()
    {
        lock (_mu)
        {
            return _channelEP;
        }
    }

    /// <summary>The device, or null before Start.</summary>
    public WgDevice? DeviceForTest()
    {
        lock (_mu)
        {
            return _dev;
        }
    }

    /// <summary>Stops the DNS relay, the device, the stack, and the socket (Close).</summary>
    public GoError? Close()
    {
        Action? dnsCancel;
        UdpConn? dnsUDP;
        Gvx.Tcpip.Adapters.Gonet.TcpListener? dnsTCP;
        NetStack? dnsStack, s;
        WgDevice? dev;
        ChannelEP? chEP;
        Socket? sock;
        lock (_mu)
        {
            if (_closed)
            {
                return null;
            }
            _closed = true;
            (dnsCancel, dnsUDP, dnsTCP, dnsStack) = (_dnsCancel, _dnsUDP, _dnsTCP, _dnsStack);
            (dev, s, chEP, sock) = (_dev, _stack, _channelEP, _udpConn);
            (_dnsCancel, _dnsUDP, _dnsTCP, _dnsStack, _dnsLink) = (null, null, null, null, null);
        }
        dnsCancel?.Invoke();
        dnsUDP?.Dispose();
        dnsTCP?.Close();
        DnsWait();
        dnsStack?.Close();
        dev?.Close();
        s?.Close();
        chEP?.Close();
        try
        {
            sock?.Dispose();
        }
        catch (SocketException e)
        {
            return new GoError($"netbackend: close WireGuard UDP socket: {e.Message}");
        }
        return null;
    }

    // wgLinkEndpoint: eth0 over the channel endpoint. MTU changes reach the
    // DNS link and the device; packets to 10.0.2.3 loop to the DNS stack.
    private sealed class WgLinkEndpoint : NestedEP
    {
        private readonly WgtunDevice _tun;
        public Address DnsAddr;
        public WgDNSLinkEndpoint? DnsLink;

        public WgLinkEndpoint(ChannelEP child, WgtunDevice tun)
        {
            _tun = tun;
            Init(child, this);
        }

        public override void SetMTU(uint mtu)
        {
            base.SetMTU(mtu);
            DnsLink?.SetMTU(mtu);
            _tun.NotifyMTU();
        }

        public override Error? WritePackets(PacketBufferList pkts, out long n)
        {
            if (DnsAddr.Len() == 0 || DnsLink is null)
            {
                return base.WritePackets(pkts, out n);
            }
            PacketBufferList forward = default;
            long looped = 0;
            foreach (PacketBuffer pkt in pkts.AsSlice())
            {
                if (pkt.NetworkProtocolNumber == Ipv4.ProtocolNumber)
                {
                    Span<byte> netHdr = pkt.NetworkHeader().Slice();
                    if (netHdr.Length >= IPv4MinimumSize && new Gvx.Tcpip.Header.IPv4(netHdr).DestinationAddress() == DnsAddr)
                    {
                        PacketBuffer np = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = pkt.ToBuffer() });
                        DnsLink.InjectInbound(pkt.NetworkProtocolNumber, np);
                        np.DecRef();
                        looped++;
                        continue;
                    }
                }
                forward.PushBack(pkt);
            }
            if (forward.Len() == 0)
            {
                n = looped;
                return null;
            }
            Error? err = base.WritePackets(forward, out long m);
            n = m + looped;
            return err;
        }
    }

    // wgDNSLinkEndpoint: the link of the virtual DNS stack. Its outbound
    // packets go straight back into the guest stack as inbound packets.
    private sealed class WgDNSLinkEndpoint(ChannelEP guestEP, uint mtu) : ILinkEndpoint
    {
        private readonly Lock _mu = new();
        private INetworkDispatcher? _dispatcher;
        private uint _mtu = mtu;

        public uint MTU()
        {
            lock (_mu)
            {
                return _mtu;
            }
        }

        public void SetMTU(uint mtu)
        {
            lock (_mu)
            {
                _mtu = mtu;
            }
        }

        public ushort MaxHeaderLength() => 0;

        public LinkAddress LinkAddress() => default;

        public void SetLinkAddress(LinkAddress addr)
        {
        }

        public LinkEndpointCapabilities Capabilities() => LinkEndpointCapabilities.CapabilityNone;

        public void Attach(INetworkDispatcher? dispatcher)
        {
            lock (_mu)
            {
                _dispatcher = dispatcher;
            }
        }

        public bool IsAttached()
        {
            lock (_mu)
            {
                return _dispatcher is not null;
            }
        }

        public void Wait()
        {
        }

        public Gvx.Tcpip.Header.ARPHardwareType ARPHardwareType() => Gvx.Tcpip.Header.ARPHardwareType.ARPHardwareNone;

        public void AddHeader(PacketBuffer pkt)
        {
        }

        public bool ParseHeader(PacketBuffer pkt) => true;

        public void Close() => Attach(null);

        public void SetOnCloseAction(Action? action)
        {
        }

        public void InjectInbound(NetworkProtocolNumber protocol, PacketBuffer pkt)
        {
            INetworkDispatcher? d;
            lock (_mu)
            {
                d = _dispatcher;
            }
            d?.DeliverNetworkPacket(protocol, pkt);
        }

        public Error? WritePackets(PacketBufferList pkts, out long n)
        {
            n = 0;
            foreach (PacketBuffer pkt in pkts.AsSlice())
            {
                PacketBuffer np = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = pkt.ToBuffer() });
                guestEP.InjectInbound(pkt.NetworkProtocolNumber, np);
                np.DecRef();
                n++;
            }
            return null;
        }
    }
}
