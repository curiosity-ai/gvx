// Port of pkg/netbackend/nat_forwarder.go (network mode "nat"): a guest stack
// whose eth0 is one end of an in-memory pipe, and a host stack on the other
// end whose TCP and UDP forwarders relay every guest flow to host sockets.
// The DNS entry points of dns_relay.go that hang off NATForwarder live here
// too (serveUDPDNS, serveTCPDNS, queryDNS, the guest resolv.conf).
//
// Go's goroutines become background threads (Go.Run). Errors are GoError
// values. The restore entry points (AttachRestoredStack and its variants)
// are in NatRestore.cs.

using System.Text;
using Gvx.Errors;
using Gvx.Tcpip;
using Gvx.Tcpip.Adapters.Gonet;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Network.Ipv4;
using Gvx.Tcpip.Network.Ipv6;
using Gvx.Tcpip.Stack;
using Gvx.Waiter;
using static Gvx.Tcpip.Header.Header;
using AddrPort = Gvx.GoNetip.AddrPort;
using IpAddr = Gvx.GoNetip.Addr;
using NestedEP = Gvx.Tcpip.Link.Nested.Endpoint;
using NetStack = Gvx.Tcpip.Stack.Stack;
using PipeEP = Gvx.Tcpip.Link.Pipe.Endpoint;
using TcpFwd = Gvx.Tcpip.Transport.Tcp.Forwarder;
using TcpFwdRequest = Gvx.Tcpip.Transport.Tcp.ForwarderRequest;
using TcpipRoute = Gvx.Tcpip.Route;
using TuningKeys = Gvx.Tuning.Tuning;
using TuningValues = Gvx.Tuning.Values;
using UdpFwd = Gvx.Tcpip.Transport.Udp.Forwarder;
using UdpFwdRequest = Gvx.Tcpip.Transport.Udp.ForwarderRequest;

namespace Gvx.Netbackend;

/// <summary>Inspects or transforms an outbound L4 stream (Go: StreamInterceptor).</summary>
public delegate GoError? StreamInterceptor(GoContext ctx, string dstAddr, INetConn guestConn, INetConn hostConn);

/// <summary>Receives forwarder diagnostics: a level ("DEBUG", "WARN"), a message, and key and value pairs.</summary>
public delegate void NetLogger(string level, string message, params object?[] attrs);

/// <summary>Configures the L4 NAT forwarder (Go: NATConfig).</summary>
public sealed class NATConfig
{
    /// <summary>Blocks outbound connections to private, link-local, and host loopback addresses.</summary>
    public bool IsolateLAN;

    /// <summary>Dials outbound host connections; null selects HostDialer.DialContext.</summary>
    public DialFunc? DialContext;

    /// <summary>Resolves A and AAAA queries for the DNS relay; null forwards raw queries upstream.</summary>
    public LookupHostFunc? LookupHost;

    /// <summary>Upstream host DNS servers ("ip:port"); empty discovers the host's.</summary>
    public string[] DNSServers = [];

    /// <summary>MTU, session limits, and timeouts; the default selects the registry defaults.</summary>
    public TuningValues Tuning;

    /// <summary>Receives diagnostics; null discards them.</summary>
    public NetLogger? Logger;

    /// <summary>Optionally relays traffic between the guest and host connections.</summary>
    public StreamInterceptor? StreamInterceptor;

    /// <summary>Blocks outbound TCP dials to the management listener; invalid adds no restriction.</summary>
    public AddrPort ControlTCPAddr;

    /// <summary>The sandbox's shaper; null disables shaping.</summary>
    public BandwidthShaper? Bandwidth;

    /// <summary>Authorizes NAT traffic; null admits everything.</summary>
    public NATPolicy? Policy;

    /// <summary>Optional guest stack features.</summary>
    public StackOptions Stack = new();

    /// <summary>
    /// The C#-only egress proxy (docs/port/http-proxy.md); null keeps Go's
    /// behavior. It may combine with Policy and Bandwidth.
    /// </summary>
    public IEgressProxy? EgressProxy;
}

/// <summary>A shared pause flag (the *atomic.Bool of NATForwarder.paused).</summary>
internal sealed class PauseFlag
{
    private int _v;

    public bool Load() => Volatile.Read(ref _v) != 0;

    public void Store(bool v) => Volatile.Write(ref _v, v ? 1 : 0);
}

/// <summary>Reports checksum offload for an in-memory link (checksumOffloadEndpoint).</summary>
internal sealed class ChecksumOffloadEndpoint : NestedEP
{
    public ChecksumOffloadEndpoint(ILinkEndpoint child) => Init(child, this);

    public override LinkEndpointCapabilities Capabilities() =>
        base.Capabilities() | LinkEndpointCapabilities.CapabilityRXChecksumOffload | LinkEndpointCapabilities.CapabilityTXChecksumOffload;
}

/// <summary>Drops every packet written while paused (pausableLink).</summary>
internal sealed class PausableLink : NestedEP
{
    private readonly PauseFlag _paused;

    public PausableLink(ILinkEndpoint child, PauseFlag paused)
    {
        _paused = paused;
        Init(child, this);
    }

    public override Error? WritePackets(PacketBufferList pkts, out long n)
    {
        if (_paused.Load())
        {
            n = pkts.Len();
            return null;
        }
        return base.WritePackets(pkts, out n);
    }
}

/// <summary>The guest end of the NAT pipe (natLinkEndpoint).</summary>
internal sealed class NatLinkEndpoint : NestedEP
{
    private readonly NatForwarder? _nf;
    private readonly ILinkEndpoint? _peer;

    public NatLinkEndpoint(ILinkEndpoint child, NatForwarder? nf, ILinkEndpoint? peer)
    {
        _nf = nf;
        _peer = peer;
        Init(child, this);
    }

    /// <summary>Sets the MTU of both ends of the link: one cable has one MTU.</summary>
    public override void SetMTU(uint mtu)
    {
        base.SetMTU(mtu);
        _peer?.SetMTU(mtu);
    }

    public override Error? WritePackets(PacketBufferList pkts, out long n)
    {
        NatForwarder? nf = _nf;
        if (nf is null)
        {
            return base.WritePackets(pkts, out n);
        }
        if (nf.Paused.Load())
        {
            n = pkts.Len();
            return null;
        }
        if (nf.Cfg.Policy is not null)
        {
            return base.WritePackets(pkts, out n);
        }
        PacketBufferList filtered = default;
        int dropped = 0;
        bool any = false;
        ReadOnlySpan<PacketBuffer> all = pkts.AsSlice();
        for (int i = 0; i < all.Length; i++)
        {
            PacketBuffer pkt = all[i];
            if (Blocked(nf, pkt))
            {
                if (!any)
                {
                    for (int j = 0; j < i; j++)
                    {
                        filtered.PushBack(all[j]);
                    }
                    any = true;
                }
                dropped++;
                continue;
            }
            if (any)
            {
                filtered.PushBack(pkt);
            }
        }
        if (!any)
        {
            return base.WritePackets(pkts, out n);
        }
        if (filtered.Len() == 0)
        {
            n = dropped;
            return null;
        }
        Error? err = base.WritePackets(filtered, out n);
        n += dropped;
        return err;
    }

    // An ICMPv4 packet to a target the NAT refuses.
    private static bool Blocked(NatForwarder nf, PacketBuffer pkt)
    {
        if (pkt.NetworkProtocolNumber != Ipv4.ProtocolNumber)
        {
            return false;
        }
        Span<byte> netHdr = pkt.NetworkHeader().Slice();
        if (netHdr.Length < IPv4MinimumSize)
        {
            return false;
        }
        var ip = new IPv4(netHdr);
        if (ip.TransportProtocol() != ICMPv4ProtocolNumber)
        {
            return false;
        }
        IpAddr dst = GoNetip.Addr.From4(ip.DestinationAddress().AsSlice());
        if (dst == NatForwarder.NatVirtualDNSIP)
        {
            return false;
        }
        return nf.ResolveOutboundTargetCore(0, dst, 0, out _) is not null;
    }
}

/// <summary>The settings of eth0 that a guest changes at run time (Go: Eth0Config).</summary>
public sealed class Eth0Config
{
    /// <summary>The addresses of eth0 in CIDR form.</summary>
    public List<string> Addresses = [];

    /// <summary>The MTU of eth0 in bytes.</summary>
    public uint MTU;

    /// <summary>The main-table unicast routes that leave through eth0.</summary>
    public List<Eth0Route> Routes = [];
}

/// <summary>One route of eth0 (Go: Eth0Route).</summary>
public record struct Eth0Route(string Destination, string Gateway = "", uint MTU = 0);

/// <summary>The L4 NAT forwarder for a guest stack (Go: NATForwarder).</summary>
public sealed partial class NatForwarder
{
    /// <summary>The network mode name ("nat").</summary>
    public const string ModeNAT = "nat";

    private const long DefaultTCPReceiveWindow = 0;

    /// <summary>maxNATTCPRelays: guest TCP connections relayed at once, dials included.</summary>
    internal const int MaxNATTCPRelays = 4096;

    /// <summary>maxNATDNSFlows: guest flows the virtual resolver serves at once.</summary>
    internal const int MaxNATDNSFlows = 256;

    private const int MaxEth0Addresses = 64;
    private const int MaxEth0Routes = 1024;

    /// <summary>hostNICID: the NIC of the host stack that connects to the guest eth0.</summary>
    internal static readonly NICID HostNICID = (NICID)1;

    internal static readonly IpAddr NatVirtualDNSIP = GoNetip.ParseAddr(Netbackend.HostDNSIPv4);
    internal static readonly IpAddr DnsGatewayAddr = GoNetip.ParseAddr(Netbackend.HostGatewayIPv4);
    internal static readonly IpAddr DnsGuestAddr = GoNetip.ParseAddr(Netbackend.DefaultGuestIPv4);

    /// <summary>errNATOutboundDenied.</summary>
    internal static readonly GoError ErrNATOutboundDenied = new("netbackend: NAT denies outbound target");

    internal NetStack? HostStack;
    internal readonly NATConfig Cfg;
    private readonly NetLogger? _log;
    private readonly string[] _upstreamDNS;
    private readonly string[] _dnsSearch;
    private readonly string[] _dnsOptions;
    private SemaphoreSlim? _dnsSem;
    internal readonly PauseFlag Paused = new();
    internal readonly NATRelayOwner RelayOwner = new();
    private NatBandwidthLink? _packetLink;
    private readonly SlotSemaphore _tcpRelaySem = new(MaxNATTCPRelays);
    private readonly SlotSemaphore _dnsFlowSem = new(MaxNATDNSFlows);
    private int _isolateOverride;
    private long _dialTimeoutNS;
    private long _udpIdleNS;
    private long _dnsTimeoutNS;
    private long _dnsUpstreamTimeoutNS;
    internal readonly UdpSessionTable UdpSessions;
    internal readonly GoContext Ctx;
    private readonly Action _cancel;

    private readonly Lock _mu = new();
    private NetStack? _guestStack;
    private bool _closed;
    private readonly WaitGroup _wg = new();

    private NatForwarder(NATConfig cfg)
    {
        cfg.DialContext ??= HostDialer.DialContext;
        string[] upstream = DnsConfig.DedupeStrings(cfg.DNSServers);
        string[] search = [];
        string[] options = [];
        if (upstream.Length == 0)
        {
            HostDNSConfig host = DnsConfig.DiscoverHostDNSConfig();
            upstream = host.Servers;
            search = host.Search;
            options = host.Options;
        }
        Cfg = cfg;
        _log = cfg.Logger;
        _upstreamDNS = upstream;
        _dnsSearch = search;
        _dnsOptions = options;
        _dnsSem = new SemaphoreSlim(DnsRelay.MaxConcurrentDNS);
        UdpSessions = new UdpSessionTable(cfg.Tuning.Int(TuningKeys.NATUDPSessions));
        Ctx = GoContext.WithCancel(GoContext.Background, out _cancel);
        SetIsolateLAN(cfg.IsolateLAN);
        _dialTimeoutNS = cfg.Tuning.Duration(TuningKeys.NATDialTimeout);
        _udpIdleNS = cfg.Tuning.Duration(TuningKeys.UDPIdleTimeout);
        _dnsTimeoutNS = cfg.Tuning.Duration(TuningKeys.DNSTimeout);
        _dnsUpstreamTimeoutNS = cfg.Tuning.Duration(TuningKeys.DNSUpstreamTimeout);
    }

    private void Debug(string msg, params object?[] attrs) => _log?.Invoke("DEBUG", msg, attrs);

    private void Warn(string msg, params object?[] attrs) => _log?.Invoke("WARN", msg, attrs);

    /// <summary>
    /// Creates a guest stack with lo and eth0 (10.0.2.15/24) and attaches a
    /// NAT forwarder (NewNATStack). eth0 is one end of an in-memory link; the
    /// other end belongs to a host stack whose forwarders relay every flow.
    /// </summary>
    public static GoError? NewNATStack(NATConfig cfg, out NetStack? stack, out NatForwarder? forwarder)
    {
        stack = null;
        forwarder = null;
        if (cfg.Bandwidth is not null && cfg.StreamInterceptor is not null)
        {
            return new GoError("netbackend: NAT bandwidth and stream interception are mutually exclusive");
        }
        if (cfg.Bandwidth is not null && cfg.LookupHost is not null)
        {
            return new GoError("netbackend: NAT bandwidth and custom host lookup are mutually exclusive");
        }
        if (cfg.Policy is not null && (cfg.StreamInterceptor is not null || cfg.LookupHost is not null))
        {
            return new GoError("netbackend: NAT policy requires built-in stream and DNS relays");
        }
        if (cfg.EgressProxy is not null && cfg.StreamInterceptor is not null)
        {
            return new GoError("netbackend: the egress proxy and a stream interceptor are mutually exclusive");
        }
        GoError? err = Netbackend.NewLoopbackStack(cfg.Stack, out NetStack? s);
        if (err is not null)
        {
            return err;
        }
        (PipeEP guestEP, PipeEP hostEP) = Gvx.Tcpip.Link.Pipe.Pipe.New(default, default, (uint)cfg.Tuning.Int(TuningKeys.NATMTU));
        var fwd = new NatForwarder(cfg);
        err = NewNATHostStack(fwd.HostLink(new ChecksumOffloadEndpoint(hostEP)), out NetStack? hostStack);
        if (err is not null)
        {
            fwd.Close();
            s!.Close();
            return err;
        }
        fwd.HostStack = hostStack;
        fwd._guestStack = s;
        err = ConfigureNATNIC(s!, (NICID)Netbackend.Eth0NICID, new ChecksumOffloadEndpoint(guestEP), new ChecksumOffloadEndpoint(hostEP), fwd);
        if (err is not null)
        {
            fwd.Close();
            s!.Close();
            return err;
        }
        RegisterNATTransportHandlers(hostStack!, fwd);
        stack = s;
        forwarder = fwd;
        return null;
    }

    // newNATHostStack: the stack that stands for the host network. Its only
    // NIC accepts packets to every address and sends from every address.
    private static GoError? NewNATHostStack(ILinkEndpoint ep, out NetStack? stack)
    {
        stack = null;
        var s = NetStack.New(new Gvx.Tcpip.Stack.Options
        {
            NetworkProtocols = [Ipv4.NewProtocol, Ipv6.NewProtocol],
            TransportProtocols =
            [
                Gvx.Tcpip.Transport.Tcp.Tcp.NewProtocol,
                Gvx.Tcpip.Transport.Udp.Udp.NewProtocol,
                Gvx.Tcpip.Transport.Icmp.Icmp.NewProtocol4,
                Gvx.Tcpip.Transport.Icmp.Icmp.NewProtocol6,
            ],
        });
        GoError Fail(string what, Error err)
        {
            s.Close();
            return new GoError($"netbackend: {what} on the host stack: {err}");
        }
        Error? terr = s.CreateNIC(HostNICID, ep);
        if (terr is not null)
        {
            return Fail("create the NIC", terr);
        }
        terr = s.SetPromiscuousMode(HostNICID, true);
        if (terr is not null)
        {
            return Fail("set promiscuous mode", terr);
        }
        terr = s.SetSpoofing(HostNICID, true);
        if (terr is not null)
        {
            return Fail("set spoofing", terr);
        }
        terr = s.SetTransportProtocolOption(Gvx.Tcpip.Transport.Tcp.Tcp.ProtocolNumber, new TCPSACKEnabled { Value = true });
        if (terr is not null)
        {
            return Fail("enable TCP SACK", terr);
        }
        terr = s.SetTransportProtocolOption(Gvx.Tcpip.Transport.Tcp.Tcp.ProtocolNumber, new TCPModerateReceiveBufferOption { Value = true });
        if (terr is not null)
        {
            return Fail("enable TCP receive buffer tuning", terr);
        }
        s.SetRouteTable([new TcpipRoute { Destination = IPv4EmptySubnet, NIC = HostNICID }, new TcpipRoute { Destination = IPv6EmptySubnet, NIC = HostNICID }]);
        stack = s;
        return null;
    }

    private static GoError? ConfigureNATNIC(NetStack s, NICID nicID, ILinkEndpoint ep, ILinkEndpoint peer, NatForwarder nf)
    {
        var linkEP = new NatLinkEndpoint(ep, nf, peer);
        GoError? err = StackSetup.CreateNamedNICWithMTURange(s, nicID, Netbackend.Eth0NICName, linkEP, IPv4MinimumMTU, Netbackend.MaxLinkMTU);
        if (err is not null)
        {
            return err;
        }
        var ethAddr = new ProtocolAddress
        {
            Protocol = Ipv4.ProtocolNumber,
            AddressWithPrefix = new AddressWithPrefix(NetAddrs.Guest, 24),
        };
        Error? terr = s.AddProtocolAddress(nicID, ethAddr, default);
        if (terr is not null)
        {
            return new GoError($"netbackend: add 10.0.2.15/24 to eth0: {terr}");
        }
        s.SetRouteTable(
        [
            new TcpipRoute { Destination = IPv4LoopbackSubnet, NIC = (NICID)Netbackend.LoopbackNICID },
            new TcpipRoute { Destination = IPv4EmptySubnet, Gateway = NetAddrs.HostGateway, NIC = nicID },
        ]);
        return null;
    }

    private static void RegisterNATTransportHandlers(NetStack s, NatForwarder nf)
    {
        TcpFwd tcpFwd = TcpFwd.NewForwarder(s, DefaultTCPReceiveWindow, nf.Cfg.Tuning.Int(TuningKeys.NATSynBacklog), nf.HandleTCP);
        UdpFwd udpFwd = UdpFwd.NewForwarder(s, nf.HandleUDP);
        if (nf.Cfg.Bandwidth is not null || nf.Cfg.Policy is not null)
        {
            s.SetNATRelayTransportHandler(Gvx.Tcpip.Transport.Tcp.Tcp.ProtocolNumber, tcpFwd.HandlePacket);
            s.SetNATRelayTransportHandler(Gvx.Tcpip.Transport.Udp.Udp.ProtocolNumber, udpFwd.HandlePacket);
            return;
        }
        s.SetTransportProtocolHandler(Gvx.Tcpip.Transport.Tcp.Tcp.ProtocolNumber, tcpFwd.HandlePacket);
        s.SetTransportProtocolHandler(Gvx.Tcpip.Transport.Udp.Udp.ProtocolNumber, udpFwd.HandlePacket);
    }

    /// <summary>Stops the packet flow between the guest and the host relays (QuiesceForSave).</summary>
    public void QuiesceForSave()
    {
        Paused.Store(true);
        Volatile.Read(ref _packetLink)?.Stop(false);
    }

    /// <summary>Restores the packet flow that QuiesceForSave stopped (ResumeAfterSave).</summary>
    public GoError? ResumeAfterSave()
    {
        Volatile.Read(ref _packetLink)?.Start();
        Paused.Store(false);
        return null;
    }

    /// <summary>Reports whether private and loopback outbound blocking is active (IsolateLAN).</summary>
    public bool IsolateLAN() => Volatile.Read(ref _isolateOverride) switch
    {
        1 => false,
        2 => true,
        _ => Cfg.IsolateLAN,
    };

    /// <summary>Updates private and loopback outbound blocking for new flows (SetIsolateLAN).</summary>
    public void SetIsolateLAN(bool v) => Volatile.Write(ref _isolateOverride, v ? 2 : 1);

    /// <summary>Updates the outbound dial timeout for new connections (SetDialTimeout).</summary>
    public void SetDialTimeout(long d)
    {
        if (d > 0)
        {
            Volatile.Write(ref _dialTimeoutNS, d);
        }
    }

    /// <summary>Updates the UDP session idle timeout for new sessions (SetUDPIdleTimeout).</summary>
    public void SetUDPIdleTimeout(long d)
    {
        if (d > 0)
        {
            Volatile.Write(ref _udpIdleNS, d);
        }
    }

    /// <summary>Updates the DNS relay timeouts (SetDNSTimeouts).</summary>
    public void SetDNSTimeouts(long timeout, long upstream)
    {
        if (timeout > 0)
        {
            Volatile.Write(ref _dnsTimeoutNS, timeout);
        }
        if (upstream > 0)
        {
            Volatile.Write(ref _dnsUpstreamTimeoutNS, upstream);
        }
    }

    private static long OrDefault(long v, long d) => v > 0 ? v : d;

    internal long DialTimeout() => OrDefault(Volatile.Read(ref _dialTimeoutNS), Cfg.Tuning.Duration(TuningKeys.NATDialTimeout));

    internal long UdpIdleTimeout() => OrDefault(Volatile.Read(ref _udpIdleNS), Cfg.Tuning.Duration(TuningKeys.UDPIdleTimeout));

    internal long DnsTimeout() => OrDefault(Volatile.Read(ref _dnsTimeoutNS), Cfg.Tuning.Duration(TuningKeys.DNSTimeout));

    internal long DnsUpstreamTimeout() => OrDefault(Volatile.Read(ref _dnsUpstreamTimeoutNS), Cfg.Tuning.Duration(TuningKeys.DNSUpstreamTimeout));

    /// <summary>The live UDP session count, for tests.</summary>
    internal int UdpSessionCount => UdpSessions.Len();

    /// <summary>The running TCP relays and DNS flows, for tests.</summary>
    internal (int Tcp, int Dns) SlotsInUse => (_tcpRelaySem.Used, _dnsFlowSem.Used);

    /// <summary>Cancels active relays and waits for their threads (Close).</summary>
    public GoError? Close()
    {
        bool wasClosed;
        lock (_mu)
        {
            wasClosed = _closed;
            _closed = true;
        }
        _cancel();
        Interlocked.Exchange(ref _packetLink, null)?.Stop(true);
        _wg.Wait();
        if (!wasClosed)
        {
            HostStack?.Close();
        }
        return null;
    }

    // spawn: runs fn on a tracked thread; false after Close.
    private bool Spawn(Action fn, string name = "netbe-nat") => Go.SpawnTracked(_mu, () => _closed, _wg, fn, name);

    /// <summary>
    /// Maps a guest TCP destination to a host address, rejecting guest-local
    /// addresses and applying IsolateLAN and the control listener exclusion (ResolveOutboundTarget).
    /// </summary>
    public GoError? ResolveOutboundTarget(IpAddr dstIP, ushort dstPort, out string target)
    {
        GoError? err = ResolveOutboundTargetCore(6, dstIP, dstPort, out AddrPort t);
        target = err is null ? t.ToString() : "";
        return err;
    }

    internal GoError? ResolveOutboundTargetCore(byte proto, IpAddr dstIP, ushort dstPort, out AddrPort target)
    {
        target = default;
        dstIP = dstIP.Unmap();
        if (!dstIP.IsValid)
        {
            return new GoError("netbackend: invalid outbound address");
        }
        if (dstIP == DnsGuestAddr || dstIP.IsLoopback || dstIP.IsUnspecified)
        {
            return new GoError($"netbackend: {dstIP} is an address of the guest itself, and no guest socket listens on it; use the host gateway {DnsGatewayAddr} to reach the host");
        }
        if (IsolateLAN())
        {
            if (dstIP == DnsGatewayAddr)
            {
                return new GoError($"netbackend: outbound access to host gateway {dstIP} blocked by -isolate-lan");
            }
            if (dstIP.IsPrivate || dstIP.IsLinkLocalUnicast || dstIP.IsLinkLocalMulticast)
            {
                return new GoError($"netbackend: outbound access to private/local address {dstIP} blocked by -isolate-lan");
            }
        }
        if (dstIP == DnsGatewayAddr)
        {
            dstIP = GoNetip.ParseAddr("127.0.0.1");
        }
        var t = new AddrPort(dstIP, dstPort);
        if (!AllowsNATHostDial(proto, t, Cfg.Policy, Cfg.ControlTCPAddr))
        {
            return ErrNATOutboundDenied;
        }
        target = t;
        return null;
    }

    internal static bool AllowsNATHostDial(byte proto, AddrPort target, NATPolicy? policy, AddrPort controlTCPAddr) =>
        proto != 6 || target.Port == 0 || (policy.AllowsHostDial(proto, target) && NatPolicy.AllowsControlTCPDial(controlTCPAddr, target));

    private static IpAddr AddrOf(Address a) => a.Len() switch
    {
        4 => GoNetip.Addr.From4(a.AsSlice()),
        16 => GoNetip.Addr.From16(a.AsSlice()),
        _ => default,
    };

    private static NATPolicyFlow NatEgressFlow(in TransportEndpointID id, byte protocol, IpAddr remote) =>
        new(NATPolicyDirection.Egress, protocol, AddrOf(id.RemoteAddress), remote, default, id.LocalPort, true);

    private void HandleTCP(TcpFwdRequest r)
    {
        TransportEndpointID id = r.ID();
        IpAddr dstIP = AddrOf(id.LocalAddress);
        if (!dstIP.IsValid)
        {
            r.CompleteNATRejection(null);
            return;
        }
        NATPolicyFlow flow = NatEgressFlow(id, 6, dstIP);
        // Intercept TCP DNS queries to the virtual DNS relay (10.0.2.3:53).
        if (dstIP.Unmap() == NatVirtualDNSIP && id.LocalPort == DnsRelay.DefaultDNSPort)
        {
            HandleTCPDNS(r, flow);
            return;
        }
        if (Cfg.EgressProxy is not null && HandleEgressProxyTCP(r, dstIP, id.LocalPort, flow))
        {
            return;
        }
        GoError? err = ResolveOutboundTargetCore(6, dstIP, id.LocalPort, out AddrPort target);
        if (err is not null)
        {
            Debug("netbackend: reject guest TCP connection", "error", err);
            if (err.Is(ErrNATOutboundDenied))
            {
                r.Complete(false);
            }
            else
            {
                r.CompleteNATRejection(null);
            }
            return;
        }
        if (target.Addr != dstIP)
        {
            flow.RemoteAlias = target.Addr;
        }
        string targetAddr = target.ToString();
        if (!SlotSemaphore.TryAcquire(_tcpRelaySem))
        {
            Debug("netbackend: reject guest TCP connection: too many relays", "target", targetAddr);
            r.CompleteNATRejection(null);
            return;
        }
        // Dial on a dedicated thread so that slow hosts never block the demuxer.
        if (!Spawn(() =>
        {
            try
            {
                RelayTCP(r, targetAddr, flow);
            }
            finally
            {
                SlotSemaphore.Release(_tcpRelaySem);
            }
        }, "netbe-nat-tcp"))
        {
            SlotSemaphore.Release(_tcpRelaySem);
            r.CompleteNATRejection(null);
        }
    }

    private void HandleTCPDNS(TcpFwdRequest r, NATPolicyFlow flow)
    {
        if (!Cfg.Policy.Track(Ctx, [flow], out GoContext ctx, out Action? release))
        {
            r.Complete(false);
            return;
        }
        if (!SlotSemaphore.TryAcquire(_dnsFlowSem))
        {
            release!();
            Debug("netbackend: reject guest DNS connection: too many DNS flows");
            r.CompleteNATRejection(null);
            return;
        }
        if (!Spawn(() =>
        {
            try
            {
                var wq = new Queue();
                Error? tcpErr = r.CreateNATRelayEndpoint(ctx.Done, wq, out IEndpoint? ep);
                if (tcpErr is not null)
                {
                    if (ctx.Err() is not null)
                    {
                        r.Complete(false);
                    }
                    else
                    {
                        r.CompleteNATRejection(null);
                    }
                    return;
                }
                r.Complete(false);
                if (ctx.Err() is not null)
                {
                    ep!.Abort();
                    return;
                }
                ServeTCPDNS(ctx, new GonetTcpNetConn(new TcpConn(HostStack!.Clock(), wq, ep!)), flow);
            }
            finally
            {
                release!();
                SlotSemaphore.Release(_dnsFlowSem);
            }
        }, "netbe-nat-dns"))
        {
            SlotSemaphore.Release(_dnsFlowSem);
            release!();
            r.CompleteNATRejection(null);
        }
    }

    // relayTCP dials targetAddr on the host and relays it to the guest
    // connection that r requests. It completes r in every case.
    private void RelayTCP(TcpFwdRequest r, string targetAddr, NATPolicyFlow flow)
    {
        if (!Cfg.Policy.Track(Ctx, [flow], out GoContext ctx, out Action? release))
        {
            r.Complete(false);
            return;
        }
        try
        {
            if (ctx.Err() is not null)
            {
                r.Complete(false);
                return;
            }
            GoContext dctx = GoContext.WithTimeout(ctx, DialTimeout(), out Action cancel);
            GoError? err = Cfg.DialContext!(dctx, "tcp", targetAddr, out INetConn? hostConn);
            cancel();
            if (ctx.Err() is not null)
            {
                hostConn?.Close();
                r.Complete(false);
                return;
            }
            if (err is not null)
            {
                AnswerFailedDial(r, targetAddr, err);
                return;
            }
            try
            {
                var wq = new Queue();
                Error? tcpErr = r.CreateNATRelayEndpoint(ctx.Done, wq, out IEndpoint? ep);
                if (tcpErr is not null)
                {
                    if (ctx.Err() is not null)
                    {
                        r.Complete(false);
                    }
                    else
                    {
                        r.CompleteNATRejection(null);
                    }
                    return;
                }
                r.Complete(false);
                if (ctx.Err() is not null)
                {
                    ep!.Abort();
                    return;
                }
                var guestConn = new GonetTcpNetConn(new TcpConn(HostStack!.Clock(), wq, ep!));
                try
                {
                    if (Cfg.StreamInterceptor is not null)
                    {
                        GoError? ierr = Cfg.StreamInterceptor(ctx, targetAddr, guestConn, hostConn!);
                        if (ierr is not null)
                        {
                            Warn("netbackend: stream interceptor failed", "target", targetAddr, "error", ierr);
                        }
                        return;
                    }
                    RelayBidirectional(ctx, guestConn, hostConn!, Cfg.Bandwidth);
                }
                finally
                {
                    guestConn.Close();
                }
            }
            finally
            {
                hostConn!.Close();
            }
        }
        finally
        {
            release!();
        }
    }

    /// <summary>classifyDialError over a Go error: a socket error decides, then a timeout, then a RST.</summary>
    internal static DialAnswer ClassifyDialError(GoError err)
    {
        for (GoError? e = err; e is not null; e = e.Wrapped)
        {
            if (e is NetError { Exception: System.Net.Sockets.SocketException se })
            {
                return TcpDialAnswer.ClassifyDialError(se);
            }
        }
        return NetConns.IsTimeout(err) ? DialAnswer.None : DialAnswer.Reset;
    }

    // answerFailedDial: a terminal answer to the SYN; timeouts and IPv6 unreachable dials leave it unanswered.
    private void AnswerFailedDial(TcpFwdRequest r, string targetAddr, GoError err)
    {
        DialAnswer answer = ClassifyDialError(err);
        bool unreachable = answer.IcmpCode(out ICMPv4Code code);
        if (unreachable)
        {
            TransportEndpointID id = r.ID();
            if (id.LocalAddress.Len() != IPv4AddressSize || id.RemoteAddress.Len() != IPv4AddressSize)
            {
                answer = DialAnswer.None;
            }
        }
        Debug("netbackend: dial host TCP target", "target", targetAddr, "error", err, "answer", answer.Text());
        switch (answer)
        {
            case DialAnswer.None:
                r.Complete(false);
                break;
            case DialAnswer.Reset:
                r.CompleteNATRejection(null);
                break;
            default:
                r.CompleteNATRejection(id => SendDestinationUnreachable(id, code));
                break;
        }
    }

    // sendDestinationUnreachable: the ICMPv4 message from the gateway for the guest SYN of id.
    internal bool SendDestinationUnreachable(TransportEndpointID id, ICMPv4Code code)
    {
        byte[]? pkt = TcpDialAnswer.BuildDestinationUnreachable(id, code);
        if (pkt is null)
        {
            return false;
        }
        Error? err = HostStack!.WriteRawPacket(HostNICID, Ipv4.ProtocolNumber, Gvx.Buffer.MakeWithData(pkt));
        if (err is not null)
        {
            Debug("netbackend: send ICMP destination unreachable to the guest", "code", code, "error", err);
            return false;
        }
        return true;
    }

    private bool HandleUDP(UdpFwdRequest r)
    {
        try
        {
            return HandleUDPCore(r);
        }
        finally
        {
            r.Release();
        }
    }

    private bool HandleUDPCore(UdpFwdRequest r)
    {
        TransportEndpointID id = r.ID();
        IpAddr dstIP = AddrOf(id.LocalAddress);
        if (!dstIP.IsValid)
        {
            return false;
        }
        NATPolicyFlow flow = NatEgressFlow(id, 17, dstIP);
        // Intercept UDP DNS queries to the virtual DNS relay (10.0.2.3:53).
        if (Cfg.EgressProxy is { } egress && !(dstIP.Unmap() == NatVirtualDNSIP && id.LocalPort == DnsRelay.DefaultDNSPort) && !egress.AllowsUdp(dstIP, id.LocalPort))
        {
            Debug("netbackend: drop guest UDP flow: egress proxy policy", "port", id.LocalPort);
            return true;
        }
        if (dstIP.Unmap() == NatVirtualDNSIP && id.LocalPort == DnsRelay.DefaultDNSPort)
        {
            if (!Cfg.Policy.Track(Ctx, [flow], out GoContext dctx, out Action? drelease))
            {
                // A policy denial is a drop, not an unknown-port ICMP error.
                return true;
            }
            if (!SlotSemaphore.TryAcquire(_dnsFlowSem))
            {
                drelease!();
                Debug("netbackend: drop guest DNS flow: too many DNS flows");
                return false;
            }
            var dwq = new Queue();
            Error? derr = r.CreateEndpoint(dwq, out IEndpoint? dep);
            if (derr is not null)
            {
                SlotSemaphore.Release(_dnsFlowSem);
                drelease!();
                return false;
            }
            var dnsConn = new GonetUdpNetConn(new UdpConn(HostStack!.Clock(), dwq, dep!));
            if (!Spawn(() =>
            {
                try
                {
                    ServeUDPDNS(dctx, dnsConn, flow);
                }
                finally
                {
                    drelease!();
                    SlotSemaphore.Release(_dnsFlowSem);
                }
            }, "netbe-nat-dns"))
            {
                SlotSemaphore.Release(_dnsFlowSem);
                drelease!();
                dnsConn.Close();
                return false;
            }
            return true;
        }

        GoError? err = ResolveOutboundTargetCore(17, dstIP, id.LocalPort, out AddrPort target);
        if (err is not null)
        {
            Debug("netbackend: reject guest UDP flow", "error", err);
            return false;
        }
        if (target.Addr != dstIP)
        {
            flow.RemoteAlias = target.Addr;
        }
        if (!Cfg.Policy.Track(Ctx, [flow], out GoContext ctx, out Action? release))
        {
            return true;
        }
        if (ctx.Err() is not null)
        {
            release!();
            return true;
        }
        string targetAddr = target.ToString();
        GoContext dialCtx = GoContext.WithTimeout(ctx, DialTimeout(), out Action cancel);
        err = Cfg.DialContext!(dialCtx, "udp", targetAddr, out INetConn? hostConn);
        cancel();
        if (ctx.Err() is not null)
        {
            release!();
            hostConn?.Close();
            return true;
        }
        if (err is not null)
        {
            release!();
            Debug("netbackend: dial host UDP target", "target", targetAddr, "error", err);
            return false;
        }
        UdpRelay.WidenUDPSend(hostConn!);

        var wq = new Queue();
        Error? terr = r.CreateEndpoint(wq, out IEndpoint? ep);
        if (terr is not null)
        {
            release!();
            hostConn!.Close();
            return false;
        }
        var guestConn = new GonetUdpNetConn(new UdpConn(HostStack!.Clock(), wq, ep!));
        var sess = new UdpSession(guestConn, hostConn!, new ActivityClock());
        UdpSessions.Add(sess);
        long idle = UdpIdleTimeout();
        if (!Spawn(() =>
        {
            try
            {
                UdpRelay.RelayDatagrams(ctx, guestConn, hostConn!, idle, sess.Clock, Cfg.Bandwidth);
            }
            finally
            {
                UdpSessions.Remove(sess);
                release!();
            }
        }, "netbe-nat-udp"))
        {
            release!();
            UdpSessions.Remove(sess);
            sess.Close();
            return false;
        }
        return true;
    }

    /// <summary>
    /// relayBidirectional: copies guest to host and host to guest until both
    /// pumps end or ctx ends. EOF half-closes the other side; a copy error closes both.
    /// </summary>
    internal static void RelayBidirectional(GoContext ctx, INetConn guest, INetConn host, BandwidthShaper? shaper)
    {
        void CloseBoth()
        {
            guest.Close();
            host.Close();
        }
        Func<bool> stop = ctx.AfterFunc(CloseBoth);
        Action? cancel = null;
        try
        {
            Action abort = CloseBoth;
            if (shaper is not null)
            {
                // A peer can be waiting for bandwidth instead of in a socket operation.
                ctx = GoContext.WithCancel(ctx, out Action c);
                cancel = c;
                abort = () =>
                {
                    c();
                    CloseBoth();
                };
            }
            GoContext pctx = ctx;
            void Pump(BandwidthDirection dir, INetConn dst, INetConn src)
            {
                GoError? err = shaper is null ? NetConns.Copy(dst, src) : shaper.Copy(pctx, dir, dst.AsStream(), src.AsStream()).Err;
                if (err is null && dst.CloseWrite() is null)
                {
                    return;
                }
                // A copy error, or a connection without half-close, ends both directions.
                abort();
            }
            var t = new Thread(() => Pump(BandwidthDirection.RX, guest, host), 256 << 10) { IsBackground = true, Name = "netbe-relay-rx" };
            t.UnsafeStart();
            Pump(BandwidthDirection.TX, host, guest);
            t.Join();
        }
        finally
        {
            cancel?.Invoke();
            stop();
        }
    }

    /// <summary>The guest resolv.conf: nameserver 10.0.2.3 and the sanitized host search and options (GuestResolvConf).</summary>
    public string GuestResolvConf() => DnsConfig.FormatGuestResolvConf(Netbackend.HostDNSIPv4, _dnsSearch, _dnsOptions);

    // hasEth0IPv6Route.
    internal static bool HasEth0IPv6Route(NetStack? s)
    {
        if (s is null)
        {
            return false;
        }
        foreach (TcpipRoute r in s.GetRouteTable())
        {
            if (r.NIC == (NICID)Netbackend.Eth0NICID && r.Destination.ID().Len() == IPv6AddressSize)
            {
                return true;
            }
        }
        return false;
    }

    private SemaphoreSlim DnsSemaphore()
    {
        lock (_mu)
        {
            return _dnsSem ??= new SemaphoreSlim(DnsRelay.MaxConcurrentDNS);
        }
    }

    private bool HasGuestIPv6()
    {
        NetStack? s;
        lock (_mu)
        {
            s = _guestStack;
        }
        return HasEth0IPv6Route(s);
    }

    internal DnsRelay NewDnsRelay() => new()
    {
        GvxAddrs = [GoNetip.ParseAddr(Netbackend.DefaultGuestIPv4)],
        HasGateway = true,
        Ipv6Enabled = HasGuestIPv6(),
        IsolateLAN = IsolateLAN(),
        LookupHost = Cfg.LookupHost,
        Servers = _upstreamDNS,
        Dials = [Cfg.DialContext ?? HostDialer.DialContext],
        Timeout = DnsTimeout(),
        UpstreamTimeout = DnsUpstreamTimeout(),
        Bandwidth = Cfg.Bandwidth,
        Policy = Cfg.Policy,
        ControlTCPAddr = Cfg.ControlTCPAddr,
    };

    // Takes a slot of the DNS semaphore unless ctx ends first.
    private static bool AcquireDns(SemaphoreSlim sem, GoContext ctx)
    {
        try
        {
            sem.Wait(ctx.Done);
            return true;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
    }

    private void ServeUDPDNS(GoContext ctx, INetConn conn, NATPolicyFlow flow)
    {
        long timeout = DnsTimeout();
        Func<bool> stop = ctx.AfterFunc(() => conn.Close());
        var connWG = new WaitGroup();
        try
        {
            SemaphoreSlim sem = DnsSemaphore();
            var writeMu = new Lock();
            byte[] buf = new byte[4096];
            while (true)
            {
                conn.SetReadDeadline(DnsRelay.After(timeout));
                if (conn.Read(buf, out int n) is not null)
                {
                    return;
                }
                byte[] req = buf.AsSpan(0, n).ToArray();
                if (!AcquireDns(sem, ctx))
                {
                    return;
                }
                connWG.Add(1);
                Go.Run(() =>
                {
                    try
                    {
                        DnsRelay relay = NewDnsRelay();
                        relay.Virtual = flow;
                        DnsReply reply = relay.Reply(ctx, req, false);
                        try
                        {
                            GoContext replyCtx = reply.WriteContext(ctx);
                            if (reply.Wire is null || reply.Wire.Length == 0)
                            {
                                return;
                            }
                            DnsReply rr = reply;
                            GoError? err = DnsRelay.WriteDNSReply(replyCtx, Cfg.Bandwidth, reply.Local, false, reply.Wire.Length, timeout, () =>
                            {
                                lock (writeMu)
                                {
                                    GoError? e = rr.WriteGuest(replyCtx, conn, rr.Wire!, timeout, false, out int w);
                                    return (w, e);
                                }
                            });
                            if (err is not null)
                            {
                                Debug("netbackend: write DNS response to guest", "error", err);
                            }
                        }
                        finally
                        {
                            reply.Release();
                        }
                    }
                    finally
                    {
                        sem.Release();
                        connWG.Done();
                    }
                }, "netbe-dns-query");
            }
        }
        finally
        {
            connWG.Wait();
            stop();
            conn.Close();
        }
    }

    private void ServeTCPDNS(GoContext ctx, INetConn conn, NATPolicyFlow flow) =>
        DnsRelay.ServeTCPDNSConn(ctx, conn, DnsTimeout(), Cfg.Bandwidth, (qctx, req) => QueryDNS(qctx, req, true, flow));

    private DnsReply QueryDNS(GoContext ctx, byte[] req, bool viaTCP, NATPolicyFlow flow)
    {
        SemaphoreSlim sem = DnsSemaphore();
        if (!AcquireDns(sem, ctx))
        {
            return default;
        }
        try
        {
            DnsRelay relay = NewDnsRelay();
            relay.Virtual = flow;
            return relay.Reply(ctx, req, viaTCP);
        }
        finally
        {
            sem.Release();
        }
    }

    /// <summary>virtualDNSFlow: the policy flow of a query to the virtual resolver.</summary>
    internal static NATPolicyFlow VirtualDNSFlow(bool viaTCP) =>
        new(NATPolicyDirection.Egress, viaTCP ? (byte)6 : (byte)17, DnsGuestAddr, NatVirtualDNSIP, default, DnsRelay.DefaultDNSPort, true);

    /// <summary>Answers one UDP DNS message (handleDNSQuery).</summary>
    public byte[]? HandleDNSQuery(GoContext ctx, byte[] req) => AnswerDNSQuery(ctx, req, false);

    /// <summary>Answers one TCP DNS message, forwarding upstream over TCP (handleTCPDNSQuery).</summary>
    public byte[]? HandleTCPDNSQuery(GoContext ctx, byte[] req) => AnswerDNSQuery(ctx, req, true);

    private byte[]? AnswerDNSQuery(GoContext ctx, byte[] req, bool viaTCP)
    {
        DnsReply reply = QueryDNS(ctx, req, viaTCP, VirtualDNSFlow(viaTCP));
        try
        {
            if (reply.UpstreamCtx is not null && reply.UpstreamCtx.Err() is not null)
            {
                return null;
            }
            return reply.Wire;
        }
        finally
        {
            reply.Release();
        }
    }

    /// <summary>Sends the wire query to each host server in turn and returns the first usable answer (forwardRawDNSUpstream).</summary>
    public GoError? ForwardRawDNSUpstream(GoContext ctx, byte[] req, out byte[]? resp)
    {
        resp = null;
        bool sent = false;
        DnsRelay relay = NewDnsRelay();
        relay.Virtual = VirtualDNSFlow(false);
        if (!relay.Policy.Allows(relay.Virtual))
        {
            return ErrNATOutboundDenied;
        }
        GoError? err = relay.ForwardRawUpstream(ctx, req, false, ref sent, out DnsReply reply);
        try
        {
            err ??= reply.WriteContext(ctx).Err();
            if (err is not null)
            {
                return err;
            }
            resp = reply.Wire;
            return null;
        }
        finally
        {
            reply.Release();
        }
    }

    /// <summary>
    /// Reads the settings of eth0 from the guest stack (SnapshotEth0Config).
    /// Returns false when s has no eth0 with an IPv4 address.
    /// </summary>
    public static bool SnapshotEth0Config(NetStack? s, out Eth0Config cfg)
    {
        cfg = new Eth0Config();
        if (s is null || !s.NICInfo().TryGetValue((NICID)Netbackend.Eth0NICID, out NICInfo info))
        {
            return false;
        }
        bool hasIPv4 = false;
        foreach (ProtocolAddress pa in info.ProtocolAddresses)
        {
            Address addr = pa.AddressWithPrefix.Address;
            if (pa.Protocol == Ipv4.ProtocolNumber)
            {
                hasIPv4 = true;
            }
            else if (IsV6LinkLocalUnicastAddress(addr))
            {
                // Netstack derives the link-local address of eth0 itself.
                continue;
            }
            IpAddr ip = AddrOf(addr);
            if (!ip.IsValid || cfg.Addresses.Count >= MaxEth0Addresses)
            {
                continue;
            }
            cfg.Addresses.Add(GoNetip.PrefixFrom(ip, pa.AddressWithPrefix.PrefixLen).ToString());
        }
        if (!hasIPv4)
        {
            cfg = new Eth0Config();
            return false;
        }
        cfg.MTU = info.MTU;
        foreach (TcpipRoute r in s.GetRouteTable())
        {
            if (r.NIC != (NICID)Netbackend.Eth0NICID || r.RouteAttrs.TableID() != Gvx.Tcpip.Tcpip.RouteTableMain || r.RouteAttrs.RouteType() != RouteType.RouteTypeUnicast || cfg.Routes.Count >= MaxEth0Routes)
            {
                continue;
            }
            var er = new Eth0Route(r.Destination.ToString(), "", r.MTU);
            IpAddr gw = AddrOf(r.Gateway);
            if (gw.IsValid)
            {
                er.Gateway = gw.ToString();
            }
            try
            {
                GoNetip.ParsePrefix(er.Destination);
            }
            catch (GoNetipException)
            {
                continue;
            }
            cfg.Routes.Add(er);
        }
        return true;
    }

    /// <summary>
    /// Applies cfg to s after eth0 got its defaults (Eth0Config.apply). The
    /// error joins every setting that is invalid or that the stack rejected.
    /// </summary>
    public static GoError? ApplyEth0Config(Eth0Config cfg, NetStack s) => ApplyEth0Config(cfg, s, NetAddrs.Guest);

    internal static GoError? ApplyEth0Config(Eth0Config cfg, NetStack s, Address defaultAddr)
    {
        if (cfg.Addresses.Count > MaxEth0Addresses || cfg.Routes.Count > MaxEth0Routes)
        {
            return new GoError($"netbackend: eth0 config has {cfg.Addresses.Count} addresses and {cfg.Routes.Count} routes, above the limits {MaxEth0Addresses} and {MaxEth0Routes}");
        }
        var errs = new List<string>();
        bool haveDefault = false;
        NICID eth0 = (NICID)Netbackend.Eth0NICID;
        foreach (string text in cfg.Addresses)
        {
            GoNetip.Prefix prefix;
            try
            {
                prefix = GoNetip.ParsePrefix(text);
            }
            catch (GoNetipException e)
            {
                errs.Add($"eth0 address {GoText.Quote(text)}: {e.Message}");
                continue;
            }
            var pa = new ProtocolAddress
            {
                Protocol = prefix.Addr.Is6 ? Ipv6.ProtocolNumber : Ipv4.ProtocolNumber,
                AddressWithPrefix = new AddressWithPrefix(Address.AddrFromSlice(prefix.Addr.AsSlice()), prefix.Bits),
            };
            if (pa.AddressWithPrefix.Address == defaultAddr)
            {
                haveDefault = true;
                continue;
            }
            Error? err = s.AddProtocolAddress(eth0, pa, default);
            if (err is not null)
            {
                errs.Add($"add {prefix} to eth0: {err}");
            }
        }
        if (cfg.Addresses.Count > 0 && !haveDefault)
        {
            Error? err = s.RemoveAddress(eth0, defaultAddr);
            if (err is not null)
            {
                errs.Add($"remove {defaultAddr} from eth0: {err}");
            }
        }
        if (cfg.MTU != 0)
        {
            Error? err = s.SetNICMTU(eth0, cfg.MTU);
            if (err is not null)
            {
                errs.Add($"set the MTU of eth0 to {cfg.MTU}: {err}");
            }
        }
        if (cfg.Routes.Count > 0)
        {
            List<TcpipRoute> table = s.GetRouteTable();
            table.RemoveAll(r => r.NIC == eth0);
            foreach (Eth0Route er in cfg.Routes)
            {
                GoNetip.Prefix prefix;
                try
                {
                    prefix = GoNetip.ParsePrefix(er.Destination);
                }
                catch (GoNetipException e)
                {
                    errs.Add($"eth0 route {GoText.Quote(er.Destination)}: {e.Message}");
                    continue;
                }
                var route = new TcpipRoute
                {
                    Destination = new AddressWithPrefix(Address.AddrFromSlice(prefix.Masked().Addr.AsSlice()), prefix.Bits).Subnet(),
                    NIC = eth0,
                    MTU = er.MTU,
                };
                if (er.Gateway.Length != 0)
                {
                    IpAddr gw;
                    try
                    {
                        gw = GoNetip.ParseAddr(er.Gateway);
                    }
                    catch (GoNetipException e)
                    {
                        errs.Add($"eth0 route gateway {GoText.Quote(er.Gateway)}: {e.Message}");
                        continue;
                    }
                    route.Gateway = Address.AddrFromSlice(gw.AsSlice());
                }
                table.Add(route);
            }
            s.SetRouteTable(table);
        }
        return errs.Count == 0 ? null : new GoError(string.Join("\n", errs));
    }

    /// <summary>The text of an attribute list, for loggers.</summary>
    internal static string AttrText(object?[] attrs)
    {
        var b = new StringBuilder();
        for (int i = 0; i + 1 < attrs.Length; i += 2)
        {
            b.Append(' ').Append(attrs[i]).Append('=').Append(attrs[i + 1]);
        }
        return b.ToString();
    }
}
