// Port of the core of pkg/tcpip/stack/stack.go, fib_xplat.go (route lookup
// with the default policy rules), route_xplat.go, and hostaddr_xplat.go.
//
// Ported: construction, NIC lifecycle, addresses, the route table and
// FindRoute, transport endpoint registration, packet endpoints, and the
// protocol accessors. Pending: custom policy rules (InsertRoute, DeleteRoute,
// rule management), iptables and nftables, multicast forwarding, the neighbor
// API, NIC MTU and coordinator settings, save and restore, and the ICMP rate
// limiter.

using Gvx.MathRand;
using Gvx.Time;
using Gvx.Sync;
using Gvx.Tcpip.Ports;
using TcpipRoute = Gvx.Tcpip.Route;

namespace Gvx.Tcpip.Stack;

/// <summary>Creates a network protocol for a stack (stack.NetworkProtocolFactory).</summary>
public delegate INetworkProtocol NetworkProtocolFactory(Stack s);

/// <summary>Creates a transport protocol for a stack (stack.TransportProtocolFactory).</summary>
public delegate ITransportProtocol TransportProtocolFactory(Stack s);

/// <summary>Options of a new stack (stack.Options).</summary>
public sealed class Options
{
    public NetworkProtocolFactory[] NetworkProtocols = [];
    public TransportProtocolFactory[] TransportProtocols = [];

    /// <summary>The clock; null uses the host clock.</summary>
    public IClock? Clock;

    /// <summary>The stats; nil counters are allocated.</summary>
    public Stats Stats;

    /// <summary>Delivers packets for local addresses without sending them.</summary>
    public bool HandleLocal;

    public NUDConfigurations NUDConfigs;
    public INUDDispatcher? NUDDisp;
    public bool AllowPacketEndpointWrite;

    /// <summary>The source of the insecure RNG; null seeds one from SecureRNG.</summary>
    public ISource? RandSource;

    /// <summary>The secure random reader; null uses the host's.</summary>
    public Stream? SecureRNG;

    /// <summary>The initial iptables rules; null calls DefaultIPTables.</summary>
    public IPTables? IPTables;

    /// <summary>Builds the initial iptables rules; null uses IPTables.DefaultTables.</summary>
    public Func<IClock, GoRand, IPTables>? DefaultIPTables;

    /// <summary>The nftables interface for packet filtering and manipulation rules.</summary>
    public INFTablesInterface? NFTables;

    /// <summary>Produces raw endpoints; null disables raw sockets.</summary>
    public IRawFactory? RawFactory;

    /// <summary>An upper bound on the clock's quantization interval; negative means zero.</summary>
    public Duration ClockResolution;
}

/// <summary>Flow fields that policy rules match on (stack.RouteFlow).</summary>
public struct RouteFlow
{
    public uint Mark;
    public NICID InputNIC;
    public Address Source;
}

internal sealed class TransportProtocolState(ITransportProtocol proto)
{
    internal readonly ITransportProtocol Proto = proto;
    internal Func<TransportEndpointID, PacketBuffer, bool>? DefaultHandler;

    // The default handler is an admitting NAT relay (natRelay).
    internal bool NatRelay;
}

/// <summary>A network stack (stack.Stack).</summary>
public sealed partial class Stack
{
    internal readonly Dictionary<TransportProtocolNumber, TransportProtocolState> TransportProtocols = [];
    internal readonly Dictionary<NetworkProtocolNumber, INetworkProtocol> NetworkProtocols = [];
    internal readonly List<INetworkProtocol> NetworkProtocolsInOrder = [];
    internal TransportDemuxer Demux = null!;
    internal Stats StatsValue;
    internal RWMutex _routeMu;
    internal RouteList _routeTable;
    internal RWMutex _mu;
    internal readonly Dictionary<NICID, Nic> _nics = [];
    internal Nic? _loopbackNIC;
    internal readonly HashSet<NetworkProtocolNumber> _defaultForwardingEnabled = [];
    internal readonly HashSet<NetworkProtocolNumber> _defaultDisabledNetworkProtocols = [];
    internal int _nicIDGen;
    internal readonly Lock _cleanupEndpointsMu = new();
    internal readonly HashSet<ITransportEndpoint> _cleanupEndpoints = new(ReferenceEqualityComparer.Instance);
    internal readonly IClock _clock;
    internal readonly bool _handleLocal;
    internal uint SeedValue;
    internal readonly NUDConfigurations _nudConfigs;
    internal readonly INUDDispatcher? _nudDisp;
    internal GoRand _insecureRNG;
    internal readonly Rand.RNG _secureRNG;
    internal uint _tsOffsetSecret;
    internal readonly Duration _clockResolution;
    internal readonly bool _packetEndpointWriteSupported;

    /// <summary>The port manager (embedded *ports.PortManager in Go).</summary>
    public readonly PortManager PortManager = PortManager.NewPortManager();


    private Stack(Options opts)
    {
        _clock = opts.Clock ?? StdClock.NewHostClock();
        _icmpRateLimiter = ICMPRateLimiter.NewICMPRateLimiter(_clock);
        Stream secure = opts.SecureRNG ?? Rand.Reader;
        _secureRNG = new Rand.RNG(secure);
        ISource randSrc = opts.RandSource ?? new LockedSource(new GoSource((long)new Rand.RNG(secure).Uint64()));
        _insecureRNG = new GoRand(randSrc);
        _tables = opts.IPTables ?? (opts.DefaultIPTables ?? Gvx.Tcpip.Stack.IPTables.DefaultTables)(_clock, _insecureRNG);
        _nftables = opts.NFTables;
        NUDConfigurations nud = opts.NUDConfigs;
        nud.ResetInvalidFields();
        _nudConfigs = nud;
        _nudDisp = opts.NUDDisp;
        StatsValue = opts.Stats.FillIn();
        _handleLocal = opts.HandleLocal;
        SeedValue = _secureRNG.Uint32();
        _tsOffsetSecret = _secureRNG.Uint32();
        _packetEndpointWriteSupported = opts.AllowPacketEndpointWrite;
        _rawFactory = opts.RawFactory;
        _clockResolution = opts.ClockResolution < Duration.Zero ? Duration.Zero : opts.ClockResolution;
    }

    /// <summary>Creates a stack with the given protocols (New).</summary>
    public static Stack New(Options opts)
    {
        var s = new Stack(opts);
        foreach (NetworkProtocolFactory f in opts.NetworkProtocols)
        {
            INetworkProtocol p = f(s);
            if (s.NetworkProtocols.TryAdd(p.Number(), p))
            {
                s.NetworkProtocolsInOrder.Add(p);
            }
            else
            {
                s.NetworkProtocols[p.Number()] = p;
                s.NetworkProtocolsInOrder[s.NetworkProtocolsInOrder.FindIndex(x => x.Number() == p.Number())] = p;
            }
        }
        foreach (TransportProtocolFactory f in opts.TransportProtocols)
        {
            ITransportProtocol p = f(s);
            s.TransportProtocols[p.Number()] = new TransportProtocolState(p);
        }
        s.Demux = new TransportDemuxer(s);
        return s;
    }

    /// <summary>The next unused NIC ID (NextNICID).</summary>
    public NICID NextNICID()
    {
        _mu.Lock();
        try
        {
            while (true)
            {
                var id = (NICID)Interlocked.Increment(ref _nicIDGen);
                if (id < 0)
                {
                    throw new InvalidOperationException("NICID overflow");
                }
                // Go skips only the IDs of preserved NICs; an ID that a NIC
                // created with an explicit ID holds is returned, and its
                // creation fails with ErrDuplicateNICID.
                if (!PreservedNICs.ContainsKey(id))
                {
                    return id;
                }
            }
        }
        finally
        {
            _mu.Unlock();
        }
    }

    public IClock Clock() => _clock;

    public Stats Stats() => StatsValue;

    public uint Seed() => SeedValue;

    public uint TSOffsetSecret() => _tsOffsetSecret;

    /// <summary>An upper bound on the clock's quantization interval (ClockResolution).</summary>
    public Duration ClockResolution() => _clockResolution;

    public GoRand InsecureRNG() => _insecureRNG;

    public Rand.RNG SecureRNG() => _secureRNG;

    public bool HandleLocal() => _handleLocal;

    public bool PacketEndpointWriteSupported() => _packetEndpointWriteSupported;

    public NUDConfigurations DefaultNUDConfigurations() => _nudConfigs;

    public INUDDispatcher? NUDDispatcher() => _nudDisp;

    public INetworkProtocol? NetworkProtocolInstance(NetworkProtocolNumber num) => NetworkProtocols.TryGetValue(num, out INetworkProtocol? p) ? p : null;

    public ITransportProtocol? TransportProtocolInstance(TransportProtocolNumber num) =>
        TransportProtocols.TryGetValue(num, out TransportProtocolState? p) ? p.Proto : null;

    public bool CheckNetworkProtocol(NetworkProtocolNumber protocol) => NetworkProtocols.ContainsKey(protocol);

    /// <summary>Sets the handler for packets no endpoint takes (SetTransportProtocolHandler).</summary>
    public void SetTransportProtocolHandler(TransportProtocolNumber p, Func<TransportEndpointID, PacketBuffer, bool>? h)
    {
        _mu.Lock();
        try
        {
            if (TransportProtocols.TryGetValue(p, out TransportProtocolState? state))
            {
                state.DefaultHandler = h;
                state.NatRelay = false;
            }
        }
        finally
        {
            _mu.Unlock();
        }
    }

    public Error? SetNetworkProtocolOption(NetworkProtocolNumber network, ISettableNetworkProtocolOption option) =>
        NetworkProtocols.TryGetValue(network, out INetworkProtocol? p) ? p.SetOption(option) : ErrUnknownProtocol.Instance;

    public Error? NetworkProtocolOption(NetworkProtocolNumber network, IGettableNetworkProtocolOption option) =>
        NetworkProtocols.TryGetValue(network, out INetworkProtocol? p) ? p.Option(option) : ErrUnknownProtocol.Instance;

    public Error? SetTransportProtocolOption(TransportProtocolNumber transport, ISettableTransportProtocolOption option) =>
        TransportProtocols.TryGetValue(transport, out TransportProtocolState? p) ? p.Proto.SetOption(option) : ErrUnknownProtocol.Instance;

    public Error? TransportProtocolOption(TransportProtocolNumber transport, IGettableTransportProtocolOption option) =>
        TransportProtocols.TryGetValue(transport, out TransportProtocolState? p) ? p.Proto.Option(option) : ErrUnknownProtocol.Instance;

    /// <summary>Marks the host address snapshot stale (invalidateHostAddrs).</summary>
    internal void InvalidateHostAddrs() => Interlocked.Increment(ref _hostAddrGen);

    // ---- NICs ----

    /// <summary>Creates a NIC for ep (CreateNICWithOptions). The NIC starts enabled unless opts.Disabled.</summary>
    public Error? CreateNICWithOptions(NICID id, ILinkEndpoint ep, NICOptions opts)
    {
        Nic n;
        _mu.Lock();
        try
        {
            if (id == 0)
            {
                return ErrInvalidNICID.Instance;
            }
            if (_nics.ContainsKey(id) || PreservedNICs.ContainsKey(id))
            {
                return ErrDuplicateNICID.Instance;
            }
            if (!string.IsNullOrEmpty(opts.Name))
            {
                foreach (Nic x in _nics.Values)
                {
                    if (x.Name() == opts.Name)
                    {
                        return ErrDuplicateNICID.Instance;
                    }
                }
                foreach (Nic x in PreservedNICs.Values)
                {
                    if (x.Name() == opts.Name)
                    {
                        return ErrDuplicateNICID.Instance;
                    }
                }
            }
            n = new Nic(this, id, ep, opts);
            foreach (NetworkProtocolNumber proto in _defaultForwardingEnabled)
            {
                if (n.SetForwarding(proto, true, out _) is { } err)
                {
                    throw new InvalidOperationException($"newNIC({(int)id}, ...).setForwarding({(uint)proto}, true): {err}");
                }
            }
            foreach (NetworkProtocolNumber proto in _defaultDisabledNetworkProtocols)
            {
                if (n.SetNetworkProtocolEnabled(proto, false) is { } err)
                {
                    return err;
                }
            }
            _nics[id] = n;
            NicsChanged();
            MaybePreserveNICLocked(id, n);
            if (n.IsLoopback())
            {
                _loopbackNIC = n;
            }
            ep.SetOnCloseAction(() => RemoveNIC(id));
            return opts.Disabled ? null : n.Enable();
        }
        finally
        {
            _mu.Unlock();
        }
    }

    public Error? CreateNIC(NICID id, ILinkEndpoint ep) => CreateNICWithOptions(id, ep, default);

    internal Nic? GetNIC(NICID id)
    {
        _mu.RLock();
        try
        {
            return _nics.TryGetValue(id, out Nic? n) ? n : null;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>Sets the NIC administratively up and enables it (EnableNIC).</summary>
    public Error? EnableNIC(NICID id)
    {
        _mu.RLock();
        try
        {
            // While external networking is paused, a non-loopback NIC stays
            // disabled until EnableAllNonLoopbackNICs.
            return _nics.TryGetValue(id, out Nic? n) ? n.SetAdminState(up: true, paused: ExternalNetworkingDisabled && !n.IsLoopback()) : ErrUnknownNICID.Instance;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>Sets the NIC administratively down and disables it (DisableNIC).</summary>
    public Error? DisableNIC(NICID id)
    {
        _mu.RLock();
        try
        {
            return _nics.TryGetValue(id, out Nic? n) ? n.SetAdminState(up: false, paused: false) : ErrUnknownNICID.Instance;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    public bool CheckNIC(NICID id) => GetNIC(id) is { } n && n.Enabled();

    public bool HasNIC(NICID id) => GetNIC(id) is not null;

    /// <summary>Removes a NIC and its routes, and closes its link endpoint.</summary>
    public Error? RemoveNIC(NICID id)
    {
        Nic? n;
        _mu.Lock();
        try
        {
            if (!_nics.Remove(id, out n))
            {
                return ErrUnknownNICID.Instance;
            }
            NicsChanged();
            PreservedNICs.Remove(id);
            if (n.Primary is not null && ((ICoordinatorNIC)n.Primary.Link).DelNIC(n) is { } delErr)
            {
                return delErr;
            }
            _routeMu.Lock();
            RoutesChanged();
            for (TcpipRoute? r = _routeTable.Front(); r is not null;)
            {
                TcpipRoute? next = r.Next();
                if (r.NIC == id)
                {
                    _routeTable.Remove(r);
                }
                r = next;
            }
            _routeMu.Unlock();
            if (_loopbackNIC == n)
            {
                _loopbackNIC = null;
            }
            n.Remove(closeLinkEndpoint: true);
        }
        finally
        {
            _mu.Unlock();
        }
        n.Link.Close();
        return null;
    }

    public Error? SetPromiscuousMode(NICID id, bool enable)
    {
        if (GetNIC(id) is not { } n)
        {
            return ErrUnknownNICID.Instance;
        }
        n.SetPromiscuousMode(enable);
        return null;
    }

    public Error? SetSpoofing(NICID id, bool enable)
    {
        if (GetNIC(id) is not { } n)
        {
            return ErrUnknownNICID.Instance;
        }
        n.SetSpoofing(enable);
        return null;
    }

    public Error? SetNICForwarding(NICID id, NetworkProtocolNumber protocol, bool enable, out bool prev)
    {
        prev = false;
        return GetNIC(id) is { } n ? n.SetForwarding(protocol, enable, out prev) : ErrUnknownNICID.Instance;
    }

    /// <summary>
    /// Sets forwarding for the protocol on every NIC and as the default of
    /// new NICs (SetForwardingDefaultAndAllNICs).
    /// </summary>
    public Error? SetForwardingDefaultAndAllNICs(NetworkProtocolNumber protocol, bool enable)
    {
        _mu.Lock();
        try
        {
            bool doneOnce = false;
            foreach ((NICID id, Nic nic) in _nics)
            {
                if (nic.SetForwarding(protocol, enable, out _) is { } err)
                {
                    // Forwarding must be settable on every NIC if it was on one.
                    if (doneOnce)
                    {
                        throw new InvalidOperationException($"nic(id={(int)id}).setForwarding({(uint)protocol}, {(enable ? "true" : "false")}): {err}");
                    }
                    return err;
                }
                doneOnce = true;
            }
            SetForwardingDefaultLocked(protocol, enable);
            return null;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>
    /// Sets the forwarding setting that new NICs get for the protocol, and
    /// leaves the existing NICs as they are (SetForwardingDefault, forwarding_xplat.go).
    /// </summary>
    public void SetForwardingDefault(NetworkProtocolNumber protocol, bool enable)
    {
        _mu.Lock();
        SetForwardingDefaultLocked(protocol, enable);
        _mu.Unlock();
    }

    private void SetForwardingDefaultLocked(NetworkProtocolNumber protocol, bool enable)
    {
        if (enable)
        {
            _defaultForwardingEnabled.Add(protocol);
        }
        else
        {
            _defaultForwardingEnabled.Remove(protocol);
        }
    }

    public Error? NICForwarding(NICID id, NetworkProtocolNumber protocol, out bool forwarding)
    {
        forwarding = false;
        return GetNIC(id) is { } n ? n.Forwarding(protocol, out forwarding) : ErrUnknownNICID.Instance;
    }

    public Error? SetNICNetworkProtocolEnabled(NICID id, NetworkProtocolNumber protocol, bool enable) =>
        GetNIC(id) is { } n ? n.SetNetworkProtocolEnabled(protocol, enable) : ErrUnknownNICID.Instance;

    internal static bool IsNICForwarding(Nic nic, NetworkProtocolNumber proto)
    {
        Error? err = nic.Forwarding(proto, out bool forwarding);
        return err switch
        {
            null => forwarding,
            ErrUnknownProtocol => throw new InvalidOperationException($"expected network protocol {(uint)proto} to be available on NIC {(int)nic.ID()}"),
            ErrNotSupported => false,
            _ => throw new InvalidOperationException($"nic(id={(int)nic.ID()}).forwarding({(uint)proto}): {err}"),
        };
    }

    public Error? GetNetworkEndpoint(NICID nicID, NetworkProtocolNumber proto, out INetworkEndpoint? ep)
    {
        ep = null;
        if (GetNIC(nicID) is not { } n)
        {
            return ErrUnknownNICID.Instance;
        }
        ep = n.GetNetworkEndpoint(proto);
        return ep is null ? ErrNotSupported.Instance : null;
    }

    /// <summary>The NIC IDs in ascending order.</summary>
    public List<NICID> NICIDs()
    {
        _mu.RLock();
        try
        {
            var ids = new List<NICID>(_nics.Keys);
            ids.Sort();
            return ids;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    // ---- Addresses ----

    public Error? AddProtocolAddress(NICID id, ProtocolAddress protocolAddress, AddressProperties properties)
    {
        _mu.RLock();
        try
        {
            return _nics.TryGetValue(id, out Nic? n) ? n.AddAddress(protocolAddress, properties) : ErrUnknownNICID.Instance;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    public Error? RemoveAddress(NICID id, Address addr)
    {
        _mu.RLock();
        try
        {
            return _nics.TryGetValue(id, out Nic? n) ? n.RemoveAddress(addr) : ErrUnknownNICID.Instance;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    public Error? SetAddressLifetimes(NICID id, Address addr, AddressLifetimes lifetimes) =>
        GetNIC(id) is { } n ? n.SetAddressLifetimes(addr, lifetimes) : ErrUnknownNICID.Instance;

    /// <summary>The permanent addresses of every NIC.</summary>
    public Dictionary<NICID, List<ProtocolAddress>> AllAddresses()
    {
        _mu.RLock();
        try
        {
            var m = new Dictionary<NICID, List<ProtocolAddress>>();
            foreach ((NICID id, Nic n) in _nics)
            {
                m[id] = n.AllPermanentAddresses();
            }
            return m;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    public Dictionary<NICID, List<ProtocolAddressInfo>> AllAddressInfo()
    {
        _mu.RLock();
        try
        {
            var m = new Dictionary<NICID, List<ProtocolAddressInfo>>();
            foreach ((NICID id, Nic n) in _nics)
            {
                m[id] = n.AllAddressInfo();
            }
            return m;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>The primary addresses of a NIC, protocols in ascending order.</summary>
    public List<ProtocolAddress> PrimaryAddresses(NICID id) => GetNIC(id)?.PrimaryAddresses() ?? [];

    public Error? GetMainNICAddress(NICID id, NetworkProtocolNumber protocol, out AddressWithPrefix addr)
    {
        addr = default;
        return GetNIC(id) is { } n ? n.PrimaryAddress(protocol, out addr) : ErrUnknownNICID.Instance;
    }

    /// <summary>The NIC that owns addr, preferring permanent addresses; zero if none (CheckLocalAddress).</summary>
    public NICID CheckLocalAddress(NICID nicID, NetworkProtocolNumber protocol, Address addr)
    {
        _mu.RLock();
        try
        {
            if (nicID != 0)
            {
                if (!_nics.TryGetValue(nicID, out Nic? n))
                {
                    return 0;
                }
                if (protocol == Header.Header.IPv4ProtocolNumber)
                {
                    return n.ID();
                }
                return n.CheckLocalAddress(protocol, addr) ? n.ID() : 0;
            }
            NICID fallback = 0;
            foreach (Nic n in SortedNICsRLocked())
            {
                if (n.Spoofing())
                {
                    return n.ID();
                }
                if (n.GetNetworkEndpoint(protocol) is not IAddressableEndpoint a)
                {
                    continue;
                }
                IAddressEndpoint? ep = a.AcquireAssignedAddress(addr, false, PrimaryEndpointBehavior.NeverPrimaryEndpoint, true);
                if (ep is null)
                {
                    continue;
                }
                if (ep.GetKind() == AddressKind.Permanent)
                {
                    return n.ID();
                }
                if (fallback == 0)
                {
                    fallback = n.ID();
                }
            }
            return fallback;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    private static bool IsSubnetBroadcastOnNIC(Nic nic, NetworkProtocolNumber protocol, Address addr)
    {
        IAssignableAddressEndpoint? ep = nic.GetAddressOrCreateTempInner(protocol, addr, false, PrimaryEndpointBehavior.NeverPrimaryEndpoint);
        if (ep is null)
        {
            return false;
        }
        Subnet subnet = ep.Subnet();
        ep.DecRef();
        return subnet.IsBroadcast(addr);
    }

    public bool IsSubnetBroadcast(NICID nicID, NetworkProtocolNumber protocol, Address addr)
    {
        if (addr.Len() != Header.Header.IPv4AddressSize)
        {
            return false;
        }
        _mu.RLock();
        try
        {
            if (nicID != 0)
            {
                return _nics.TryGetValue(nicID, out Nic? n) && IsSubnetBroadcastOnNIC(n, protocol, addr);
            }
            foreach (Nic n in _nics.Values)
            {
                if (IsSubnetBroadcastOnNIC(n, protocol, addr))
                {
                    return true;
                }
            }
            return false;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    public Error? JoinGroup(NetworkProtocolNumber protocol, NICID nicID, Address multicastAddr) =>
        GetNIC(nicID) is { } n ? n.JoinGroup(protocol, multicastAddr) : ErrUnknownNICID.Instance;

    public Error? LeaveGroup(NetworkProtocolNumber protocol, NICID nicID, Address multicastAddr) =>
        GetNIC(nicID) is { } n ? n.LeaveGroup(protocol, multicastAddr) : ErrUnknownNICID.Instance;

    public Error? IsInGroup(NICID nicID, Address multicastAddr, out bool inGroup)
    {
        inGroup = false;
        if (GetNIC(nicID) is not { } n)
        {
            return ErrUnknownNICID.Instance;
        }
        inGroup = n.IsInGroup(multicastAddr);
        return null;
    }

    // ---- Route table ----

    /// <summary>Replaces the route table. Routes are kept sorted by prefix length, longest first.</summary>
    public void SetRouteTable(IEnumerable<TcpipRoute> table)
    {
        _routeMu.Lock();
        try
        {
            RoutesChanged();
            _routeTable.Reset();
            foreach (TcpipRoute r in table)
            {
                AddRouteLocked(r.Copy());
            }
        }
        finally
        {
            _routeMu.Unlock();
        }
    }

    /// <summary>A copy of the route table.</summary>
    public List<TcpipRoute> GetRouteTable()
    {
        _routeMu.RLock();
        try
        {
            var table = new List<TcpipRoute>();
            for (TcpipRoute? r = _routeTable.Front(); r is not null; r = r.Next())
            {
                TcpipRoute c = r.Copy();
                c.RouteEntry = default;
                table.Add(c);
            }
            return table;
        }
        finally
        {
            _routeMu.RUnlock();
        }
    }

    public void AddRoute(TcpipRoute route)
    {
        _routeMu.Lock();
        try
        {
            AddRouteLocked(route.Copy());
        }
        finally
        {
            _routeMu.Unlock();
        }
    }

    private void AddRouteLocked(TcpipRoute route)
    {
        RoutesChanged();
        route.RouteEntry = default;
        int routePrefix = route.Destination.Prefix();
        for (TcpipRoute? n = _routeTable.Front(); n is not null; n = n.Next())
        {
            int np = n.Destination.Prefix();
            if (np < routePrefix || (np == routePrefix && n.RouteAttrs.Metric > route.RouteAttrs.Metric))
            {
                _routeTable.InsertBefore(n, route);
                return;
            }
        }
        _routeTable.PushBack(route);
    }

    /// <summary>Removes the routes match accepts and returns how many.</summary>
    public long RemoveRoutes(Func<TcpipRoute, bool> match)
    {
        _routeMu.Lock();
        try
        {
            RoutesChanged();
            long count = 0;
            for (TcpipRoute? r = _routeTable.Front(); r is not null;)
            {
                TcpipRoute? next = r.Next();
                if (match(r))
                {
                    _routeTable.Remove(r);
                    count++;
                }
                r = next;
            }
            return count;
        }
        finally
        {
            _routeMu.Unlock();
        }
    }

    // ---- Route lookup ----

    private IAssignableAddressEndpoint? GetAddressEP(Nic nic, Address localAddr, Address remoteAddr, Address srcHint, NetworkProtocolNumber netProto) =>
        localAddr.BitLen() == 0 ? nic.PrimaryEndpoint(netProto, remoteAddr, srcHint) : nic.FindEndpoint(netProto, localAddr, PrimaryEndpointBehavior.CanBePrimaryEndpoint);

    /// <summary>NICs sorted by ID. Go iterates a map here, so its order is random.</summary>
    private List<Nic> SortedNICsRLocked()
    {
        var nics = new List<Nic>(_nics.Values);
        nics.Sort((a, b) => a.ID().CompareTo(b.ID()));
        return nics;
    }

    /// <summary>A route for multicast traffic on a NIC, or null (NewRouteForMulticast).</summary>
    public Route? NewRouteForMulticast(NICID nicID, Address remoteAddr, NetworkProtocolNumber netProto)
    {
        _mu.RLock();
        try
        {
            if (!_nics.TryGetValue(nicID, out Nic? nic) || !nic.Enabled())
            {
                return null;
            }
            IAssignableAddressEndpoint? ep = GetAddressEP(nic, default, remoteAddr, default, netProto);
            return ep is null ? null : Route.ConstructAndValidateRoute(netProto, ep, nic, nic, default, default, remoteAddr, _handleLocal, false, 0);
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    private Route? FindLocalRouteFromNICRLocked(Nic localAddressNIC, Address localAddr, Address remoteAddr, NetworkProtocolNumber netProto)
    {
        IAssignableAddressEndpoint? localAddressEndpoint = localAddressNIC.GetAddressOrCreateTempInner(netProto, localAddr, false, PrimaryEndpointBehavior.NeverPrimaryEndpoint);
        if (localAddressEndpoint is null)
        {
            return null;
        }
        Nic? outgoingNIC = null;
        if (localAddressNIC.HasAddress(netProto, remoteAddr))
        {
            outgoingNIC = localAddressNIC;
        }
        if (outgoingNIC is null)
        {
            foreach (Nic nic in SortedNICsRLocked())
            {
                if (nic.HasAddress(netProto, remoteAddr))
                {
                    outgoingNIC = nic;
                    break;
                }
            }
        }
        if (outgoingNIC is null)
        {
            localAddressEndpoint.DecRef();
            return null;
        }
        Route r = Route.MakeLocalRoute(netProto, localAddr, remoteAddr, outgoingNIC, localAddressNIC, localAddressEndpoint);
        if (r.IsOutboundBroadcast())
        {
            r.Release();
            return null;
        }
        return r;
    }

    private Route? LoopbackLocalRoute(Nic localAddressNIC, Address localAddr, Address remoteAddr, NetworkProtocolNumber netProto)
    {
        IAssignableAddressEndpoint? ep = localAddressNIC.GetAddressOrCreateTempInner(netProto, localAddr, true, PrimaryEndpointBehavior.NeverPrimaryEndpoint);
        if (ep is null)
        {
            return null;
        }
        Route r = Route.MakeLocalRoute(netProto, localAddr, remoteAddr, localAddressNIC, localAddressNIC, ep);
        if (r.IsOutboundBroadcast())
        {
            r.Release();
            return null;
        }
        return r;
    }

    private Route? FindLocalRouteRLocked(NICID localAddressNICID, Address localAddr, Address remoteAddr, NetworkProtocolNumber netProto)
    {
        if (localAddr.BitLen() == 0)
        {
            localAddr = remoteAddr;
        }
        if (localAddressNICID == 0)
        {
            List<Nic> nics = SortedNICsRLocked();
            if (_loopbackNIC is not null)
            {
                foreach (Nic nic in nics)
                {
                    if (!nic.HasAddress(netProto, remoteAddr))
                    {
                        continue;
                    }
                    if (IsSubnetBroadcastOnNIC(nic, netProto, remoteAddr))
                    {
                        break;
                    }
                    if (LoopbackLocalRoute(_loopbackNIC, localAddr, remoteAddr, netProto) is { } lr)
                    {
                        return lr;
                    }
                    break;
                }
            }
            foreach (Nic localAddressNIC in nics)
            {
                if (FindLocalRouteFromNICRLocked(localAddressNIC, localAddr, remoteAddr, netProto) is { } r)
                {
                    return r;
                }
            }
            return null;
        }
        return _nics.TryGetValue(localAddressNICID, out Nic? n) ? FindLocalRouteFromNICRLocked(n, localAddr, remoteAddr, netProto) : null;
    }

    /// <summary>NICs ordered for source address selection: non-loopback first, then by ID.</summary>
    private List<Nic> SourceNICOrderRLocked()
    {
        var nics = new List<Nic>(_nics.Values);
        nics.Sort((a, b) =>
        {
            bool al = a.IsLoopback(), bl = b.IsLoopback();
            if (al != bl)
            {
                return bl ? -1 : 1;
            }
            return a.ID().CompareTo(b.ID());
        });
        return nics;
    }

    private Route? FindRouteWithLocalAddrFromAnyInterfaceRLocked(Nic outgoingNIC, Address localAddr, Address remoteAddr, Address srcHint, Address gateway, NetworkProtocolNumber netProto, bool multicastLoop, uint mtu)
    {
        foreach (Nic aNIC in SourceNICOrderRLocked())
        {
            IAssignableAddressEndpoint? ep = GetAddressEP(aNIC, localAddr, remoteAddr, srcHint, netProto);
            if (ep is null)
            {
                continue;
            }
            if (Route.ConstructAndValidateRoute(netProto, ep, aNIC, outgoingNIC, gateway, localAddr, remoteAddr, _handleLocal, multicastLoop, mtu) is { } r)
            {
                return r;
            }
        }
        return null;
    }

    private static bool IsV6Protocol(NetworkProtocolNumber proto) => proto == Header.Header.IPv6ProtocolNumber;

    private static Error RejectError(RouteType t) => t switch
    {
        RouteType.RouteTypeBlackhole => ErrRouteBlackhole.Instance,
        RouteType.RouteTypeUnreachable => ErrHostUnreachable.Instance,
        RouteType.RouteTypeProhibit => ErrRouteProhibited.Instance,
        _ => ErrNetworkUnreachable.Instance,
    };

    /// <summary>Finds a route to remoteAddr (FindRoute). Release the route when done.</summary>
    public Error? FindRoute(NICID id, Address localAddr, Address remoteAddr, NetworkProtocolNumber netProto, bool multicastLoop, out Route? route) =>
        FindRouteFlow(default, id, localAddr, remoteAddr, netProto, multicastLoop, out route);

    /// <summary>Finds a route with flow fields for policy rules (FindRouteFlow).</summary>
    public Error? FindRouteFlow(RouteFlow flow, NICID id, Address localAddr, Address remoteAddr, NetworkProtocolNumber netProto, bool multicastLoop, out Route? route)
    {
        route = null;
        _mu.RLock();
        try
        {
            if (!CheckNetworkProtocol(netProto))
            {
                return ErrUnknownProtocol.Instance;
            }
            bool isLinkLocal = Header.Header.IsV6LinkLocalUnicastAddress(remoteAddr) || Header.Header.IsV6LinkLocalMulticastAddress(remoteAddr);
            bool isLocalBroadcast = remoteAddr == Header.Header.IPv4Broadcast;
            bool isMulticast = Header.Header.IsV4MulticastAddress(remoteAddr) || Header.Header.IsV6MulticastAddress(remoteAddr);
            bool isLoopback = Header.Header.IsV4LoopbackAddress(remoteAddr) || Header.Header.IsV6LoopbackAddress(remoteAddr);
            bool needRoute = !(isLocalBroadcast || isMulticast || isLinkLocal || isLoopback);

            if (_handleLocal && !isMulticast && !isLocalBroadcast && FindLocalRouteRLocked(id, localAddr, remoteAddr, netProto) is { } local)
            {
                route = local;
                return null;
            }

            if (id != 0 && !needRoute)
            {
                if (_nics.TryGetValue(id, out Nic? nic) && nic.Enabled()
                    && GetAddressEP(nic, localAddr, remoteAddr, default, netProto) is { } ep)
                {
                    route = Route.MakeRoute(netProto, default, localAddr, remoteAddr, nic, nic, ep, _handleLocal, multicastLoop, 0);
                    return null;
                }
                return isLoopback ? ErrBadLocalAddress.Instance : ErrNetworkUnreachable.Instance;
            }

            bool onlyGlobalAddresses = !Header.Header.IsV6LinkLocalUnicastAddress(localAddr) && !isLinkLocal;
            TcpipRoute? chosenRoute = null;
            var lookup = new RouteLookup(flow, id, localAddr, remoteAddr, netProto);
            _routeMu.RLock();
            try
            {
                while (NextFibRoute(ref lookup, out TcpipRoute r))
                {
                    if (!_nics.TryGetValue(r.NIC, out Nic? nic) || !nic.Enabled())
                    {
                        continue;
                    }
                    if (id == 0 || id == r.NIC)
                    {
                        if (GetAddressEP(nic, localAddr, remoteAddr, r.SourceHint, netProto) is { } ep)
                        {
                            Address gateway = needRoute ? r.Gateway : default;
                            route = Route.ConstructAndValidateRoute(netProto, ep, nic, nic, gateway, localAddr, remoteAddr, _handleLocal, multicastLoop, r.MTU)
                                ?? throw new InvalidOperationException($"non-forwarding route validation failed with route table entry = {r}, id = {(int)id}, localAddr = {localAddr}, remoteAddr = {remoteAddr}");
                            return null;
                        }
                    }
                    bool locallyGenerated = id != 0 || localAddr != default;
                    if (onlyGlobalAddresses && chosenRoute is null && IsNICForwarding(nic, netProto))
                    {
                        if (locallyGenerated)
                        {
                            chosenRoute = r.Copy();
                            if (localAddr.BitLen() != 0)
                            {
                                break;
                            }
                            continue;
                        }
                        if (FindRouteWithLocalAddrFromAnyInterfaceRLocked(nic, localAddr, remoteAddr, r.SourceHint, r.Gateway, netProto, multicastLoop, r.MTU) is { } fr)
                        {
                            route = fr;
                            return null;
                        }
                    }
                }
            }
            finally
            {
                _routeMu.RUnlock();
            }

            if (chosenRoute is not null)
            {
                if (!_nics.TryGetValue(chosenRoute.NIC, out Nic? nic))
                {
                    throw new InvalidOperationException($"chosen route must have a valid NIC with ID = {(int)chosenRoute.NIC}");
                }
                Address gateway = needRoute ? chosenRoute.Gateway : default;
                if (id != 0 && _nics.TryGetValue(id, out Nic? aNIC)
                    && GetAddressEP(aNIC, localAddr, remoteAddr, chosenRoute.SourceHint, netProto) is { } ep
                    && Route.ConstructAndValidateRoute(netProto, ep, aNIC, nic, gateway, localAddr, remoteAddr, _handleLocal, multicastLoop, chosenRoute.MTU) is { } cr)
                {
                    route = cr;
                    return null;
                }
                if (id == 0 && FindRouteWithLocalAddrFromAnyInterfaceRLocked(nic, localAddr, remoteAddr, chosenRoute.SourceHint, gateway, netProto, multicastLoop, chosenRoute.MTU) is { } ar)
                {
                    route = ar;
                    return null;
                }
            }

            if (id != 0 && _nics.TryGetValue(id, out Nic? pinned) && WeakHostRouteRLocked(flow, pinned, localAddr, remoteAddr, netProto, multicastLoop) is { } wr)
            {
                route = wr;
                return null;
            }
            if (lookup.Err is not null)
            {
                return lookup.Err;
            }
            if (needRoute)
            {
                return ErrNetworkUnreachable.Instance;
            }
            return Header.Header.IsV6LoopbackAddress(remoteAddr) ? ErrBadLocalAddress.Instance : ErrNetworkUnreachable.Instance;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    private Route? WeakHostRouteRLocked(RouteFlow flow, Nic pinned, Address localAddr, Address remoteAddr, NetworkProtocolNumber netProto, bool multicastLoop)
    {
        if (localAddr.BitLen() == 0 || remoteAddr.BitLen() == 0)
        {
            return null;
        }
        if (Header.Header.IsV6LinkLocalUnicastAddress(remoteAddr) || Header.Header.IsV6LinkLocalMulticastAddress(remoteAddr)
            || Header.Header.IsV4MulticastAddress(remoteAddr) || Header.Header.IsV6MulticastAddress(remoteAddr)
            || remoteAddr == Header.Header.IPv4Broadcast || Header.Header.IsV4LoopbackAddress(remoteAddr) || Header.Header.IsV6LoopbackAddress(remoteAddr))
        {
            return null;
        }
        TcpipRoute? chosen = null;
        _routeMu.RLock();
        try
        {
            var lookup = new RouteLookup(flow, 0, localAddr, remoteAddr, netProto);
            while (NextFibRoute(ref lookup, out TcpipRoute r))
            {
                if (!_nics.TryGetValue(r.NIC, out Nic? nic) || !nic.Enabled())
                {
                    continue;
                }
                if (r.NIC == pinned.ID())
                {
                    chosen = r;
                    break;
                }
                chosen ??= r;
            }
            chosen = chosen?.Copy();
        }
        finally
        {
            _routeMu.RUnlock();
        }
        if (chosen is null || !_nics.TryGetValue(chosen.NIC, out Nic? outgoing))
        {
            return null;
        }
        bool sameNIC = outgoing == pinned;
        if (!sameNIC && !IsNICForwarding(pinned, netProto))
        {
            return null;
        }
        Route? route = FindRouteWithLocalAddrFromAnyInterfaceRLocked(outgoing, localAddr, remoteAddr, chosen.SourceHint, chosen.Gateway, netProto, multicastLoop, chosen.MTU);
        if (route is not null && sameNIC)
        {
            route.WeakHost = true;
        }
        return route;
    }

    // ---- Transport endpoints ----

    public Error? RegisterTransportEndpoint(NetworkProtocolNumber[] netProtos, TransportProtocolNumber protocol, TransportEndpointID id, ITransportEndpoint ep, Flags flags, NICID bindToDevice) =>
        Demux.RegisterEndpoint(netProtos, protocol, id, ep, flags, bindToDevice);

    public Error? CheckRegisterTransportEndpoint(NetworkProtocolNumber[] netProtos, TransportProtocolNumber protocol, TransportEndpointID id, Flags flags, NICID bindToDevice) =>
        Demux.CheckEndpoint(netProtos, protocol, id, flags, bindToDevice);

    public void UnregisterTransportEndpoint(NetworkProtocolNumber[] netProtos, TransportProtocolNumber protocol, TransportEndpointID id, ITransportEndpoint ep, Flags flags, NICID bindToDevice) =>
        Demux.UnregisterEndpoint(netProtos, protocol, id, ep, flags, bindToDevice);

    public void StartTransportEndpointCleanup(NetworkProtocolNumber[] netProtos, TransportProtocolNumber protocol, TransportEndpointID id, ITransportEndpoint ep, Flags flags, NICID bindToDevice)
    {
        lock (_cleanupEndpointsMu)
        {
            _cleanupEndpoints.Add(ep);
        }
        Demux.UnregisterEndpoint(netProtos, protocol, id, ep, flags, bindToDevice);
    }

    public void CompleteTransportEndpointCleanup(ITransportEndpoint ep)
    {
        lock (_cleanupEndpointsMu)
        {
            _cleanupEndpoints.Remove(ep);
        }
    }

    public ITransportEndpoint? FindTransportEndpoint(NetworkProtocolNumber netProto, TransportProtocolNumber transProto, TransportEndpointID id, NICID nicID) =>
        Demux.FindTransportEndpoint(netProto, transProto, id, nicID);

    public Error? RegisterRawTransportEndpoint(NetworkProtocolNumber netProto, TransportProtocolNumber transProto, IRawTransportEndpoint ep) =>
        Demux.RegisterRawEndpoint(netProto, transProto, ep);

    public void UnregisterRawTransportEndpoint(NetworkProtocolNumber netProto, TransportProtocolNumber transProto, IRawTransportEndpoint ep) =>
        Demux.UnregisterRawEndpoint(netProto, transProto, ep);

    public List<ITransportEndpoint> RegisteredEndpoints() => Demux.AllEndpoints();

    public List<ITransportEndpoint> CleanupEndpoints()
    {
        lock (_cleanupEndpointsMu)
        {
            return [.. _cleanupEndpoints];
        }
    }

    // ---- Packet endpoints and raw writes ----

    /// <summary>Registers a packet socket endpoint on one NIC, or on all when nicID is zero.</summary>
    public Error? RegisterPacketEndpoint(NICID nicID, NetworkProtocolNumber netProto, IPacketEndpoint ep)
    {
        _mu.Lock();
        try
        {
            if (nicID == 0)
            {
                foreach (Nic n in _nics.Values)
                {
                    n.RegisterPacketEndpoint(netProto, ep);
                }
                return null;
            }
            if (!_nics.TryGetValue(nicID, out Nic? nic))
            {
                return ErrUnknownNICID.Instance;
            }
            nic.RegisterPacketEndpoint(netProto, ep);
            return null;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    public void UnregisterPacketEndpoint(NICID nicID, NetworkProtocolNumber netProto, IPacketEndpoint ep)
    {
        _mu.Lock();
        try
        {
            if (nicID == 0)
            {
                foreach (Nic n in _nics.Values)
                {
                    n.UnregisterPacketEndpoint(netProto, ep);
                }
                return;
            }
            if (_nics.TryGetValue(nicID, out Nic? nic))
            {
                nic.UnregisterPacketEndpoint(netProto, ep);
            }
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Writes payload to a link address with a link header added (WritePacketToRemote).</summary>
    public Error? WritePacketToRemote(NICID nicID, LinkAddress remote, NetworkProtocolNumber netProto, Buffer payload) =>
        WritePacketToRemoteWithMark(nicID, remote, netProto, payload, 0);

    /// <summary>WritePacketToRemote with a packet mark (WritePacketToRemoteWithMark).</summary>
    public Error? WritePacketToRemoteWithMark(NICID nicID, LinkAddress remote, NetworkProtocolNumber netProto, Buffer payload, uint mark)
    {
        if (GetNIC(nicID) is not { } nic)
        {
            payload.Release();
            return ErrUnknownDevice.Instance;
        }
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { ReserveHeaderBytes = nic.Link.MaxHeaderLength(), Payload = payload, Mark = mark });
        try
        {
            pkt.NetworkProtocolNumber = netProto;
            return nic.WritePacketToRemote(remote, pkt);
        }
        finally
        {
            pkt.DecRef();
        }
    }

    /// <summary>Writes a packet whose payload already holds the link header (WriteRawPacket).</summary>
    public Error? WriteRawPacket(NICID nicID, NetworkProtocolNumber proto, Buffer payload) =>
        WriteRawPacketWithMark(nicID, proto, payload, 0);

    /// <summary>WriteRawPacket with a packet mark (WriteRawPacketWithMark).</summary>
    public Error? WriteRawPacketWithMark(NICID nicID, NetworkProtocolNumber proto, Buffer payload, uint mark)
    {
        if (GetNIC(nicID) is not { } nic)
        {
            payload.Release();
            return ErrUnknownNICID.Instance;
        }
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = payload, Mark = mark });
        try
        {
            pkt.NetworkProtocolNumber = proto;
            return nic.WriteRawPacketWithLinkHeaderInPayload(pkt);
        }
        finally
        {
            pkt.DecRef();
        }
    }

    /// <summary>Closes every registered endpoint (Close).</summary>
    public void Close()
    {
        foreach (ITransportEndpoint ep in RegisteredEndpoints())
        {
            ep.Abort();
        }
        foreach (TransportProtocolState p in TransportProtocols.Values)
        {
            p.Proto.Close();
        }
        foreach (INetworkProtocol p in NetworkProtocols.Values)
        {
            p.Close();
        }
    }

    /// <summary>Waits for endpoints and protocols, and removes every NIC (Wait).</summary>
    public void Wait()
    {
        foreach (ITransportEndpoint ep in RegisteredEndpoints())
        {
            ep.Wait();
        }
        foreach (ITransportEndpoint ep in CleanupEndpoints())
        {
            ep.Wait();
        }
        foreach (TransportProtocolState p in TransportProtocols.Values)
        {
            p.Proto.Wait();
        }
        foreach (INetworkProtocol p in NetworkProtocols.Values)
        {
            p.Wait();
        }
        foreach (NICID id in NICIDs())
        {
            RemoveNIC(id);
        }
    }

    /// <summary>Closes and waits (Destroy).</summary>
    public void Destroy()
    {
        Close();
        Wait();
    }
}
