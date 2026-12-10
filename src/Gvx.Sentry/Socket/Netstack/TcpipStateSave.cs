// Converts a netstack to the checkpoint state model: the save side of the
// stateify code of pkg/tcpip (stdclock_xplat.go, timer.go), pkg/tcpip/stack
// (stack.go, nic.go, transport_demuxer.go, addressable_endpoint_state.go,
// save_restore.go), pkg/tcpip/ports, pkg/tcpip/network/{ipv4,ipv6,arp},
// network/internal/{ip,fragmentation,multicast}, pkg/tcpip/transport/{tcp,
// udp,icmp,raw}, and pkg/tcpip/link/loopback. The C# netstack is shaped
// differently from Go's, so each Go savable type has a hand-written
// conversion here; the statistics are in TcpipStatsModel.cs.
//
// State the port does not save yet (transport endpoints, reassembly,
// pending multicast routes, NDP prefixes, neighbor entries) makes the save
// fail with a StateException rather than write a checkpoint Go would read
// differently.

using Gvx.Sentry.StateModel;
using Gvx.State;
using Gvx.Tcpip;
using Gvx.Tcpip.Ports;
using Gvx.Tcpip.Stack;
using M4 = Gvx.Sentry.StateModel.Tcpip.Network.Ipv4;
using M6 = Gvx.Sentry.StateModel.Tcpip.Network.Ipv6;
using MArp = Gvx.Sentry.StateModel.Tcpip.Network.Arp;
using MFrag = Gvx.Sentry.StateModel.Tcpip.Network.Internal.Fragmentation;
using MIcmp = Gvx.Sentry.StateModel.Tcpip.Transport.Icmp;
using MIp = Gvx.Sentry.StateModel.Tcpip.Network.Internal.Ip;
using MLoop = Gvx.Sentry.StateModel.Tcpip.Link.Loopback;
using MMc = Gvx.Sentry.StateModel.Tcpip.Network.Internal.Multicast;
using MPorts = Gvx.Sentry.StateModel.Tcpip.Ports;
using MRaw = Gvx.Sentry.StateModel.Tcpip.Transport.Raw;
using MS = Gvx.Sentry.StateModel.Tcpip.Stack;
using MT = Gvx.Sentry.StateModel.Tcpip;
using MTcp = Gvx.Sentry.StateModel.Tcpip.Transport.Tcp;
using MUdp = Gvx.Sentry.StateModel.Tcpip.Transport.Udp;
using S = Gvx.Sentry.StateModel.ModelSaver;
using TcpipStack = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Sentry.Socket.Netstack;

internal static partial class TcpipStatsModel
{
    /// <summary>The model of a counter, shared by every struct that holds it.</summary>
    internal static MT.StatCounter? Counter(ModelSaver s, StatCounter? c)
    {
        if (c is null)
        {
            return null;
        }
        if (s.TryGet(c, out MT.StatCounter m))
        {
            return m;
        }
        return s.Add(c, new MT.StatCounter { count = S.U64(c.Value()) });
    }

    /// <summary>The model of a counter map.</summary>
    internal static MT.IntegralStatCounterMap? CounterMap(ModelSaver s, IntegralStatCounterMap? c)
    {
        if (c is null)
        {
            return null;
        }
        if (s.TryGet(c, out MT.IntegralStatCounterMap m))
        {
            return m;
        }
        m = s.Add(c, new MT.IntegralStatCounterMap { counterMap = [] });
        foreach (ulong k in c.Keys())
        {
            c.Get(k, out StatCounter? v);
            m.counterMap![k] = Counter(s, v);
        }
        return m;
    }
}

/// <summary>The save side of the netstack state model.</summary>
internal static class TcpipSave
{
    /// <summary>The model of a tcpip object that a Go interface holds, or null when live is not one.</summary>
    internal static object? Iface(ModelSaver s, object live) => live switch
    {
        TcpipStack st => Stack(s, st),
        Nic n => Nic(s, n),
        Gvx.Tcpip.Network.Ipv4.Protocol p => Ipv4Protocol(s, p),
        Gvx.Tcpip.Network.Ipv6.Protocol p => Ipv6Protocol(s, p),
        Gvx.Tcpip.Network.Arp.Protocol p => ArpProtocol(s, p),
        Gvx.Tcpip.Network.Ipv4.Endpoint e => Ipv4Endpoint(s, e),
        Gvx.Tcpip.Network.Ipv6.Endpoint e => Ipv6Endpoint(s, e),
        Gvx.Tcpip.Network.Arp.Endpoint e => ArpEndpoint(s, e),
        Gvx.Tcpip.Transport.Tcp.TcpProtocol p => TcpProtocol(s, p),
        Gvx.Tcpip.Transport.Udp.Protocol p => s.Add(p, new MUdp.Protocol { stack = StackOf(s, p) }),
        Gvx.Tcpip.Transport.Icmp.Protocol p => s.Add(p, new MIcmp.Protocol { stack = StackOf(s, p), number = (uint)p.Number() }),
        Gvx.Tcpip.Link.Loopback.Endpoint e => Loopback(s, e),
        Nic.DelegatingQueueingDiscipline q => s.TryGet(q, out MS.DelegatingQueueingDiscipline mq) ? mq
            : s.Add(q, new MS.DelegatingQueueingDiscipline { LinkWriter = s.Iface(q.LinkWriter) }),
        Gvx.Tcpip.Transport.Raw.EndpointFactory => new MRaw.EndpointFactory(),
        // Go's runsc gives its stacks the Timekeeper as their clock.
        Kernel.TimekeeperTcpipClock tc => tc.Timekeeper.ToModel(s),
        IClock c => Clock(s, c),
        _ => null,
    };

    // The model of the stack a transport protocol belongs to: the stack being saved.
    private static MS.Stack? StackOf(ModelSaver s, object proto) =>
        s.TryGet(CurrentStack!, out MS.Stack m) ? m : throw new StateException($"{proto.GetType().Name} saved outside its stack");

    [ThreadStatic]
    private static TcpipStack? t_stack;

    private static TcpipStack? CurrentStack => t_stack;

    /// <summary>The model of a clock: Go's hostClock, whose saved offset is the clock's monotonic reading.</summary>
    internal static MT.HostClock Clock(ModelSaver s, IClock c)
    {
        if (s.TryGet(c, out MT.HostClock m))
        {
            return m;
        }
        return s.Add(c, new MT.HostClock { monotonicOffset = Mono(c.NowMonotonic()) });
    }

    internal static MT.MonotonicTime Mono(MonotonicTime t) => new() { nanoseconds = t.Nanoseconds };

    internal static MT.Address Addr(Address a)
    {
        Array16 raw = a.Raw;
        return new() { addr = ((ReadOnlySpan<byte>)raw).ToArray(), length = a.Len() };
    }

    internal static MT.AddressMask Mask(AddressMask a)
    {
        var b = new byte[16];
        a.AsSlice().CopyTo(b);
        return new() { mask = b, length = a.Len() };
    }

    internal static MT.Subnet Subnet(Gvx.Tcpip.Subnet sn) => new() { address = Addr(sn.ID()), mask = Mask(sn.Mask()) };

    internal static MT.AddressWithPrefix Prefix(AddressWithPrefix a) => new() { Address = Addr(a.Address), PrefixLen = a.PrefixLen };

    internal static MT.Job? Job(ModelSaver s, Job? j)
    {
        if (j is null)
        {
            return null;
        }
        if (s.TryGet(j, out MT.Job m))
        {
            return m;
        }
        Job.Instance i = j._instance;
        return s.Add(j, new MT.Job
        {
            clock = s.Iface(j._clock),
            instance = new MT.JobInstance
            {
                deadline = Mono(i.Deadline),
                done = i.Timer is null ? null : new GoBox<bool> { Value = i.Done },
            },
        });
    }

    /// <summary>
    /// The model of a stack. Go saves a stack after beforeSave, which records
    /// the preserved routes; the caller has paused the stack.
    /// </summary>
    internal static MS.Stack Stack(ModelSaver s, TcpipStack st)
    {
        if (s.TryGet(st, out MS.Stack m))
        {
            return m;
        }
        st.BeforeSave();
        m = s.Add(st, new MS.Stack());
        TcpipStack? outer = t_stack;
        t_stack = st;
        try
        {
            m.transportProtocols = [];
            foreach ((TransportProtocolNumber n, TransportProtocolState p) in st.TransportProtocols)
            {
                if (p.DefaultHandler is not null)
                {
                    throw new StateException("transport protocol default handlers are not saved by the port");
                }
                m.transportProtocols[(uint)n] = s.TryGet(p, out MS.TransportProtocolState ps) ? ps
                    : s.Add(p, new MS.TransportProtocolState { proto = s.Iface(p.Proto) });
            }
            m.networkProtocols = [];
            foreach ((NetworkProtocolNumber n, INetworkProtocol p) in st.NetworkProtocols)
            {
                m.networkProtocols[(uint)n] = s.Iface(p);
            }
            m.rawFactory = st._rawFactory is null ? null : Iface(s, st._rawFactory)
                ?? throw new StateException($"raw factory {st._rawFactory.GetType().Name} is not saved by the port");
            m.packetEndpointWriteSupported = st._packetEndpointWriteSupported;
            m.demux = Demux(s, st.Demux);
            m.stats = TcpipStatsModel.Save(s, st.StatsValue);
            if (st._rules4 is not null || st._rules6 is not null)
            {
                throw new StateException("FIB policy rules are not saved by the port");
            }
            m.fib = new MS.FibState
            {
                hostAddrGen = S.U64((ulong)Volatile.Read(ref st._hostAddrGen)),
                routeGen = S.U64((ulong)Volatile.Read(ref st.RouteGen)),
                nicGen = S.U64((ulong)Volatile.Read(ref st.NicGen)),
            };
            m.defaultForwardingEnabled = S.Set(st._defaultForwardingEnabled, p => (uint)p);
            m.defaultDisabledNetworkProtocols = S.Set(st._defaultDisabledNetworkProtocols, p => (uint)p);
            m.globalDisabledNetworkProtocols = [];
            m.preservedNICs = [];
            foreach ((NICID id, Nic n) in st.PreservedNICs)
            {
                m.preservedNICs[(int)id] = Nic(s, n);
            }
            if (st.PreservedRoutes is { } routes)
            {
                // Go's beforeSave appends the routes one at a time; the saved
                // backing array has append's capacity (a Route is 152 bytes).
                long cap = 0;
                for (int i = 0; i < routes.Count; i++)
                {
                    if (i == cap)
                    {
                        cap = GoSliceGrowth.Cap(cap, i + 1, 152, false);
                    }
                }
                var arr = new MT.Route[cap];
                for (int i = 0; i < routes.Count; i++)
                {
                    arr[i] = Route(routes[i]);
                }
                m.preservedRoutes = new GoSlice<MT.Route>(arr, routes.Count);
            }
            m.cleanupEndpoints = [];
            lock (st._cleanupEndpointsMu)
            {
                foreach (ITransportEndpoint e in st._cleanupEndpoints)
                {
                    m.cleanupEndpoints[s.Iface(e)!] = default;
                }
            }
            m.PortManager = Ports(s, st.PortManager);
            m.clock = s.Iface(st._clock);
            m.clockResolution = st._clockResolution.Nanoseconds();
            m.handleLocal = st._handleLocal;
            m.nftablesConfigured = S.B(st._nftablesConfigured.Load());
            m.icmpRateLimiter = RateLimiter(s, st._icmpRateLimiter);
            m.seed = st.SeedValue;
            m.nudConfigs = Nud(st._nudConfigs);
            m.nudDisp = s.Iface(st._nudDisp);
            m.sendBufferSize = new MT.SendBufferSizeOption { Min = st._sendBufferSize.Min, Default = st._sendBufferSize.Default, Max = st._sendBufferSize.Max };
            m.receiveBufferSize = new MT.ReceiveBufferSizeOption { Min = st._receiveBufferSize.Min, Default = st._receiveBufferSize.Default, Max = st._receiveBufferSize.Max };
            m.tcpInvalidRateLimit = st._tcpInvalidRateLimit.Nanoseconds();
            m.tsOffsetSecret = st._tsOffsetSecret;
            m.externalNetworkingDisabled = st.ExternalNetworkingDisabled;
            m.allowConnectedOnSave = st.AllowConnectedOnSave;
            m.neighborTables = new MS.NeighborTables
            {
                ipv4 = NeighborTable(s, st.NeighborTables._ipv4),
                ipv6 = NeighborTable(s, st.NeighborTables._ipv6),
            };
            m.extState = ExtState(s, st, m);
            m.resumableEndpoints = TcpipTcpSave.Resumable(s, st);
        }
        finally
        {
            t_stack = outer;
        }
        return m;
    }

    private static MS.StackExtState ExtState(ModelSaver s, TcpipStack st, MS.Stack m)
    {
        var e = new MS.StackExtState { stack = m };
        if (st.BridgeNetfilterSet)
        {
            e.bridgeIPv4 = st._bridgeNetfilterIPv4;
            e.bridgeIPv6 = st._bridgeNetfilterIPv6;
            e.hasBridgeNetfilter = e.bridgeIPv4 != true || e.bridgeIPv6 != true;
        }
        st._extMu.RLock();
        try
        {
            if (st._extValues is { } values)
            {
                e.values = [];
                foreach ((string key, object val) in values)
                {
                    e.values[ByteString.FromString(key)] = ExtValue(s, key, val);
                }
            }
        }
        finally
        {
            st._extMu.RUnlock();
        }
        return e;
    }

    // The model of a stack extension value (Go: the values of stackExtState,
    // which interfaces hold by pointer): the per-NIC route_localnet sysctls
    // of ipv4 (martian_xplat.go) and the TCP keepalive defaults
    // (keepalive_xplat.go).
    private static object ExtValue(ModelSaver s, string key, object val)
    {
        switch (val)
        {
            case Gvx.Tcpip.Network.Ipv4.Endpoint.MartianLoopbackState ms:
            {
                if (s.TryGet(ms, out M4.MartianLoopbackState m))
                {
                    return m;
                }
                m = s.Add(ms, new M4.MartianLoopbackState());
                lock (ms.Mu)
                {
                    m.enabled = [];
                    foreach ((NICID id, bool on) in ms.Enabled)
                    {
                        m.enabled[(int)id] = on;
                    }
                }
                return m;
            }
            case TCPKeepaliveDefaultsOption ka:
                return s.TryGet(ka, out MT.TCPKeepaliveDefaultsOption km) ? km
                    : s.Add(ka, new MT.TCPKeepaliveDefaultsOption { Idle = ka.Idle.Nanoseconds(), Interval = ka.Interval.Nanoseconds(), Count = ka.Count });
            default:
                throw new StateException($"stack extension value {GoText.Quote(key)} ({val.GetType().FullName}) is not saved by the port");
        }
    }

    private static MS.NeighborTable NeighborTable(ModelSaver s, Gvx.Tcpip.Stack.NeighborTable t)
    {
        lock (t.AllocMu)
        {
            return new MS.NeighborTable
            {
                thresholds = t.Thresholds is { } th ? new MS.NeighborGCThresholds { Thresh1 = th.Thresh1, Thresh2 = th.Thresh2, Thresh3 = th.Thresh3 } : null,
                lastFlush = Mono(t._lastFlush),
            };
        }
    }

    internal static MS.NUDConfigurations Nud(in NUDConfigurations c) => new()
    {
        BaseReachableTime = c.BaseReachableTime.Nanoseconds(),
        LearnBaseReachableTime = c.LearnBaseReachableTime,
        MinRandomFactor = c.MinRandomFactor,
        MaxRandomFactor = c.MaxRandomFactor,
        RetransmitTimer = c.RetransmitTimer.Nanoseconds(),
        LearnRetransmitTimer = c.LearnRetransmitTimer,
        DelayFirstProbeTime = c.DelayFirstProbeTime.Nanoseconds(),
        MaxMulticastProbes = c.MaxMulticastProbes,
        MaxUnicastProbes = c.MaxUnicastProbes,
        MaxAnycastDelayTime = c.MaxAnycastDelayTime.Nanoseconds(),
        MaxReachabilityConfirmations = c.MaxReachabilityConfirmations,
    };

    internal static MT.Route Route(Gvx.Tcpip.Route r) => new()
    {
        RouteAttrs = new MT.RouteAttrs
        {
            Table = r.RouteAttrs.Table,
            Metric = r.RouteAttrs.Metric,
            Protocol = r.RouteAttrs.Protocol,
            Scope = r.RouteAttrs.Scope,
            ScopeSet = r.RouteAttrs.ScopeSet,
            Type = (byte)r.RouteAttrs.Type,
            TOS = r.RouteAttrs.TOS,
            Flags = r.RouteAttrs.Flags,
        },
        Destination = Subnet(r.Destination),
        Gateway = Addr(r.Gateway),
        NIC = (int)r.NIC,
        SourceHint = Addr(r.SourceHint),
        MTU = r.MTU,
    };

    private static MS.ICMPRateLimiter RateLimiter(ModelSaver s, ICMPRateLimiter l)
    {
        if (s.TryGet(l, out MS.ICMPRateLimiter m))
        {
            return m;
        }
        return s.Add(l, new MS.ICMPRateLimiter { clock = s.Iface(l._clock), limit = l.Limit(), burst = l.Burst() });
    }

    private static MPorts.PortManager Ports(ModelSaver s, PortManager pm)
    {
        if (s.TryGet(pm, out MPorts.PortManager m))
        {
            return m;
        }
        m = s.Add(pm, new MPorts.PortManager());
        pm._mu.RLock();
        try
        {
            m.allocatedPorts = [];
            foreach ((Gvx.Tcpip.Ports.PortDescriptor d, Dictionary<Address, Dictionary<NICID, Dictionary<Gvx.Tcpip.Ports.Destination, FlagCounter>>> byAddr) in pm._allocatedPorts)
            {
                var ma = new Dictionary<MT.Address, Dictionary<int, Dictionary<MPorts.Destination, MPorts.FlagCounter>?>?>();
                foreach ((Address a, Dictionary<NICID, Dictionary<Gvx.Tcpip.Ports.Destination, FlagCounter>> byNIC) in byAddr)
                {
                    var mn = new Dictionary<int, Dictionary<MPorts.Destination, MPorts.FlagCounter>?>();
                    foreach ((NICID nic, Dictionary<Gvx.Tcpip.Ports.Destination, FlagCounter> byDest) in byNIC)
                    {
                        var md = new Dictionary<MPorts.Destination, MPorts.FlagCounter>();
                        foreach ((Gvx.Tcpip.Ports.Destination dst, FlagCounter fc) in byDest)
                        {
                            md[new MPorts.Destination { addr = Addr(dst.Addr), port = dst.Port }] = Flags(fc);
                        }
                        mn[(int)nic] = md;
                    }
                    ma[Addr(a)] = mn;
                }
                m.allocatedPorts[new MPorts.PortDescriptor { network = (uint)d.Network, transport = (uint)d.Transport, port = d.Port }] = ma;
            }
        }
        finally
        {
            pm._mu.RUnlock();
        }
        pm._ephemeralMu.RLock();
        m.firstEphemeral = pm._firstEphemeral;
        m.numEphemeral = pm._numEphemeral;
        pm._ephemeralMu.RUnlock();
        return m;
    }

    internal static MPorts.FlagCounter Flags(FlagCounter fc)
    {
        var refs = new long[8];
        for (int i = 0; i < refs.Length; i++)
        {
            refs[i] = fc._refs[i];
        }
        return new MPorts.FlagCounter { refs = refs };
    }

    private static MS.TransportDemuxer Demux(ModelSaver s, TransportDemuxer d)
    {
        if (s.TryGet(d, out MS.TransportDemuxer m))
        {
            return m;
        }
        m = s.Add(d, new MS.TransportDemuxer { stack = s.TryGet(d._stack, out MS.Stack st) ? st : null, protocol = [], queuedProtocols = [] });
        foreach ((ProtocolIDs ids, TransportEndpoints eps) in d._protocol)
        {
            m.protocol![Ids(ids)] = TransportEndpoints(s, eps, m);
        }
        foreach ((ProtocolIDs ids, IQueuedTransportProtocol p) in d._queuedProtocols)
        {
            m.queuedProtocols![Ids(ids)] = s.Iface(p);
        }
        return m;
    }

    private static MS.ProtocolIDs Ids(ProtocolIDs ids) => new() { network = (uint)ids.Network, transport = (uint)ids.Transport };

    private static MS.TransportEndpoints TransportEndpoints(ModelSaver s, TransportEndpoints eps, MS.TransportDemuxer demux)
    {
        if (s.TryGet(eps, out MS.TransportEndpoints m))
        {
            return m;
        }
        m = s.Add(eps, new MS.TransportEndpoints { endpoints = [] });
        eps.Mu.RLock();
        try
        {
            TcpipEndpointSave.Endpoints(s, eps, m, demux);
        }
        finally
        {
            eps.Mu.RUnlock();
        }
        return m;
    }

    // ---- NICs ----

    internal static MS.Nic Nic(ModelSaver s, Nic n)
    {
        if (s.TryGet(n, out MS.Nic m))
        {
            return m;
        }
        m = s.Add(n, new MS.Nic());
        m.NetworkLinkEndpoint = s.Iface(n.Link);
        m.stack = Stack(s, n.Stack);
        m.id = (int)n.ID();
        m.name = S.S(n.Name());
        m.kind = S.S(n.Kind);
        if (n.Context is not null)
        {
            throw new StateException("NIC contexts are not saved by the port");
        }
        m.minMTU = n.MinMTU;
        m.maxMTU = n.MaxMTU;
        m.multicast = n.Multicast;
        MT.NICStats local = TcpipStatsModel.Save(s, n.LocalStats);
        MT.NICStats global = TcpipStatsModel.Save(s, n._globalStats);
        m.stats = new MS.SharedStats { local = local, multiCounterNICStats = TcpipStatsModel.Multi(local, global) };
        m.networkEndpoints = [];
        foreach ((NetworkProtocolNumber p, INetworkEndpoint ep) in n.NetworkEndpoints)
        {
            m.networkEndpoints[(uint)p] = s.Iface(ep);
        }
        m.linkAddrResolvers = [];
        foreach ((NetworkProtocolNumber p, LinkResolver r) in n.LinkAddrResolvers)
        {
            m.linkAddrResolvers[(uint)p] = LinkResolverModel(s, r, m);
        }
        m.duplicateAddressDetectors = [];
        foreach ((NetworkProtocolNumber p, IDuplicateAddressDetector d) in n._duplicateAddressDetectors)
        {
            m.duplicateAddressDetectors[(uint)p] = s.Iface(d);
        }
        if (n._disabledNetworkProtocols.Count != 0)
        {
            m.disabledNetworkProtocols = n._disabledNetworkProtocols.Select(p => (uint)p).ToArray();
        }
        m.enabled = S.B(n.Enabled());
        m.adminDown = S.B(n.AdminDown.Load());
        m.spoofing = S.B(n._spoofing.Load());
        m.promiscuous = S.B(n._promiscuous.Load());
        m.linkResQueue = new MS.PacketsPendingLinkResolution { nic = m };
        m.packetEPs = [];
        lock (n._packetEPsMu)
        {
            foreach ((NetworkProtocolNumber p, List<IPacketEndpoint> eps) in n._packetEPs)
            {
                m.packetEPs[(uint)p] = new MS.PacketEndpointList { eps = eps.Count == 0 ? null : eps.Select(e => s.Iface(e)).ToArray() };
            }
        }
        m.qDisc = s.Iface(n._qDisc);
        m.deliverLinkPackets = n._deliverLinkPackets;
        m.Primary = n.Primary is null ? null : Nic(s, n.Primary);
        m.experimentIPOptionEnabled = n._experimentIPOptionEnabled;
        m.allowExternalIPv4LoopbackTraffic = n._allowExternalIPv4LoopbackTraffic;
        return m;
    }

    // ---- Neighbors ----

    private static MS.LinkResolver LinkResolverModel(ModelSaver s, LinkResolver r, MS.Nic nic)
    {
        if (s.TryGet(r, out MS.LinkResolver m))
        {
            return m;
        }
        m = s.Add(r, new MS.LinkResolver());
        m.resolver = s.Iface(r.Resolver);
        NeighborCache c = r.Neigh;
        MS.NeighborCache mc = s.Add(c, m.neigh);
        mc.nic = nic;
        mc.state = NudStateModel(s, c.State);
        mc.linkRes = s.Iface(c.LinkRes);
        c.Mu.RLock();
        try
        {
            mc.mu.cache = [];
            foreach ((Address a, NeighborCacheEntry e) in c.Cache)
            {
                mc.mu.cache[Addr(a)] = NeighborEntryModel(s, e, mc);
            }
            mc.mu.dynamic = new MS.DynamicCacheEntry
            {
                lru = new MS.NeighborEntryList
                {
                    head = c.Lru.Front() is { } h ? NeighborEntryModel(s, h, mc) : null,
                    tail = c.Lru.Back() is { } t ? NeighborEntryModel(s, t, mc) : null,
                },
                count = c.DynamicCount,
            };
        }
        finally
        {
            c.Mu.RUnlock();
        }
        return m;
    }

    private static MS.NUDState NudStateModel(ModelSaver s, NUDState st)
    {
        if (s.TryGet(st, out MS.NUDState m))
        {
            return m;
        }
        var f = st.SaveFields();
        return s.Add(st, new MS.NUDState
        {
            clock = s.Iface(st.Clock()),
            mu = new MS.NudStateMu
            {
                config = Nud(f.Config),
                reachableTime = f.ReachableTime.Nanoseconds(),
                expiration = Mono(f.Expiration),
                prevBaseReachableTime = f.PrevBaseReachableTime.Nanoseconds(),
                prevMinRandomFactor = f.PrevMinRandomFactor,
                prevMaxRandomFactor = f.PrevMaxRandomFactor,
            },
        });
    }

    // The model of a neighbor entry; the caller holds the cache's lock.
    private static MS.NeighborEntry_ NeighborEntryModel(ModelSaver s, NeighborCacheEntry e, MS.NeighborCache cache)
    {
        if (s.TryGet(e, out MS.NeighborEntry_ m))
        {
            return m;
        }
        m = s.Add(e, new MS.NeighborEntry_ { cache = cache, nudState = NudStateModel(s, e.NudStateValue) });
        e.Mu.RLock();
        try
        {
            // Go's beforeSave hands an entry that waits for a resolution the
            // packets queued for it; a loaded entry keeps its loaded ones.
            List<(RouteInfo RouteInfo, PacketBuffer Pkt)>? pending = e.DoneToken is { } ch
                ? e.Cache.Nic.LinkResQueue.PacketsOf(ch)
                : e.PendingPackets;
            m.mu = new MS.NeighborEntryMu
            {
                neigh = new MS.NeighborEntry
                {
                    Addr = Addr(e.Neigh.Addr),
                    LinkAddr = e.Neigh.LinkAddr.Length == 0 ? default : new ByteString(e.Neigh.LinkAddr.AsSpan().ToArray()),
                    State = (byte)e.Neigh.State,
                    UpdatedAt = Mono(e.Neigh.UpdatedAt),
                },
                isRouter = e.IsRouter,
                timer = new MS.Timer { done = e.Timer is { } t ? new GoBox<bool> { Value = t.Done } : null },
                localAddr = Addr(e.LocalAddr),
                pendingPackets = PendingPacketsModel(s, pending),
            };
        }
        finally
        {
            e.Mu.RUnlock();
        }
        m.neighborEntryEntry = new MS.NeighborEntryEntry
        {
            next = e.Links.Next is { } nx ? NeighborEntryModel(s, nx, cache) : null,
            prev = e.Links.Prev is { } pv ? NeighborEntryModel(s, pv, cache) : null,
        };
        return m;
    }

    // The model of the packets that wait for a resolution. Go appends them
    // one at a time to a nil slice, so the saved backing array has append's
    // capacity (a pendingPacket is 120 bytes).
    private static GoSlice<MS.PendingPacket> PendingPacketsModel(ModelSaver s, List<(RouteInfo RouteInfo, PacketBuffer Pkt)>? pending)
    {
        if (pending is not { Count: > 0 })
        {
            return default;
        }
        long cap = 0;
        for (int i = 0; i < pending.Count; i++)
        {
            if (i == cap)
            {
                cap = GoSliceGrowth.Cap(cap, i + 1, 120, false);
            }
        }
        var arr = new MS.PendingPacket[cap];
        for (int i = 0; i < pending.Count; i++)
        {
            arr[i] = new MS.PendingPacket
            {
                routeInfo = TcpipEndpointSave.RouteInfoModel(pending[i].RouteInfo),
                pkt = TcpipEndpointSave.Packet(s, pending[i].Pkt),
            };
        }
        return new GoSlice<MS.PendingPacket>(arr, pending.Count);
    }

    private static MLoop.Endpoint Loopback(ModelSaver s, Gvx.Tcpip.Link.Loopback.Endpoint e)
    {
        if (s.TryGet(e, out MLoop.Endpoint m))
        {
            return m;
        }
        m = s.Add(e, new MLoop.Endpoint());
        e._mu.RLock();
        try
        {
            m.dispatcher = e._dispatcher is null ? null : s.Iface(e._dispatcher);
            m.addr = e._addr.Length == 0 ? default : new ByteString(e._addr.AsSpan().ToArray());
            m.mtu = e._mtu;
        }
        finally
        {
            e._mu.RUnlock();
        }
        return m;
    }

    // ---- Addresses ----

    private static void AddressableEndpointState(ModelSaver s, AddressableEndpointState a, MS.AddressableEndpointState m)
    {
        s.Add(a, m);
        a._mu.RLock();
        try
        {
            m.networkEndpoint = s.Iface(a.NetworkEndpoint);
            m.options = new MS.AddressableEndpointStateOptions { HiddenWhileDisabled = a.Options.HiddenWhileDisabled };
            m.endpoints = [];
            foreach ((Address addr, AddressState st) in a._endpoints)
            {
                m.endpoints[Addr(addr)] = AddressStateModel(s, st, m);
            }
            if (a.PrimaryCap != 0)
            {
                // Go's slice keeps its capacity as addresses go; removed
                // slots are nil.
                var arr = new MS.AddressState?[a.PrimaryCap];
                for (int i = 0; i < a._primary.Count; i++)
                {
                    arr[i] = AddressStateModel(s, a._primary[i], m);
                }
                m.primary = new GoSlice<MS.AddressState?>(arr, a._primary.Count);
            }
        }
        finally
        {
            a._mu.RUnlock();
        }
    }

    private static MS.AddressState AddressStateModel(ModelSaver s, AddressState a, MS.AddressableEndpointState owner)
    {
        if (s.TryGet(a, out MS.AddressState m))
        {
            return m;
        }
        a.Mu.RLock();
        try
        {
            return s.Add(a, new MS.AddressState
            {
                addressableEndpointState = owner,
                addr = Prefix(a.Addr),
                subnet = Subnet(a._subnet),
                temporary = a._temporary,
                refs = new MS.AddressStateRefs { refCount = S.I64(a.Refs.ReadRefs()) },
                kind = (long)a.Kind,
                configType = (long)a.ConfigTypeValue,
                lifetimes = new MS.AddressLifetimes
                {
                    Deprecated = a.LifetimesValue.Deprecated,
                    PreferredUntil = Mono(a.LifetimesValue.PreferredUntil),
                    ValidUntil = Mono(a.LifetimesValue.ValidUntil),
                },
            });
        }
        finally
        {
            a.Mu.RUnlock();
        }
    }

    // ---- Network protocols ----

    private static MFrag.Fragmentation Fragmentation(ModelSaver s, Gvx.Tcpip.Network.Internal.Fragmentation.Fragmentation f, object timeoutHandler)
    {
        if (s.TryGet(f, out MFrag.Fragmentation m))
        {
            return m;
        }
        lock (f._mu)
        {
            if (f._reassemblers is { Count: > 0 })
            {
                throw new StateException("IP reassembly is not saved by the port");
            }
            return s.Add(f, new MFrag.Fragmentation
            {
                highLimit = f._highLimit,
                lowLimit = f._lowLimit,
                reassemblers = f._reassemblers is null ? null : [],
                memSize = f._memSize,
                timeout = f._timeout.Nanoseconds(),
                blockSize = f._blockSize,
                clock = s.Iface(f._clock),
                releaseJob = Job(s, f._releaseJob),
                timeoutHandler = timeoutHandler,
            });
        }
    }

    private static MMc.RouteTable MulticastRouteTable(ModelSaver s, Gvx.Tcpip.Network.Internal.Multicast.RouteTable t)
    {
        var m = new MMc.RouteTable();
        t._installedMu.RLock();
        try
        {
            if (t._installedRoutes is { Count: > 0 })
            {
                throw new StateException("multicast routes are not saved by the port");
            }
            m.installedRoutes = t._installedRoutes is null ? null : [];
        }
        finally
        {
            t._installedMu.RUnlock();
        }
        t._pendingMu.RLock();
        try
        {
            if (t._pendingRoutes is { Count: > 0 })
            {
                throw new StateException("pending multicast routes are not saved by the port");
            }
            m.pendingRoutes = t._pendingRoutes is null ? null : [];
            m.isCleanupRoutineRunning = t._isCleanupRoutineRunning;
        }
        finally
        {
            t._pendingMu.RUnlock();
        }
        m.config = new MMc.Config { MaxPendingQueueSize = t._config.MaxPendingQueueSize, Clock = s.Iface(t._config.Clock) };
        return m;
    }

    private static M4.Protocol Ipv4Protocol(ModelSaver s, Gvx.Tcpip.Network.Ipv4.Protocol p)
    {
        if (s.TryGet(p, out M4.Protocol m))
        {
            return m;
        }
        m = s.Add(p, new M4.Protocol());
        m.stack = Stack(s, p.Stack);
        lock (p._mu)
        {
            m.icmpRateLimitedTypes = S.Set(p._icmpRateLimitedTypes, t => (byte)t);
            m.multicastForwardingDisp = s.Iface(p._multicastForwardingDisp);
        }
        m.defaultTTL = S.U32(p._defaultTTL.Load());
        m.fragmentation = Fragmentation(s, p.Fragmentation, m);
        m.options = new M4.Options
        {
            IGMP = new M4.IGMPOptions { Enabled = p.Options.IGMP.Enabled },
            AllowExternalLoopbackTraffic = p.Options.AllowExternalLoopbackTraffic,
        };
        m.allowExternalLoopbackTraffic = S.B(p.AllowExternalLoopbackTraffic.Load());
        m.multicastRouteTable = MulticastRouteTable(s, p.MulticastRouteTable);
        return m;
    }

    private static M6.Protocol Ipv6Protocol(ModelSaver s, Gvx.Tcpip.Network.Ipv6.Protocol p)
    {
        if (s.TryGet(p, out M6.Protocol m))
        {
            return m;
        }
        m = s.Add(p, new M6.Protocol());
        m.stack = Stack(s, p.Stack);
        Gvx.Tcpip.Network.Ipv6.Options o = p.Options;
        if (o.NDPDisp is not null)
        {
            throw new StateException("NDP dispatchers are not saved by the port");
        }
        m.options = new M6.Options
        {
            NDPConfigs = NdpConfigs(o.NDPConfigs),
            AutoGenLinkLocal = o.AutoGenLinkLocal,
            OpaqueIIDOpts = new M6.OpaqueInterfaceIdentifierOptions
            {
                SecretKey = o.OpaqueIIDOpts.SecretKey is { Length: > 0 } key ? key.ToArray() : null,
            },
            TempIIDSeed = o.TempIIDSeed is { Length: > 0 } seed ? seed.ToArray() : null,
            MLD = new M6.MLDOptions { Enabled = o.MLD.Enabled },
            DADConfigs = Dad(o.DADConfigs),
            AllowExternalLoopbackTraffic = o.AllowExternalLoopbackTraffic,
        };
        if (o.OpaqueIIDOpts.NICNameFromID is not null)
        {
            throw new StateException("opaque interface identifier name functions are not saved by the port");
        }
        lock (p._mu)
        {
            m.mu = new M6.ProtocolMu
            {
                icmpRateLimitedTypes = S.Set(p._icmpRateLimitedTypes, t => (byte)t),
                multicastForwardingDisp = s.Iface(p._multicastForwardingDisp),
            };
        }
        m.defaultTTL = S.U32(p._defaultTTL.Load());
        m.fragmentation = Fragmentation(s, p.Fragmentation, m);
        m.multicastRouteTable = MulticastRouteTable(s, p.MulticastRouteTable);
        return m;
    }

    private static MArp.Protocol ArpProtocol(ModelSaver s, Gvx.Tcpip.Network.Arp.Protocol p) =>
        s.TryGet(p, out MArp.Protocol m) ? m : s.Add(p, new MArp.Protocol
        {
            stack = Stack(s, p.Stack),
            options = new MArp.Options { DADConfigs = Dad(p.Opts.DADConfigs) },
        });

    internal static MS.DADConfigurations Dad(DADConfigurations c) => new()
    {
        DupAddrDetectTransmits = c.DupAddrDetectTransmits,
        RetransmitTimer = c.RetransmitTimer.Nanoseconds(),
    };

    internal static M6.NDPConfigurations NdpConfigs(in Gvx.Tcpip.Network.Ipv6.NDPConfigurations c) => new()
    {
        MaxRtrSolicitations = c.MaxRtrSolicitations,
        RtrSolicitationInterval = c.RtrSolicitationInterval.Nanoseconds(),
        MaxRtrSolicitationDelay = c.MaxRtrSolicitationDelay.Nanoseconds(),
        HandleRAs = (long)c.HandleRAs,
        DiscoverDefaultRouters = c.DiscoverDefaultRouters,
        DiscoverMoreSpecificRoutes = c.DiscoverMoreSpecificRoutes,
        DiscoverOnLinkPrefixes = c.DiscoverOnLinkPrefixes,
        AutoGenGlobalAddresses = c.AutoGenGlobalAddresses,
        AutoGenAddressConflictRetries = c.AutoGenAddressConflictRetries,
        AutoGenTempGlobalAddresses = c.AutoGenTempGlobalAddresses,
        MaxTempAddrValidLifetime = c.MaxTempAddrValidLifetime.Nanoseconds(),
        MaxTempAddrPreferredLifetime = c.MaxTempAddrPreferredLifetime.Nanoseconds(),
        RegenAdvanceDuration = c.RegenAdvanceDuration.Nanoseconds(),
    };

    // ---- Network endpoints ----

    private static MIp.DAD DadState(ModelSaver s, Gvx.Tcpip.Network.Internal.Ip.DAD d)
    {
        if (d._addresses is { Count: > 0 })
        {
            throw new StateException("duplicate address detection in progress is not saved by the port");
        }
        return new MIp.DAD
        {
            opts = new MIp.DADOptions
            {
                Clock = s.Iface(d._opts.Clock),
                NonceSize = d._opts.NonceSize,
                ExtendDADTransmits = d._opts.ExtendDADTransmits,
                Protocol = s.Iface(d._opts.Protocol),
                NICID = (int)d._opts.NICID,
            },
            configs = Dad(d._configs),
        };
    }

    private static MIp.GenericMulticastProtocolState Gmp(ModelSaver s, Gvx.Tcpip.Network.Internal.Ip.GenericMulticastProtocolState g)
    {
        var m = new MIp.GenericMulticastProtocolState
        {
            opts = new MIp.GenericMulticastProtocolOptions
            {
                Clock = s.Iface(g._opts.Clock),
                Protocol = s.Iface(g._opts.Protocol),
                MaxUnsolicitedReportDelay = g._opts.MaxUnsolicitedReportDelay.Nanoseconds(),
            },
            robustnessVariable = g._robustnessVariable,
            queryInterval = g._queryInterval.Nanoseconds(),
            mode = (long)g._mode,
            stateChangedReportV2TimerSet = g._stateChangedReportV2TimerSet,
        };
        if (g._memberships is { } ms)
        {
            m.memberships = [];
            foreach ((Address a, Gvx.Tcpip.Network.Internal.Ip.GenericMulticastProtocolState.GroupState st) in ms)
            {
                m.memberships[Addr(a)] = new MIp.MulticastGroupState
                {
                    joins = st.Joins,
                    transmissionLeft = st.TransmissionLeft,
                    lastToSendReport = st.LastToSendReport,
                    delayedReportJob = Job(s, st.DelayedReportJob),
                    queriedIncludeSources = S.Set(st.QueriedIncludeSources, Addr),
                    deleteScheduled = st.DeleteScheduled,
                };
            }
        }
        return m;
    }

    private static M4.Endpoint Ipv4Endpoint(ModelSaver s, Gvx.Tcpip.Network.Ipv4.Endpoint e)
    {
        if (s.TryGet(e, out M4.Endpoint m))
        {
            return m;
        }
        m = s.Add(e, new M4.Endpoint());
        s.Add(e.Igmp, m.igmp);
        m.nic = s.Iface(e.Nic);
        m.dispatcher = s.Iface(e._dispatcher);
        m.protocol = Ipv4Protocol(s, e.Proto);
        Gvx.Tcpip.Stats global = e.Proto.Stack.StatsValue;
        var local = new M4.Stats
        {
            IP = TcpipStatsModel.Save(s, e.Stats_.LocalStats.IP),
            IGMP = TcpipStatsModel.Save(s, e.Stats_.LocalStats.IGMP),
            ICMP = TcpipStatsModel.Save(s, e.Stats_.LocalStats.ICMP),
        };
        m.stats = new M4.SharedStats
        {
            localStats = local,
            ip = TcpipStatsModel.Multi(local.IP, TcpipStatsModel.Save(s, global.IP)),
            icmp = TcpipStatsModel.Multi(local.ICMP, TcpipStatsModel.Save(s, global.ICMP.V4)),
            igmp = TcpipStatsModel.Multi(local.IGMP, TcpipStatsModel.Save(s, global.IGMP)),
        };
        m.enabled = S.U32(e._enabled.Load());
        m.forwarding = S.U32(e._forwarding.Load());
        m.multicastForwarding = S.U32(e._multicastForwarding.Load());
        lock (e.Mu)
        {
            AddressableEndpointState(s, e._addressableEndpointState, m.addressableEndpointState);
            Gvx.Tcpip.Network.Ipv4.IgmpState g = e.Igmp;
            m.igmp.ep = m;
            m.igmp.genericMulticastProtocol = Gmp(s, g._genericMulticastProtocol);
            m.igmp.mode = (long)g._mode;
            m.igmp.igmpV1Job = Job(s, g._igmpV1Job);
        }
        return m;
    }

    private static M6.Endpoint Ipv6Endpoint(ModelSaver s, Gvx.Tcpip.Network.Ipv6.Endpoint e)
    {
        if (s.TryGet(e, out M6.Endpoint m))
        {
            return m;
        }
        m = s.Add(e, new M6.Endpoint());
        s.Add(e._ndp, m.mu.ndp);
        s.Add(e._mld, m.mu.mld);
        m.nic = s.Iface(e.Nic);
        m.dispatcher = s.Iface(e._dispatcher);
        m.protocol = Ipv6Protocol(s, e.Proto);
        Gvx.Tcpip.Stats global = e.Proto.Stack.StatsValue;
        var local = new M6.Stats
        {
            IP = TcpipStatsModel.Save(s, e.Stats_.LocalStats.IP),
            ICMP = TcpipStatsModel.Save(s, e.Stats_.LocalStats.ICMP),
            UnhandledRouterAdvertisements = TcpipStatsModel.Counter(s, e.Stats_.LocalStats.UnhandledRouterAdvertisements),
        };
        m.stats = new M6.SharedStats
        {
            localStats = local,
            ip = TcpipStatsModel.Multi(local.IP, TcpipStatsModel.Save(s, global.IP)),
            icmp = TcpipStatsModel.Multi(local.ICMP, TcpipStatsModel.Save(s, global.ICMP.V6)),
        };
        m.enabled = S.U32(e._enabled.Load());
        m.forwarding = S.U32(e._forwarding.Load());
        m.multicastForwarding = S.U32(e._multicastForwarding.Load());
        lock (e.Mu)
        {
            AddressableEndpointState(s, e._addressableEndpointState, m.mu.addressableEndpointState);
            Gvx.Tcpip.Network.Ipv6.NdpState n = e._ndp;
            M6.NdpState mn = m.mu.ndp;
            mn.ep = m;
            mn.configs = NdpConfigs(n.Configs);
            mn.dad = DadState(s, n.Dad);
            if (n._offLinkRoutes is { Count: > 0 } || n._onLinkPrefixes is { Count: > 0 } || n._slaacPrefixes is { Count: > 0 })
            {
                throw new StateException("NDP routes and prefixes are not saved by the port");
            }
            mn.offLinkRoutes = n._offLinkRoutes is null ? null : [];
            mn.rtrSolicitTimer = new M6.Timer { done = n._rtrSolicitTimer is { } t ? new GoBox<bool> { Value = t.Done.Value } : null };
            mn.onLinkPrefixes = n._onLinkPrefixes is null ? null : [];
            mn.slaacPrefixes = n._slaacPrefixes is null ? null : [];
            mn.dhcpv6Configuration = (long)n._dhcpv6Configuration;
            mn.temporaryIIDHistory = n._temporaryIIDHistory.ToArray();
            mn.temporaryAddressDesyncFactor = n._temporaryAddressDesyncFactor.Nanoseconds();
            M6.MldState mm = m.mu.mld;
            mm.ep = m;
            mm.genericMulticastProtocol = Gmp(s, e._mld._genericMulticastProtocol);
        }
        lock (e._dadMu)
        {
            m.dad = new M6.EndpointDAD { mu = new M6.DadMu { dad = DadState(s, e._dad) } };
        }
        return m;
    }

    private static MArp.Endpoint ArpEndpoint(ModelSaver s, Gvx.Tcpip.Network.Arp.Endpoint e)
    {
        if (s.TryGet(e, out MArp.Endpoint m))
        {
            return m;
        }
        m = s.Add(e, new MArp.Endpoint());
        m.protocol = ArpProtocol(s, e._protocol);
        m.enabled = S.U32(e._enabled.Load());
        m.nic = s.Iface(e._nic);
        MT.ARPStats local = TcpipStatsModel.Save(s, e._localStats.ARP);
        m.stats = new MArp.SharedStats
        {
            localStats = new MArp.Stats { ARP = local },
            arp = TcpipStatsModel.Multi(local, TcpipStatsModel.Save(s, e._protocol.Stack.StatsValue.ARP)),
        };
        lock (e._mu)
        {
            m.dad = DadState(s, e._dad);
        }
        return m;
    }

    // ---- Transport protocols ----

    private static MTcp.Protocol TcpProtocol(ModelSaver s, Gvx.Tcpip.Transport.Tcp.TcpProtocol p)
    {
        if (s.TryGet(p, out MTcp.Protocol m))
        {
            return m;
        }
        m = s.Add(p, new MTcp.Protocol());
        m.stack = Stack(s, p._stack);
        p._mu.RLock();
        try
        {
            m.sackEnabled = p._sackEnabled;
            m.recovery = p._recovery;
            m.delayEnabled = p._delayEnabled;
            m.alwaysUseSynCookies = p._alwaysUseSynCookies;
            m.sendBufferSize = new MT.TCPSendBufferSizeRangeOption { Min = p._sendBufferSize.Min, Default = p._sendBufferSize.Default, Max = p._sendBufferSize.Max };
            m.recvBufferSize = new MT.TCPReceiveBufferSizeRangeOption { Min = p._recvBufferSize.Min, Default = p._recvBufferSize.Default, Max = p._recvBufferSize.Max };
            m.congestionControl = S.S(p._congestionControl);
            m.availableCongestionControl = p._availableCongestionControl.Select(c => S.S(c)).ToArray();
            m.moderateReceiveBuffer = p._moderateReceiveBuffer;
            m.delayedACK = p._delayedACK;
            m.lingerTimeout = p._lingerTimeout.Nanoseconds();
            m.timeWaitTimeout = p._timeWaitTimeout.Nanoseconds();
            m.timeWaitReuse = p._timeWaitReuse;
            m.minRTO = p._minRTO.Nanoseconds();
            m.maxRTO = p._maxRTO.Nanoseconds();
            m.maxRetries = p._maxRetries;
            m.synRetries = p._synRetries;
        }
        finally
        {
            p._mu.RUnlock();
        }
        Gvx.Tcpip.Transport.Tcp.Dispatcher d = p.Dispatcher;
        lock (d._mu)
        {
            m.dispatcher = new MTcp.Dispatcher
            {
                processors = new MTcp.Processor[d._processors.Length],
                hasher = new MTcp.JenkinsHasher { seed = d._hasherSeed },
                paused = d._paused,
                closed = d._closed,
            };
        }
        return m;
    }
}
