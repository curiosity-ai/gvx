// Loads a netstack from the checkpoint state model: the load side of
// TcpipStateSave.cs (Go: the stateify load code and afterLoad hooks of
// pkg/tcpip/stack, the network and transport protocols, and ports).
//
// The port builds a fresh stack with the saved protocols and options and
// then sets the saved state, rather than decoding each object in place as
// Go does. Kernel.LoadFrom then resets the stack's configuration, the
// network arguments create the NICs again, and Stack.Restore restarts the
// protocols, as in Go. A loaded stack therefore never keeps the loopback
// NIC that Go saves among the preserved NICs: Go's ResetConfig drops it
// before anything reads it. Virtual preserved NICs are rebuilt from their
// loaded links (TcpipNicStateLoad.cs).

using Gvx.Sentry.StateModel;
using Gvx.State;
using Gvx.Tcpip;
using Gvx.Tcpip.Ports;
using Gvx.Tcpip.Stack;
using M4 = Gvx.Sentry.StateModel.Tcpip.Network.Ipv4;
using M6 = Gvx.Sentry.StateModel.Tcpip.Network.Ipv6;
using MArp = Gvx.Sentry.StateModel.Tcpip.Network.Arp;
using MFragAlias = Gvx.Sentry.StateModel.Tcpip.Network.Internal.Fragmentation.Fragmentation;
using MIcmp = Gvx.Sentry.StateModel.Tcpip.Transport.Icmp;
using MLoop = Gvx.Sentry.StateModel.Tcpip.Link.Loopback;
using MMcAlias = Gvx.Sentry.StateModel.Tcpip.Network.Internal.Multicast.RouteTable;
using MPorts = Gvx.Sentry.StateModel.Tcpip.Ports;
using MRaw = Gvx.Sentry.StateModel.Tcpip.Transport.Raw;
using MS = Gvx.Sentry.StateModel.Tcpip.Stack;
using MT = Gvx.Sentry.StateModel.Tcpip;
using MTcp = Gvx.Sentry.StateModel.Tcpip.Transport.Tcp;
using MUdp = Gvx.Sentry.StateModel.Tcpip.Transport.Udp;
using Duration = Gvx.Time.Duration;
using TcpipStack = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Sentry.Socket.Netstack;

internal static partial class TcpipStatsModel
{
    /// <summary>Sets c to the saved counter m and records c as its live object.</summary>
    internal static void Counter(ModelLoader l, StatCounter? c, MT.StatCounter? m)
    {
        if (c is null || m is null)
        {
            return;
        }
        if (!l.TryGet(m, out StatCounter _))
        {
            l.Add(m, c);
        }
        Volatile.Write(ref c._count, m.count.value);
    }

    /// <summary>Sets c to the saved counter map m.</summary>
    internal static void CounterMap(ModelLoader l, IntegralStatCounterMap? c, MT.IntegralStatCounterMap? m)
    {
        if (c is null || m is null)
        {
            return;
        }
        if (!l.TryGet(m, out IntegralStatCounterMap _))
        {
            l.Add(m, c);
        }
        if (m.counterMap is null)
        {
            return;
        }
        foreach ((ulong k, MT.StatCounter? v) in m.counterMap)
        {
            c.Increment(k);
            c.Get(k, out StatCounter? live);
            Counter(l, live, v);
        }
    }
}

/// <summary>The load side of the netstack state model.</summary>
public static partial class TcpipLoad
{
    private static readonly AsyncLocal<Func<MonotonicTime, IClock>?> s_clockFactory = new();

    /// <summary>
    /// Makes the clock of a loaded stack from its saved monotonic offset; the
    /// default is the host clock. Tests that save stacks with a manual clock
    /// set it for the loads they run.
    /// </summary>
    public static Func<MonotonicTime, IClock>? ClockFactory
    {
        get => s_clockFactory.Value;
        set => s_clockFactory.Value = value;
    }

    internal static Address Addr(in MT.Address a)
    {
        var raw = default(Array16);
        a.addr.AsSpan().CopyTo(raw);
        return new Address(raw, (int)a.length);
    }

    internal static AddressMask Mask(in MT.AddressMask a)
    {
        var raw = default(Array16);
        a.mask.AsSpan().CopyTo(raw);
        return new AddressMask(raw, (int)a.length);
    }

    internal static Gvx.Tcpip.Subnet Subnet(in MT.Subnet s) => new(Addr(s.address), Mask(s.mask));

    internal static MonotonicTime Mono(in MT.MonotonicTime t) => MonotonicTime.FromNanoseconds(t.nanoseconds);

    internal static Gvx.Tcpip.Route Route(MT.Route r) => new()
    {
        RouteAttrs = new RouteAttrs
        {
            Table = r.RouteAttrs.Table,
            Metric = r.RouteAttrs.Metric,
            Protocol = r.RouteAttrs.Protocol,
            Scope = r.RouteAttrs.Scope,
            ScopeSet = r.RouteAttrs.ScopeSet,
            Type = (RouteType)r.RouteAttrs.Type,
            TOS = r.RouteAttrs.TOS,
            Flags = r.RouteAttrs.Flags,
        },
        Destination = Subnet(r.Destination),
        Gateway = Addr(r.Gateway),
        NIC = (NICID)r.NIC,
        SourceHint = Addr(r.SourceHint),
        MTU = r.MTU,
    };

    internal static IClock Clock(ModelLoader l, object? m)
    {
        if (m is StateModel.Sentry.Kernel.Timekeeper tkm)
        {
            // Go's runsc gives its stacks the Timekeeper as their clock.
            return Kernel.TimekeeperTcpipClock.Of(Kernel.Timekeeper.Load(l, tkm, null)!);
        }
        if (m is not MT.HostClock c)
        {
            throw new StateException($"netstack clock {m?.GetType().FullName ?? "nil"} is not restored by the port");
        }
        if (l.TryGet(c, out IClock live))
        {
            return live;
        }
        MonotonicTime offset = Mono(c.monotonicOffset);
        return l.Add(c, ClockFactory?.Invoke(offset) ?? StdClock.WithOffset(offset));
    }

    internal static NUDConfigurations Nud(in MS.NUDConfigurations c) => new()
    {
        BaseReachableTime = new Duration(c.BaseReachableTime),
        LearnBaseReachableTime = c.LearnBaseReachableTime,
        MinRandomFactor = c.MinRandomFactor,
        MaxRandomFactor = c.MaxRandomFactor,
        RetransmitTimer = new Duration(c.RetransmitTimer),
        LearnRetransmitTimer = c.LearnRetransmitTimer,
        DelayFirstProbeTime = new Duration(c.DelayFirstProbeTime),
        MaxMulticastProbes = c.MaxMulticastProbes,
        MaxUnicastProbes = c.MaxUnicastProbes,
        MaxAnycastDelayTime = new Duration(c.MaxAnycastDelayTime),
        MaxReachabilityConfirmations = c.MaxReachabilityConfirmations,
    };

    internal static DADConfigurations Dad(in MS.DADConfigurations c) => new()
    {
        DupAddrDetectTransmits = c.DupAddrDetectTransmits,
        RetransmitTimer = new Duration(c.RetransmitTimer),
    };

    internal static Gvx.Tcpip.Network.Ipv6.NDPConfigurations NdpConfigs(in M6.NDPConfigurations c) => new()
    {
        MaxRtrSolicitations = c.MaxRtrSolicitations,
        RtrSolicitationInterval = new Duration(c.RtrSolicitationInterval),
        MaxRtrSolicitationDelay = new Duration(c.MaxRtrSolicitationDelay),
        HandleRAs = (Gvx.Tcpip.Network.Ipv6.HandleRAsConfiguration)c.HandleRAs,
        DiscoverDefaultRouters = c.DiscoverDefaultRouters,
        DiscoverMoreSpecificRoutes = c.DiscoverMoreSpecificRoutes,
        DiscoverOnLinkPrefixes = c.DiscoverOnLinkPrefixes,
        AutoGenGlobalAddresses = c.AutoGenGlobalAddresses,
        AutoGenAddressConflictRetries = c.AutoGenAddressConflictRetries,
        AutoGenTempGlobalAddresses = c.AutoGenTempGlobalAddresses,
        MaxTempAddrValidLifetime = new Duration(c.MaxTempAddrValidLifetime),
        MaxTempAddrPreferredLifetime = new Duration(c.MaxTempAddrPreferredLifetime),
        RegenAdvanceDuration = new Duration(c.RegenAdvanceDuration),
    };

    /// <summary>Loads a tcpip stack (Go: the stack's stateify load and afterLoad).</summary>
    internal static TcpipStack Stack(ModelLoader l, MS.Stack m)
    {
        if (l.TryGet(m, out TcpipStack live))
        {
            return live;
        }
        var opts = new Options
        {
            Clock = Clock(l, m.clock),
            HandleLocal = m.handleLocal,
            NUDConfigs = Nud(m.nudConfigs),
            NUDDisp = m.nudDisp is null ? null : throw new StateException("NUD dispatchers are not restored by the port"),
            AllowPacketEndpointWrite = m.packetEndpointWriteSupported,
            ClockResolution = new Duration(m.clockResolution),
            RawFactory = m.rawFactory switch
            {
                null => null,
                MRaw.EndpointFactory => new Gvx.Tcpip.Transport.Raw.EndpointFactory(),
                _ => throw new StateException($"raw factory {m.rawFactory.GetType().FullName} is not restored by the port"),
            },
        };
        var netProtos = new List<NetworkProtocolFactory>();
        // The order of the protocols of runsc's stacks.
        foreach (object? p in (m.networkProtocols ?? []).OrderBy(kv => kv.Key == 0x86dd ? 1 : kv.Key == 0x0806 ? 2 : 0).Select(kv => kv.Value))
        {
            netProtos.Add(p switch
            {
                M4.Protocol p4 => Gvx.Tcpip.Network.Ipv4.Ipv4.NewProtocolWithOptions(new Gvx.Tcpip.Network.Ipv4.Options
                {
                    IGMP = new Gvx.Tcpip.Network.Ipv4.IGMPOptions { Enabled = p4.options.IGMP.Enabled },
                    AllowExternalLoopbackTraffic = p4.options.AllowExternalLoopbackTraffic,
                }),
                M6.Protocol p6 => Gvx.Tcpip.Network.Ipv6.Ipv6.NewProtocolWithOptions(Ipv6Options(p6.options)),
                MArp.Protocol pa => Gvx.Tcpip.Network.Arp.Arp.NewProtocolWithOptions(new Gvx.Tcpip.Network.Arp.Options { DADConfigs = Dad(pa.options.DADConfigs) }),
                _ => throw new StateException($"network protocol {p?.GetType().FullName} is not restored by the port"),
            });
        }
        opts.NetworkProtocols = [.. netProtos];
        var transProtos = new List<TransportProtocolFactory>();
        foreach ((uint _, MS.TransportProtocolState? ps) in (m.transportProtocols ?? []).OrderBy(kv => kv.Key))
        {
            transProtos.Add(ps?.proto switch
            {
                MTcp.Protocol t => Gvx.Tcpip.Transport.Tcp.Tcp.NewProtocolWithProcessors(Ldr(t.congestionControl), null, t.dispatcher.processors.Length),
                MUdp.Protocol => Gvx.Tcpip.Transport.Udp.Udp.NewProtocol,
                MIcmp.Protocol { number: 1 } => Gvx.Tcpip.Transport.Icmp.Icmp.NewProtocol4,
                MIcmp.Protocol { number: 58 } => Gvx.Tcpip.Transport.Icmp.Icmp.NewProtocol6,
                _ => throw new StateException($"transport protocol {ps?.proto?.GetType().FullName} is not restored by the port"),
            });
        }
        opts.TransportProtocols = [.. transProtos];
        TcpipStack st = TcpipStack.New(opts);
        l.Add(m, st);
        // Go: afterLoad (ensureRNG); the stack restarts its protocols in Restore.
        st.AfterLoad();

        st.SeedValue = m.seed;
        st._tsOffsetSecret = m.tsOffsetSecret;
        st._sendBufferSize = (m.sendBufferSize.Min, m.sendBufferSize.Default, m.sendBufferSize.Max);
        st._receiveBufferSize = (m.receiveBufferSize.Min, m.receiveBufferSize.Default, m.receiveBufferSize.Max);
        st._tcpInvalidRateLimit = new Duration(m.tcpInvalidRateLimit);
        st.ExternalNetworkingDisabled = m.externalNetworkingDisabled;
        st.AllowConnectedOnSave = m.allowConnectedOnSave;
        st._defaultForwardingEnabled.Clear();
        foreach (uint p in (m.defaultForwardingEnabled ?? []).Keys)
        {
            st._defaultForwardingEnabled.Add((NetworkProtocolNumber)p);
        }
        st._defaultDisabledNetworkProtocols.Clear();
        foreach (uint p in (m.defaultDisabledNetworkProtocols ?? []).Keys)
        {
            st._defaultDisabledNetworkProtocols.Add((NetworkProtocolNumber)p);
        }
        if (m.globalDisabledNetworkProtocols is { Count: > 0 })
        {
            throw new StateException("globally disabled network protocols are not restored by the port");
        }
        if (m.fibRules.rules4.Length != 0 || m.fibRules.rules6.Length != 0)
        {
            throw new StateException("FIB policy rules are not restored by the port");
        }
        st._hostAddrGen = (long)m.fib.hostAddrGen.value;
        st.RouteGen = (long)m.fib.routeGen.value;
        st.NicGen = (long)m.fib.nicGen.value;
        st._nftablesConfigured.Store(ModelLoader.B(m.nftablesConfigured));
        TcpipStatsModel.Load(l, st.StatsValue, m.stats);
        LoadNeighborTable(st.NeighborTables._ipv4, m.neighborTables.ipv4);
        LoadNeighborTable(st.NeighborTables._ipv6, m.neighborTables.ipv6);
        if (m.icmpRateLimiter is { } rl)
        {
            l.Add(rl, st._icmpRateLimiter);
            st._icmpRateLimiter.SetLimit(rl.limit);
            st._icmpRateLimiter.SetBurst(rl.burst);
        }
        if (m.PortManager is { } pm)
        {
            LoadPorts(l, st.PortManager, pm);
        }
        if (m.extState is { } ext)
        {
            if (ext.values is { } values)
            {
                st._extValues = [];
                foreach ((ByteString key, object? val) in values)
                {
                    st._extValues[ModelLoader.Str(key)] = ExtValue(l, ModelLoader.Str(key), val);
                }
            }
            if (ext.hasBridgeNetfilter)
            {
                st.SetBridgeNetfilter(Gvx.Tcpip.Header.Header.IPv4ProtocolNumber, ext.bridgeIPv4);
                st.SetBridgeNetfilter(Gvx.Tcpip.Header.Header.IPv6ProtocolNumber, ext.bridgeIPv6);
            }
        }
        if (m.cleanupEndpoints is { Count: > 0 } || m.restoredEndpoints.Length != 0)
        {
            throw new StateException("netstack transport endpoints are not restored by the port");
        }
        if (m.resumableEndpoints.Length != 0)
        {
            l.Late(() => st.ResumableEndpoints.AddRange(TcpipTcpLoad.Ifaces<IResumableEndpoint>(l, m.resumableEndpoints)));
        }
        if (m.demux is { } d)
        {
            l.Add(d, st.Demux);
            l.Late(() => TcpipEndpointLoad.Demux(l, st.Demux, d));
        }
        LoadProtocols(l, st, m);

        // Go's ResetConfig drops every preserved NIC that is not virtual, and
        // Kernel.LoadFrom calls it before anything reads them. Stack.Restore
        // adds the virtual ones back to the stack.
        foreach ((int id, MS.Nic? n) in m.preservedNICs ?? [])
        {
            if (n is not null && (!n.kind.IsEmpty || n.NetworkLinkEndpoint is not MLoop.Endpoint))
            {
                st.PreservedNICs[(NICID)id] = Nic(l, st, n);
            }
        }
        if (m.preservedRoutes.Length != 0)
        {
            st.PreservedRoutes = [.. m.preservedRoutes.Span.ToArray().Select(r => Route(r))];
        }
        return st;
    }

    private static string Ldr(Gvx.ByteString s) => ModelLoader.Str(s);

    private static Gvx.Tcpip.Network.Ipv6.Options Ipv6Options(in M6.Options o)
    {
        if (o.NDPDisp is not null)
        {
            throw new StateException("NDP dispatchers are not restored by the port");
        }
        return new Gvx.Tcpip.Network.Ipv6.Options
        {
            NDPConfigs = NdpConfigs(o.NDPConfigs),
            AutoGenLinkLocal = o.AutoGenLinkLocal,
            OpaqueIIDOpts = new Gvx.Tcpip.Network.Ipv6.OpaqueInterfaceIdentifierOptions
            {
                SecretKey = o.OpaqueIIDOpts.SecretKey.Array is null ? null : o.OpaqueIIDOpts.SecretKey.Span.ToArray(),
            },
            TempIIDSeed = o.TempIIDSeed.Array is null ? null : o.TempIIDSeed.Span.ToArray(),
            MLD = new Gvx.Tcpip.Network.Ipv6.MLDOptions { Enabled = o.MLD.Enabled },
            DADConfigs = Dad(o.DADConfigs),
            AllowExternalLoopbackTraffic = o.AllowExternalLoopbackTraffic,
        };
    }

    // The live stack extension value of a model (see TcpipSave.ExtValue).
    private static object ExtValue(ModelLoader l, string key, object? m)
    {
        switch (m)
        {
            case M4.MartianLoopbackState mm:
            {
                if (l.TryGet(mm, out Gvx.Tcpip.Network.Ipv4.Endpoint.MartianLoopbackState live))
                {
                    return live;
                }
                live = l.Add(mm, new Gvx.Tcpip.Network.Ipv4.Endpoint.MartianLoopbackState());
                if (mm.enabled is not null)
                {
                    foreach ((int id, bool on) in mm.enabled)
                    {
                        live.Enabled[(NICID)id] = on;
                    }
                }
                return live;
            }
            case MT.TCPKeepaliveDefaultsOption km:
                return l.TryGet(km, out TCPKeepaliveDefaultsOption ka) ? ka
                    : l.Add(km, new TCPKeepaliveDefaultsOption { Idle = new Duration(km.Idle), Interval = new Duration(km.Interval), Count = km.Count });
            default:
                throw new StateException($"stack extension value {GoText.Quote(key)} ({m?.GetType().FullName ?? "nil"}) is not restored by the port");
        }
    }

    private static void LoadNeighborTable(Gvx.Tcpip.Stack.NeighborTable t, in MS.NeighborTable m)
    {
        lock (t.AllocMu)
        {
            t.Thresholds = m.thresholds is { } th ? new NeighborGCThresholds { Thresh1 = th.Thresh1, Thresh2 = th.Thresh2, Thresh3 = th.Thresh3 } : null;
            t._lastFlush = Mono(m.lastFlush);
        }
    }

    private static void LoadPorts(ModelLoader l, PortManager pm, MPorts.PortManager m)
    {
        l.Add(m, pm);
        pm._mu.Lock();
        try
        {
            pm._allocatedPorts.Clear();
            foreach ((MPorts.PortDescriptor d, var byAddr) in m.allocatedPorts ?? [])
            {
                var la = new Dictionary<Address, Dictionary<NICID, Dictionary<Gvx.Tcpip.Ports.Destination, FlagCounter>>>();
                foreach ((MT.Address a, var byNIC) in byAddr ?? [])
                {
                    var ln = new Dictionary<NICID, Dictionary<Gvx.Tcpip.Ports.Destination, FlagCounter>>();
                    foreach ((int nic, var byDest) in byNIC ?? [])
                    {
                        var ld = new Dictionary<Gvx.Tcpip.Ports.Destination, FlagCounter>();
                        foreach ((MPorts.Destination dst, MPorts.FlagCounter fc) in byDest ?? [])
                        {
                            var c = default(FlagCounter);
                            for (int i = 0; i < fc.refs.Length; i++)
                            {
                                c._refs[i] = (int)fc.refs[i];
                            }
                            ld[new Gvx.Tcpip.Ports.Destination(Addr(dst.addr), dst.port)] = c;
                        }
                        ln[(NICID)nic] = ld;
                    }
                    la[Addr(a)] = ln;
                }
                pm._allocatedPorts[new Gvx.Tcpip.Ports.PortDescriptor((NetworkProtocolNumber)d.network, (TransportProtocolNumber)d.transport, d.port)] = la;
            }
        }
        finally
        {
            pm._mu.Unlock();
        }
        pm._ephemeralMu.Lock();
        pm._firstEphemeral = m.firstEphemeral;
        pm._numEphemeral = m.numEphemeral;
        pm._ephemeralMu.Unlock();
    }

    private static void LoadProtocols(ModelLoader l, TcpipStack st, MS.Stack m)
    {
        foreach ((uint n, object? p) in m.networkProtocols ?? [])
        {
            INetworkProtocol live = st.NetworkProtocols[(NetworkProtocolNumber)n];
            switch (p)
            {
                case M4.Protocol p4:
                {
                    var v4 = (Gvx.Tcpip.Network.Ipv4.Protocol)live;
                    l.Add(p4, v4);
                    lock (v4._mu)
                    {
                        v4._icmpRateLimitedTypes.Clear();
                        foreach (byte t in (p4.icmpRateLimitedTypes ?? []).Keys)
                        {
                            v4._icmpRateLimitedTypes.Add((Gvx.Tcpip.Header.ICMPv4Type)t);
                        }
                    }
                    v4._defaultTTL.Store(p4.defaultTTL.value);
                    v4.AllowExternalLoopbackTraffic.Store(ModelLoader.B(p4.allowExternalLoopbackTraffic));
                    CheckProtocolState(l, p4.fragmentation, v4.Fragmentation, p4.multicastRouteTable, p4.multicastForwardingDisp);
                    break;
                }
                case M6.Protocol p6:
                {
                    var v6 = (Gvx.Tcpip.Network.Ipv6.Protocol)live;
                    l.Add(p6, v6);
                    lock (v6._mu)
                    {
                        v6._icmpRateLimitedTypes.Clear();
                        foreach (byte t in (p6.mu.icmpRateLimitedTypes ?? []).Keys)
                        {
                            v6._icmpRateLimitedTypes.Add((Gvx.Tcpip.Header.ICMPv6Type)t);
                        }
                    }
                    v6._defaultTTL.Store(p6.defaultTTL.value);
                    if (p6.icmpRateLimiter is not null)
                    {
                        throw new StateException("IPv6 protocol ICMP rate limiters are not restored by the port");
                    }
                    CheckProtocolState(l, p6.fragmentation, v6.Fragmentation, p6.multicastRouteTable, p6.mu.multicastForwardingDisp);
                    break;
                }
                case MArp.Protocol pa:
                    l.Add(pa, live);
                    break;
            }
        }
        foreach ((uint n, MS.TransportProtocolState? ps) in m.transportProtocols ?? [])
        {
            TransportProtocolState live = st.TransportProtocols[(TransportProtocolNumber)n];
            if (ps is null)
            {
                continue;
            }
            l.Add(ps, live);
            switch (ps.proto)
            {
                case MTcp.Protocol t:
                {
                    var tcp = (Gvx.Tcpip.Transport.Tcp.TcpProtocol)live.Proto;
                    l.Add(t, tcp);
                    tcp._mu.Lock();
                    try
                    {
                        tcp._sackEnabled = t.sackEnabled;
                        tcp._recovery = t.recovery;
                        tcp._delayEnabled = t.delayEnabled;
                        tcp._alwaysUseSynCookies = t.alwaysUseSynCookies;
                        tcp._sendBufferSize = (t.sendBufferSize.Min, t.sendBufferSize.Default, t.sendBufferSize.Max);
                        tcp._recvBufferSize = (t.recvBufferSize.Min, t.recvBufferSize.Default, t.recvBufferSize.Max);
                        tcp._congestionControl = Ldr(t.congestionControl);
                        string[] avail = t.availableCongestionControl.Span.ToArray().Select(Ldr).ToArray();
                        if (!avail.SequenceEqual(tcp._availableCongestionControl))
                        {
                            throw new StateException("TCP congestion control algorithms differ from the port's");
                        }
                        tcp._moderateReceiveBuffer = t.moderateReceiveBuffer;
                        tcp._delayedACK = t.delayedACK;
                        tcp._lingerTimeout = new Duration(t.lingerTimeout);
                        tcp._timeWaitTimeout = new Duration(t.timeWaitTimeout);
                        tcp._timeWaitReuse = t.timeWaitReuse;
                        tcp._minRTO = new Duration(t.minRTO);
                        tcp._maxRTO = new Duration(t.maxRTO);
                        tcp._maxRetries = t.maxRetries;
                        tcp._synRetries = t.synRetries;
                    }
                    finally
                    {
                        tcp._mu.Unlock();
                    }
                    tcp.Dispatcher.LoadState(t.dispatcher.processors.Length, t.dispatcher.hasher.seed, t.dispatcher.paused, t.dispatcher.closed);
                    break;
                }
                case MUdp.Protocol or MIcmp.Protocol:
                    l.Add(ps.proto, live.Proto);
                    break;
            }
        }
    }

    // The fragmentation and multicast route state of a loaded protocol, which
    // the port does not restore beyond what a new protocol holds.
    private static void CheckProtocolState(ModelLoader l, MFragAlias? f, Gvx.Tcpip.Network.Internal.Fragmentation.Fragmentation live,
        in MMcAlias rt, object? disp)
    {
        if (f is not null)
        {
            l.Add(f, live);
            if (f.reassemblers is { Count: > 0 })
            {
                throw new StateException("IP reassembly is not restored by the port");
            }
        }
        if (rt.installedRoutes is { Count: > 0 } || rt.pendingRoutes is { Count: > 0 })
        {
            throw new StateException("multicast routes are not restored by the port");
        }
        if (disp is not null)
        {
            throw new StateException("multicast forwarding dispatchers are not restored by the port");
        }
    }
}
