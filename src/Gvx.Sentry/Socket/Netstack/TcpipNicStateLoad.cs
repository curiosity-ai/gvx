// Loads the virtual NICs that a checkpoint preserves (Go: the stateify load
// of pkg/tcpip/stack.nic and of the network endpoints of pkg/tcpip/network,
// which Stack.Restore puts back into the stack).
//
// Go decodes the NIC and its endpoints in place. The port builds a NIC for
// the loaded link with the saved name, kind, and MTUs, which makes fresh IPv4,
// IPv6, and ARP endpoints, and then sets their saved counters, flags,
// addresses, and protocol state. Stack.Restore then adds the NIC to the stack
// and restarts its endpoints, as Go's does.

using Gvx.Sentry.StateModel;
using Gvx.State;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using M4 = Gvx.Sentry.StateModel.Tcpip.Network.Ipv4;
using M6 = Gvx.Sentry.StateModel.Tcpip.Network.Ipv6;
using MArp = Gvx.Sentry.StateModel.Tcpip.Network.Arp;
using MIp = Gvx.Sentry.StateModel.Tcpip.Network.Internal.Ip;
using MS = Gvx.Sentry.StateModel.Tcpip.Stack;
using MT = Gvx.Sentry.StateModel.Tcpip;
using Duration = Gvx.Time.Duration;
using TcpipStack = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Sentry.Socket.Netstack;

public static partial class TcpipLoad
{
    /// <summary>
    /// The NIC of a preserved virtual link, not yet in the stack's NIC table;
    /// Stack.Restore adds it.
    /// </summary>
    internal static Nic Nic(ModelLoader l, TcpipStack st, MS.Nic m)
    {
        if (l.TryGet(m, out Nic live))
        {
            return live;
        }
        if (m.context is not null)
        {
            throw new StateException("NIC contexts are not restored by the port");
        }
        if (m.Primary is not null)
        {
            throw new StateException("enslaved NICs are not restored by the port");
        }
        if (ModelLoad.Iface(l, m.NetworkLinkEndpoint) is not ILinkEndpoint link)
        {
            throw new StateException($"the link endpoint {m.NetworkLinkEndpoint?.GetType().FullName ?? "nil"} of NIC {m.id} is not restored by the port");
        }
        if (m.qDisc is not MS.DelegatingQueueingDiscipline)
        {
            throw new StateException($"the queueing discipline {m.qDisc?.GetType().FullName ?? "nil"} of NIC {m.id} is not restored by the port");
        }
        var opts = new NICOptions
        {
            Name = Ldr(m.name),
            Kind = Ldr(m.kind),
            MinMTU = m.minMTU,
            MaxMTU = m.maxMTU,
            Multicast = m.multicast,
            Disabled = ModelLoader.B(m.adminDown),
            DeliverLinkPackets = m.deliverLinkPackets,
            EnableExperimentIPOption = m.experimentIPOptionEnabled,
            AllowExternalIPv4LoopbackTraffic = m.allowExternalIPv4LoopbackTraffic,
        };
        live = l.Add(m, st.WithoutRandomDraws(() => new Nic(st, (NICID)m.id, link, opts)));
        if (m.qDisc is { } q)
        {
            l.Add(q, live._qDisc);
        }
        live._enabled.Store(ModelLoader.B(m.enabled));
        live._spoofing.Store(ModelLoader.B(m.spoofing));
        live._promiscuous.Store(ModelLoader.B(m.promiscuous));
        TcpipStatsModel.Load(l, live.LocalStats, m.stats.local);
        live._disabledNetworkProtocols.Clear();
        foreach (uint p in m.disabledNetworkProtocols.Span)
        {
            live._disabledNetworkProtocols.Add((NetworkProtocolNumber)p);
        }
        LinkResolvers(l, live, m);
        foreach ((uint proto, object? epm) in m.networkEndpoints ?? [])
        {
            if (!live.NetworkEndpoints.TryGetValue((NetworkProtocolNumber)proto, out INetworkEndpoint? ep))
            {
                throw new StateException($"NIC {m.id} has no endpoint of network protocol {proto}");
            }
            switch (epm)
            {
                case M4.Endpoint e4 when ep is Gvx.Tcpip.Network.Ipv4.Endpoint l4:
                    Ipv4Endpoint(l, l4, e4);
                    break;
                case M6.Endpoint e6 when ep is Gvx.Tcpip.Network.Ipv6.Endpoint l6:
                    Ipv6Endpoint(l, l6, e6);
                    break;
                case MArp.Endpoint ea when ep is Gvx.Tcpip.Network.Arp.Endpoint la:
                    ArpEndpoint(l, la, ea);
                    break;
                default:
                    throw new StateException($"network endpoint {epm?.GetType().FullName ?? "nil"} of NIC {m.id} is not restored by the port");
            }
        }
        return live;
    }

    // The neighbor caches of a loaded NIC; Stack.Restore starts the timers
    // of their entries again.
    private static void LinkResolvers(ModelLoader l, Nic n, MS.Nic m)
    {
        foreach ((uint proto, MS.LinkResolver? rm) in m.linkAddrResolvers ?? [])
        {
            if (rm is null)
            {
                continue;
            }
            if (!n.LinkAddrResolvers.TryGetValue((NetworkProtocolNumber)proto, out LinkResolver? r))
            {
                throw new StateException($"NIC {m.id} has no link address resolver of network protocol {proto}");
            }
            l.Add(rm, r);
            NeighborCache c = r.Neigh;
            l.Add(rm.neigh, c);
            if (rm.neigh.state is { } sm)
            {
                l.Add(sm, c.State);
                c.State.LoadFields(Nud(sm.mu.config), new Duration(sm.mu.reachableTime), Mono(sm.mu.expiration),
                    new Duration(sm.mu.prevBaseReachableTime), sm.mu.prevMinRandomFactor, sm.mu.prevMaxRandomFactor);
            }
            c.Mu.Lock();
            try
            {
                c.Cache.Clear();
                c.Lru = default;
                foreach ((MT.Address a, MS.NeighborEntry_? em) in rm.neigh.mu.cache ?? [])
                {
                    if (em is not null)
                    {
                        c.Cache[Addr(a)] = LoadNeighborEntry(l, c, em);
                    }
                }
                for (MS.NeighborEntry_? em = rm.neigh.mu.dynamic.lru.head; em is not null; em = em.neighborEntryEntry.next)
                {
                    c.Lru.PushBack(LoadNeighborEntry(l, c, em));
                }
                c.DynamicCount = rm.neigh.mu.dynamic.count;
            }
            finally
            {
                c.Mu.Unlock();
            }
        }
    }

    private static NeighborCacheEntry LoadNeighborEntry(ModelLoader l, NeighborCache c, MS.NeighborEntry_ m)
    {
        if (l.TryGet(m, out NeighborCacheEntry live))
        {
            return live;
        }
        MS.NeighborEntry nm = m.mu.neigh;
        var state = (NeighborState)nm.State;
        live = l.Add(m, new NeighborCacheEntry(c, new NeighborEntry(Addr(nm.Addr), new LinkAddress(nm.LinkAddr.Span), state, Mono(nm.UpdatedAt)), c.State));
        live.IsRouter = m.mu.isRouter;
        live.LocalAddr = Addr(m.mu.localAddr);
        live.Timer = m.mu.timer.done is { } d ? new NudTimer { Done = d.Value } : null;
        // The packets that wait for the resolution; Stack.Restore queues
        // them on the NIC again.
        if (m.mu.pendingPackets.Length != 0)
        {
            live.PendingPackets = [];
            foreach (MS.PendingPacket pp in m.mu.pendingPackets.Span)
            {
                live.PendingPackets.Add((TcpipEndpointLoad.RouteInfoOf(pp.routeInfo),
                    TcpipEndpointLoad.Packet(l, pp.pkt) ?? throw new StateException("a nil packet waits for a neighbor")));
            }
        }
        return live;
    }

    private static void Ipv4Endpoint(ModelLoader l, Gvx.Tcpip.Network.Ipv4.Endpoint e, M4.Endpoint m)
    {
        l.Add(m, e);
        l.Add(m.igmp, e.Igmp);
        TcpipStatsModel.Load(l, e.Stats_.LocalStats.IP, m.stats.localStats.IP);
        TcpipStatsModel.Load(l, e.Stats_.LocalStats.IGMP, m.stats.localStats.IGMP);
        TcpipStatsModel.Load(l, e.Stats_.LocalStats.ICMP, m.stats.localStats.ICMP);
        e._enabled.Store(m.enabled.value);
        e._forwarding.Store(m.forwarding.value);
        e._multicastForwarding.Store(m.multicastForwarding.value);
        lock (e.Mu)
        {
            AddressableEndpointState(l, e._addressableEndpointState, m.addressableEndpointState);
            Gvx.Tcpip.Network.Ipv4.IgmpState g = e.Igmp;
            Gmp(l, g._genericMulticastProtocol, m.igmp.genericMulticastProtocol);
            g._mode = (Gvx.Tcpip.Network.Ipv4.IgmpProtocolMode)m.igmp.mode;
            LoadJob(l, g._igmpV1Job, m.igmp.igmpV1Job);
        }
    }

    private static void Ipv6Endpoint(ModelLoader l, Gvx.Tcpip.Network.Ipv6.Endpoint e, M6.Endpoint m)
    {
        l.Add(m, e);
        l.Add(m.mu.ndp, e._ndp);
        l.Add(m.mu.mld, e._mld);
        TcpipStatsModel.Load(l, e.Stats_.LocalStats.IP, m.stats.localStats.IP);
        TcpipStatsModel.Load(l, e.Stats_.LocalStats.ICMP, m.stats.localStats.ICMP);
        TcpipStatsModel.Counter(l, e.Stats_.LocalStats.UnhandledRouterAdvertisements, m.stats.localStats.UnhandledRouterAdvertisements);
        e._enabled.Store(m.enabled.value);
        e._forwarding.Store(m.forwarding.value);
        e._multicastForwarding.Store(m.multicastForwarding.value);
        lock (e.Mu)
        {
            AddressableEndpointState(l, e._addressableEndpointState, m.mu.addressableEndpointState);
            Gvx.Tcpip.Network.Ipv6.NdpState n = e._ndp;
            M6.NdpState mn = m.mu.ndp;
            if (mn.offLinkRoutes is { Count: > 0 } || mn.onLinkPrefixes is { Count: > 0 } || mn.slaacPrefixes is { Count: > 0 })
            {
                throw new StateException("NDP routes and prefixes are not restored by the port");
            }
            // A solicitation in progress starts again in Restore.
            if (mn.rtrSolicitTimer.done is { } rsDone)
            {
                var t = new Gvx.Tcpip.Network.Ipv6.RtrSolicitTimer();
                t.Done.Value = rsDone.Value;
                n._rtrSolicitTimer = t;
            }
            else
            {
                n._rtrSolicitTimer = null;
            }
            n.Configs = NdpConfigs(mn.configs);
            Dad(n.Dad, mn.dad);
            n._dhcpv6Configuration = (Gvx.Tcpip.Network.Ipv6.DHCPv6ConfigurationFromNDPRA)mn.dhcpv6Configuration;
            mn.temporaryIIDHistory.AsSpan().CopyTo(n._temporaryIIDHistory);
            n._temporaryAddressDesyncFactor = new Duration(mn.temporaryAddressDesyncFactor);
            Gmp(l, e._mld._genericMulticastProtocol, m.mu.mld.genericMulticastProtocol);
        }
        lock (e._dadMu)
        {
            Dad(e._dad, m.dad.mu.dad);
        }
    }

    private static void ArpEndpoint(ModelLoader l, Gvx.Tcpip.Network.Arp.Endpoint e, MArp.Endpoint m)
    {
        l.Add(m, e);
        e._enabled.Store(m.enabled.value);
        TcpipStatsModel.Load(l, e._localStats.ARP, m.stats.localStats.ARP);
        lock (e._mu)
        {
            Dad(e._dad, m.dad);
        }
    }

    // The addresses of a loaded endpoint (Go: AddressableEndpointState and its addressStates).
    private static void AddressableEndpointState(ModelLoader l, Gvx.Tcpip.Stack.AddressableEndpointState a, MS.AddressableEndpointState m)
    {
        l.Add(m, a);
        a._mu.Lock();
        try
        {
            a.Options = new AddressableEndpointStateOptions { HiddenWhileDisabled = m.options.HiddenWhileDisabled };
            a._endpoints.Clear();
            a._primary.Clear();
            foreach ((MT.Address addr, MS.AddressState? s) in m.endpoints ?? [])
            {
                if (s is not null)
                {
                    a._endpoints[Addr(addr)] = AddressState(l, a, s);
                }
            }
            foreach (MS.AddressState? s in m.primary.Span)
            {
                if (s is not null)
                {
                    a._primary.Add(AddressState(l, a, s));
                }
            }
            a.PrimaryCap = m.primary.Array is null ? 0 : m.primary.Capacity;
        }
        finally
        {
            a._mu.Unlock();
        }
    }

    private static AddressState AddressState(ModelLoader l, Gvx.Tcpip.Stack.AddressableEndpointState owner, MS.AddressState m)
    {
        if (l.TryGet(m, out AddressState live))
        {
            return live;
        }
        var prefix = new AddressWithPrefix(Addr(m.addr.Address), (int)m.addr.PrefixLen);
        live = l.Add(m, new AddressState(owner, prefix, m.temporary));
        live.Kind = (AddressKind)m.kind;
        live.ConfigTypeValue = (AddressConfigType)m.configType;
        live.LifetimesValue = new AddressLifetimes
        {
            Deprecated = m.lifetimes.Deprecated,
            PreferredUntil = Mono(m.lifetimes.PreferredUntil),
            ValidUntil = Mono(m.lifetimes.ValidUntil),
        };
        long refs = m.refs.refCount.value;
        if (refs > 0)
        {
            live.Refs.InitRefs(live);
            for (long i = 1; i < refs; i++)
            {
                live.Refs.IncRef(live);
            }
        }
        return live;
    }

    // The saved configuration of duplicate address detection; detection in
    // progress is not saved (TcpipSave.DadState).
    private static void Dad(Gvx.Tcpip.Network.Internal.Ip.DAD d, MIp.DAD m) => d._configs = Dad(m.configs);

    // The saved state of a multicast group protocol. A membership gets a new
    // report job, as Go's restore gives it; a scheduled report is not restored.
    private static void Gmp(ModelLoader l, Gvx.Tcpip.Network.Internal.Ip.GenericMulticastProtocolState g, MIp.GenericMulticastProtocolState m)
    {
        if (m.memberships is null)
        {
            g._memberships = null;
        }
        else
        {
            g._memberships ??= [];
            g._memberships.Clear();
            foreach ((MT.Address a, MIp.MulticastGroupState ms) in m.memberships)
            {
                Address addr = Addr(a);
                var st = new Gvx.Tcpip.Network.Internal.Ip.GenericMulticastProtocolState.GroupState
                {
                    Joins = ms.joins,
                    TransmissionLeft = ms.transmissionLeft,
                    LastToSendReport = ms.lastToSendReport,
                    DelayedReportJob = g.NewDelayedReportJob(addr),
                    QueriedIncludeSources = [.. (ms.queriedIncludeSources ?? []).Keys.Select(k => Addr(k))],
                    DeleteScheduled = ms.deleteScheduled,
                };
                LoadJob(l, st.DelayedReportJob, ms.delayedReportJob);
                g._memberships[addr] = st;
            }
        }
        g._robustnessVariable = m.robustnessVariable;
        g._queryInterval = new Duration(m.queryInterval);
        g._mode = (Gvx.Tcpip.Network.Internal.Ip.GenericMulticastProtocolState.ProtocolMode)m.mode;
        g._stateChangedReportV2TimerSet = m.stateChangedReportV2TimerSet;
    }

    // Gives a job of a loaded endpoint the instance a checkpoint saved, so a
    // save before Restore writes it again; Restore replaces the job or
    // schedules the instance again, as Go's does.
    private static void LoadJob(ModelLoader l, Job live, MT.Job? m)
    {
        if (m is null)
        {
            return;
        }
        l.Add(m, live);
        live.LoadInstance(Mono(m.instance.deadline), m.instance.done is { } d ? d.Value : null);
    }
}
