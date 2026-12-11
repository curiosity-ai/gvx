// Loads netstack transport endpoints from the checkpoint state model: the
// load side of TcpipEndpointStateSave.cs (Go: the stateify load code and
// afterLoad hooks of pkg/tcpip/transport/udp, raw, packet, and
// internal/network, and the demuxer's endpoint tables). Each endpoint
// registers with its stack as Go's afterLoad does, and Stack.Restore calls
// its Restore, which reconnects its routes and thaws it.

using Gvx.Sentry.StateModel;
using Gvx.State;
using Gvx.Tcpip;
using Gvx.Tcpip.Ports;
using Gvx.Tcpip.Stack;
using MNet = Gvx.Sentry.StateModel.Tcpip.Transport.Internal.Network;
using MPkt = Gvx.Sentry.StateModel.Tcpip.Transport.Packet;
using MPorts = Gvx.Sentry.StateModel.Tcpip.Ports;
using MRaw = Gvx.Sentry.StateModel.Tcpip.Transport.Raw;
using MS = Gvx.Sentry.StateModel.Tcpip.Stack;
using MT = Gvx.Sentry.StateModel.Tcpip;
using MUdp = Gvx.Sentry.StateModel.Tcpip.Transport.Udp;
using TcpipStack = Gvx.Tcpip.Stack.Stack;
using TransportState = Gvx.Sentry.Socket.Unix.Transport.TransportState;

namespace Gvx.Sentry.Socket.Netstack;

/// <summary>The load side of the netstack endpoint state model.</summary>
internal static class TcpipEndpointLoad
{
    /// <summary>The live endpoint of a model that a Go interface holds, or null when m is not one.</summary>
    internal static object? Iface(ModelLoader l, object m) => m switch
    {
        MUdp.Endpoint e => Udp(l, e),
        MRaw.Endpoint e => Raw(l, e),
        MPkt.Endpoint e => Packet(l, e),
        Gvx.Sentry.StateModel.Tcpip.Transport.Tcp.Endpoint e => TcpipTcpLoad.Endpoint(l, e),
        _ => null,
    };

    internal static FullAddress Full(in MT.FullAddress a) => new()
    {
        NIC = (NICID)a.NIC,
        Addr = TcpipLoad.Addr(a.Addr),
        Port = a.Port,
        LinkAddr = new LinkAddress(a.LinkAddr.Span),
    };

    internal static IPPacketInfo PacketInfo(in MT.IPPacketInfo p) => new()
    {
        NIC = (NICID)p.NIC,
        LocalAddr = TcpipLoad.Addr(p.LocalAddr),
        DestinationAddr = TcpipLoad.Addr(p.DestinationAddr),
    };

    internal static TransportEndpointID Id(in MS.TransportEndpointID id) =>
        new(id.LocalPort, TcpipLoad.Addr(id.LocalAddress), id.RemotePort, TcpipLoad.Addr(id.RemoteAddress));

    internal static Flags PortFlags(in MPorts.Flags f) => new() { MostRecent = f.MostRecent, LoadBalanced = f.LoadBalanced, TupleOnly = f.TupleOnly };

    private static void Counter(ModelLoader l, StatCounter c, MT.StatCounter m) => TcpipStatsModel.Counter(l, c, m);

    private static void Stats(ModelLoader l, TransportEndpointStats st, MT.TransportEndpointStats m)
    {
        Counter(l, st.PacketsReceived, m.PacketsReceived);
        Counter(l, st.PacketsSent, m.PacketsSent);
        Counter(l, st.ReceiveErrors.ReceiveBufferOverflow, m.ReceiveErrors.ReceiveBufferOverflow);
        Counter(l, st.ReceiveErrors.MalformedPacketsReceived, m.ReceiveErrors.MalformedPacketsReceived);
        Counter(l, st.ReceiveErrors.ClosedReceiver, m.ReceiveErrors.ClosedReceiver);
        Counter(l, st.ReceiveErrors.ChecksumErrors, m.ReceiveErrors.ChecksumErrors);
        Counter(l, st.ReadErrors.ReadClosed, m.ReadErrors.ReadClosed);
        Counter(l, st.ReadErrors.InvalidEndpointState, m.ReadErrors.InvalidEndpointState);
        Counter(l, st.ReadErrors.NotConnected, m.ReadErrors.NotConnected);
        Counter(l, st.SendErrors.SendToNetworkFailed, m.SendErrors.SendToNetworkFailed);
        Counter(l, st.SendErrors.NoRoute, m.SendErrors.NoRoute);
        Counter(l, st.WriteErrors.WriteClosed, m.WriteErrors.WriteClosed);
        Counter(l, st.WriteErrors.InvalidEndpointState, m.WriteErrors.InvalidEndpointState);
        Counter(l, st.WriteErrors.InvalidArgs, m.WriteErrors.InvalidArgs);
    }

    internal static void Options(ModelLoader l, SocketOptions o, MT.SocketOptions m)
    {
        l.Add(m, o);
        o.LoadState(Gvx.Sentry.Socket.Unix.Transport.SocketOptionsModel.State(m));
    }

    private static void Net(ModelLoader l, Gvx.Tcpip.Transport.Internal.Network.Endpoint n, in MNet.Endpoint m)
    {
        n.Mu.Lock();
        try
        {
            n._netProto = (NetworkProtocolNumber)m.netProto;
            n.TransProto = (TransportProtocolNumber)m.transProto;
            n._wasBound = m.wasBound;
            n.Owner = (IPacketOwner?)ModelLoad.Iface(l, m.owner);
            n._writeShutdown = m.writeShutdown;
            n._effectiveNetProto = (NetworkProtocolNumber)m.effectiveNetProto;
            n._multicastMemberships = [];
            foreach (MNet.MulticastMembership mm in (m.multicastMemberships ?? []).Keys)
            {
                n._multicastMemberships.Add(new Gvx.Tcpip.Transport.Internal.Network.MulticastMembership((NICID)mm.nicID, TcpipLoad.Addr(mm.multicastAddr)));
            }
            n._ipv4TTL = m.ipv4TTL;
            n._ipv6HopLimit = m.ipv6HopLimit;
            n._multicastTTL = m.multicastTTL;
            n._multicastAddr = TcpipLoad.Addr(m.multicastAddr);
            n._multicastNICID = (NICID)m.multicastNICID;
            n._ipv6MulticastNICID = (NICID)m.ipv6MulticastNICID;
            n._ipv4TOS = m.ipv4TOS;
            n._ipv6TClass = m.ipv6TClass;
            n._pmtud = (PMTUDStrategy)m.pmtud;
            n._infoMu.Lock();
            n._info = new TransportEndpointInfo
            {
                NetProto = (NetworkProtocolNumber)m.info.NetProto,
                TransProto = (TransportProtocolNumber)m.info.TransProto,
                ID = Id(m.info.ID),
                BindNICID = (NICID)m.info.BindNICID,
                BindAddr = TcpipLoad.Addr(m.info.BindAddr),
                RegisterNICID = (NICID)m.info.RegisterNICID,
            };
            n._infoMu.Unlock();
            n._state = m.state.value;
        }
        finally
        {
            n.Mu.Unlock();
        }
    }

    /// <summary>The route information of a model (Go: stack.RouteInfo).</summary>
    internal static RouteInfo RouteInfoOf(in MS.RouteInfo m) => new()
    {
        RemoteAddress = TcpipLoad.Addr(m.routeInfo.RemoteAddress),
        LocalAddress = TcpipLoad.Addr(m.routeInfo.LocalAddress),
        LocalLinkAddress = new LinkAddress(m.routeInfo.LocalLinkAddress.Span),
        NextHop = TcpipLoad.Addr(m.routeInfo.NextHop),
        NetProto = (NetworkProtocolNumber)m.routeInfo.NetProto,
        Loop = (PacketLooping)m.routeInfo.Loop,
        RemoteLinkAddress = new LinkAddress(m.RemoteLinkAddress.Span),
    };

    /// <summary>The live packet buffer of a model.</summary>
    internal static PacketBuffer? Packet(ModelLoader l, MS.PacketBuffer? m)
    {
        if (m is null)
        {
            return null;
        }
        if (l.TryGet(m, out PacketBuffer live))
        {
            return live;
        }
        if (m.tuple is not null)
        {
            throw new StateException("packets with conntrack tuples are not restored by the port");
        }
        if (m.packetBufferRefs.refCount.value != 1)
        {
            throw new StateException("shared packets are not restored by the port");
        }
        PacketBuffer p = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(m.buf.data.Span) });
        l.Add(m, p);
        p._reserved = (int)m.reserved;
        p._pushed = (int)m.pushed;
        p._consumed = (int)m.consumed;
        for (int i = 0; i < m.headers.Length; i++)
        {
            p._headers[i] = new HeaderInfo { Offset = (int)m.headers[i].offset, Length = (int)m.headers[i].length };
        }
        p.NetworkProtocolNumber = (NetworkProtocolNumber)m.NetworkProtocolNumber;
        p.TransportProtocolNumber = (TransportProtocolNumber)m.TransportProtocolNumber;
        p.Hash = m.Hash;
        p.EgressRoute = RouteInfoOf(m.EgressRoute);
        p.GSOOptions = new GSO
        {
            Type = (GSOType)m.GSOOptions.Type,
            NeedsCsum = m.GSOOptions.NeedsCsum,
            CsumOffset = m.GSOOptions.CsumOffset,
            MSS = m.GSOOptions.MSS,
            L3HdrLen = m.GSOOptions.L3HdrLen,
            MaxSize = m.GSOOptions.MaxSize,
        };
        p.SnatDone = m.snatDone;
        p.DnatDone = m.dnatDone;
        p.PktType = (PacketType)m.PktType;
        p.NICID = (NICID)m.NICID;
        p.InputNICID = (NICID)m.InputNICID;
        p.RXChecksumValidated = m.RXChecksumValidated;
        p.GROSegmentSize = m.GROSegmentSize;
        p.NetworkPacketInfo = new NetworkPacketInfo
        {
            LocalAddressBroadcast = m.NetworkPacketInfo.LocalAddressBroadcast,
            LocalAddressTemporary = m.NetworkPacketInfo.LocalAddressTemporary,
            IsForwardedPacket = m.NetworkPacketInfo.IsForwardedPacket,
        };
        p.Mark = m.Mark;
        p.Owner = (IPacketOwner?)ModelLoad.Iface(l, m.Owner);
        return p;
    }

    private static Gvx.Tcpip.Transport.Udp.Endpoint? Udp(ModelLoader l, MUdp.Endpoint? m) => l.Obj(m, m =>
    {
        TcpipStack st = TcpipLoad.Stack(l, m.stack ?? throw new StateException("a UDP endpoint without a stack"));
        var e = new Gvx.Tcpip.Transport.Udp.Endpoint(st, (NetworkProtocolNumber)m.net.netProto, TransportState.LoadWaiterQueue(l, m.waiterQueue));
        // Go: afterLoad registers the endpoint for Stack.Restore.
        st.RestoredEndpoints.Add(e);
        return e;
    }, (e, m) =>
    {
        Options(l, e._ops, m.ops);
        Net(l, e.Net, m.net);
        Stats(l, e._stats, m.stats);
        lock (e._rcvMu)
        {
            e._rcvReady = m.rcvReady;
            for (MUdp.UdpPacket? p = m.rcvList.head; p is not null; p = p.udpPacketEntry.next)
            {
                e._rcvList.PushBack(new Gvx.Tcpip.Transport.Udp.UdpPacket
                {
                    NetProto = (NetworkProtocolNumber)p.netProto,
                    SenderAddress = Full(p.senderAddress),
                    DestinationAddress = Full(p.destinationAddress),
                    PacketInfo = PacketInfo(p.packetInfo),
                    Pkt = Packet(l, p.pkt)!,
                    ReceivedAt = p.receivedAt.ToDateTime(),
                    TosOrTClass = p.tosOrTClass,
                    TtlOrHopLimit = p.ttlOrHopLimit,
                });
            }
            e._rcvBufSize = m.rcvBufSize;
            e._rcvClosed = m.rcvClosed;
            e._frozen = m.frozen;
        }
        lock (e._lastErrorMu)
        {
            e._lastError = TransportState.ErrorFromModel(m.lastError);
        }
        e.Mu.Lock();
        try
        {
            e.PortFlags = PortFlags(m.portFlags);
            e.BoundBindToDevice = (NICID)m.boundBindToDevice;
            e.BoundPortFlags = PortFlags(m.boundPortFlags);
            e.ReadShutdown = m.readShutdown;
            e.EffectiveNetProtos = [.. m.effectiveNetProtos.Span.ToArray().Select(p => (NetworkProtocolNumber)p)];
            e.LocalPort = m.localPort;
            e.RemotePort = m.remotePort;
        }
        finally
        {
            e.Mu.Unlock();
        }
    });

    private static Gvx.Tcpip.Transport.Raw.Endpoint? Raw(ModelLoader l, MRaw.Endpoint? m) => l.Obj(m, m =>
    {
        TcpipStack st = TcpipLoad.Stack(l, m.stack ?? throw new StateException("a raw endpoint without a stack"));
        Waiter.Queue? q = m.waiterQueue is null ? null : TransportState.LoadWaiterQueue(l, m.waiterQueue);
        var e = new Gvx.Tcpip.Transport.Raw.Endpoint(st, (NetworkProtocolNumber)m.net.netProto, (TransportProtocolNumber)m.transProto, q!, m.associated);
        st.RestoredEndpoints.Add(e);
        return e;
    }, (e, m) =>
    {
        Options(l, e._ops, m.ops);
        Net(l, e.Net, m.net);
        // An IPPROTO_RAW endpoint keeps no queue of its own; Go saves the
        // network endpoint's.
        if (m.waiterQueue is null && m.net.waiterQueue is { } nq)
        {
            e.Net._waiterQueue = TransportState.LoadWaiterQueue(l, nq);
        }
        Stats(l, e._stats, m.stats);
        lock (e._rcvMu)
        {
            for (MRaw.RawPacket? p = m.rcvList.head; p is not null; p = p.rawPacketEntry.next)
            {
                e._rcvList.PushBack(new Gvx.Tcpip.Transport.Raw.RawPacket
                {
                    Data = Packet(l, p.data)!,
                    ReceivedAt = p.receivedAt.ToDateTime(),
                    SenderAddr = Full(p.senderAddr),
                    PacketInfo = PacketInfo(p.packetInfo),
                    TosOrTClass = p.tosOrTClass,
                    TtlOrHopLimit = p.ttlOrHopLimit,
                });
            }
            e._rcvBufSize = m.rcvBufSize;
            e._rcvClosed = m.rcvClosed;
            e._rcvDisabled = m.rcvDisabled;
        }
        e._mu.Lock();
        try
        {
            e._ipv6ChecksumOffset = m.ipv6ChecksumOffset;
            m.icmpv6Filter.DenyType.AsSpan().CopyTo(e._icmpv6Filter);
        }
        finally
        {
            e._mu.Unlock();
        }
    });

    private static Gvx.Tcpip.Transport.Packet.Endpoint? Packet(ModelLoader l, MPkt.Endpoint? m) => l.Obj(m, m =>
    {
        TcpipStack st = TcpipLoad.Stack(l, m.stack ?? throw new StateException("a packet endpoint without a stack"));
        var e = new Gvx.Tcpip.Transport.Packet.Endpoint(st, m.cooked, (NetworkProtocolNumber)m.boundNetProto, TransportState.LoadWaiterQueue(l, m.waiterQueue));
        st.RestoredEndpoints.Add(e);
        return e;
    }, (e, m) =>
    {
        Options(l, e._ops, m.ops);
        Stats(l, e._stats, m.stats);
        lock (e._rcvMu)
        {
            for (MPkt.Packet? p = m.rcvList.head; p is not null; p = p.packetEntry.next)
            {
                e._rcvList.Enqueue(new Gvx.Tcpip.Transport.Packet.ReceivedPacket
                {
                    Data = Packet(l, p.data)!,
                    ReceivedAt = p.receivedAt.ToDateTime(),
                    SenderAddr = Full(p.senderAddr),
                    PacketInfo = new LinkPacketInfo { Protocol = (NetworkProtocolNumber)p.packetInfo.Protocol, PktType = (PacketType)p.packetInfo.PktType },
                });
            }
            e._rcvBufSize = m.rcvBufSize;
            e._rcvClosed = m.rcvClosed;
            e._rcvDisabled = m.rcvDisabled;
        }
        e._mu.Lock();
        try
        {
            e._closed = m.closed;
            e._boundNetProto = (NetworkProtocolNumber)m.boundNetProto;
            e._boundNIC = (NICID)m.boundNIC;
        }
        finally
        {
            e._mu.Unlock();
        }
        lock (e._lastErrorMu)
        {
            e._lastError = TransportState.ErrorFromModel(m.lastError);
        }
        e._packetMMapEp = m.packetMMapEp switch
        {
            null => null,
            Gvx.Sentry.StateModel.Sentry.Socket.Netstack.Packetmmap.Endpoint pe => Packetmmap.Endpoint.Load(l, pe),
            _ => throw new StateException($"packet mmap endpoint {m.packetMMapEp.GetType().FullName} is not restored by the port"),
        };
        e._packetMMapVersion = m.packetMMapVersion;
        e._packetMMapReserve = m.packetMMapReserve;
    });

    /// <summary>
    /// Fills the demuxer of a loaded stack with the saved endpoint tables,
    /// once every endpoint is loaded (Go loads the tables in place).
    /// </summary>
    internal static void Demux(ModelLoader l, TransportDemuxer d, MS.TransportDemuxer m)
    {
        foreach ((MS.ProtocolIDs ids, MS.TransportEndpoints? meps) in m.protocol ?? [])
        {
            if (meps is null || !d._protocol.TryGetValue(new ProtocolIDs((NetworkProtocolNumber)ids.network, (TransportProtocolNumber)ids.transport), out TransportEndpoints? eps))
            {
                continue;
            }
            l.Add(meps, eps);
            eps.Mu.Lock();
            try
            {
                eps.Endpoints.Clear();
                eps.RawEndpoints.Clear();
                foreach ((MS.TransportEndpointID id, MS.EndpointsByNIC? mb) in meps.endpoints ?? [])
                {
                    var byNIC = new EndpointsByNIC(mb!.seed);
                    foreach ((int nic, MS.MultiPortEndpoint? mpe) in mb.endpoints ?? [])
                    {
                        var live = new MultiPortEndpoint(d, (NetworkProtocolNumber)mpe!.netProto, (TransportProtocolNumber)mpe.transProto);
                        for (int i = 0; i < mpe.flags.refs.Length; i++)
                        {
                            live._flags._refs[i] = (int)mpe.flags.refs[i];
                        }
                        foreach (object? ep in mpe.endpoints.Span)
                        {
                            live._endpoints.Add((ITransportEndpoint)ModelLoad.Iface(l, ep)!);
                        }
                        byNIC.Endpoints[(NICID)nic] = live;
                    }
                    eps.Endpoints[Id(id)] = byNIC;
                }
                foreach (object? ep in meps.rawEndpoints.Span)
                {
                    eps.RawEndpoints.Add((IRawTransportEndpoint)ModelLoad.Iface(l, ep)!);
                }
            }
            finally
            {
                eps.Mu.Unlock();
            }
        }
    }
}
