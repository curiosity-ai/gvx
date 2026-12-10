// Converts netstack transport endpoints to the checkpoint state model: the
// save side of the stateify code of pkg/tcpip/transport/udp, raw, packet,
// and internal/network, of tcpip.SocketOptions and TransportEndpointStats,
// of stack.PacketBuffer (packet_buffer.go, packet_buffer_refs.go) and
// buffer.Buffer, and of the demuxer's endpoint tables
// (transport_demuxer.go).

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
using MTime = Gvx.Sentry.StateModel.Time.Time;
using MUdp = Gvx.Sentry.StateModel.Tcpip.Transport.Udp;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Socket.Netstack;

/// <summary>The save side of the netstack endpoint state model.</summary>
internal static class TcpipEndpointSave
{
    /// <summary>The model of a transport endpoint that a Go interface holds, or null when live is not one.</summary>
    internal static object? Iface(ModelSaver s, object live) => live switch
    {
        Gvx.Tcpip.Transport.Udp.Endpoint e => Udp(s, e),
        Gvx.Tcpip.Transport.Raw.Endpoint e => Raw(s, e),
        Gvx.Tcpip.Transport.Packet.Endpoint e => Packet(s, e),
        Gvx.Tcpip.Transport.Tcp.Endpoint e => TcpipTcpSave.Endpoint(s, e),
        _ => null,
    };

    internal static MT.FullAddress Full(in FullAddress a) => new()
    {
        NIC = (int)a.NIC,
        Addr = TcpipSave.Addr(a.Addr),
        Port = a.Port,
        LinkAddr = a.LinkAddr.Length == 0 ? default : new ByteString(a.LinkAddr.AsSpan().ToArray()),
    };

    internal static MT.IPPacketInfo PacketInfo(in IPPacketInfo p) => new()
    {
        NIC = (int)p.NIC,
        LocalAddr = TcpipSave.Addr(p.LocalAddr),
        DestinationAddr = TcpipSave.Addr(p.DestinationAddr),
    };

    internal static MS.TransportEndpointID Id(in TransportEndpointID id) => new()
    {
        LocalPort = id.LocalPort,
        LocalAddress = TcpipSave.Addr(id.LocalAddress),
        RemotePort = id.RemotePort,
        RemoteAddress = TcpipSave.Addr(id.RemoteAddress),
    };

    internal static MPorts.Flags PortFlags(Flags f) => new() { MostRecent = f.MostRecent, LoadBalanced = f.LoadBalanced, TupleOnly = f.TupleOnly };

    private static void Counter(ModelSaver s, StatCounter c, MT.StatCounter m)
    {
        s.Add(c, m);
        m.count = S.U64(c.Value());
    }

    private static void Stats(ModelSaver s, TransportEndpointStats st, MT.TransportEndpointStats m)
    {
        Counter(s, st.PacketsReceived, m.PacketsReceived);
        Counter(s, st.PacketsSent, m.PacketsSent);
        Counter(s, st.ReceiveErrors.ReceiveBufferOverflow, m.ReceiveErrors.ReceiveBufferOverflow);
        Counter(s, st.ReceiveErrors.MalformedPacketsReceived, m.ReceiveErrors.MalformedPacketsReceived);
        Counter(s, st.ReceiveErrors.ClosedReceiver, m.ReceiveErrors.ClosedReceiver);
        Counter(s, st.ReceiveErrors.ChecksumErrors, m.ReceiveErrors.ChecksumErrors);
        Counter(s, st.ReadErrors.ReadClosed, m.ReadErrors.ReadClosed);
        Counter(s, st.ReadErrors.InvalidEndpointState, m.ReadErrors.InvalidEndpointState);
        Counter(s, st.ReadErrors.NotConnected, m.ReadErrors.NotConnected);
        Counter(s, st.SendErrors.SendToNetworkFailed, m.SendErrors.SendToNetworkFailed);
        Counter(s, st.SendErrors.NoRoute, m.SendErrors.NoRoute);
        Counter(s, st.WriteErrors.WriteClosed, m.WriteErrors.WriteClosed);
        Counter(s, st.WriteErrors.InvalidEndpointState, m.WriteErrors.InvalidEndpointState);
        Counter(s, st.WriteErrors.InvalidArgs, m.WriteErrors.InvalidArgs);
    }

    /// <summary>Fills the inline model of a SocketOptions.</summary>
    internal static void Options(ModelSaver s, SocketOptions o, MT.SocketOptions m, object handler)
    {
        s.Add(o, m);
        Gvx.Sentry.Socket.Unix.Transport.SocketOptionsModel.Fill(m, o.SaveState(), handler);
    }

    private static MNet.Endpoint Net(ModelSaver s, Gvx.Tcpip.Transport.Internal.Network.Endpoint n, MT.SocketOptions ops)
    {
        n.Mu.RLock();
        try
        {
            var m = new MNet.Endpoint
            {
                stack = TcpipSave.Stack(s, n.Stack),
                ops = ops,
                netProto = (uint)n._netProto,
                transProto = (uint)n.TransProto,
                waiterQueue = global::Gvx.Sentry.Kernel.KernelModelExtensions.ToModel(n._waiterQueue, s),
                wasBound = n._wasBound,
                owner = s.Iface(n.Owner),
                writeShutdown = n._writeShutdown,
                effectiveNetProto = (uint)n._effectiveNetProto,
                multicastMemberships = [],
                ipv4TTL = n._ipv4TTL,
                ipv6HopLimit = n._ipv6HopLimit,
                multicastTTL = n._multicastTTL,
                multicastAddr = TcpipSave.Addr(n._multicastAddr),
                multicastNICID = (int)n._multicastNICID,
                ipv6MulticastNICID = (int)n._ipv6MulticastNICID,
                ipv4TOS = n._ipv4TOS,
                ipv6TClass = n._ipv6TClass,
                pmtud = (long)n._pmtud,
                state = S.U32(n._state),
            };
            foreach (Gvx.Tcpip.Transport.Internal.Network.MulticastMembership mm in n._multicastMemberships ?? [])
            {
                m.multicastMemberships[new MNet.MulticastMembership { nicID = (int)mm.NicID, multicastAddr = TcpipSave.Addr(mm.MulticastAddr) }] = default;
            }
            n._infoMu.RLock();
            TransportEndpointInfo info = n._info;
            n._infoMu.RUnlock();
            m.info = new MS.TransportEndpointInfo
            {
                NetProto = (uint)info.NetProto,
                TransProto = (uint)info.TransProto,
                ID = Id(info.ID),
                BindNICID = (int)info.BindNICID,
                BindAddr = TcpipSave.Addr(info.BindAddr),
                RegisterNICID = (int)info.RegisterNICID,
            };
            return m;
        }
        finally
        {
            n.Mu.RUnlock();
        }
    }

    /// <summary>The model of a packet buffer.</summary>
    internal static MS.PacketBuffer? Packet(ModelSaver s, PacketBuffer? p)
    {
        if (p is null)
        {
            return null;
        }
        if (s.TryGet(p, out MS.PacketBuffer m))
        {
            return m;
        }
        if (p.Tuple is not null)
        {
            throw new StateException("packets with conntrack tuples are not saved by the port");
        }
        if (p.Owner is not null)
        {
            throw new StateException("packets with owners are not saved by the port");
        }
        m = s.Add(p, new MS.PacketBuffer());
        m.packetBufferRefs = new MS.PacketBufferRefs { refCount = S.I64(p._refs.ReadRefs()) };
        byte[] data = p._buf.Flatten() ?? [];
        m.buf = new StateModel.Buffer.Buffer { data = data.Length == 0 ? null : data, size = p._buf.Size };
        m.reserved = p._reserved;
        m.pushed = p._pushed;
        m.consumed = p._consumed;
        for (int i = 0; i < m.headers.Length; i++)
        {
            m.headers[i] = new MS.HeaderInfo { offset = p._headers[i].Offset, length = p._headers[i].Length };
        }
        m.NetworkProtocolNumber = (uint)p.NetworkProtocolNumber;
        m.TransportProtocolNumber = (uint)p.TransportProtocolNumber;
        m.Hash = p.Hash;
        RouteInfo r = p.EgressRoute;
        m.EgressRoute = new MS.RouteInfo
        {
            routeInfo = new MS.RouteInfo_
            {
                RemoteAddress = TcpipSave.Addr(r.RemoteAddress),
                LocalAddress = TcpipSave.Addr(r.LocalAddress),
                LocalLinkAddress = r.LocalLinkAddress.Length == 0 ? default : new ByteString(r.LocalLinkAddress.AsSpan().ToArray()),
                NextHop = TcpipSave.Addr(r.NextHop),
                NetProto = (uint)r.NetProto,
                Loop = (byte)r.Loop,
            },
            RemoteLinkAddress = r.RemoteLinkAddress.Length == 0 ? default : new ByteString(r.RemoteLinkAddress.AsSpan().ToArray()),
        };
        GSO g = p.GSOOptions;
        m.GSOOptions = new MS.GSO { Type = (long)g.Type, NeedsCsum = g.NeedsCsum, CsumOffset = g.CsumOffset, MSS = g.MSS, L3HdrLen = g.L3HdrLen, MaxSize = g.MaxSize };
        m.snatDone = p.SnatDone;
        m.dnatDone = p.DnatDone;
        m.PktType = (byte)p.PktType;
        m.NICID = (int)p.NICID;
        m.InputNICID = (int)p.InputNICID;
        m.RXChecksumValidated = p.RXChecksumValidated;
        m.GROSegmentSize = p.GROSegmentSize;
        m.NetworkPacketInfo = new MS.NetworkPacketInfo
        {
            LocalAddressBroadcast = p.NetworkPacketInfo.LocalAddressBroadcast,
            LocalAddressTemporary = p.NetworkPacketInfo.LocalAddressTemporary,
            IsForwardedPacket = p.NetworkPacketInfo.IsForwardedPacket,
        };
        m.Mark = p.Mark;
        return m;
    }

    private static object? ErrorModel(Error? err) => Gvx.Sentry.Socket.Unix.Transport.TransportState.ErrorModel(err);

    private static MUdp.Endpoint Udp(ModelSaver s, Gvx.Tcpip.Transport.Udp.Endpoint e)
    {
        if (s.TryGet(e, out MUdp.Endpoint m))
        {
            return m;
        }
        m = s.Add(e, new MUdp.Endpoint());
        m.stack = TcpipSave.Stack(s, e.Stack);
        m.waiterQueue = global::Gvx.Sentry.Kernel.KernelModelExtensions.ToModel(e._waiterQueue, s);
        Options(s, e._ops, m.ops, m);
        m.net = Net(s, e.Net, m.ops);
        Stats(s, e._stats, m.stats);
        lock (e._rcvMu)
        {
            m.rcvReady = e._rcvReady;
            MUdp.UdpPacket? prev = null;
            for (Gvx.Tcpip.Transport.Udp.UdpPacket? p = e._rcvList.Front(); p is not null; p = p.Next)
            {
                var mp = new MUdp.UdpPacket
                {
                    netProto = (uint)p.NetProto,
                    senderAddress = Full(p.SenderAddress),
                    destinationAddress = Full(p.DestinationAddress),
                    packetInfo = PacketInfo(p.PacketInfo),
                    pkt = Packet(s, p.Pkt),
                    receivedAt = MTime.FromDateTime(p.ReceivedAt),
                    tosOrTClass = p.TosOrTClass,
                    ttlOrHopLimit = p.TtlOrHopLimit,
                };
                mp.udpPacketEntry.prev = prev;
                if (prev is null)
                {
                    m.rcvList.head = mp;
                }
                else
                {
                    prev.udpPacketEntry.next = mp;
                }
                m.rcvList.tail = mp;
                prev = mp;
            }
            m.rcvBufSize = e._rcvBufSize;
            m.rcvClosed = e._rcvClosed;
        }
        lock (e._lastErrorMu)
        {
            m.lastError = ErrorModel(e._lastError);
        }
        e.Mu.RLock();
        try
        {
            m.portFlags = PortFlags(e.PortFlags);
            m.boundBindToDevice = (int)e.BoundBindToDevice;
            m.boundPortFlags = PortFlags(e.BoundPortFlags);
            m.readShutdown = e.ReadShutdown;
            m.effectiveNetProtos = e.EffectiveNetProtos.Length == 0 ? null : e.EffectiveNetProtos.Select(p => (uint)p).ToArray();
            // Go's beforeSave freezes the endpoint; Resume thaws it.
            m.frozen = true;
            m.localPort = e.LocalPort;
            m.remotePort = e.RemotePort;
        }
        finally
        {
            e.Mu.RUnlock();
        }
        return m;
    }

    private static MRaw.Endpoint Raw(ModelSaver s, Gvx.Tcpip.Transport.Raw.Endpoint e)
    {
        if (s.TryGet(e, out MRaw.Endpoint m))
        {
            return m;
        }
        m = s.Add(e, new MRaw.Endpoint());
        m.stack = TcpipSave.Stack(s, e.Stack);
        m.transProto = (uint)e._transProto;
        m.waiterQueue = e._waiterQueue is null ? null : global::Gvx.Sentry.Kernel.KernelModelExtensions.ToModel(e._waiterQueue, s);
        m.associated = e._associated;
        Options(s, e._ops, m.ops, m);
        m.net = Net(s, e.Net, m.ops);
        Stats(s, e._stats, m.stats);
        lock (e._rcvMu)
        {
            MRaw.RawPacket? prev = null;
            for (Gvx.Tcpip.Transport.Raw.RawPacket? p = e._rcvList.Front(); p is not null; p = p.Next)
            {
                var mp = new MRaw.RawPacket
                {
                    data = Packet(s, p.Data),
                    receivedAt = MTime.FromDateTime(p.ReceivedAt),
                    senderAddr = Full(p.SenderAddr),
                    packetInfo = PacketInfo(p.PacketInfo),
                    tosOrTClass = p.TosOrTClass,
                    ttlOrHopLimit = p.TtlOrHopLimit,
                };
                mp.rawPacketEntry.prev = prev;
                if (prev is null)
                {
                    m.rcvList.head = mp;
                }
                else
                {
                    prev.rawPacketEntry.next = mp;
                }
                m.rcvList.tail = mp;
                prev = mp;
            }
            m.rcvBufSize = e._rcvBufSize;
            m.rcvClosed = e._rcvClosed;
            // Go's beforeSave disables receiving until Resume.
            m.rcvDisabled = true;
        }
        e._mu.RLock();
        try
        {
            m.ipv6ChecksumOffset = e._ipv6ChecksumOffset;
            m.icmpv6Filter = new MT.ICMPv6Filter { DenyType = e._icmpv6Filter.ToArray() };
        }
        finally
        {
            e._mu.RUnlock();
        }
        return m;
    }

    private static MPkt.Endpoint Packet(ModelSaver s, Gvx.Tcpip.Transport.Packet.Endpoint e)
    {
        if (s.TryGet(e, out MPkt.Endpoint m))
        {
            return m;
        }
        m = s.Add(e, new MPkt.Endpoint());
        m.stack = TcpipSave.Stack(s, e._stack);
        m.waiterQueue = global::Gvx.Sentry.Kernel.KernelModelExtensions.ToModel(e._waiterQueue, s);
        m.cooked = e._cooked;
        Options(s, e._ops, m.ops, m);
        Stats(s, e._stats, m.stats);
        lock (e._rcvMu)
        {
            MPkt.Packet? prev = null;
            foreach (Gvx.Tcpip.Transport.Packet.ReceivedPacket p in e._rcvList)
            {
                var mp = new MPkt.Packet
                {
                    data = Packet(s, p.Data),
                    receivedAt = MTime.FromDateTime(p.ReceivedAt),
                    senderAddr = Full(p.SenderAddr),
                    packetInfo = new MT.LinkPacketInfo { Protocol = (uint)p.PacketInfo.Protocol, PktType = (byte)p.PacketInfo.PktType },
                };
                mp.packetEntry.prev = prev;
                if (prev is null)
                {
                    m.rcvList.head = mp;
                }
                else
                {
                    prev.packetEntry.next = mp;
                }
                m.rcvList.tail = mp;
                prev = mp;
            }
            m.rcvBufSize = e._rcvBufSize;
            m.rcvClosed = e._rcvClosed;
            // Go's beforeSave disables receiving until Resume.
            m.rcvDisabled = true;
        }
        e._mu.RLock();
        try
        {
            m.closed = e._closed;
            m.boundNetProto = (uint)e._boundNetProto;
            m.boundNIC = (int)e._boundNIC;
        }
        finally
        {
            e._mu.RUnlock();
        }
        lock (e._lastErrorMu)
        {
            m.lastError = ErrorModel(e._lastError);
        }
        e._packetMmapMu.RLock();
        try
        {
            m.packetMMapEp = e._packetMMapEp switch
            {
                null => null,
                Packetmmap.Endpoint pe => pe.ToModel(s),
                _ => throw new StateException($"packet mmap endpoint {e._packetMMapEp.GetType().FullName} is not saved by the port"),
            };
            m.packetMMapVersion = e._packetMMapVersion;
            m.packetMMapReserve = e._packetMMapReserve;
        }
        finally
        {
            e._packetMmapMu.RUnlock();
        }
        return m;
    }

    /// <summary>Fills the endpoint table of a transport endpoints model.</summary>
    internal static void Endpoints(ModelSaver s, TransportEndpoints eps, MS.TransportEndpoints m, MS.TransportDemuxer demux)
    {
        foreach ((TransportEndpointID id, EndpointsByNIC byNIC) in eps.Endpoints)
        {
            var mb = new MS.EndpointsByNIC { seed = byNIC.Seed, endpoints = [] };
            byNIC.Mu.RLock();
            try
            {
                foreach ((NICID nic, MultiPortEndpoint mpe) in byNIC.Endpoints)
                {
                    mpe._mu.RLock();
                    try
                    {
                        mb.endpoints[(int)nic] = new MS.MultiPortEndpoint
                        {
                            demux = demux,
                            netProto = (uint)mpe.NetProto,
                            transProto = (uint)mpe.TransProto,
                            flags = TcpipSave.Flags(mpe._flags),
                            endpoints = mpe._endpoints.Count == 0 ? null : mpe._endpoints.Select(e => s.Iface(e)).ToArray(),
                        };
                    }
                    finally
                    {
                        mpe._mu.RUnlock();
                    }
                }
            }
            finally
            {
                byNIC.Mu.RUnlock();
            }
            m.endpoints![Id(id)] = mb;
        }
        if (eps.RawEndpoints.Count != 0)
        {
            m.rawEndpoints = eps.RawEndpoints.Select(e => s.Iface(e)).ToArray();
        }
    }
}
