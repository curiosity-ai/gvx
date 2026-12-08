// Port of pkg/tcpip/stack/nic.go and nic_stats.go.
//
// Pending with the neighbor cache: linkAddrResolvers, the link resolution
// queue (pending_packets.go), and NUD configuration per NIC. Pending with the
// network protocols: duplicate address detection and multicast forwarding.
// Pending with conntrack: NAT delivery.

using System.Runtime.CompilerServices;
using Gvx.AtomicBitops;
using Gvx.Sync;
using Gvx.Tcpip.Header;

namespace Gvx.Tcpip.Stack;

/// <summary>Options for <see cref="Stack.CreateNICWithOptions"/> (stack.NICOptions).</summary>
public struct NICOptions
{
    /// <summary>The NIC name; must be unique when set.</summary>
    public string? Name;

    /// <summary>Creates the NIC disabled.</summary>
    public bool Disabled;

    /// <summary>A custom queueing discipline; null delegates to the link endpoint.</summary>
    public IQueueingDiscipline? QDisc;

    /// <summary>Delivers all packets to packet sockets, not only received ones.</summary>
    public bool DeliverLinkPackets;

    /// <summary>The link kind, such as "veth".</summary>
    public string? Kind;

    public uint MinMTU;
    public uint MaxMTU;
    public bool Multicast;
    public bool EnableExperimentIPOption;
    public bool AllowExternalIPv4LoopbackTraffic;
}

/// <summary>A network interface of a stack (stack.nic).</summary>
internal sealed class Nic : INetworkInterface, INetworkDispatcher, ITransportDispatcher
{
    internal readonly ILinkEndpoint Link;
    internal readonly Stack Stack;
    private readonly NICID _id;
    private readonly string _name;
    internal readonly NICStats LocalStats;
    private readonly NICStats _globalStats;
    private RWMutex _enableDisableMu;
    internal readonly Dictionary<NetworkProtocolNumber, INetworkEndpoint> NetworkEndpoints = [];
    private readonly List<NetworkProtocolNumber> _disabledNetworkProtocols = [];
    private Bool _enabled;
    private Bool _spoofing;
    private Bool _promiscuous;
    private readonly Lock _packetEPsMu = new();
    private readonly Dictionary<NetworkProtocolNumber, List<IPacketEndpoint>> _packetEPs = [];
    private readonly IQueueingDiscipline _qDisc;
    private readonly bool _deliverLinkPackets;

    private sealed class DelegatingQueueingDiscipline(ILinkWriter w) : IQueueingDiscipline
    {
        public void Close()
        {
        }

        public Error? WritePacket(PacketBuffer pkt)
        {
            PacketBufferList pkts = default;
            pkts.PushBack(pkt);
            return w.WritePackets(pkts, out _);
        }
    }

    internal Nic(Stack stack, NICID id, ILinkEndpoint ep, NICOptions opts)
    {
        Link = ep;
        Stack = stack;
        _id = id;
        _name = opts.Name ?? "";
        _qDisc = opts.QDisc ?? new DelegatingQueueingDiscipline(ep);
        _deliverLinkPackets = opts.DeliverLinkPackets;
        LocalStats = default(NICStats).FillIn();
        _globalStats = stack.StatsValue.NICs;
        foreach (INetworkProtocol netProto in stack.NetworkProtocolsInOrder)
        {
            NetworkEndpoints[netProto.Number()] = netProto.NewEndpoint(this, this);
        }
        Link.Attach(this);
    }

    private static void Inc(StatCounter local, StatCounter global, ulong v = 1)
    {
        local.IncrementBy(v);
        global.IncrementBy(v);
    }

    internal INetworkEndpoint? GetNetworkEndpoint(NetworkProtocolNumber proto) =>
        NetworkEndpoints.TryGetValue(proto, out INetworkEndpoint? ep) ? ep : null;

    public bool Enabled() => _enabled.Load();

    private bool SetEnabled(bool v) => _enabled.Swap(v) != v;

    internal void Disable()
    {
        _enableDisableMu.Lock();
        try
        {
            DisableLocked();
        }
        finally
        {
            _enableDisableMu.Unlock();
        }
    }

    private void DisableLocked()
    {
        if (!Enabled())
        {
            return;
        }
        foreach (INetworkEndpoint ep in NetworkEndpoints.Values)
        {
            ep.Disable();
        }
        if (!SetEnabled(false))
        {
            throw new InvalidOperationException("should have only done work to disable the NIC if it was enabled");
        }
    }

    internal Error? Enable()
    {
        _enableDisableMu.Lock();
        try
        {
            if (!SetEnabled(true))
            {
                return null;
            }
            foreach ((NetworkProtocolNumber netProto, INetworkEndpoint ep) in NetworkEndpoints)
            {
                if (_disabledNetworkProtocols.Contains(netProto))
                {
                    continue;
                }
                if (ep.Enable() is { } err)
                {
                    return err;
                }
            }
            return null;
        }
        finally
        {
            _enableDisableMu.Unlock();
        }
    }

    internal Error? SetNetworkProtocolEnabled(NetworkProtocolNumber protocol, bool enable)
    {
        _enableDisableMu.Lock();
        try
        {
            if (GetNetworkEndpoint(protocol) is not { } ep)
            {
                return ErrUnknownProtocol.Instance;
            }
            if (enable)
            {
                _disabledNetworkProtocols.Remove(protocol);
                return Enabled() ? ep.Enable() : null;
            }
            if (!_disabledNetworkProtocols.Contains(protocol))
            {
                _disabledNetworkProtocols.Add(protocol);
            }
            ep.Disable();
            return null;
        }
        finally
        {
            _enableDisableMu.Unlock();
        }
    }

    internal void SetPromiscuousMode(bool enable) => _promiscuous.Store(enable);

    public bool Promiscuous() => _promiscuous.Load();

    public bool IsLoopback() => (Link.Capabilities() & LinkEndpointCapabilities.CapabilityLoopback) != 0;

    internal void SetSpoofing(bool enable) => _spoofing.Store(enable);

    public bool Spoofing() => _spoofing.Load();

    public NICID ID() => _id;

    public string Name() => _name;

    /// <summary>Writes a packet on a route (WritePacket). Link resolution is pending with the neighbor cache.</summary>
    public Error? WritePacket(Route r, PacketBuffer pkt)
    {
        pkt.EgressRoute = r.ResolvedFields();
        return WritePacketInner(pkt);
    }

    public Error? WritePacketToRemote(LinkAddress remoteLinkAddr, PacketBuffer pkt)
    {
        pkt.EgressRoute = new RouteInfo
        {
            NetProto = pkt.NetworkProtocolNumber,
            LocalLinkAddress = Link.LinkAddress(),
            RemoteLinkAddress = remoteLinkAddr,
        };
        return WritePacketInner(pkt);
    }

    private Error? WritePacketInner(PacketBuffer pkt)
    {
        Link.AddHeader(pkt);
        return WriteRawPacket(pkt);
    }

    internal Error? WriteRawPacketWithLinkHeaderInPayload(PacketBuffer pkt) =>
        !Link.ParseHeader(pkt) ? ErrMalformedHeader.Instance : WriteRawPacket(pkt);

    internal Error? WriteRawPacket(PacketBuffer pkt)
    {
        pkt.PktType = PacketType.PacketOutgoing;
        if (_deliverLinkPackets)
        {
            DeliverLinkPacket(pkt.NetworkProtocolNumber, pkt);
        }
        if (_qDisc.WritePacket(pkt) is { } err)
        {
            if (err is ErrNoBufferSpace)
            {
                Inc(LocalStats.TxPacketsDroppedNoBufferSpace, _globalStats.TxPacketsDroppedNoBufferSpace);
            }
            return err;
        }
        Inc(LocalStats.Tx.Packets, _globalStats.Tx.Packets);
        Inc(LocalStats.Tx.Bytes, _globalStats.Tx.Bytes, (ulong)pkt.Size());
        return null;
    }

    internal IAssignableAddressEndpoint? PrimaryEndpoint(NetworkProtocolNumber protocol, Address remoteAddr, Address srcHint) =>
        GetNetworkEndpoint(protocol) is IAddressableEndpoint a ? a.AcquireOutgoingPrimaryAddress(remoteAddr, srcHint, Spoofing()) : null;

    internal IAssignableAddressEndpoint? GetAddress(NetworkProtocolNumber protocol, Address dst) =>
        GetAddressOrCreateTempInner(protocol, dst, Promiscuous(), PrimaryEndpointBehavior.CanBePrimaryEndpoint);

    internal bool HasAddress(NetworkProtocolNumber protocol, Address addr)
    {
        IAssignableAddressEndpoint? ep = GetAddressOrCreateTempInner(protocol, addr, false, PrimaryEndpointBehavior.NeverPrimaryEndpoint);
        if (ep is null)
        {
            return false;
        }
        ep.DecRef();
        return true;
    }

    internal IAssignableAddressEndpoint? FindEndpoint(NetworkProtocolNumber protocol, Address address, PrimaryEndpointBehavior peb) =>
        GetAddressOrCreateTempInner(protocol, address, Spoofing(), peb);

    internal IAssignableAddressEndpoint? GetAddressOrCreateTempInner(NetworkProtocolNumber protocol, Address address, bool createTemp, PrimaryEndpointBehavior peb) =>
        GetNetworkEndpoint(protocol) is IAddressableEndpoint a ? a.AcquireAssignedAddress(address, createTemp, peb, false) : null;

    internal Error? AddAddress(ProtocolAddress protocolAddress, AddressProperties properties)
    {
        try
        {
            if (GetNetworkEndpoint(protocolAddress.Protocol) is not { } ep)
            {
                return ErrUnknownProtocol.Instance;
            }
            if (ep is not IAddressableEndpoint a)
            {
                return ErrNotSupported.Instance;
            }
            Error? err = a.AddAndAcquirePermanentAddress(protocolAddress.AddressWithPrefix, properties, out IAddressEndpoint? addressEndpoint);
            if (err is null)
            {
                addressEndpoint!.DecRef();
            }
            return err;
        }
        finally
        {
            Stack.InvalidateHostAddrs();
        }
    }

    /// <summary>The permanent addresses per protocol, protocols in ascending order.</summary>
    internal List<ProtocolAddress> AllPermanentAddresses()
    {
        var addrs = new List<ProtocolAddress>();
        foreach (NetworkProtocolNumber p in SortedProtocols())
        {
            if (NetworkEndpoints[p] is IAddressableEndpoint a)
            {
                foreach (AddressWithPrefix x in a.PermanentAddresses())
                {
                    addrs.Add(new ProtocolAddress { Protocol = p, AddressWithPrefix = x });
                }
            }
        }
        return addrs;
    }

    internal List<ProtocolAddressInfo> AllAddressInfo()
    {
        var infos = new List<ProtocolAddressInfo>();
        foreach (NetworkProtocolNumber p in SortedProtocols())
        {
            if (NetworkEndpoints[p] is IAddressableEndpoint a)
            {
                foreach (AddressInfo info in a.AddressInfos())
                {
                    infos.Add(new ProtocolAddressInfo(p, info.AddressWithPrefix, info.Permanent));
                }
            }
        }
        return infos;
    }

    private List<NetworkProtocolNumber> SortedProtocols()
    {
        var protocolNumbers = new List<NetworkProtocolNumber>(NetworkEndpoints.Keys);
        protocolNumbers.Sort();
        return protocolNumbers;
    }

    internal List<ProtocolAddress> PrimaryAddresses()
    {
        var addrs = new List<ProtocolAddress>();
        foreach (NetworkProtocolNumber p in SortedProtocols())
        {
            if (NetworkEndpoints[p] is IAddressableEndpoint a)
            {
                foreach (AddressWithPrefix x in a.PrimaryAddresses())
                {
                    addrs.Add(new ProtocolAddress { Protocol = p, AddressWithPrefix = x });
                }
            }
        }
        return addrs;
    }

    public Error? PrimaryAddress(NetworkProtocolNumber proto, out AddressWithPrefix addr)
    {
        addr = default;
        if (GetNetworkEndpoint(proto) is not { } ep)
        {
            return ErrUnknownProtocol.Instance;
        }
        if (ep is not IAddressableEndpoint a)
        {
            return ErrNotSupported.Instance;
        }
        addr = a.MainAddress();
        return null;
    }

    internal Error? RemoveAddress(Address addr)
    {
        try
        {
            foreach (INetworkEndpoint ep in NetworkEndpoints.Values)
            {
                if (ep is not IAddressableEndpoint a)
                {
                    continue;
                }
                Error? err = a.RemovePermanentAddress(addr);
                if (err is ErrBadLocalAddress)
                {
                    continue;
                }
                return err;
            }
            return ErrBadLocalAddress.Instance;
        }
        finally
        {
            Stack.InvalidateHostAddrs();
        }
    }

    internal Error? SetAddressLifetimes(Address addr, AddressLifetimes lifetimes)
    {
        foreach (INetworkEndpoint ep in NetworkEndpoints.Values)
        {
            if (ep is not IAddressableEndpoint a)
            {
                continue;
            }
            Error? err = a.SetLifetimes(addr, lifetimes);
            if (err is ErrBadLocalAddress)
            {
                continue;
            }
            return err;
        }
        return ErrBadLocalAddress.Instance;
    }

    internal Error? JoinGroup(NetworkProtocolNumber protocol, Address addr)
    {
        if (GetNetworkEndpoint(protocol) is not { } ep)
        {
            return ErrNotSupported.Instance;
        }
        return ep is IGroupAddressableEndpoint gep ? gep.JoinGroup(addr) : ErrNotSupported.Instance;
    }

    internal Error? LeaveGroup(NetworkProtocolNumber protocol, Address addr)
    {
        if (GetNetworkEndpoint(protocol) is not { } ep)
        {
            return ErrNotSupported.Instance;
        }
        return ep is IGroupAddressableEndpoint gep ? gep.LeaveGroup(addr) : ErrNotSupported.Instance;
    }

    internal bool IsInGroup(Address addr)
    {
        foreach (INetworkEndpoint ep in NetworkEndpoints.Values)
        {
            if (ep is IGroupAddressableEndpoint gep && gep.IsInGroup(addr))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Delivers a received packet to its network endpoint. The caller keeps its reference.</summary>
    public void DeliverNetworkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
        if (!Enabled())
        {
            Inc(LocalStats.DisabledRx.Packets, _globalStats.DisabledRx.Packets);
            Inc(LocalStats.DisabledRx.Bytes, _globalStats.DisabledRx.Bytes, (ulong)pkt.Data().Size());
            return;
        }
        Inc(LocalStats.Rx.Packets, _globalStats.Rx.Packets);
        Inc(LocalStats.Rx.Bytes, _globalStats.Rx.Bytes, (ulong)pkt.Data().Size());

        if (GetNetworkEndpoint(protocol) is not { } networkEndpoint)
        {
            LocalStats.UnknownL3ProtocolRcvdPacketCounts.Increment((ulong)protocol);
            _globalStats.UnknownL3ProtocolRcvdPacketCounts.Increment((ulong)protocol);
            return;
        }
        pkt.RXChecksumValidated = (Link.Capabilities() & LinkEndpointCapabilities.CapabilityRXChecksumOffload) != 0;
        if (_deliverLinkPackets)
        {
            DeliverLinkPacket(protocol, pkt);
        }
        networkEndpoint.HandlePacket(pkt);
    }

    /// <summary>Delivers a packet to packet socket endpoints.</summary>
    public void DeliverLinkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
        PacketBuffer? packetEPPkt = null;
        List<IPacketEndpoint>? protoEPs, anyEPs;
        lock (_packetEPsMu)
        {
            _packetEPs.TryGetValue(protocol, out protoEPs);
            _packetEPs.TryGetValue(Header.Header.EthernetProtocolAll, out anyEPs);
            protoEPs = protoEPs is null ? null : [.. protoEPs];
            anyEPs = anyEPs is null ? null : [.. anyEPs];
        }
        try
        {
            void Deliver(IPacketEndpoint ep)
            {
                if (packetEPPkt is null)
                {
                    packetEPPkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Stack.BufferSince(pkt.LinkHeader()) });
                    packetEPPkt.LinkHeader().Consume(pkt.HeaderLength(HeaderType.LinkHeader), out _);
                    packetEPPkt.PktType = pkt.PktType == 0 ? PacketType.PacketHost : pkt.PktType;
                }
                PacketBuffer clone = packetEPPkt.Clone();
                try
                {
                    ep.HandlePacket(_id, protocol, clone);
                }
                finally
                {
                    clone.DecRef();
                }
            }

            if (pkt.PktType != PacketType.PacketOutgoing && protoEPs is not null)
            {
                protoEPs.ForEach(Deliver);
            }
            anyEPs?.ForEach(Deliver);
        }
        finally
        {
            packetEPPkt?.DecRef();
        }
    }

    internal void RegisterPacketEndpoint(NetworkProtocolNumber netProto, IPacketEndpoint ep)
    {
        lock (_packetEPsMu)
        {
            if (!_packetEPs.TryGetValue(netProto, out List<IPacketEndpoint>? eps))
            {
                _packetEPs[netProto] = eps = [];
            }
            eps.Add(ep);
        }
    }

    internal void UnregisterPacketEndpoint(NetworkProtocolNumber netProto, IPacketEndpoint ep)
    {
        lock (_packetEPsMu)
        {
            if (!_packetEPs.TryGetValue(netProto, out List<IPacketEndpoint>? eps))
            {
                return;
            }
            eps.Remove(ep);
            if (eps.Count == 0)
            {
                _packetEPs.Remove(netProto);
            }
        }
    }

    public TransportPacketDisposition DeliverTransportPacket(TransportProtocolNumber protocol, PacketBuffer pkt)
    {
        if (!Stack.TransportProtocols.TryGetValue(protocol, out TransportProtocolState? state))
        {
            LocalStats.UnknownL4ProtocolRcvdPacketCounts.Increment((ulong)protocol);
            _globalStats.UnknownL4ProtocolRcvdPacketCounts.Increment((ulong)protocol);
            return TransportPacketDisposition.TransportPacketProtocolUnreachable;
        }
        ITransportProtocol transProto = state.Proto;
        Span<byte> transHdr = pkt.TransportHeader().Slice();
        if (transHdr.IsEmpty)
        {
            Inc(LocalStats.MalformedL4RcvdPackets, _globalStats.MalformedL4RcvdPackets);
            return TransportPacketDisposition.TransportPacketHandled;
        }
        if (transProto.ParsePorts(transHdr, out ushort srcPort, out ushort dstPort) is not null)
        {
            Inc(LocalStats.MalformedL4RcvdPackets, _globalStats.MalformedL4RcvdPackets);
            return TransportPacketDisposition.TransportPacketHandled;
        }
        if (!Stack.NetworkProtocols.TryGetValue(pkt.NetworkProtocolNumber, out INetworkProtocol? netProto))
        {
            throw new InvalidOperationException($"expected network protocol = {(uint)pkt.NetworkProtocolNumber}");
        }
        (Address src, Address dst) = netProto.ParseAddresses(pkt.NetworkHeader().Slice());
        var id = new TransportEndpointID(dstPort, dst, srcPort, src);
        if (Stack.Demux.DeliverPacket(protocol, pkt, id))
        {
            return TransportPacketDisposition.TransportPacketHandled;
        }
        if (state.DefaultHandler is { } handler && handler(id, pkt))
        {
            return TransportPacketDisposition.TransportPacketHandled;
        }
        return UnknownTransportDestination(transProto, id, pkt);
    }

    private TransportPacketDisposition UnknownTransportDestination(ITransportProtocol transProto, TransportEndpointID id, PacketBuffer pkt)
    {
        UnknownDestinationPacketDisposition res = transProto.HandleUnknownDestinationPacket(id, pkt);
        switch (res)
        {
            case UnknownDestinationPacketDisposition.UnknownDestinationPacketMalformed:
                Inc(LocalStats.MalformedL4RcvdPackets, _globalStats.MalformedL4RcvdPackets);
                return TransportPacketDisposition.TransportPacketHandled;
            case UnknownDestinationPacketDisposition.UnknownDestinationPacketUnhandled:
                return TransportPacketDisposition.TransportPacketDestinationPortUnreachable;
            case UnknownDestinationPacketDisposition.UnknownDestinationPacketHandled:
                return TransportPacketDisposition.TransportPacketHandled;
            default:
                throw new InvalidOperationException($"unrecognized result from HandleUnknownDestinationPacket = {(long)res}");
        }
    }

    public void DeliverTransportError(Address local, Address remote, NetworkProtocolNumber net, TransportProtocolNumber trans, ITransportError transErr, PacketBuffer pkt)
    {
        if (!Stack.TransportProtocols.TryGetValue(trans, out TransportProtocolState? state))
        {
            return;
        }
        if (!pkt.Data().PullUp(8, out Span<byte> transHeader))
        {
            return;
        }
        if (state.Proto.ParsePorts(transHeader, out ushort srcPort, out ushort dstPort) is not null)
        {
            return;
        }
        Stack.Demux.DeliverError(this, net, trans, transErr, pkt, new TransportEndpointID(srcPort, local, dstPort, remote));
    }

    public void DeliverRawPacket(TransportProtocolNumber protocol, PacketBuffer pkt)
    {
        if (protocol == Header.Header.ICMPv4ProtocolNumber && pkt.TransportHeader().Slice().Length + pkt.Data().Size() < Header.Header.ICMPv4MinimumSize)
        {
            return;
        }
        Stack.Demux.DeliverRawPacket(protocol, pkt);
    }

    internal bool IsValidForOutgoing(IAssignableAddressEndpoint ep) => Enabled() && ep.IsAssigned(Spoofing());

    public Error? HandleNeighborProbe(NetworkProtocolNumber protocol, Address addr, LinkAddress linkAddr) => ErrNotSupported.Instance;

    public Error? HandleNeighborConfirmation(NetworkProtocolNumber protocol, Address addr, LinkAddress linkAddr, ReachabilityConfirmationFlags flags) => ErrNotSupported.Instance;

    public bool CheckLocalAddress(NetworkProtocolNumber protocol, Address addr)
    {
        if (Spoofing())
        {
            return true;
        }
        IAssignableAddressEndpoint? ep = GetAddressOrCreateTempInner(protocol, addr, false, PrimaryEndpointBehavior.NeverPrimaryEndpoint);
        if (ep is null)
        {
            return false;
        }
        ep.DecRef();
        return true;
    }

    internal Error? SetForwarding(NetworkProtocolNumber protocol, bool enable, out bool prev)
    {
        prev = false;
        if (GetNetworkEndpoint(protocol) is not { } ep)
        {
            return ErrUnknownProtocol.Instance;
        }
        if (ep is not IForwardingNetworkEndpoint f)
        {
            return ErrNotSupported.Instance;
        }
        prev = f.SetForwarding(enable);
        return null;
    }

    internal Error? Forwarding(NetworkProtocolNumber protocol, out bool forwarding)
    {
        forwarding = false;
        if (GetNetworkEndpoint(protocol) is not { } ep)
        {
            return ErrUnknownProtocol.Instance;
        }
        if (ep is not IForwardingNetworkEndpoint f)
        {
            return ErrNotSupported.Instance;
        }
        forwarding = f.Forwarding();
        return null;
    }

    /// <summary>Removes the NIC: disables it, closes its endpoints, and detaches the link. The caller closes the link.</summary>
    internal void Remove(bool closeLinkEndpoint)
    {
        _enableDisableMu.Lock();
        try
        {
            DisableLocked();
            foreach (INetworkEndpoint ep in NetworkEndpoints.Values)
            {
                ep.Close();
            }
        }
        finally
        {
            _enableDisableMu.Unlock();
        }
        _qDisc.Close();
        Link.Attach(null);
        if (closeLinkEndpoint)
        {
            Link.SetOnCloseAction(null);
        }
    }
}
