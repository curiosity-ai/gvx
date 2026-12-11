// Port of pkg/tcpip/stack/nic.go, nic_stats.go, and nic_mtu_xplat.go.
//
// Pending: NAT delivery (conntrack).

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

    /// <summary>Client-supplied NIC metadata (NICContext).</summary>
    public object? Context;

    public uint MinMTU;
    public uint MaxMTU;
    public bool Multicast;
    public bool EnableExperimentIPOption;
    public bool AllowExternalIPv4LoopbackTraffic;
}

/// <summary>A network interface of a stack (stack.nic).</summary>
internal sealed class Nic : INetworkInterface, INetworkDispatcher, ITransportDispatcherWithDefaultHandlerResult
{
    internal readonly ILinkEndpoint Link;
    internal readonly Stack Stack;
    internal readonly NICID _id;
    internal string _name;
    internal readonly string Kind;
    internal readonly object? Context;
    internal readonly uint MinMTU;
    internal readonly uint MaxMTU;
    internal readonly bool Multicast;
    internal readonly bool _allowExternalIPv4LoopbackTraffic;

    /// <summary>Whether the NIC is administratively down.</summary>
    internal Bool AdminDown;

    /// <summary>The coordinator NIC this NIC is enslaved to, or null.</summary>
    internal Nic? Primary;
    internal readonly NICStats LocalStats;
    internal readonly NICStats _globalStats;
    internal RWMutex _enableDisableMu;
    internal readonly Dictionary<NetworkProtocolNumber, INetworkEndpoint> NetworkEndpoints = [];
    internal readonly List<NetworkProtocolNumber> _disabledNetworkProtocols = [];
    internal Bool _enabled;
    internal Bool _spoofing;
    internal Bool _promiscuous;
    internal readonly Lock _packetEPsMu = new();
    internal readonly Dictionary<NetworkProtocolNumber, List<IPacketEndpoint>> _packetEPs = [];
    internal readonly IQueueingDiscipline _qDisc;
    internal readonly bool _deliverLinkPackets;
    internal readonly Dictionary<NetworkProtocolNumber, LinkResolver> LinkAddrResolvers = [];
    internal readonly PacketsPendingLinkResolution LinkResQueue;
    internal readonly Dictionary<NetworkProtocolNumber, IDuplicateAddressDetector> _duplicateAddressDetectors = [];

    internal sealed class DelegatingQueueingDiscipline(ILinkWriter w) : IQueueingDiscipline
    {
        /// <summary>The link writer packets go to (Go: LinkWriter).</summary>
        internal ILinkWriter LinkWriter => w;

        public void Close()
        {
        }

        // A one-packet list reused per thread. A nested write on the same
        // thread finds the slot empty and allocates its own list.
        [ThreadStatic]
        private static List<PacketBuffer>? t_one;

        public Error? WritePacket(PacketBuffer pkt)
        {
            List<PacketBuffer> one = t_one ?? new List<PacketBuffer>(1);
            t_one = null;
            one.Add(pkt);
            try
            {
                return w.WritePackets(new PacketBufferList(one), out _);
            }
            finally
            {
                one.Clear();
                t_one = one;
            }
        }
    }

    internal readonly bool _experimentIPOptionEnabled;

    /// <summary>Reports whether the NIC supports the experiment IP option (GetExperimentIPOptionEnabled).</summary>
    internal bool GetExperimentIPOptionEnabled() => _experimentIPOptionEnabled;

    internal Nic(Stack stack, NICID id, ILinkEndpoint ep, NICOptions opts)
    {
        Link = ep;
        Stack = stack;
        _id = id;
        _name = opts.Name ?? "";
        _experimentIPOptionEnabled = opts.EnableExperimentIPOption;
        Context = opts.Context;
        Kind = opts.Kind ?? "";
        MinMTU = opts.MinMTU;
        MaxMTU = opts.MaxMTU;
        Multicast = opts.Multicast;
        _allowExternalIPv4LoopbackTraffic = opts.AllowExternalIPv4LoopbackTraffic;
        AdminDown = new Bool(opts.Disabled);
        _qDisc = opts.QDisc ?? new DelegatingQueueingDiscipline(ep);
        _deliverLinkPackets = opts.DeliverLinkPackets;
        LocalStats = default(NICStats).FillIn();
        _globalStats = stack.StatsValue.NICs;
        LinkResQueue = new PacketsPendingLinkResolution(this);
        bool resolutionRequired = (ep.Capabilities() & LinkEndpointCapabilities.CapabilityResolutionRequired) != 0;
        foreach (INetworkProtocol netProto in stack.NetworkProtocolsInOrder)
        {
            INetworkEndpoint netEP = netProto.NewEndpoint(this, this);
            NetworkEndpoints[netProto.Number()] = netEP;
            if (resolutionRequired && netEP is ILinkAddressResolver r)
            {
                var l = new LinkResolver(r);
                l.Neigh = new NeighborCache(this, r);
                LinkAddrResolvers[r.LinkAddressProtocol()] = l;
            }
            if (netEP is IDuplicateAddressDetector d)
            {
                _duplicateAddressDetectors[d.DuplicateAddressProtocol()] = d;
            }
        }
        Link.Attach(this);
    }

    private static void Inc(StatCounter local, StatCounter global, ulong v = 1)
    {
        local.IncrementBy(v);
        global.IncrementBy(v);
    }

    /// <summary>Drops the packet endpoints of a restored NIC (Go: clear(nic.packetEPs) in Stack.Restore).</summary>
    internal void ClearPacketEndpoints()
    {
        lock (_packetEPsMu)
        {
            _packetEPs.Clear();
        }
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
        Stack.InvalidateHostAddrs();
        if (!Enabled())
        {
            return;
        }
        foreach (INetworkEndpoint ep in NetworkEndpoints.Values)
        {
            ep.Disable();
            Error? err = ClearNeighbors(ep.NetworkProtocolNumber());
            if (err is not null and not ErrNotSupported)
            {
                throw new InvalidOperationException($"n.clearNeighbors({(uint)ep.NetworkProtocolNumber()}): {err}");
            }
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
            return EnableLocked();
        }
        finally
        {
            _enableDisableMu.Unlock();
        }
    }

    private Error? EnableLocked()
    {
        if (!SetEnabled(true))
        {
            return null;
        }
        try
        {
            foreach ((NetworkProtocolNumber netProto, INetworkEndpoint ep) in NetworkEndpoints)
            {
                if (_disabledNetworkProtocols.Contains(netProto) || Ipv6Blocked(netProto))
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
            Stack.InvalidateHostAddrs();
        }
    }

    /// <summary>Sets the administrative state and enables or disables the NIC to match (setAdminState).</summary>
    internal Error? SetAdminState(bool up, bool paused)
    {
        _enableDisableMu.Lock();
        try
        {
            AdminDown.Store(!up);
            if (!up)
            {
                DisableLocked();
                return null;
            }
            return paused ? null : EnableLocked();
        }
        finally
        {
            _enableDisableMu.Unlock();
        }
    }

    /// <summary>The NIC name can change (SetNICName).</summary>
    internal void SetName(string name) => _name = name;

    /// <summary>Reports whether the MTU stops proto: IPv6 needs 1280 bytes (nic_mtu_xplat.go ipv6Blocked).</summary>
    internal bool Ipv6Blocked(NetworkProtocolNumber proto)
    {
        if (proto != Header.Header.IPv6ProtocolNumber || MinMTU == 0 || IsLoopback())
        {
            return false;
        }
        return Link.MTU() < Header.Header.IPv6MinimumMTU;
    }

    /// <summary>Starts or stops IPv6 after an MTU change from oldMTU (ipv6MTUChanged).</summary>
    internal void Ipv6MTUChanged(uint oldMTU)
    {
        if (MinMTU == 0 || IsLoopback())
        {
            return;
        }
        bool wasBlocked = oldMTU < Header.Header.IPv6MinimumMTU;
        bool isBlocked = Ipv6Blocked(Header.Header.IPv6ProtocolNumber);
        if (wasBlocked == isBlocked)
        {
            return;
        }
        if (GetNetworkEndpoint(Header.Header.IPv6ProtocolNumber) is not { } ep)
        {
            return;
        }
        _enableDisableMu.Lock();
        try
        {
            if (!isBlocked)
            {
                if (Enabled())
                {
                    _ = ep.Enable();
                }
                return;
            }
            if (ep is IAddressableEndpoint addressable)
            {
                foreach (AddressWithPrefix a in addressable.PermanentAddresses())
                {
                    if (Header.Header.IsV6UnicastAddress(a.Address))
                    {
                        _ = addressable.RemovePermanentAddress(a.Address);
                    }
                }
            }
            ep.Disable();
            Stack.RemoveRoutes(r => r.NIC == _id && r.Destination.ID().Len() == Header.Header.IPv6AddressSize);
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
            if (_disabledNetworkProtocols.Contains(protocol) != enable)
            {
                return null;
            }
            if (enable)
            {
                _disabledNetworkProtocols.RemoveAll(p => p == protocol);
                return Enabled() ? ep.Enable() : null;
            }
            _disabledNetworkProtocols.Add(protocol);
            ep.Disable();
            // The neighbor table, static entries included, may be stale when
            // the protocol comes back.
            if (LinkAddrResolvers.TryGetValue(protocol, out LinkResolver? linkRes))
            {
                linkRes.Neigh.Clear();
            }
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

    public bool AllowExternalIPv4LoopbackTraffic() => _allowExternalIPv4LoopbackTraffic;

    public NICID ID() => _id;

    // The embedded NetworkLinkEndpoint of Go.

    public uint MTU() => Link.MTU();

    public void SetMTU(uint mtu) => Link.SetMTU(mtu);

    public ushort MaxHeaderLength() => Link.MaxHeaderLength();

    public LinkAddress LinkAddress() => Link.LinkAddress();

    public void SetLinkAddress(LinkAddress addr) => Link.SetLinkAddress(addr);

    public LinkEndpointCapabilities Capabilities() => Link.Capabilities();

    public void Attach(INetworkDispatcher? dispatcher) => Link.Attach(dispatcher);

    public bool IsAttached() => Link.IsAttached();

    public void Wait() => Link.Wait();

    public ARPHardwareType ARPHardwareType() => Link.ARPHardwareType();

    public void AddHeader(PacketBuffer pkt) => Link.AddHeader(pkt);

    public bool ParseHeader(PacketBuffer pkt) => Link.ParseHeader(pkt);

    public void Close() => Link.Close();

    public void SetOnCloseAction(Action? action) => Link.SetOnCloseAction(action);

    public string Name() => _name;

    /// <summary>Writes a packet on a route, queueing it while the next hop is resolved (WritePacket).</summary>
    public Error? WritePacket(Route r, PacketBuffer pkt)
    {
        Error? err = r.ResolvedFieldsInternal(null, out RouteInfo routeInfo, out _);
        switch (err)
        {
            case null:
                pkt.EgressRoute = routeInfo;
                return WritePacketInner(pkt);
            case ErrWouldBlock:
                return LinkResQueue.Enqueue(r, pkt);
            default:
                return err;
        }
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

    internal Error? WritePacketInner(PacketBuffer pkt)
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
            if (Ipv6Blocked(protocolAddress.Protocol))
            {
                return ErrInvalidOptionValue.Instance;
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

    public TransportPacketDisposition DeliverTransportPacket(TransportProtocolNumber protocol, PacketBuffer pkt) =>
        DeliverTransportPacketWithDefaultHandlerResult(protocol, pkt, out _);

    public TransportPacketDisposition DeliverTransportPacketWithDefaultHandlerResult(TransportProtocolNumber protocol, PacketBuffer pkt, out bool handledByDefault) =>
        DeliverTransportPacket(protocol, pkt, default(NoNATLocalDone), false, out handledByDefault);

    /// <summary>
    /// Delivers a transport packet (deliverTransportPacket). With metered set,
    /// a packet from a private NAT pipe takes the metered path, and done gets
    /// the disposition of packet-only effects, maybe after this returns. done
    /// is a struct, so the relay path allocates nothing.
    /// </summary>
    internal TransportPacketDisposition DeliverTransportPacket<TDone>(TransportProtocolNumber protocol, PacketBuffer pkt, TDone done, bool metered, out bool handledByDefault)
        where TDone : struct, INATLocalDone
    {
        handledByDefault = false;
        NATPacketInput? input = metered ? pkt.NATInput() : null;
        if (!Stack.TransportProtocols.TryGetValue(protocol, out TransportProtocolState? state))
        {
            LocalStats.UnknownL4ProtocolRcvdPacketCounts.Increment((ulong)protocol);
            _globalStats.UnknownL4ProtocolRcvdPacketCounts.Increment((ulong)protocol);
            if (input is not null)
            {
                AdmitUnreachable(input, pkt, done);
                return TransportPacketDisposition.TransportPacketHandled;
            }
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
        if (input is null ? Stack.Demux.DeliverPacket(protocol, pkt, id) : Stack.Demux.DeliverNATPacket(protocol, pkt, id, input))
        {
            return TransportPacketDisposition.TransportPacketHandled;
        }
        Func<TransportEndpointID, PacketBuffer, bool>? handler = state.DefaultHandler;
        if (handler is not null && (input is null || state.NatRelay) && handler(id, pkt))
        {
            handledByDefault = true;
            return TransportPacketDisposition.TransportPacketHandled;
        }
        if (input is not null)
        {
            AdmitUnknownDestination(input, transProto, id, pkt, handler is not null && !state.NatRelay ? handler : null, done);
            return TransportPacketDisposition.TransportPacketHandled;
        }
        return UnknownTransportDestination(transProto, id, pkt);
    }

    // The metered paths of deliverTransportPacket. They are separate so that
    // their closures are not allocated on the ordinary path.
    private static void AdmitUnreachable<TDone>(NATPacketInput input, PacketBuffer pkt, TDone done)
        where TDone : struct, INATLocalDone =>
        input.Admit(pkt, p => done.Done(p, TransportPacketDisposition.TransportPacketProtocolUnreachable));

    private void AdmitUnknownDestination<TDone>(NATPacketInput input, ITransportProtocol transProto, TransportEndpointID id, PacketBuffer pkt, Func<TransportEndpointID, PacketBuffer, bool>? callDefault, TDone done)
        where TDone : struct, INATLocalDone =>
        input.Admit(pkt, p =>
        {
            if (callDefault is null || !callDefault(id, p))
            {
                done.Done(p, UnknownTransportDestination(transProto, id, p));
            }
        });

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

    public Error? HandleNeighborProbe(NetworkProtocolNumber protocol, Address addr, LinkAddress linkAddr)
    {
        if (!LinkAddrResolvers.TryGetValue(protocol, out LinkResolver? l))
        {
            return ErrNotSupported.Instance;
        }
        l.Neigh.HandleProbe(addr, linkAddr);
        return null;
    }

    public Error? HandleNeighborConfirmation(NetworkProtocolNumber protocol, Address addr, LinkAddress linkAddr, ReachabilityConfirmationFlags flags)
    {
        if (!LinkAddrResolvers.TryGetValue(protocol, out LinkResolver? l))
        {
            return ErrNotSupported.Instance;
        }
        l.Neigh.HandleConfirmation(addr, linkAddr, flags);
        return null;
    }

    internal void IncNeighborUnreachableEntryLookups() => Inc(LocalStats.Neighbor.UnreachableEntryLookups, _globalStats.Neighbor.UnreachableEntryLookups);

    internal void IncNeighborDroppedConfirmationForNoninitiatedNeighbor() =>
        Inc(LocalStats.Neighbor.DroppedConfirmationForNoninitiatedNeighbor, _globalStats.Neighbor.DroppedConfirmationForNoninitiatedNeighbor);

    internal void IncNeighborDroppedInvalidLinkAddressConfirmations() =>
        Inc(LocalStats.Neighbor.DroppedInvalidLinkAddressConfirmations, _globalStats.Neighbor.DroppedInvalidLinkAddressConfirmations);

    internal Error? GetLinkAddress(Address addr, Address localAddr, NetworkProtocolNumber protocol, Action<LinkResolutionResult> onResolve)
    {
        if (!LinkAddrResolvers.TryGetValue(protocol, out LinkResolver? linkRes))
        {
            return ErrNotSupported.Instance;
        }
        if (linkRes.Resolver.ResolveStaticAddress(addr, out LinkAddress linkAddr))
        {
            onResolve(new LinkResolutionResult(linkAddr, null));
            return null;
        }
        return linkRes.Neigh.Entry(addr, localAddr, onResolve, out _, out _);
    }

    internal Error? Neighbors(NetworkProtocolNumber protocol, out List<NeighborEntry>? entries)
    {
        entries = null;
        if (!LinkAddrResolvers.TryGetValue(protocol, out LinkResolver? l))
        {
            return ErrNotSupported.Instance;
        }
        entries = l.Neigh.Entries();
        return null;
    }

    internal Error? NeighborLookup(NetworkProtocolNumber protocol, Address addr, out NeighborEntry entry, out bool found)
    {
        entry = default;
        found = false;
        if (!LinkAddrResolvers.TryGetValue(protocol, out LinkResolver? l))
        {
            return ErrNotSupported.Instance;
        }
        found = l.Neigh.Lookup(addr, out entry);
        return null;
    }

    internal Error? AddStaticNeighbor(Address addr, NetworkProtocolNumber protocol, LinkAddress linkAddress)
    {
        if (!LinkAddrResolvers.TryGetValue(protocol, out LinkResolver? l))
        {
            return ErrNotSupported.Instance;
        }
        l.Neigh.AddStaticEntry(addr, linkAddress);
        return null;
    }

    internal Error? RemoveNeighbor(NetworkProtocolNumber protocol, Address addr)
    {
        if (!LinkAddrResolvers.TryGetValue(protocol, out LinkResolver? l))
        {
            return ErrNotSupported.Instance;
        }
        return l.Neigh.RemoveEntry(addr) ? null : ErrBadAddress.Instance;
    }

    internal Error? ClearNeighbors(NetworkProtocolNumber protocol)
    {
        if (!LinkAddrResolvers.TryGetValue(protocol, out LinkResolver? l))
        {
            return ErrNotSupported.Instance;
        }
        l.Neigh.Clear();
        return null;
    }

    internal Error? NudConfigs(NetworkProtocolNumber protocol, out NUDConfigurations c)
    {
        c = default;
        if (!LinkAddrResolvers.TryGetValue(protocol, out LinkResolver? l))
        {
            return ErrNotSupported.Instance;
        }
        c = l.Neigh.Config();
        return null;
    }

    internal Error? SetNudConfigs(NetworkProtocolNumber protocol, NUDConfigurations c)
    {
        if (!LinkAddrResolvers.TryGetValue(protocol, out LinkResolver? l))
        {
            return ErrNotSupported.Instance;
        }
        c.ResetInvalidFields();
        l.Neigh.SetConfig(c);
        return null;
    }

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

    /// <summary>Starts duplicate address detection for addr (checkDuplicateAddress).</summary>
    internal Error? CheckDuplicateAddress(NetworkProtocolNumber protocol, Address addr, DADCompletionHandler h, out DADCheckAddressDisposition disposition)
    {
        if (!_duplicateAddressDetectors.TryGetValue(protocol, out IDuplicateAddressDetector? d))
        {
            disposition = 0;
            return ErrNotSupported.Instance;
        }
        disposition = d.CheckDuplicateAddress(addr, h);
        return null;
    }

    internal Error? MulticastForwarding(NetworkProtocolNumber protocol, out bool forwarding)
    {
        forwarding = false;
        if (GetNetworkEndpoint(protocol) is not { } ep)
        {
            return ErrUnknownProtocol.Instance;
        }
        if (ep is not IMulticastForwardingNetworkEndpoint f)
        {
            return ErrNotSupported.Instance;
        }
        forwarding = f.MulticastForwarding();
        return null;
    }

    internal Error? SetMulticastForwarding(NetworkProtocolNumber protocol, bool enable, out bool prev)
    {
        prev = false;
        if (GetNetworkEndpoint(protocol) is not { } ep)
        {
            return ErrUnknownProtocol.Instance;
        }
        if (ep is not IMulticastForwardingNetworkEndpoint f)
        {
            return ErrNotSupported.Instance;
        }
        prev = f.SetMulticastForwarding(enable);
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
        foreach ((NetworkProtocolNumber protocol, LinkResolver l) in LinkAddrResolvers)
        {
            Stack.NeighborTables.Of(protocol)?.Unregister(l.Neigh);
        }
        LinkResQueue.Cancel();
        _qDisc.Close();
        Link.Attach(null);
        if (closeLinkEndpoint)
        {
            Link.SetOnCloseAction(null);
        }
    }
}
