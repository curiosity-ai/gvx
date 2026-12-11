// Port of pkg/tcpip/stack/transport_demuxer.go.
//
// Pending: queued transport protocols (TCP's processor queue) wait for the
// TCP port; NAT delivery waits for conntrack.

using Gvx.Sync;
using Gvx.Tcpip.Hash.Jenkins;
using Gvx.Tcpip.Ports;

namespace Gvx.Tcpip.Stack;

internal readonly record struct ProtocolIDs(NetworkProtocolNumber Network, TransportProtocolNumber Transport);

/// <summary>The endpoints of one network and transport protocol pair (stack.transportEndpoints).</summary>
internal sealed class TransportEndpoints
{
    internal RWMutex Mu;
    internal readonly Dictionary<TransportEndpointID, EndpointsByNIC> Endpoints = [];
    internal readonly List<IRawTransportEndpoint> RawEndpoints = [];

    internal void UnregisterEndpoint(TransportEndpointID id, ITransportEndpoint ep, Flags flags, NICID bindToDevice)
    {
        Mu.Lock();
        try
        {
            if (Endpoints.TryGetValue(id, out EndpointsByNIC? epsByNIC) && epsByNIC.UnregisterEndpoint(bindToDevice, ep, flags))
            {
                Endpoints.Remove(id);
            }
        }
        finally
        {
            Mu.Unlock();
        }
    }

    internal List<ITransportEndpoint> AllTransportEndpoints()
    {
        Mu.RLock();
        try
        {
            var es = new List<ITransportEndpoint>(Endpoints.Count);
            foreach (EndpointsByNIC e in Endpoints.Values)
            {
                es.AddRange(e.TransportEndpoints());
            }
            return es;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <summary>Finds the best match: exact, any local address, any remote, then both (findEndpointLocked).</summary>
    internal EndpointsByNIC? FindEndpointLocked(TransportEndpointID id)
    {
        if (Endpoints.TryGetValue(id, out EndpointsByNIC? ep))
        {
            return ep;
        }
        if (Endpoints.TryGetValue(id with { LocalAddress = default }, out ep))
        {
            return ep;
        }
        TransportEndpointID nid = id with { RemoteAddress = default, RemotePort = 0 };
        if (Endpoints.TryGetValue(nid, out ep))
        {
            return ep;
        }
        return Endpoints.TryGetValue(nid with { LocalAddress = default }, out ep) ? ep : null;
    }

    internal List<EndpointsByNIC> FindAllEndpointsLocked(TransportEndpointID id)
    {
        var matched = new List<EndpointsByNIC>();
        if (Endpoints.TryGetValue(id, out EndpointsByNIC? ep))
        {
            matched.Add(ep);
        }
        if (Endpoints.TryGetValue(id with { LocalAddress = default }, out ep))
        {
            matched.Add(ep);
        }
        TransportEndpointID nid = id with { RemoteAddress = default, RemotePort = 0 };
        if (Endpoints.TryGetValue(nid, out ep))
        {
            matched.Add(ep);
        }
        if (Endpoints.TryGetValue(nid with { LocalAddress = default }, out ep))
        {
            matched.Add(ep);
        }
        return matched;
    }
}

/// <summary>The endpoints of one 4-tuple, by bound NIC (stack.endpointsByNIC).</summary>
internal sealed partial class EndpointsByNIC(uint seed)
{
    internal readonly uint Seed = seed;
    internal RWMutex Mu;
    internal readonly Dictionary<NICID, MultiPortEndpoint> Endpoints = [];

    internal List<ITransportEndpoint> TransportEndpoints()
    {
        Mu.RLock();
        try
        {
            var eps = new List<ITransportEndpoint>();
            foreach (MultiPortEndpoint ep in Endpoints.Values)
            {
                eps.AddRange(ep.TransportEndpoints());
            }
            return eps;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    internal bool HandlePacket(TransportEndpointID id, PacketBuffer pkt)
    {
        Mu.RLock();
        if (!Endpoints.TryGetValue(pkt.NICID, out MultiPortEndpoint? mpep) && !Endpoints.TryGetValue(0, out mpep))
        {
            Mu.RUnlock();
            return false;
        }
        if (TransportDemuxer.IsInboundMulticastOrBroadcast(pkt, id.LocalAddress))
        {
            mpep.HandlePacketAll(id, pkt);
            Mu.RUnlock();
            return true;
        }
        ITransportEndpoint transEP = mpep.SelectEndpoint(id, Seed);
        if (mpep.Demux.QueuedProtocol(mpep.NetProto, mpep.TransProto) is { } queued)
        {
            queued.QueuePacket(transEP, id, pkt);
            Mu.RUnlock();
            return true;
        }
        Mu.RUnlock();
        transEP.HandlePacket(id, pkt);
        return true;
    }

    internal void HandleError(Nic n, TransportEndpointID id, ITransportError transErr, PacketBuffer pkt)
    {
        Mu.RLock();
        if (!Endpoints.TryGetValue(n.ID(), out MultiPortEndpoint? mpep) && !Endpoints.TryGetValue(0, out mpep))
        {
            Mu.RUnlock();
            return;
        }
        ITransportEndpoint transEP = mpep.SelectEndpoint(id, Seed);
        Mu.RUnlock();
        transEP.HandleError(transErr, pkt);
    }

    internal Error? RegisterEndpoint(TransportDemuxer d, NetworkProtocolNumber netProto, TransportProtocolNumber transProto, ITransportEndpoint t, Flags flags, NICID bindToDevice)
    {
        Mu.Lock();
        try
        {
            bool ok = Endpoints.TryGetValue(bindToDevice, out MultiPortEndpoint? multiPortEp);
            multiPortEp ??= new MultiPortEndpoint(d, netProto, transProto);
            if (multiPortEp.SingleRegisterEndpoint(t, flags) is { } err)
            {
                return err;
            }
            if (!ok)
            {
                Endpoints[bindToDevice] = multiPortEp;
            }
            return null;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    internal Error? CheckEndpoint(Flags flags, NICID bindToDevice)
    {
        Mu.RLock();
        try
        {
            return Endpoints.TryGetValue(bindToDevice, out MultiPortEndpoint? m) ? m.SingleCheckEndpoint(flags) : null;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    internal bool UnregisterEndpoint(NICID bindToDevice, ITransportEndpoint t, Flags flags)
    {
        Mu.Lock();
        try
        {
            if (!Endpoints.TryGetValue(bindToDevice, out MultiPortEndpoint? m))
            {
                return false;
            }
            if (m.UnregisterEndpoint(t, flags))
            {
                Endpoints.Remove(bindToDevice);
            }
            return Endpoints.Count == 0;
        }
        finally
        {
            Mu.Unlock();
        }
    }
}

/// <summary>Endpoints sharing a port through SO_REUSEPORT or SO_REUSEADDR (stack.multiPortEndpoint).</summary>
internal sealed partial class MultiPortEndpoint(TransportDemuxer demux, NetworkProtocolNumber netProto, TransportProtocolNumber transProto)
{
    internal readonly TransportDemuxer Demux = demux;
    internal readonly NetworkProtocolNumber NetProto = netProto;
    internal readonly TransportProtocolNumber TransProto = transProto;
    internal FlagCounter _flags;
    internal RWMutex _mu;
    internal readonly List<ITransportEndpoint> _endpoints = [];

    internal List<ITransportEndpoint> TransportEndpoints()
    {
        _mu.RLock();
        var eps = new List<ITransportEndpoint>(_endpoints);
        _mu.RUnlock();
        return eps;
    }

    internal static uint ReciprocalScale(uint val, uint n) => (uint)(((ulong)val * n) >> 32);

    /// <summary>Picks an endpoint by flow hash, or the most recent one for SO_REUSEADDR.</summary>
    internal ITransportEndpoint SelectEndpoint(TransportEndpointID id, uint seed)
    {
        _mu.RLock();
        try
        {
            if (_endpoints.Count == 1)
            {
                return _endpoints[0];
            }
            if (_flags.SharedFlags().ToFlags().Effective().MostRecent)
            {
                return _endpoints[^1];
            }
            Span<byte> payload = [(byte)id.LocalPort, (byte)(id.LocalPort >> 8), (byte)id.RemotePort, (byte)(id.RemotePort >> 8)];
            var h = new Sum32(seed);
            h.Write(payload);
            h.Write(id.LocalAddress.AsSlice());
            h.Write(id.RemoteAddress.AsSlice());
            return _endpoints[(int)ReciprocalScale(h.Hash(), (uint)_endpoints.Count)];
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    internal void HandlePacketAll(TransportEndpointID id, PacketBuffer pkt)
    {
        _mu.RLock();
        try
        {
            IQueuedTransportProtocol? queued = Demux.QueuedProtocol(NetProto, TransProto);
            for (int i = 0; i < _endpoints.Count - 1; i++)
            {
                PacketBuffer clone = pkt.Clone();
                if (queued is not null)
                {
                    queued.QueuePacket(_endpoints[i], id, clone);
                }
                else
                {
                    _endpoints[i].HandlePacket(id, clone);
                }
                clone.DecRef();
            }
            if (queued is not null)
            {
                queued.QueuePacket(_endpoints[^1], id, pkt);
            }
            else
            {
                _endpoints[^1].HandlePacket(id, pkt);
            }
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    internal Error? SingleRegisterEndpoint(ITransportEndpoint t, Flags flags)
    {
        _mu.Lock();
        try
        {
            BitFlags bits = flags.Bits() & BitFlags.MultiBindFlagMask;
            if (_endpoints.Count != 0 && _flags.TotalRefs() > 0 && (bits & _flags.SharedFlags()) == 0)
            {
                return ErrPortInUse.Instance;
            }
            _endpoints.Add(t);
            _flags.AddRef(bits);
            return null;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    internal Error? SingleCheckEndpoint(Flags flags)
    {
        _mu.RLock();
        try
        {
            BitFlags bits = flags.Bits() & BitFlags.MultiBindFlagMask;
            return _endpoints.Count != 0 && _flags.TotalRefs() > 0 && (bits & _flags.SharedFlags()) == 0 ? ErrPortInUse.Instance : null;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    internal bool UnregisterEndpoint(ITransportEndpoint t, Flags flags)
    {
        _mu.Lock();
        try
        {
            int i = _endpoints.IndexOf(t);
            if (i >= 0)
            {
                _endpoints.RemoveAt(i);
                _flags.DropRef(flags.Bits() & BitFlags.MultiBindFlagMask);
            }
            return _endpoints.Count == 0;
        }
        finally
        {
            _mu.Unlock();
        }
    }
}

/// <summary>Delivers packets to transport endpoints by 4-tuple (stack.transportDemuxer).</summary>
internal sealed partial class TransportDemuxer
{
    internal readonly Stack _stack;
    internal readonly Dictionary<ProtocolIDs, TransportEndpoints> _protocol = [];

    // Protocols that take packets through QueuePacket instead of
    // HandlePacket (queuedProtocols).
    internal readonly Dictionary<ProtocolIDs, IQueuedTransportProtocol> _queuedProtocols = [];

    /// <summary>The endpoints of one protocol pair, or null when the stack lacks it.</summary>
    internal TransportEndpoints? Endpoints(NetworkProtocolNumber net, TransportProtocolNumber trans) =>
        _protocol.TryGetValue(new ProtocolIDs(net, trans), out TransportEndpoints? eps) ? eps : null;

    internal TransportDemuxer(Stack stack)
    {
        _stack = stack;
        foreach (NetworkProtocolNumber netProto in stack.NetworkProtocols.Keys)
        {
            foreach ((TransportProtocolNumber proto, TransportProtocolState state) in stack.TransportProtocols)
            {
                var ids = new ProtocolIDs(netProto, proto);
                _protocol[ids] = new TransportEndpoints();
                if (state.Proto is IQueuedTransportProtocol q)
                {
                    _queuedProtocols[ids] = q;
                }
            }
        }
    }

    /// <summary>The queueing protocol for the pair, or null when packets go to HandlePacket.</summary>
    internal IQueuedTransportProtocol? QueuedProtocol(NetworkProtocolNumber netProto, TransportProtocolNumber transProto) =>
        _queuedProtocols.TryGetValue(new ProtocolIDs(netProto, transProto), out IQueuedTransportProtocol? q) ? q : null;

    internal static bool IsInboundMulticastOrBroadcast(PacketBuffer pkt, Address localAddr) =>
        pkt.NetworkPacketInfo.LocalAddressBroadcast || Header.Header.IsV4MulticastAddress(localAddr) || Header.Header.IsV6MulticastAddress(localAddr);

    private static bool IsSpecified(Address addr) => addr != Header.Header.IPv4Any && addr != Header.Header.IPv6Any;

    internal Error? RegisterEndpoint(NetworkProtocolNumber[] netProtos, TransportProtocolNumber protocol, TransportEndpointID id, ITransportEndpoint ep, Flags flags, NICID bindToDevice)
    {
        for (int i = 0; i < netProtos.Length; i++)
        {
            if (SingleRegisterEndpoint(netProtos[i], protocol, id, ep, flags, bindToDevice) is { } err)
            {
                UnregisterEndpoint(netProtos[..i], protocol, id, ep, flags, bindToDevice);
                return err;
            }
        }
        return null;
    }

    internal Error? CheckEndpoint(NetworkProtocolNumber[] netProtos, TransportProtocolNumber protocol, TransportEndpointID id, Flags flags, NICID bindToDevice)
    {
        foreach (NetworkProtocolNumber n in netProtos)
        {
            if (SingleCheckEndpoint(n, protocol, id, flags, bindToDevice) is { } err)
            {
                return err;
            }
        }
        return null;
    }

    private Error? SingleRegisterEndpoint(NetworkProtocolNumber netProto, TransportProtocolNumber protocol, TransportEndpointID id, ITransportEndpoint ep, Flags flags, NICID bindToDevice)
    {
        if (id.RemotePort != 0)
        {
            flags.LoadBalanced = false;
        }
        if (!_protocol.TryGetValue(new ProtocolIDs(netProto, protocol), out TransportEndpoints? eps))
        {
            return ErrUnknownProtocol.Instance;
        }
        eps.Mu.Lock();
        try
        {
            bool ok = eps.Endpoints.TryGetValue(id, out EndpointsByNIC? epsByNIC);
            epsByNIC ??= new EndpointsByNIC(_stack.SeedValue);
            if (epsByNIC.RegisterEndpoint(this, netProto, protocol, ep, flags, bindToDevice) is { } err)
            {
                return err;
            }
            if (!ok)
            {
                eps.Endpoints[id] = epsByNIC;
            }
            return null;
        }
        finally
        {
            eps.Mu.Unlock();
        }
    }

    private Error? SingleCheckEndpoint(NetworkProtocolNumber netProto, TransportProtocolNumber protocol, TransportEndpointID id, Flags flags, NICID bindToDevice)
    {
        if (id.RemotePort != 0)
        {
            flags.LoadBalanced = false;
        }
        if (!_protocol.TryGetValue(new ProtocolIDs(netProto, protocol), out TransportEndpoints? eps))
        {
            return ErrUnknownProtocol.Instance;
        }
        eps.Mu.RLock();
        try
        {
            return eps.Endpoints.TryGetValue(id, out EndpointsByNIC? epsByNIC) ? epsByNIC.CheckEndpoint(flags, bindToDevice) : null;
        }
        finally
        {
            eps.Mu.RUnlock();
        }
    }

    internal void UnregisterEndpoint(ReadOnlySpan<NetworkProtocolNumber> netProtos, TransportProtocolNumber protocol, TransportEndpointID id, ITransportEndpoint ep, Flags flags, NICID bindToDevice)
    {
        if (id.RemotePort != 0)
        {
            flags.LoadBalanced = false;
        }
        foreach (NetworkProtocolNumber n in netProtos)
        {
            if (_protocol.TryGetValue(new ProtocolIDs(n, protocol), out TransportEndpoints? eps))
            {
                eps.UnregisterEndpoint(id, ep, flags, bindToDevice);
            }
        }
    }

    /// <summary>Delivers pkt to the endpoint for id. Returns false if none took it.</summary>
    internal bool DeliverPacket(TransportProtocolNumber protocol, PacketBuffer pkt, TransportEndpointID id)
    {
        if (!_protocol.TryGetValue(new ProtocolIDs(pkt.NetworkProtocolNumber, protocol), out TransportEndpoints? eps))
        {
            return false;
        }
        if (protocol == Header.Header.UDPProtocolNumber && IsInboundMulticastOrBroadcast(pkt, id.LocalAddress))
        {
            eps.Mu.RLock();
            List<EndpointsByNIC> destEPs = eps.FindAllEndpointsLocked(id);
            eps.Mu.RUnlock();
            if (destEPs.Count == 0)
            {
                _stack.StatsValue.UDP.UnknownPortErrors.Increment();
                return false;
            }
            for (int i = 0; i < destEPs.Count - 1; i++)
            {
                PacketBuffer clone = pkt.Clone();
                destEPs[i].HandlePacket(id, clone);
                clone.DecRef();
            }
            destEPs[^1].HandlePacket(id, pkt);
            return true;
        }
        if (protocol == Header.Header.TCPProtocolNumber
            && (!IsSpecified(id.LocalAddress) || !IsSpecified(id.RemoteAddress) || IsInboundMulticastOrBroadcast(pkt, id.LocalAddress)))
        {
            _stack.StatsValue.TCP.InvalidSegmentsReceived.Increment();
            return true;
        }
        eps.Mu.RLock();
        EndpointsByNIC? ep = eps.FindEndpointLocked(id);
        eps.Mu.RUnlock();
        if (ep is null)
        {
            if (protocol == Header.Header.UDPProtocolNumber)
            {
                _stack.StatsValue.UDP.UnknownPortErrors.Increment();
            }
            return false;
        }
        return ep.HandlePacket(id, pkt);
    }

    internal bool DeliverRawPacket(TransportProtocolNumber protocol, PacketBuffer pkt)
    {
        if (!_protocol.TryGetValue(new ProtocolIDs(pkt.NetworkProtocolNumber, protocol), out TransportEndpoints? eps))
        {
            return false;
        }
        eps.Mu.RLock();
        IRawTransportEndpoint[] rawEPs = [.. eps.RawEndpoints];
        eps.Mu.RUnlock();
        foreach (IRawTransportEndpoint rawEP in rawEPs)
        {
            PacketBuffer clone = pkt.Clone();
            rawEP.HandlePacket(clone);
            clone.DecRef();
        }
        return rawEPs.Length != 0;
    }

    internal bool DeliverError(Nic n, NetworkProtocolNumber net, TransportProtocolNumber trans, ITransportError transErr, PacketBuffer pkt, TransportEndpointID id)
    {
        if (!_protocol.TryGetValue(new ProtocolIDs(net, trans), out TransportEndpoints? eps))
        {
            return false;
        }
        eps.Mu.RLock();
        EndpointsByNIC? ep = eps.FindEndpointLocked(id);
        eps.Mu.RUnlock();
        if (ep is null)
        {
            return false;
        }
        ep.HandleError(n, id, transErr, pkt);
        return true;
    }

    internal ITransportEndpoint? FindTransportEndpoint(NetworkProtocolNumber netProto, TransportProtocolNumber transProto, TransportEndpointID id, NICID nicID)
    {
        if (!_protocol.TryGetValue(new ProtocolIDs(netProto, transProto), out TransportEndpoints? eps))
        {
            return null;
        }
        eps.Mu.RLock();
        EndpointsByNIC? epsByNIC = eps.FindEndpointLocked(id);
        if (epsByNIC is null)
        {
            eps.Mu.RUnlock();
            return null;
        }
        epsByNIC.Mu.RLock();
        eps.Mu.RUnlock();
        if (!epsByNIC.Endpoints.TryGetValue(nicID, out MultiPortEndpoint? mpep) && !epsByNIC.Endpoints.TryGetValue(0, out mpep))
        {
            epsByNIC.Mu.RUnlock();
            return null;
        }
        ITransportEndpoint ep = mpep.SelectEndpoint(id, epsByNIC.Seed);
        epsByNIC.Mu.RUnlock();
        return ep;
    }

    internal Error? RegisterRawEndpoint(NetworkProtocolNumber netProto, TransportProtocolNumber transProto, IRawTransportEndpoint ep)
    {
        if (!_protocol.TryGetValue(new ProtocolIDs(netProto, transProto), out TransportEndpoints? eps))
        {
            return ErrNotSupported.Instance;
        }
        eps.Mu.Lock();
        eps.RawEndpoints.Add(ep);
        eps.Mu.Unlock();
        return null;
    }

    internal void UnregisterRawEndpoint(NetworkProtocolNumber netProto, TransportProtocolNumber transProto, IRawTransportEndpoint ep)
    {
        if (!_protocol.TryGetValue(new ProtocolIDs(netProto, transProto), out TransportEndpoints? eps))
        {
            throw new InvalidOperationException($"tried to unregister endpoint with unsupported network and transport protocol pair: {(uint)netProto}, {(uint)transProto}");
        }
        eps.Mu.Lock();
        int i = eps.RawEndpoints.IndexOf(ep);
        if (i >= 0)
        {
            // Go swaps the last element into place.
            eps.RawEndpoints[i] = eps.RawEndpoints[^1];
            eps.RawEndpoints.RemoveAt(eps.RawEndpoints.Count - 1);
        }
        eps.Mu.Unlock();
    }

    internal List<ITransportEndpoint> AllEndpoints()
    {
        var es = new List<ITransportEndpoint>();
        foreach (TransportEndpoints eps in _protocol.Values)
        {
            es.AddRange(eps.AllTransportEndpoints());
        }
        return es;
    }
}
