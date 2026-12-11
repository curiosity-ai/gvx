// Port of pkg/tcpip/stack/route.go.

using Gvx.Sync;

namespace Gvx.Tcpip.Stack;

/// <summary>A route to a remote network address (stack.Route). Call Release when done.</summary>
public sealed class Route
{
    private RouteInfo _info;
    private readonly Nic _localAddressNIC;
    private readonly Nic _outgoingNIC;
    private RWMutex _mu;
    private IAssignableAddressEndpoint? _localAddressEndpoint;
    private readonly uint _mtu;
    internal bool WeakHost;
    private LinkResolver? _linkRes;
    private NeighborCacheEntry? _neighborEntry;

    private Route(RouteInfo info, Nic localAddressNIC, Nic outgoingNIC, IAssignableAddressEndpoint localAddressEndpoint, uint mtu)
    {
        _info = info;
        _localAddressNIC = localAddressNIC;
        _outgoingNIC = outgoingNIC;
        _localAddressEndpoint = localAddressEndpoint;
        _mtu = mtu;
    }

    /// <summary>
    /// A route that only names its outgoing NIC, as Go builds
    /// <c>&amp;Route{outgoingNIC: n}</c> for a bridged frame. It holds no
    /// address reference, so it needs no Release.
    /// </summary>
    internal static Route ForOutgoingNIC(Nic n) => new(default, n, n, null!, 0);

    public Address RemoteAddress() => _info.RemoteAddress;

    public Address LocalAddress() => _info.LocalAddress;

    public LinkAddress LocalLinkAddress() => _info.LocalLinkAddress;

    public Address NextHop() => _info.NextHop;

    public NetworkProtocolNumber NetProto() => _info.NetProto;

    public PacketLooping Loop() => _info.Loop;

    public NICID OutgoingNIC() => _outgoingNIC.ID();

    /// <summary>The known route fields; the remote link address may be unset (Fields).</summary>
    public RouteInfo Fields()
    {
        _mu.RLock();
        RouteInfo f = _info;
        _mu.RUnlock();
        return f;
    }

    internal static Route? ConstructAndValidateRoute(NetworkProtocolNumber netProto, IAssignableAddressEndpoint addressEndpoint, Nic localAddressNIC, Nic outgoingNIC, Address gateway, Address localAddr, Address remoteAddr, bool handleLocal, bool multicastLoop, uint mtu)
    {
        if (localAddr.BitLen() == 0)
        {
            localAddr = addressEndpoint.AddressWithPrefix().Address;
        }
        if (localAddressNIC != outgoingNIC && Header.Header.IsV6LinkLocalUnicastAddress(localAddr))
        {
            addressEndpoint.DecRef();
            return null;
        }
        if (remoteAddr.BitLen() == 0)
        {
            remoteAddr = localAddr;
        }
        return MakeRoute(netProto, gateway, localAddr, remoteAddr, outgoingNIC, localAddressNIC, addressEndpoint, handleLocal, multicastLoop, mtu);
    }

    internal static Route MakeRoute(NetworkProtocolNumber netProto, Address gateway, Address localAddr, Address remoteAddr, Nic outgoingNIC, Nic localAddressNIC, IAssignableAddressEndpoint localAddressEndpoint, bool handleLocal, bool multicastLoop, uint mtu)
    {
        if (localAddressNIC.Stack != outgoingNIC.Stack)
        {
            throw new InvalidOperationException("cannot create a route with NICs from different stacks");
        }
        if (localAddr.BitLen() == 0)
        {
            localAddr = localAddressEndpoint.AddressWithPrefix().Address;
        }
        PacketLooping loop = PacketLooping.PacketOut;
        if (!outgoingNIC.IsLoopback())
        {
            if (handleLocal && localAddr != default && remoteAddr == localAddr)
            {
                loop = PacketLooping.PacketLoop;
            }
            else if (multicastLoop && (Header.Header.IsV4MulticastAddress(remoteAddr) || Header.Header.IsV6MulticastAddress(remoteAddr)))
            {
                loop |= PacketLooping.PacketLoop;
            }
            else if (remoteAddr == Header.Header.IPv4Broadcast)
            {
                loop |= PacketLooping.PacketLoop;
            }
            else if (localAddressEndpoint.AddressWithPrefix().Subnet().IsBroadcast(remoteAddr))
            {
                loop |= PacketLooping.PacketLoop;
            }
        }
        Route r = MakeRouteInner(netProto, localAddr, remoteAddr, outgoingNIC, localAddressNIC, localAddressEndpoint, loop, mtu);
        if ((r.Loop() & PacketLooping.PacketOut) == 0)
        {
            return r;
        }
        if ((outgoingNIC.Link.Capabilities() & LinkEndpointCapabilities.CapabilityResolutionRequired) != 0
            && outgoingNIC.LinkAddrResolvers.TryGetValue(r.NetProto(), out LinkResolver? linkRes))
        {
            r._linkRes = linkRes;
        }
        if (gateway.BitLen() > 0)
        {
            r._info.NextHop = gateway;
            return r;
        }
        if (r._linkRes is null)
        {
            return r;
        }
        if (r._linkRes.Resolver.ResolveStaticAddress(r.RemoteAddress(), out LinkAddress linkAddr))
        {
            r.ResolveWith(linkAddr);
            return r;
        }
        if (localAddressEndpoint.Subnet().IsBroadcast(remoteAddr))
        {
            r.ResolveWith(Header.Header.EthernetBroadcastAddress);
            return r;
        }
        if (r.RemoteAddress() == r.LocalAddress())
        {
            r.ResolveWith(r.LocalLinkAddress());
        }
        return r;
    }

    private static Route MakeRouteInner(NetworkProtocolNumber netProto, Address localAddr, Address remoteAddr, Nic outgoingNIC, Nic localAddressNIC, IAssignableAddressEndpoint localAddressEndpoint, PacketLooping loop, uint mtu)
    {
        if (mtu != 0)
        {
            uint adjusted = mtu - outgoingNIC.GetNetworkEndpoint(netProto)!.EndpointHeaderSize();
            mtu = adjusted > mtu ? 0 : adjusted;
        }
        var info = new RouteInfo
        {
            NetProto = netProto,
            LocalAddress = localAddr,
            LocalLinkAddress = outgoingNIC.Link.LinkAddress(),
            RemoteAddress = remoteAddr,
            Loop = loop,
        };
        return new Route(info, localAddressNIC, outgoingNIC, localAddressEndpoint, mtu);
    }

    internal static Route MakeLocalRoute(NetworkProtocolNumber netProto, Address localAddr, Address remoteAddr, Nic outgoingNIC, Nic localAddressNIC, IAssignableAddressEndpoint localAddressEndpoint)
    {
        PacketLooping loop = outgoingNIC.IsLoopback() ? PacketLooping.PacketOut : PacketLooping.PacketLoop;
        return MakeRouteInner(netProto, localAddr, remoteAddr, outgoingNIC, localAddressNIC, localAddressEndpoint, loop, 0);
    }

    public LinkAddress RemoteLinkAddress()
    {
        _mu.RLock();
        LinkAddress a = _info.RemoteLinkAddress;
        _mu.RUnlock();
        return a;
    }

    public NICID NICID() => _outgoingNIC.ID();

    public ushort MaxHeaderLength() => _outgoingNIC.GetNetworkEndpoint(NetProto())!.MaxHeaderLength();

    public Stats Stats() => _outgoingNIC.Stack.Stats();

    public ushort PseudoHeaderChecksum(TransportProtocolNumber protocol, ushort totalLen) =>
        Header.Header.PseudoHeaderChecksum(protocol, LocalAddress(), RemoteAddress(), totalLen);

    public bool RequiresTXTransportChecksum() =>
        !Local() && (_outgoingNIC.Link.Capabilities() & LinkEndpointCapabilities.CapabilityTXChecksumOffload) == 0;

    /// <summary>Reports whether the route supports gVisor GSO (HasGVisorGSOCapability).</summary>
    public bool HasGVisorGSOCapability() => _outgoingNIC.Link is IGSOEndpoint gso && gso.SupportedGSO() == SupportedGSO.GVisorGSOSupported;

    /// <summary>Reports whether the route supports host GSO (HasHostGSOCapability).</summary>
    public bool HasHostGSOCapability() => _outgoingNIC.Link is IGSOEndpoint gso && gso.SupportedGSO() == SupportedGSO.HostGSOSupported;

    /// <summary>The maximum GSO packet size of the link, or zero (GSOMaxSize).</summary>
    public uint GSOMaxSize() => _outgoingNIC.Link is IGSOEndpoint gso ? gso.GSOMaxSize() : 0;

    /// <summary>Reports whether the link can save and restore (HasSaveRestoreCapability).</summary>
    public bool HasSaveRestoreCapability() => (_outgoingNIC.Link.Capabilities() & LinkEndpointCapabilities.CapabilitySaveRestore) != 0;

    /// <summary>Sets the remote link address.</summary>
    public void ResolveWith(LinkAddress addr)
    {
        _mu.Lock();
        _info.RemoteLinkAddress = addr;
        _mu.Unlock();
    }

    internal Address NextHopOrRemote() => NextHop().BitLen() == 0 ? RemoteAddress() : NextHop();

    private bool Local() => Loop() == PacketLooping.PacketLoop || _outgoingNIC.IsLoopback();

    /// <summary>Reports whether the route still needs link resolution.</summary>
    public bool IsResolutionRequired()
    {
        _mu.RLock();
        try
        {
            return IsResolutionRequiredRLocked();
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    private bool IsResolutionRequiredRLocked() => _info.RemoteLinkAddress.Length == 0 && _linkRes is not null && IsValidForOutgoingRLocked() && !Local();

    internal bool IsValidForOutgoing()
    {
        _mu.RLock();
        try
        {
            return IsValidForOutgoingRLocked();
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    private bool IsValidForOutgoingRLocked()
    {
        if (!_outgoingNIC.Enabled())
        {
            return false;
        }
        IAssignableAddressEndpoint? ep = _localAddressEndpoint;
        if (ep is null || !_localAddressNIC.IsValidForOutgoing(ep))
        {
            return false;
        }
        if (_outgoingNIC != _localAddressNIC && !WeakHost && !Gvx.Tcpip.Stack.Stack.IsNICForwarding(_localAddressNIC, NetProto())
            && (!_outgoingNIC.Stack.HandleLocal() || !_outgoingNIC.HasAddress(NetProto(), RemoteAddress())))
        {
            return false;
        }
        return true;
    }

    /// <summary>Writes a packet through the route's network endpoint.</summary>
    public Error? WritePacket(NetworkHeaderParams parameters, PacketBuffer pkt) =>
        !IsValidForOutgoing() ? ErrInvalidEndpointState.Instance : _outgoingNIC.GetNetworkEndpoint(NetProto())!.WritePacket(this, parameters, pkt);

    public Error? WriteHeaderIncludedPacket(PacketBuffer pkt) =>
        !IsValidForOutgoing() ? ErrInvalidEndpointState.Instance : _outgoingNIC.GetNetworkEndpoint(NetProto())!.WriteHeaderIncludedPacket(this, pkt);

    public byte DefaultTTL() => _outgoingNIC.GetNetworkEndpoint(NetProto())!.DefaultTTL();

    public uint MTU() => _mtu > 0 ? _mtu : _outgoingNIC.GetNetworkEndpoint(NetProto())!.MTU();

    /// <summary>Drops the route's reference to its local address.</summary>
    public void Release()
    {
        _mu.Lock();
        try
        {
            _localAddressEndpoint?.DecRef();
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Takes another reference to the local address.</summary>
    public void Acquire()
    {
        _mu.RLock();
        try
        {
            if (_localAddressEndpoint is { } ep && !ep.TryIncRef())
            {
                throw new InvalidOperationException($"failed to increment reference count for local address endpoint = {LocalAddress()}");
            }
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>The stack the route belongs to.</summary>
    public Stack Stack() => _outgoingNIC.Stack;

    private bool IsV4Broadcast(Address addr)
    {
        if (addr == Header.Header.IPv4Broadcast)
        {
            return true;
        }
        _mu.RLock();
        IAssignableAddressEndpoint? ep = _localAddressEndpoint;
        _mu.RUnlock();
        return ep is not null && ep.Subnet().IsBroadcast(addr);
    }

    /// <summary>Reports whether the route sends to a broadcast address.</summary>
    public bool IsOutboundBroadcast() => IsV4Broadcast(RemoteAddress());

    /// <summary>
    /// Resolves the route's fields (ResolvedFields). Returns null when they are
    /// known now; ErrWouldBlock while resolution runs, after which afterResolve
    /// gets the result.
    /// </summary>
    public Error? ResolvedFields(Action<ResolvedFieldsResult>? afterResolve) => ResolvedFieldsInternal(afterResolve, out _, out _);

    internal Error? ResolvedFieldsInternal(Action<ResolvedFieldsResult>? afterResolve, out RouteInfo fields, out ResolutionToken? done)
    {
        done = null;
        bool resolutionRequired;
        _mu.RLock();
        try
        {
            fields = _info;
            resolutionRequired = IsResolutionRequiredRLocked();
        }
        finally
        {
            _mu.RUnlock();
        }
        if (!resolutionRequired)
        {
            afterResolve?.Invoke(new ResolvedFieldsResult(fields, null));
            return null;
        }
        NeighborCacheEntry? nEntry = GetCachedNeighborEntry();
        if (nEntry is not null && nEntry.GetRemoteLinkAddress(out LinkAddress cached))
        {
            fields.RemoteLinkAddress = cached;
            afterResolve?.Invoke(new ResolvedFieldsResult(fields, null));
            return null;
        }
        return ResolveSlow(afterResolve, ref fields, out done);
    }

    // The resolution path of ResolvedFieldsInternal. It is separate so that
    // the closure below is not allocated on the fast paths.
    private Error? ResolveSlow(Action<ResolvedFieldsResult>? afterResolve, ref RouteInfo fields, out ResolutionToken? done)
    {
        Address linkAddressResolutionRequestLocalAddr = _localAddressNIC == _outgoingNIC ? LocalAddress() : default;
        RouteInfo afterResolveFields = fields;
        Error? err = _linkRes!.Neigh.Entry(NextHopOrRemote(), linkAddressResolutionRequestLocalAddr, lrr =>
        {
            if (afterResolve is not null)
            {
                RouteInfo f = afterResolveFields;
                if (lrr.Err is null)
                {
                    f.RemoteLinkAddress = lrr.LinkAddress;
                }
                afterResolve(new ResolvedFieldsResult(f, lrr.Err));
            }
        }, out NeighborCacheEntry? entry, out done);
        if (err is null)
        {
            entry!.GetRemoteLinkAddress(out LinkAddress resolved);
            fields.RemoteLinkAddress = resolved;
        }
        SetCachedNeighborEntry(entry);
        return err;
    }

    private NeighborCacheEntry? GetCachedNeighborEntry()
    {
        _mu.RLock();
        NeighborCacheEntry? e = _neighborEntry;
        _mu.RUnlock();
        return e;
    }

    private void SetCachedNeighborEntry(NeighborCacheEntry? entry)
    {
        _mu.Lock();
        _neighborEntry = entry;
        _mu.Unlock();
    }

    /// <summary>Tells the neighbor cache that the next hop is reachable (ConfirmReachable).</summary>
    public void ConfirmReachable() => GetCachedNeighborEntry()?.HandleUpperLevelConfirmation();
}

/// <summary>The result of <see cref="Route.ResolvedFields"/> (stack.ResolvedFieldsResult).</summary>
public readonly record struct ResolvedFieldsResult(RouteInfo RouteInfo, Error? Err);

