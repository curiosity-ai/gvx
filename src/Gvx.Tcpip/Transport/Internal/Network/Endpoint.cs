// Port of pkg/tcpip/transport/internal/network/endpoint.go,
// endpoint_state.go (Resume), and packet_owner_xplat.go: the network layer
// part of datagram endpoints (UDP, ICMP, raw).

using Gvx.Errors;
using Gvx.Sync;
using Gvx.Tcpip.Stack;
using Gvx.Waiter;
using static Gvx.Tcpip.Header.Header;
using StackRoute = Gvx.Tcpip.Stack.Route;

namespace Gvx.Tcpip.Transport.Internal.Network;

/// <summary>A multicast group joined on a NIC (network.multicastMembership).</summary>
internal readonly record struct MulticastMembership(NICID NicID, Address MulticastAddr);

/// <summary>What a write needs to know about the route (network.WritePacketInfo).</summary>
public struct WritePacketInfo
{
    public NetworkProtocolNumber NetProto;
    public Address LocalAddress;
    public Address RemoteAddress;
    public ushort MaxHeaderLength;
    public bool RequiresTXTransportChecksum;
}

/// <summary>The route and parameters of one write (network.WriteContext). Release it when done.</summary>
public struct WriteContext
{
    internal Endpoint E;
    internal StackRoute Route;
    internal byte Ttl;
    internal byte Tos;
    internal bool Df;

    /// <summary>The MTU of the route (MTU).</summary>
    public readonly uint MTU() => Route.MTU();

    /// <summary>Releases the route (Release).</summary>
    public void Release()
    {
        Route.Release();
        this = default;
    }

    /// <summary>The route's protocol, addresses, and header needs (PacketInfo).</summary>
    public readonly WritePacketInfo PacketInfo() => new()
    {
        NetProto = Route.NetProto(),
        LocalAddress = Route.LocalAddress(),
        RemoteAddress = Route.RemoteAddress(),
        MaxHeaderLength = Route.MaxHeaderLength(),
        RequiresTXTransportChecksum = Route.RequiresTXTransportChecksum(),
    };

    /// <summary>A packet for data if the send buffer has room, else null (TryNewPacketBuffer).</summary>
    public readonly PacketBuffer? TryNewPacketBuffer(int reserveHdrBytes, Buffer data)
    {
        Endpoint e = E;
        e.SendBufferSizeInUseMu.Lock();
        try
        {
            if (!e.HasSendSpaceRLocked())
            {
                return null;
            }
            return NewPacketBufferLocked(reserveHdrBytes, data, e.Ops.GetMark());
        }
        finally
        {
            e.SendBufferSizeInUseMu.Unlock();
        }
    }

    /// <summary>A packet with the payloader's bytes if the send buffer has room (TryNewPacketBufferFromPayloader).</summary>
    public readonly Error? TryNewPacketBufferFromPayloader(int reserveHdrBytes, IPayloader payloader, out PacketBuffer? pkt)
    {
        pkt = null;
        Endpoint e = E;
        e.SendBufferSizeInUseMu.Lock();
        try
        {
            if (!e.HasSendSpaceRLocked())
            {
                return ErrWouldBlock.Instance;
            }
            // Go's Buffer.WriteFromReader: copy Len() bytes, stopping at EOF.
            // Read straight into a pooled view so the write allocates no array.
            long len = payloader.Len();
            Buffer data = default;
            if (len > 0)
            {
                View v = View.NewSize(checked((int)len));
                Span<byte> dst = v.AsSlice();
                int total = 0;
                while (total < dst.Length)
                {
                    Errno err = payloader.Read(dst[total..], out int n);
                    total += n;
                    if (err != Errno.NOERRNO)
                    {
                        if (err == GoErr.EOF)
                        {
                            break;
                        }
                        v.Release();
                        return ErrBadBuffer.Instance;
                    }
                    if (n == 0)
                    {
                        break;
                    }
                }
                v.CapLength(total);
                data = Buffer.MakeWithView(v);
            }
            pkt = NewPacketBufferLocked(reserveHdrBytes, data, e.Ops.GetMark());
            return null;
        }
        finally
        {
            e.SendBufferSizeInUseMu.Unlock();
        }
    }

    private readonly PacketBuffer NewPacketBufferLocked(int reserveHdrBytes, Buffer data, uint mark)
    {
        Endpoint e = E;
        ushort expOptVal = 0;
        if (e.Stack.GetNICByID(Route.OutgoingNIC(), out Nic? nic) is null && nic!.GetExperimentIPOptionEnabled())
        {
            expOptVal = e.Ops.GetExperimentOptionValue();
        }
        if (Route.NetProto() == IPv6ProtocolNumber && expOptVal != 0)
        {
            reserveHdrBytes += IPv6ExperimentHdrLength;
        }

        long pktSize = reserveHdrBytes + data.Size;
        e.SendBufferSizeInUse += pktSize;
        return PacketBuffer.NewPacketBuffer(new PacketBufferOptions
        {
            ReserveHeaderBytes = reserveHdrBytes,
            Payload = data,
            Mark = mark,
            ReleaseHandler = e,
            ReleaseArg = pktSize,
        });
    }

    /// <summary>Writes the packet on the route; ErrNoBufferSpace is dropped unless the socket wants errors (WritePacket).</summary>
    public readonly Error? WritePacket(PacketBuffer pkt, bool headerIncluded)
    {
        E.Mu.RLock();
        pkt.Owner = E.Owner;
        E.Mu.RUnlock();

        if (headerIncluded)
        {
            return Route.WriteHeaderIncludedPacket(pkt);
        }

        ushort expOptVal = 0;
        if (E.Stack.GetNICByID(Route.OutgoingNIC(), out Nic? nic) is null && nic!.GetExperimentIPOptionEnabled())
        {
            expOptVal = E.Ops.GetExperimentOptionValue();
        }

        Error? err = Route.WritePacket(new NetworkHeaderParams
        {
            Protocol = E.TransProto,
            TTL = Ttl,
            TOS = Tos,
            DF = Df,
            ExperimentOptionValue = expOptVal,
        }, pkt);

        if (err is ErrNoBufferSpace)
        {
            NetworkProtocolNumber netProto = Route.NetProto();
            bool recvErr = netProto switch
            {
                IPv4ProtocolNumber => E.Ops.GetIPv4RecvError(),
                IPv6ProtocolNumber => E.Ops.GetIPv6RecvError(),
                _ => throw new InvalidOperationException($"unhandled network protocol number = {(ulong)netProto}"),
            };
            if (!recvErr)
            {
                err = null;
            }
        }
        return err;
    }
}

/// <summary>The network layer of a datagram endpoint (network.Endpoint). Call Init first.</summary>
public sealed class Endpoint : IPacketReleaseHandler
{
    internal Stack.Stack Stack = null!;
    internal SocketOptions Ops = null!;
    internal NetworkProtocolNumber _netProto;
    internal TransportProtocolNumber TransProto;
    internal Queue _waiterQueue = null!;

    internal RWMutex Mu;
    internal bool _wasBound;
    internal IPacketOwner? Owner;
    internal bool _writeShutdown;
    internal NetworkProtocolNumber _effectiveNetProto;
    internal StackRoute? _connectedRoute;
    internal HashSet<MulticastMembership>? _multicastMemberships;
    internal byte _ipv4TTL;
    internal short _ipv6HopLimit;
    internal byte _multicastTTL;
    internal Address _multicastAddr;
    internal NICID _multicastNICID;
    internal NICID _ipv6MulticastNICID;
    internal byte _ipv4TOS;
    internal byte _ipv6TClass;
    internal PMTUDStrategy _pmtud;

    internal RWMutex _infoMu;
    internal TransportEndpointInfo _info;

    internal uint _state;

    internal RWMutex SendBufferSizeInUseMu;
    internal long SendBufferSizeInUse;

    /// <summary>Initializes the endpoint. Throws (Go panics) when called twice or for another protocol (Init).</summary>
    public void Init(Stack.Stack s, NetworkProtocolNumber netProto, TransportProtocolNumber transProto, SocketOptions ops, Queue waiterQueue)
    {
        Mu.Lock();
        try
        {
            if (_multicastMemberships is not null)
            {
                throw new InvalidOperationException("endpoint is already initialized; got e.multicastMemberships = map[network.multicastMembership]struct {}{}, want = nil");
            }
            if (netProto != IPv4ProtocolNumber && netProto != IPv6ProtocolNumber)
            {
                throw new InvalidOperationException($"invalid protocol number = {(ulong)netProto}");
            }
            Stack = s;
            Ops = ops;
            _netProto = netProto;
            TransProto = transProto;
            _waiterQueue = waiterQueue;

            _infoMu.Lock();
            _info = new TransportEndpointInfo { NetProto = netProto, TransProto = transProto };
            _infoMu.Unlock();

            _effectiveNetProto = netProto;
            _ipv4TTL = UseDefaultIPv4TTL;
            _ipv6HopLimit = UseDefaultIPv6HopLimit;
            // Linux defaults to TTL=1.
            _multicastTTL = 1;
            _multicastMemberships = [];
            SetEndpointState(DatagramEndpointState.DatagramEndpointStateInitial);
        }
        finally
        {
            Mu.Unlock();
        }
    }

    private const byte UseDefaultIPv4TTL = Tcpip.UseDefaultIPv4TTL;
    private const short UseDefaultIPv6HopLimit = Tcpip.UseDefaultIPv6HopLimit;

    /// <summary>The network protocol the endpoint was created with (NetProto).</summary>
    public NetworkProtocolNumber NetProto() => _netProto;

    private void SetEndpointState(DatagramEndpointState state) => Volatile.Write(ref _state, (uint)state);

    /// <summary>The endpoint's state (State).</summary>
    public DatagramEndpointState State() => (DatagramEndpointState)Volatile.Read(ref _state);

    /// <summary>Leaves every group, releases the route, and closes (Close).</summary>
    public void Close()
    {
        Mu.Lock();
        try
        {
            if (State() == DatagramEndpointState.DatagramEndpointStateClosed)
            {
                return;
            }
            foreach (MulticastMembership mem in _multicastMemberships!)
            {
                if (MulticastNetProto(mem.MulticastAddr, out NetworkProtocolNumber proto) is not null)
                {
                    throw new InvalidOperationException("non multicast address in an existing membership");
                }
                _ = Stack.LeaveGroup(proto, mem.NicID, mem.MulticastAddr);
            }
            _multicastMemberships = null;
            if (_connectedRoute is not null)
            {
                _connectedRoute.Release();
                _connectedRoute = null;
            }
            SetEndpointState(DatagramEndpointState.DatagramEndpointStateClosed);
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Sets the owner of written packets (SetOwner).</summary>
    public void SetOwner(IPacketOwner? owner)
    {
        Mu.Lock();
        Owner = owner;
        Mu.Unlock();
    }

    /// <summary>The owner of written packets (PacketOwner).</summary>
    public IPacketOwner? PacketOwner()
    {
        Mu.RLock();
        IPacketOwner? o = Owner;
        Mu.RUnlock();
        return o;
    }

    /// <summary>The TTL or hop limit for the route (calculateTTL).</summary>
    private byte CalculateTTL(StackRoute route)
    {
        Address remoteAddress = route.RemoteAddress();
        if (IsV4MulticastAddress(remoteAddress) || IsV6MulticastAddress(remoteAddress))
        {
            return _multicastTTL;
        }
        NetworkProtocolNumber netProto = route.NetProto();
        switch (netProto)
        {
            case IPv4ProtocolNumber:
                return _ipv4TTL == 0 ? route.DefaultTTL() : _ipv4TTL;
            case IPv6ProtocolNumber:
                return _ipv6HopLimit == -1 ? route.DefaultTTL() : (byte)_ipv6HopLimit;
            default:
                throw new InvalidOperationException($"invalid protocol number = {(ulong)netProto}");
        }
    }

    /// <summary>Returns a released packet's bytes to the send buffer (the release closure of newPacketBufferLocked).</summary>
    void IPacketReleaseHandler.OnPacketRelease(long arg) => ReleaseSendSpace(arg);

    internal void ReleaseSendSpace(long pktSize)
    {
        SendBufferSizeInUseMu.Lock();
        long got = SendBufferSizeInUse;
        if (got < pktSize)
        {
            SendBufferSizeInUseMu.Unlock();
            throw new InvalidOperationException($"e.sendBufferSizeInUse=({got}) < pktSize(={pktSize})");
        }
        SendBufferSizeInUse -= pktSize;
        bool signal = HasSendSpaceRLocked();
        SendBufferSizeInUseMu.Unlock();
        if (signal)
        {
            _waiterQueue.Notify(EventMask.WritableEvents);
        }
    }

    /// <summary>Notifies writers when the send buffer has room (MaybeSignalWritable).</summary>
    public void MaybeSignalWritable()
    {
        SendBufferSizeInUseMu.RLock();
        bool signal = HasSendSpaceRLocked();
        SendBufferSizeInUseMu.RUnlock();
        if (signal)
        {
            _waiterQueue.Notify(EventMask.WritableEvents);
        }
    }

    /// <summary>Reports whether the send buffer has room (HasSendSpace).</summary>
    public bool HasSendSpace()
    {
        SendBufferSizeInUseMu.RLock();
        bool r = HasSendSpaceRLocked();
        SendBufferSizeInUseMu.RUnlock();
        return r;
    }

    internal bool HasSendSpaceRLocked() => Ops.GetSendBufferSize() > SendBufferSizeInUse;

    /// <summary>The route and parameters for a write (AcquireContextForWrite).</summary>
    public Error? AcquireContextForWrite(WriteOptions opts, out WriteContext ctx)
    {
        ctx = default;
        Mu.RLock();
        try
        {
            if (opts.More)
            {
                return ErrInvalidOptionValue.Instance;
            }
            if (State() == DatagramEndpointState.DatagramEndpointStateClosed)
            {
                return ErrInvalidEndpointState.Instance;
            }
            if (_writeShutdown)
            {
                return ErrClosedForSend.Instance;
            }

            bool ipv6PktInfoValid = _effectiveNetProto == IPv6ProtocolNumber && opts.ControlMessages.HasIPv6PacketInfo;

            StackRoute? route = _connectedRoute;
            FullAddress? to = opts.To;
            TransportEndpointInfo info = Info();
            bool useConnected = false;
            if (to is null)
            {
                // A connected write.
                if (State() != DatagramEndpointState.DatagramEndpointStateConnected)
                {
                    return ErrDestinationRequired.Instance;
                }
                if (!ipv6PktInfoValid)
                {
                    route!.Acquire();
                    useConnected = true;
                }
                else
                {
                    to = new FullAddress { NIC = info.RegisterNICID, Addr = info.ID.RemoteAddress };
                }
            }

            if (!useConnected)
            {
                FullAddress toAddr = to!.Value;
                NICID nicID = toAddr.NIC;
                if (nicID == 0)
                {
                    nicID = (NICID)Ops.GetBindToDevice();
                }

                Address localAddr = default;
                if (ipv6PktInfoValid)
                {
                    // Linux uses the packet info NIC and address when set.
                    NICID pktInfoNICID = opts.ControlMessages.IPv6PacketInfo.NIC;
                    Address pktInfoAddr = opts.ControlMessages.IPv6PacketInfo.Addr;
                    if (pktInfoNICID != 0)
                    {
                        // The packet info NIC wins over the destination NIC, but
                        // they must agree when both are set.
                        if (nicID != 0 && nicID != pktInfoNICID)
                        {
                            return ErrHostUnreachable.Instance;
                        }
                        if (pktInfoAddr.BitLen() == 0)
                        {
                            if (info.BindNICID != 0 && info.BindNICID != pktInfoNICID)
                            {
                                return ErrHostUnreachable.Instance;
                            }
                            if (info.ID.LocalAddress.BitLen() != 0 && Stack.CheckLocalAddress(pktInfoNICID, IPv6ProtocolNumber, info.ID.LocalAddress) == 0)
                            {
                                return ErrBadLocalAddress.Instance;
                            }
                        }
                        nicID = pktInfoNICID;
                    }
                    if (pktInfoAddr.BitLen() != 0)
                    {
                        if (Stack.CheckLocalAddress(nicID, IPv6ProtocolNumber, pktInfoAddr) == 0)
                        {
                            return ErrBadLocalAddress.Instance;
                        }
                        localAddr = pktInfoAddr;
                    }
                }
                else
                {
                    if (info.BindNICID != 0)
                    {
                        if (nicID != 0 && nicID != info.BindNICID)
                        {
                            return ErrHostUnreachable.Instance;
                        }
                        nicID = info.BindNICID;
                    }
                    if (nicID == 0)
                    {
                        nicID = info.RegisterNICID;
                    }
                }

                Error? err = CheckV4Mapped(toAddr, false, out FullAddress dst, out NetworkProtocolNumber netProto);
                if (err is not null)
                {
                    return err;
                }
                err = ConnectRouteRLocked(nicID, localAddr, dst, netProto, out route, out _);
                if (err is not null)
                {
                    return err;
                }
            }

            if (!Ops.GetBroadcast() && route!.IsOutboundBroadcast())
            {
                route.Release();
                return ErrBroadcastDisabled.Instance;
            }

            byte tos, ttl;
            NetworkProtocolNumber np = route!.NetProto();
            switch (np)
            {
                case IPv4ProtocolNumber:
                    tos = _ipv4TOS;
                    ttl = opts.ControlMessages.HasTTL ? opts.ControlMessages.TTL : CalculateTTL(route);
                    break;
                case IPv6ProtocolNumber:
                    tos = _ipv6TClass;
                    ttl = opts.ControlMessages.HasHopLimit ? opts.ControlMessages.HopLimit : CalculateTTL(route);
                    break;
                default:
                    throw new InvalidOperationException($"invalid protocol number = {(ulong)np}");
            }

            bool df = _pmtud is PMTUDStrategy.PMTUDiscoveryWant or PMTUDStrategy.PMTUDiscoveryDo or PMTUDStrategy.PMTUDiscoveryProbe;

            ctx = new WriteContext { E = this, Route = route, Ttl = ttl, Tos = tos, Df = df };
            return null;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <summary>Disconnects, returning to the bound or initial state (Disconnect).</summary>
    public void Disconnect()
    {
        Mu.Lock();
        try
        {
            if (State() != DatagramEndpointState.DatagramEndpointStateConnected)
            {
                return;
            }
            TransportEndpointInfo info = Info();
            if (_wasBound)
            {
                info.ID = new TransportEndpointID(0, info.BindAddr, 0, default);
                SetEndpointState(DatagramEndpointState.DatagramEndpointStateBound);
            }
            else
            {
                info.ID = default;
                SetEndpointState(DatagramEndpointState.DatagramEndpointStateInitial);
            }
            SetInfo(info);
            _connectedRoute!.Release();
            _connectedRoute = null;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Finds a route to addr, defaulting the source and NIC for multicast (connectRouteRLocked).</summary>
    private Error? ConnectRouteRLocked(NICID nicID, Address localAddr, FullAddress addr, NetworkProtocolNumber netProto, out StackRoute? route, out NICID outNIC)
    {
        route = null;
        outNIC = 0;
        if (localAddr.BitLen() == 0)
        {
            localAddr = Info().ID.LocalAddress;
            if (IsBroadcastOrMulticast(nicID, netProto, localAddr))
            {
                // A local broadcast or multicast address cannot be the source.
                localAddr = default;
            }
            if (IsV4MulticastAddress(addr.Addr))
            {
                if (nicID == 0)
                {
                    nicID = _multicastNICID;
                }
                if (localAddr == default(Address) && nicID == 0)
                {
                    localAddr = _multicastAddr;
                }
            }
            if (IsV6MulticastAddress(addr.Addr) && nicID == 0)
            {
                nicID = _ipv6MulticastNICID;
            }
        }

        Error? err = Stack.FindRouteFlow(new RouteFlow { Mark = Ops.GetMark() }, nicID, localAddr, addr.Addr, netProto, Ops.GetMulticastLoop(), out route);
        if (err is not null)
        {
            route = null;
            return err;
        }
        outNIC = nicID;
        return null;
    }

    /// <summary>Connects to addr (Connect).</summary>
    public Error? Connect(FullAddress addr) => ConnectAndThen(addr, static (_, _, _) => null);

    /// <summary>Connects and runs f with the old and new IDs before committing (ConnectAndThen).</summary>
    public Error? ConnectAndThen(FullAddress addr, Func<NetworkProtocolNumber, TransportEndpointID, TransportEndpointID, Error?> f)
    {
        addr.Port = 0;
        Mu.Lock();
        try
        {
            TransportEndpointInfo info = Info();
            NICID nicID = addr.NIC;
            switch (State())
            {
                case DatagramEndpointState.DatagramEndpointStateInitial:
                    break;
                case DatagramEndpointState.DatagramEndpointStateBound:
                case DatagramEndpointState.DatagramEndpointStateConnected:
                    if (info.BindNICID == 0)
                    {
                        break;
                    }
                    if (nicID != 0 && nicID != info.BindNICID)
                    {
                        return ErrInvalidEndpointState.Instance;
                    }
                    nicID = info.BindNICID;
                    break;
                default:
                    return ErrInvalidEndpointState.Instance;
            }

            Error? err = CheckV4Mapped(addr, false, out addr, out NetworkProtocolNumber netProto);
            if (err is not null)
            {
                return err;
            }

            err = ConnectRouteRLocked(nicID, default, addr, netProto, out StackRoute? r, out nicID);
            if (err is not null)
            {
                return err;
            }

            var id = new TransportEndpointID(0, info.ID.LocalAddress, 0, r!.RemoteAddress());
            if (State() == DatagramEndpointState.DatagramEndpointStateInitial)
            {
                id = id with { LocalAddress = r.LocalAddress() };
            }

            err = f(r.NetProto(), info.ID, id);
            if (err is not null)
            {
                r.Release();
                return err;
            }

            _connectedRoute?.Release();
            _connectedRoute = r;
            info.ID = id;
            info.RegisterNICID = nicID;
            SetInfo(info);
            _effectiveNetProto = netProto;
            SetEndpointState(DatagramEndpointState.DatagramEndpointStateConnected);
            return null;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Stops further writes (Shutdown).</summary>
    public Error? Shutdown()
    {
        Mu.Lock();
        try
        {
            DatagramEndpointState state = State();
            switch (state)
            {
                case DatagramEndpointState.DatagramEndpointStateInitial:
                case DatagramEndpointState.DatagramEndpointStateClosed:
                    return ErrNotConnected.Instance;
                case DatagramEndpointState.DatagramEndpointStateBound:
                case DatagramEndpointState.DatagramEndpointStateConnected:
                    _writeShutdown = true;
                    return null;
                default:
                    throw new InvalidOperationException($"unhandled state = {state.String()}");
            }
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Unwraps a v4-mapped address and picks the protocol (checkV4Mapped).</summary>
    private Error? CheckV4Mapped(FullAddress addr, bool bind, out FullAddress unwrapped, out NetworkProtocolNumber netProto)
    {
        TransportEndpointInfo info = Info();
        return info.AddrNetProtoLocked(addr, Ops.GetV6Only(), bind, out unwrapped, out netProto);
    }

    private bool IsBroadcastOrMulticast(NICID nicID, NetworkProtocolNumber netProto, Address addr) =>
        addr == IPv4Broadcast || IsV4MulticastAddress(addr) || IsV6MulticastAddress(addr) || Stack.IsSubnetBroadcast(nicID, netProto, addr);

    /// <summary>Binds to addr (Bind).</summary>
    public Error? Bind(FullAddress addr) => BindAndThen(addr, static (_, _) => null);

    /// <summary>Binds and runs f before committing (BindAndThen).</summary>
    public Error? BindAndThen(FullAddress addr, Func<NetworkProtocolNumber, Address, Error?> f)
    {
        addr.Port = 0;
        Mu.Lock();
        try
        {
            // Rebinding is not allowed.
            if (State() != DatagramEndpointState.DatagramEndpointStateInitial)
            {
                return ErrInvalidEndpointState.Instance;
            }

            Error? err = CheckV4Mapped(addr, true, out addr, out NetworkProtocolNumber netProto);
            if (err is not null)
            {
                return err;
            }

            NICID nicID = addr.NIC;
            if (addr.Addr.BitLen() != 0 && !IsBroadcastOrMulticast(addr.NIC, netProto, addr.Addr))
            {
                nicID = Stack.CheckLocalAddress(nicID, netProto, addr.Addr);
                if (nicID == 0)
                {
                    return ErrBadLocalAddress.Instance;
                }
            }

            err = f(netProto, addr.Addr);
            if (err is not null)
            {
                return err;
            }

            _wasBound = true;
            TransportEndpointInfo info = Info();
            info.ID = new TransportEndpointID(0, addr.Addr, 0, default);
            info.BindNICID = addr.NIC;
            info.RegisterNICID = nicID;
            info.BindAddr = addr.Addr;
            SetInfo(info);
            _effectiveNetProto = netProto;
            SetEndpointState(DatagramEndpointState.DatagramEndpointStateBound);
            return null;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Reports whether the endpoint was ever bound (WasBound).</summary>
    public bool WasBound()
    {
        Mu.RLock();
        bool b = _wasBound;
        Mu.RUnlock();
        return b;
    }

    /// <summary>The local address (GetLocalAddress).</summary>
    public FullAddress GetLocalAddress()
    {
        Mu.RLock();
        try
        {
            TransportEndpointInfo info = Info();
            Address addr = info.BindAddr;
            if (State() == DatagramEndpointState.DatagramEndpointStateConnected)
            {
                addr = _connectedRoute!.LocalAddress();
            }
            return new FullAddress { NIC = info.RegisterNICID, Addr = addr };
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <summary>The remote address when connected (GetRemoteAddress).</summary>
    public bool GetRemoteAddress(out FullAddress addr)
    {
        Mu.RLock();
        try
        {
            if (State() != DatagramEndpointState.DatagramEndpointStateConnected)
            {
                addr = default;
                return false;
            }
            addr = new FullAddress { Addr = _connectedRoute!.RemoteAddress(), NIC = Info().RegisterNICID };
            return true;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <summary>Sets an integer option; unknown options are ignored (SetSockOptInt).</summary>
    public Error? SetSockOptInt(SockOptInt opt, long v)
    {
        switch (opt)
        {
            case SockOptInt.MTUDiscoverOption:
                switch ((PMTUDStrategy)v)
                {
                    case PMTUDStrategy.PMTUDiscoveryWant:
                    case PMTUDStrategy.PMTUDiscoveryDont:
                    case PMTUDStrategy.PMTUDiscoveryDo:
                    case PMTUDStrategy.PMTUDiscoveryProbe:
                        Mu.Lock();
                        _pmtud = (PMTUDStrategy)v;
                        Mu.Unlock();
                        break;
                    default:
                        return ErrNotSupported.Instance;
                }
                break;
            case SockOptInt.MulticastTTLOption:
                Mu.Lock();
                _multicastTTL = (byte)v;
                Mu.Unlock();
                break;
            case SockOptInt.IPv4TTLOption:
                Mu.Lock();
                _ipv4TTL = (byte)v;
                Mu.Unlock();
                break;
            case SockOptInt.IPv6HopLimitOption:
                Mu.Lock();
                _ipv6HopLimit = (short)v;
                Mu.Unlock();
                break;
            case SockOptInt.IPv4TOSOption:
                Mu.Lock();
                _ipv4TOS = (byte)v;
                Mu.Unlock();
                break;
            case SockOptInt.IPv6TrafficClassOption:
                Mu.Lock();
                _ipv6TClass = (byte)v;
                Mu.Unlock();
                break;
            case SockOptInt.IPv6MulticastInterfaceOption:
            {
                if (v != 0 && !Stack.CheckNIC((NICID)v))
                {
                    return ErrUnknownNICID.Instance;
                }
                Mu.Lock();
                try
                {
                    var nic = (NICID)v;
                    if (nic != 0)
                    {
                        NICID bound = (NICID)Ops.GetBindToDevice();
                        if (bound != 0 && bound != nic)
                        {
                            return ErrInvalidEndpointState.Instance;
                        }
                        TransportEndpointInfo info = Info();
                        if (info.BindNICID != 0 && info.BindNICID != nic)
                        {
                            return ErrInvalidEndpointState.Instance;
                        }
                    }
                    _ipv6MulticastNICID = nic;
                }
                finally
                {
                    Mu.Unlock();
                }
                break;
            }
        }
        return null;
    }

    /// <summary>Gets an integer option (GetSockOptInt).</summary>
    public Error? GetSockOptInt(SockOptInt opt, out long v)
    {
        Mu.RLock();
        try
        {
            switch (opt)
            {
                case SockOptInt.MTUDiscoverOption:
                    v = (long)_pmtud;
                    return null;
                case SockOptInt.MulticastTTLOption:
                    v = _multicastTTL;
                    return null;
                case SockOptInt.IPv4TTLOption:
                    v = _ipv4TTL;
                    return null;
                case SockOptInt.IPv6HopLimitOption:
                    v = _ipv6HopLimit;
                    return null;
                case SockOptInt.IPv4TOSOption:
                    v = _ipv4TOS;
                    return null;
                case SockOptInt.IPv6TrafficClassOption:
                    v = _ipv6TClass;
                    return null;
                case SockOptInt.IPv6MulticastInterfaceOption:
                    v = (long)_ipv6MulticastNICID;
                    return null;
                default:
                    v = -1;
                    return ErrUnknownProtocolOption.Instance;
            }
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    private static Error? MulticastNetProto(Address addr, out NetworkProtocolNumber proto)
    {
        if (IsV4MulticastAddress(addr))
        {
            proto = IPv4ProtocolNumber;
            return null;
        }
        if (IsV6MulticastAddress(addr))
        {
            proto = IPv6ProtocolNumber;
            return null;
        }
        proto = 0;
        return ErrInvalidOptionValue.Instance;
    }

    /// <summary>The NIC of a membership request (shared by Add and Remove membership).</summary>
    private NICID MembershipNIC(NICID nicID, Address interfaceAddr, Address multicastAddr, NetworkProtocolNumber proto)
    {
        if (interfaceAddr.Unspecified())
        {
            if (nicID == 0 && Stack.FindRoute(0, default, multicastAddr, proto, false, out StackRoute? r) is null)
            {
                nicID = r!.NICID();
                r.Release();
            }
            return nicID;
        }
        return Stack.CheckLocalAddress(nicID, proto, interfaceAddr);
    }

    /// <summary>Sets a socket option (SetSockOpt).</summary>
    public Error? SetSockOpt(ISettableSocketOption opt)
    {
        switch (opt)
        {
            case MulticastInterfaceOption v:
            {
                Mu.Lock();
                try
                {
                    var fa = new FullAddress { Addr = v.InterfaceAddr };
                    Error? err = CheckV4Mapped(fa, true, out fa, out NetworkProtocolNumber netProto);
                    if (err is not null)
                    {
                        return err;
                    }
                    NICID nic = v.NIC;
                    Address addr = fa.Addr;

                    if (nic == 0 && addr == default(Address))
                    {
                        _multicastAddr = default;
                        _multicastNICID = 0;
                        break;
                    }

                    if (nic != 0)
                    {
                        if (!Stack.CheckNIC(nic))
                        {
                            return ErrBadLocalAddress.Instance;
                        }
                    }
                    else
                    {
                        nic = Stack.CheckLocalAddress(0, netProto, addr);
                        if (nic == 0)
                        {
                            return ErrBadLocalAddress.Instance;
                        }
                    }

                    TransportEndpointInfo info = Info();
                    if (info.BindNICID != 0 && info.BindNICID != nic)
                    {
                        return ErrInvalidEndpointState.Instance;
                    }

                    _multicastNICID = nic;
                    _multicastAddr = addr;
                }
                finally
                {
                    Mu.Unlock();
                }
                break;
            }
            case AddMembershipOption v:
            {
                Error? err = MulticastNetProto(v.MulticastAddr, out NetworkProtocolNumber proto);
                if (err is not null)
                {
                    return err;
                }
                NICID nicID = MembershipNIC(v.NIC, v.InterfaceAddr, v.MulticastAddr, proto);
                if (nicID == 0)
                {
                    return ErrUnknownDevice.Instance;
                }
                var memToInsert = new MulticastMembership(nicID, v.MulticastAddr);
                Mu.Lock();
                try
                {
                    if (_multicastMemberships!.Contains(memToInsert))
                    {
                        return ErrPortInUse.Instance;
                    }
                    err = Stack.JoinGroup(proto, nicID, v.MulticastAddr);
                    if (err is not null)
                    {
                        return err;
                    }
                    _multicastMemberships.Add(memToInsert);
                }
                finally
                {
                    Mu.Unlock();
                }
                break;
            }
            case RemoveMembershipOption v:
            {
                Error? err = MulticastNetProto(v.MulticastAddr, out NetworkProtocolNumber proto);
                if (err is not null)
                {
                    return err;
                }
                NICID nicID = MembershipNIC(v.NIC, v.InterfaceAddr, v.MulticastAddr, proto);
                if (nicID == 0)
                {
                    return ErrUnknownDevice.Instance;
                }
                var memToRemove = new MulticastMembership(nicID, v.MulticastAddr);
                Mu.Lock();
                try
                {
                    if (!_multicastMemberships!.Contains(memToRemove))
                    {
                        return ErrBadLocalAddress.Instance;
                    }
                    err = Stack.LeaveGroup(proto, nicID, v.MulticastAddr);
                    if (err is not null)
                    {
                        return err;
                    }
                    _multicastMemberships.Remove(memToRemove);
                }
                finally
                {
                    Mu.Unlock();
                }
                break;
            }
            case SocketDetachFilterOption:
                return null;
        }
        return null;
    }

    /// <summary>Gets a socket option (GetSockOpt).</summary>
    public Error? GetSockOpt(IGettableSocketOption opt)
    {
        switch (opt)
        {
            case MulticastInterfaceOption o:
                Mu.Lock();
                o.NIC = _multicastNICID;
                o.InterfaceAddr = _multicastAddr;
                Mu.Unlock();
                return null;
            default:
                return ErrUnknownProtocolOption.Instance;
        }
    }

    /// <summary>A copy of the endpoint info (Info).</summary>
    public TransportEndpointInfo Info()
    {
        _infoMu.RLock();
        TransportEndpointInfo i = _info;
        _infoMu.RUnlock();
        return i;
    }

    private void SetInfo(TransportEndpointInfo info)
    {
        _infoMu.Lock();
        _info = info;
        _infoMu.Unlock();
    }

    /// <summary>Restores the endpoint on a new stack after a restore (Resume).</summary>
    public void Resume(Stack.Stack s)
    {
        Mu.Lock();
        try
        {
            Stack = s;
            foreach (MulticastMembership m in _multicastMemberships!)
            {
                if (MulticastNetProto(m.MulticastAddr, out NetworkProtocolNumber proto) is { } err)
                {
                    throw new InvalidOperationException($"non multicast address in an existing membership during Resume: {err}");
                }
                if (Stack.JoinGroup(proto, m.NicID, m.MulticastAddr) is { } jerr)
                {
                    throw new InvalidOperationException($"e.stack.JoinGroup({(ulong)proto}, {(int)m.NicID}, {m.MulticastAddr}): {jerr}");
                }
            }

            TransportEndpointInfo info = Info();
            DatagramEndpointState state = State();
            switch (state)
            {
                case DatagramEndpointState.DatagramEndpointStateInitial:
                case DatagramEndpointState.DatagramEndpointStateClosed:
                    break;
                case DatagramEndpointState.DatagramEndpointStateBound:
                    if (info.ID.LocalAddress.BitLen() != 0 && !IsBroadcastOrMulticast(info.RegisterNICID, _effectiveNetProto, info.ID.LocalAddress) &&
                        Stack.CheckLocalAddress(info.RegisterNICID, _effectiveNetProto, info.ID.LocalAddress) == 0)
                    {
                        throw new InvalidOperationException($"got e.stack.CheckLocalAddress({(int)info.RegisterNICID}, {(ulong)_effectiveNetProto}, {info.ID.LocalAddress}) = 0, want != 0");
                    }
                    break;
                case DatagramEndpointState.DatagramEndpointStateConnected:
                {
                    bool multicastLoop = Ops.GetMulticastLoop();
                    _connectedRoute?.Release();
                    Error? err = Stack.FindRoute(info.RegisterNICID, info.ID.LocalAddress, info.ID.RemoteAddress, _effectiveNetProto, multicastLoop, out _connectedRoute);
                    if (err is not null)
                    {
                        throw new InvalidOperationException($"e.stack.FindRoute({(int)info.RegisterNICID}, {info.ID.LocalAddress}, {info.ID.RemoteAddress}, {(ulong)_effectiveNetProto}, {(multicastLoop ? "true" : "false")}): {err}");
                    }
                    break;
                }
                default:
                    throw new InvalidOperationException($"unhandled state = {state.String()}");
            }
        }
        finally
        {
            Mu.Unlock();
        }
    }
}
