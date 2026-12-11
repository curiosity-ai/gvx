// Port of pkg/tcpip/transport/udp/endpoint.go, endpoint_state.go (freeze,
// thaw, Restore, Resume), relay_owner_xplat.go, and udp_packet_list.go.
//
// Not ported: stateify save and load.

using Gvx.Errors;
using Gvx.Io;
using Gvx.Sync;
using Gvx.Tcpip.Ports;
using Gvx.Tcpip.Stack;
using Gvx.Waiter;
using H = Gvx.Tcpip.Header.Header;
using IPv4View = Gvx.Tcpip.Header.IPv4;
using IPv6View = Gvx.Tcpip.Header.IPv6;
using NetEndpoint = Gvx.Tcpip.Transport.Internal.Network.Endpoint;
using StackT = Gvx.Tcpip.Stack.Stack;
using UDPView = Gvx.Tcpip.Header.UDP;
using WriteContext = Gvx.Tcpip.Transport.Internal.Network.WriteContext;
using Xsum = Gvx.Tcpip.Checksum;

namespace Gvx.Tcpip.Transport.Udp;

/// <summary>A received datagram (udp.udpPacket). Next links the receive list (udpPacketEntry).</summary>
internal sealed class UdpPacket : IDatagramEntry<UdpPacket>
{
    public UdpPacket? Next { get; set; }

    internal NetworkProtocolNumber NetProto;
    internal FullAddress SenderAddress;
    internal FullAddress DestinationAddress;
    internal IPPacketInfo PacketInfo;
    internal PacketBuffer Pkt = null!;
    internal DateTime ReceivedAt;

    /// <summary>The IPv4 type of service or the IPv6 traffic class.</summary>
    internal byte TosOrTClass;

    /// <summary>The IPv4 TTL or the IPv6 hop limit.</summary>
    internal byte TtlOrHopLimit;
}

/// <summary>The send parameters of one UDP write (udp.udpPacketInfo).</summary>
internal struct UdpPacketInfo
{
    internal WriteContext Ctx;
    internal ushort LocalPort;
    internal ushort RemotePort;
}

/// <summary>A UDP endpoint (udp.endpoint). It is safe for concurrent use.</summary>
internal sealed class Endpoint : DefaultSocketOptionsHandler, IEndpoint, ITransportEndpoint, IEndpointWithPreflight, INATRelayEndpoint, IRestoredEndpoint
{
    internal readonly StackT Stack;
    internal readonly Queue _waiterQueue;
    internal readonly NetEndpoint Net = new();
    internal readonly TransportEndpointStats _stats = new();
    internal readonly SocketOptions _ops = new();

    internal readonly Lock _rcvMu = new();
    internal bool _rcvReady;
    internal DatagramList<UdpPacket> _rcvList;
    internal long _rcvBufSize;
    internal bool _rcvClosed;

    internal readonly Lock _lastErrorMu = new();
    internal Error? _lastError;

    // Mu protects the port and binding state and readShutdown.
    internal RWMutex Mu;
    internal Flags PortFlags;
    internal NICID BoundBindToDevice;
    internal Flags BoundPortFlags;
    internal bool ReadShutdown;
    internal NetworkProtocolNumber[] EffectiveNetProtos = [];
    internal bool _frozen;
    internal ushort LocalPort;
    internal ushort RemotePort;

    internal Endpoint(StackT s, NetworkProtocolNumber netProto, Queue waiterQueue)
    {
        Stack = s;
        _waiterQueue = waiterQueue;
        _ops.InitHandler(this, s, Tcpip.GetStackSendBufferLimits, Tcpip.GetStackReceiveBufferLimits);
        _ops.SetMulticastLoop(true);
        _ops.SetSendBufferSize(32 * 1024, false);
        _ops.SetReceiveBufferSize(32 * 1024, false);
        Net.Init(s, netProto, H.UDPProtocolNumber, _ops, waiterQueue);

        // Override with stack defaults.
        var ss = new SendBufferSizeOption();
        if (s.Option(ss) is null)
        {
            _ops.SetSendBufferSize(ss.Default, false);
        }
        var rs = new ReceiveBufferSizeOption();
        if (s.Option(rs) is null)
        {
            _ops.SetReceiveBufferSize(rs.Default, false);
        }
    }

    /// <inheritdoc/>
    public override void WakeupWriters() => Net.MaybeSignalWritable();

    /// <summary>Clears and returns the last error (LastError).</summary>
    public override Error? LastError()
    {
        lock (_lastErrorMu)
        {
            Error? err = _lastError;
            _lastError = null;
            return err;
        }
    }

    /// <inheritdoc/>
    public override void UpdateLastError(Error? err)
    {
        lock (_lastErrorMu)
        {
            _lastError = err;
        }
    }

    public void Abort() => Close();

    public void Close()
    {
        Mu.Lock();
        try
        {
            CloseLocked();
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Closes the endpoint while the caller holds Mu (closeLocked).</summary>
    internal void CloseLocked()
    {
        DatagramEndpointState state = Net.State();
        switch (state)
        {
            case DatagramEndpointState.DatagramEndpointStateInitial:
                break;
            case DatagramEndpointState.DatagramEndpointStateClosed:
                return;
            case DatagramEndpointState.DatagramEndpointStateBound:
            case DatagramEndpointState.DatagramEndpointStateConnected:
            {
                TransportEndpointID id = Net.Info().ID with { LocalPort = LocalPort, RemotePort = RemotePort };
                Stack.UnregisterTransportEndpoint(EffectiveNetProtos, Udp.ProtocolNumber, id, this, BoundPortFlags, BoundBindToDevice);
                Stack.PortManager.ReleasePort(new Reservation
                {
                    Networks = EffectiveNetProtos,
                    Transport = Udp.ProtocolNumber,
                    Addr = id.LocalAddress,
                    Port = id.LocalPort,
                    Flags = BoundPortFlags,
                    BindToDevice = BoundBindToDevice,
                });
                BoundBindToDevice = 0;
                BoundPortFlags = default;
                break;
            }
            default:
                throw new InvalidOperationException($"unhandled state = {state.String()}");
        }

        // Close the receive list and drain it.
        lock (_rcvMu)
        {
            _rcvClosed = true;
            _rcvBufSize = 0;
            while (!_rcvList.Empty())
            {
                _rcvList.PopFront().Pkt.DecRef();
            }
        }

        Net.Shutdown();
        Net.Close();
        ReadShutdown = true;

        _waiterQueue.Notify(EventMask.EventHUp | EventMask.EventErr | EventMask.ReadableEvents | EventMask.WritableEvents);
    }

    public void ModerateRecvBuf(long copied)
    {
    }

    public Error? Read(IWriter dst, ReadOptions opts, out ReadResult result)
    {
        result = default;
        Error? lastErr = LastError();
        if (lastErr is not null)
        {
            return lastErr;
        }

        UdpPacket p;
        lock (_rcvMu)
        {
            if (_rcvList.Empty())
            {
                if (_rcvClosed)
                {
                    _stats.ReadErrors.ReadClosed.Increment();
                    return ErrClosedForReceive.Instance;
                }
                return ErrWouldBlock.Instance;
            }

            p = _rcvList.Front()!;
            if (opts.Peek)
            {
                p.Pkt.IncRef();
            }
            else
            {
                _rcvList.PopFront();
                _rcvBufSize -= p.Pkt.MemSize();
            }
        }

        try
        {
            ReceivableControlMessages cm = default;
            cm.HasTimestamp = true;
            cm.Timestamp = p.ReceivedAt;
            switch (p.NetProto)
            {
                case H.IPv4ProtocolNumber:
                    if (_ops.GetReceiveTOS())
                    {
                        cm.HasTOS = true;
                        cm.TOS = p.TosOrTClass;
                    }
                    if (_ops.GetReceiveTTL())
                    {
                        cm.HasTTL = true;
                        cm.TTL = p.TtlOrHopLimit;
                    }
                    if (_ops.GetReceivePacketInfo())
                    {
                        cm.HasIPPacketInfo = true;
                        cm.PacketInfo = p.PacketInfo;
                    }
                    break;
                case H.IPv6ProtocolNumber:
                    if (_ops.GetReceiveTClass())
                    {
                        cm.HasTClass = true;
                        // Although TClass is an 8-bit value it's read in the CMsg as a uint32.
                        cm.TClass = p.TosOrTClass;
                    }
                    if (_ops.GetReceiveHopLimit())
                    {
                        cm.HasHopLimit = true;
                        cm.HopLimit = p.TtlOrHopLimit;
                    }
                    if (_ops.GetIPv6ReceivePacketInfo())
                    {
                        cm.HasIPv6PacketInfo = true;
                        cm.IPv6PacketInfo = new IPv6PacketInfo { NIC = p.PacketInfo.NIC, Addr = p.PacketInfo.DestinationAddr };
                    }
                    break;
                default:
                    throw new InvalidOperationException($"unrecognized network protocol = {(ulong)p.NetProto}");
            }

            if (_ops.GetReceiveOriginalDstAddress())
            {
                cm.HasOriginalDstAddress = true;
                cm.OriginalDstAddress = p.DestinationAddress;
            }

            result.Total = p.Pkt.Data().Size();
            result.ControlMessages = cm;
            if (opts.NeedRemoteAddr)
            {
                result.RemoteAddr = p.SenderAddress;
            }
            if (opts.NeedReceivedExperimentOption)
            {
                p.Pkt.ExperimentOptionValue(out ushort expOptVal);
                result.ReceivedExperimentOption = expOptVal;
            }

            Errno err = p.Pkt.Data().ReadTo(dst, opts.Peek, out int n);
            if (n == 0 && err != Errno.NOERRNO)
            {
                return ErrBadBuffer.Instance;
            }
            result.Count = n;
            return null;
        }
        finally
        {
            p.Pkt.DecRef();
        }
    }

    /// <summary>
    /// Binds an endpoint in the initial state. The caller holds Mu for reading;
    /// retry asks it to look at the state again (prepareForWriteInner).
    /// </summary>
    private Error? PrepareForWriteInner(bool hasTo, out bool retry)
    {
        retry = false;
        switch (Net.State())
        {
            case DatagramEndpointState.DatagramEndpointStateInitial:
                break;
            case DatagramEndpointState.DatagramEndpointStateConnected:
                return null;
            case DatagramEndpointState.DatagramEndpointStateBound:
                return hasTo ? null : ErrDestinationRequired.Instance;
            default:
                return ErrInvalidEndpointState.Instance;
        }

        Mu.RUnlock();
        Mu.Lock();
        try
        {
            // The state changed when we released the shared lock and
            // re-acquired it in exclusive mode. Try again.
            if (Net.State() != DatagramEndpointState.DatagramEndpointStateInitial)
            {
                retry = true;
                return null;
            }

            // The state is still 'initial', so try to bind the endpoint.
            Error? err = BindLocked(default);
            if (err is not null)
            {
                return err;
            }
            retry = true;
            return null;
        }
        finally
        {
            Mu.DowngradeLock();
        }
    }

    /// <summary>Validates opts and binds an unbound endpoint (Preflight).</summary>
    public Error? Preflight(WriteOptions opts)
    {
        Error? err = PrepareForWrite(EmptyPayloader.Instance, opts, out UdpPacketInfo info);
        if (err is null)
        {
            info.Ctx.Release();
        }
        return err;
    }

    public Error? Write(IPayloader p, WriteOptions opts, out long n)
    {
        Error? err = WriteInner(p, opts, out n);
        switch (err)
        {
            case null:
                _stats.PacketsSent.Increment();
                break;
            case ErrMessageTooLong or ErrInvalidOptionValue:
                _stats.WriteErrors.InvalidArgs.Increment();
                break;
            case ErrClosedForSend:
                _stats.WriteErrors.WriteClosed.Increment();
                break;
            case ErrInvalidEndpointState:
                _stats.WriteErrors.InvalidEndpointState.Increment();
                break;
            case ErrHostUnreachable or ErrBroadcastDisabled or ErrNetworkUnreachable:
                // Errors indicating any problem with IP routing of the packet.
                _stats.SendErrors.NoRoute.Increment();
                break;
            default:
                // For all other errors when writing to the network layer.
                _stats.SendErrors.SendToNetworkFailed.Increment();
                break;
        }
        return err;
    }

    private Error? PrepareForWrite(IPayloader p, WriteOptions opts, out UdpPacketInfo info)
    {
        info = default;
        Mu.RLock();
        try
        {
            // Prepare for write.
            while (true)
            {
                Error? perr = PrepareForWriteInner(opts.To.HasValue, out bool retry);
                if (perr is not null)
                {
                    return perr;
                }
                if (!retry)
                {
                    break;
                }
            }

            bool connected = Net.GetRemoteAddress(out FullAddress dst);
            dst.Port = RemotePort;
            if (opts.To is FullAddress to)
            {
                if (to.Port == 0)
                {
                    // Port 0 is an invalid port to send to.
                    return ErrInvalidEndpointState.Instance;
                }
                dst = to;
            }
            else if (!connected)
            {
                return ErrDestinationRequired.Instance;
            }

            Error? err = Net.AcquireContextForWrite(opts, out WriteContext ctx);
            if (err is not null)
            {
                return err;
            }

            if (p.Len() > H.UDPMaximumPacketSize)
            {
                // Native linux behaviour differs for IPv4 and IPv6 packets; IPv4 packet
                // errors aren't reported to the error queue at all.
                if (ctx.PacketInfo().NetProto == H.IPv6ProtocolNumber && _ops.GetIPv6RecvError())
                {
                    _ops.QueueLocalErr(ErrMessageTooLong.Instance, Net.NetProto(), (uint)p.Len(), dst, null);
                }
                ctx.Release();
                return ErrMessageTooLong.Instance;
            }

            info = new UdpPacketInfo { Ctx = ctx, LocalPort = LocalPort, RemotePort = dst.Port };
            return null;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    private Error? WriteInner(IPayloader p, WriteOptions opts, out long n)
    {
        // PrepareForWrite releases Mu before sending. Loopback delivery is
        // synchronous, so an ICMP response can reenter OnICMPError, which
        // takes Mu for reading.
        n = 0;
        Error? err = LastError();
        if (err is not null)
        {
            return err;
        }

        err = PrepareForWrite(p, opts, out UdpPacketInfo udpInfo);
        if (err is not null)
        {
            return err;
        }
        try
        {
            long dataSz = p.Len();
            var pktInfo = udpInfo.Ctx.PacketInfo();
            err = udpInfo.Ctx.TryNewPacketBufferFromPayloader(H.UDPMinimumSize + pktInfo.MaxHeaderLength, p, out PacketBuffer? pkt);
            if (err is not null)
            {
                return err;
            }
            try
            {
                // Initialize the UDP header.
                UDPView udp = pkt!.TransportHeader().Push(H.UDPMinimumSize);
                pkt.TransportProtocolNumber = Udp.ProtocolNumber;

                ushort length = (ushort)pkt.Size();
                udp.Encode(new Header.UDPFields { SrcPort = udpInfo.LocalPort, DstPort = udpInfo.RemotePort, Length = length });

                // Set the checksum field unless TX checksum offload is enabled.
                // On IPv4, UDP checksum is optional, and a zero value indicates the
                // transmitter skipped the checksum generation (RFC768).
                // On IPv6, UDP checksum is not optional (RFC2460 Section 8.1).
                if (pktInfo.RequiresTXTransportChecksum && (!_ops.GetNoChecksum() || pktInfo.NetProto == H.IPv6ProtocolNumber))
                {
                    ushort xsum = udp.CalculateChecksum(Xsum.Combine(
                        H.PseudoHeaderChecksum(Udp.ProtocolNumber, pktInfo.LocalAddress, pktInfo.RemoteAddress, length),
                        pkt.Data().Checksum()));
                    // RFC 768: a computed checksum of zero is sent as all ones,
                    // so complement only a sum that is not all ones.
                    if (xsum != ushort.MaxValue)
                    {
                        xsum = (ushort)~xsum;
                    }
                    udp.SetChecksum(xsum);
                }
                err = udpInfo.Ctx.WritePacket(pkt, false);
                if (err is not null)
                {
                    Stack.Stats().UDP.PacketSendErrors.Increment();
                    return err;
                }

                // Track count of packets sent.
                Stack.Stats().UDP.PacketsSent.Increment();
                n = dataSz;
                return null;
            }
            finally
            {
                pkt!.DecRef();
            }
        }
        finally
        {
            udpInfo.Ctx.Release();
        }
    }

    /// <inheritdoc/>
    public override void OnReuseAddressSet(bool v)
    {
        Mu.Lock();
        PortFlags.MostRecent = v;
        Mu.Unlock();
    }

    /// <inheritdoc/>
    public override void OnReusePortSet(bool v)
    {
        Mu.Lock();
        PortFlags.LoadBalanced = v;
        Mu.Unlock();
    }

    public Error? SetSockOptInt(SockOptInt opt, long v) => Net.SetSockOptInt(opt, v);

    /// <inheritdoc/>
    public override bool HasNIC(int id) => Stack.HasNIC((NICID)id);

    public Error? SetSockOpt(ISettableSocketOption opt) => Net.SetSockOpt(opt);

    public Error? GetSockOptInt(SockOptInt opt, out long v)
    {
        switch (opt)
        {
            case SockOptInt.ReceiveQueueSizeOption:
                v = 0;
                lock (_rcvMu)
                {
                    if (!_rcvList.Empty())
                    {
                        v = _rcvList.Front()!.Pkt.Data().Size();
                    }
                }
                return null;
            default:
                return Net.GetSockOptInt(opt, out v);
        }
    }

    public Error? GetSockOpt(IGettableSocketOption opt) => Net.GetSockOpt(opt);

    public Error? Disconnect()
    {
        Mu.Lock();
        try
        {
            if (Net.State() != DatagramEndpointState.DatagramEndpointStateConnected)
            {
                return null;
            }
            TransportEndpointID id = default;
            NICID btd = 0;

            // We change this value below and we need the old value to
            // unregister the endpoint.
            Flags boundPortFlags = BoundPortFlags;

            // Exclude ephemerally bound endpoints.
            TransportEndpointInfo info = Net.Info();
            info.ID = info.ID with { LocalPort = LocalPort, RemotePort = RemotePort };
            if (Net.WasBound())
            {
                id = new TransportEndpointID(info.ID.LocalPort, info.ID.LocalAddress, 0, default);
                Error? err = RegisterWithStack(EffectiveNetProtos, ref id, out btd);
                if (err is not null)
                {
                    return err;
                }
                boundPortFlags = BoundPortFlags;
            }
            else if (info.ID.LocalPort != 0)
            {
                // Release the ephemeral port.
                Stack.PortManager.ReleasePort(new Reservation
                {
                    Networks = EffectiveNetProtos,
                    Transport = Udp.ProtocolNumber,
                    Addr = info.ID.LocalAddress,
                    Port = info.ID.LocalPort,
                    Flags = boundPortFlags,
                    BindToDevice = BoundBindToDevice,
                });
                BoundPortFlags = default;
            }

            Stack.UnregisterTransportEndpoint(EffectiveNetProtos, Udp.ProtocolNumber, info.ID, this, boundPortFlags, BoundBindToDevice);
            BoundBindToDevice = btd;
            LocalPort = id.LocalPort;
            RemotePort = id.RemotePort;

            Net.Disconnect();
            return null;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    public Error? Connect(FullAddress addr)
    {
        Mu.Lock();
        try
        {
            Error? err = Net.ConnectAndThen(addr, (netProto, previousID, nextID) =>
            {
                nextID = nextID with { LocalPort = LocalPort, RemotePort = addr.Port };

                // Even if we're connected, this endpoint can still be used to send
                // packets on a different network protocol, so we register both even if
                // v6only is set to false and this is an ipv6 endpoint.
                NetworkProtocolNumber[] netProtos = [netProto];
                if (netProto == H.IPv6ProtocolNumber && !_ops.GetV6Only() && Stack.CheckNetworkProtocol(H.IPv4ProtocolNumber))
                {
                    netProtos = [H.IPv4ProtocolNumber, H.IPv6ProtocolNumber];
                }

                Flags oldPortFlags = BoundPortFlags;

                // Remove the old registration.
                if (LocalPort != 0)
                {
                    previousID = previousID with { LocalPort = LocalPort, RemotePort = RemotePort };
                    Stack.UnregisterTransportEndpoint(EffectiveNetProtos, Udp.ProtocolNumber, previousID, this, oldPortFlags, BoundBindToDevice);
                }

                Error? rerr = RegisterWithStack(netProtos, ref nextID, out NICID btd);
                if (rerr is not null)
                {
                    return rerr;
                }

                LocalPort = nextID.LocalPort;
                RemotePort = nextID.RemotePort;
                BoundBindToDevice = btd;
                EffectiveNetProtos = netProtos;
                return null;
            });
            if (err is not null)
            {
                return err;
            }

            lock (_rcvMu)
            {
                _rcvReady = true;
            }
            return null;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Not supported (ConnectEndpoint).</summary>
    public Error? ConnectEndpoint(IEndpoint ep) => ErrInvalidEndpointState.Instance;

    public Error? Shutdown(ShutdownFlags flags)
    {
        Mu.Lock();
        try
        {
            DatagramEndpointState state = Net.State();
            switch (state)
            {
                case DatagramEndpointState.DatagramEndpointStateInitial:
                case DatagramEndpointState.DatagramEndpointStateClosed:
                    return ErrNotConnected.Instance;
                case DatagramEndpointState.DatagramEndpointStateBound:
                case DatagramEndpointState.DatagramEndpointStateConnected:
                    break;
                default:
                    throw new InvalidOperationException($"unhandled state = {state.String()}");
            }

            if ((flags & ShutdownFlags.ShutdownWrite) != 0)
            {
                Error? err = Net.Shutdown();
                if (err is not null)
                {
                    return err;
                }
            }

            if ((flags & ShutdownFlags.ShutdownRead) != 0)
            {
                ReadShutdown = true;
                bool wasClosed;
                lock (_rcvMu)
                {
                    wasClosed = _rcvClosed;
                    _rcvClosed = true;
                }
                if (!wasClosed)
                {
                    _waiterQueue.Notify(EventMask.ReadableEvents);
                }
            }

            if (Net.State() == DatagramEndpointState.DatagramEndpointStateBound)
            {
                return ErrNotConnected.Instance;
            }
            return null;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    public Error? Listen(long backlog) => ErrNotSupported.Instance;

    public Error? Accept(out FullAddress peerAddr, out IEndpoint? endpoint, out Queue? queue)
    {
        peerAddr = default;
        endpoint = null;
        queue = null;
        return ErrNotSupported.Instance;
    }

    /// <summary>Registers id, reserving a port if needed. The caller holds Mu (registerWithStack).</summary>
    private Error? RegisterWithStack(NetworkProtocolNumber[] netProtos, ref TransportEndpointID id, out NICID bindToDevice)
    {
        bindToDevice = (NICID)_ops.GetBindToDevice();
        if (LocalPort == 0)
        {
            Error? perr = Stack.PortManager.ReservePort(Stack.SecureRNG(), new Reservation
            {
                Networks = netProtos,
                Transport = Udp.ProtocolNumber,
                Addr = id.LocalAddress,
                Port = id.LocalPort,
                Flags = PortFlags,
                BindToDevice = bindToDevice,
            }, null, out ushort port);
            if (perr is not null)
            {
                return perr;
            }
            id = id with { LocalPort = port };
        }
        BoundPortFlags = PortFlags;

        Error? err = Stack.RegisterTransportEndpoint(netProtos, Udp.ProtocolNumber, id, this, BoundPortFlags, bindToDevice);
        if (err is not null)
        {
            Stack.PortManager.ReleasePort(new Reservation
            {
                Networks = netProtos,
                Transport = Udp.ProtocolNumber,
                Addr = id.LocalAddress,
                Port = id.LocalPort,
                Flags = BoundPortFlags,
                BindToDevice = bindToDevice,
            });
            BoundPortFlags = default;
        }
        return err;
    }

    /// <summary>Binds an initial endpoint while the caller holds Mu (bindLocked).</summary>
    private Error? BindLocked(FullAddress addr)
    {
        // Don't allow binding once endpoint is not in the initial state
        // anymore.
        if (Net.State() != DatagramEndpointState.DatagramEndpointStateInitial)
        {
            return ErrInvalidEndpointState.Instance;
        }

        Error? err = Net.BindAndThen(addr, (boundNetProto, boundAddr) =>
        {
            // Expand netProtos to include v4 and v6 if the caller is binding to a
            // wildcard (empty) address, and this is an IPv6 endpoint with v6only
            // set to false.
            NetworkProtocolNumber[] netProtos = [boundNetProto];
            if (boundNetProto == H.IPv6ProtocolNumber && !_ops.GetV6Only() && boundAddr == default && Stack.CheckNetworkProtocol(H.IPv4ProtocolNumber))
            {
                netProtos = [H.IPv6ProtocolNumber, H.IPv4ProtocolNumber];
            }

            var id = new TransportEndpointID(addr.Port, boundAddr, 0, default);
            Error? rerr = RegisterWithStack(netProtos, ref id, out NICID btd);
            if (rerr is not null)
            {
                return rerr;
            }

            LocalPort = id.LocalPort;
            BoundBindToDevice = btd;
            EffectiveNetProtos = netProtos;
            return null;
        });
        if (err is not null)
        {
            return err;
        }

        lock (_rcvMu)
        {
            _rcvReady = true;
        }
        return null;
    }

    public Error? Bind(FullAddress addr)
    {
        Mu.Lock();
        try
        {
            return BindLocked(addr);
        }
        finally
        {
            Mu.Unlock();
        }
    }

    public Error? GetLocalAddress(out FullAddress address)
    {
        Mu.RLock();
        address = Net.GetLocalAddress();
        address.Port = LocalPort;
        Mu.RUnlock();
        return null;
    }

    public Error? GetRemoteAddress(out FullAddress address)
    {
        Mu.RLock();
        try
        {
            if (!Net.GetRemoteAddress(out address) || RemotePort == 0)
            {
                address = default;
                return ErrNotConnected.Instance;
            }
            address.Port = RemotePort;
            return null;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    public EventMask Readiness(EventMask mask)
    {
        EventMask result = 0;
        if (Net.HasSendSpace())
        {
            result |= EventMask.WritableEvents & mask;
        }

        // Determine if the endpoint is readable if requested.
        if ((mask & EventMask.ReadableEvents) != 0)
        {
            lock (_rcvMu)
            {
                if (!_rcvList.Empty() || _rcvClosed)
                {
                    result |= EventMask.ReadableEvents;
                }
            }
        }

        bool hasError;
        lock (_lastErrorMu)
        {
            hasError = _lastError is not null;
        }
        if (hasError)
        {
            result |= EventMask.EventErr;
        }
        return result;
    }

    /// <summary>Validates the length and checksum of a received datagram (header.UDPValid without a closure).</summary>
    internal static (bool LengthValid, bool CsumValid) Valid(PacketBuffer pkt, UDPView hdr)
    {
        ushort payloadSize = (ushort)pkt.Data().Size();
        ushort length = hdr.Length();
        // Go adds in uint16, so payloadSize+8 can wrap.
        if (length > (ushort)(payloadSize + H.UDPMinimumSize) || length < H.UDPMinimumSize)
        {
            return (false, false);
        }
        if (pkt.RXChecksumValidated)
        {
            return (true, true);
        }
        if (pkt.NetworkProtocolNumber == H.IPv4ProtocolNumber && hdr.Checksum() == 0)
        {
            return (true, true);
        }
        Span<byte> net = PacketBuffer.NetworkFor(pkt);
        Address src;
        Address dst;
        if (pkt.NetworkProtocolNumber == H.IPv4ProtocolNumber)
        {
            var h = new IPv4View(net);
            src = h.SourceAddress();
            dst = h.DestinationAddress();
        }
        else
        {
            var h = new IPv6View(net);
            src = h.SourceAddress();
            dst = h.DestinationAddress();
        }
        return (true, hdr.IsChecksumValid(src, dst, pkt.Data().Checksum()));
    }

    /// <summary>Queues a datagram the stack delivered to this endpoint (HandlePacket).</summary>
    public void HandlePacket(TransportEndpointID id, PacketBuffer pkt)
    {
        // Get the header then trim it from the view.
        UDPView hdr = pkt.TransportHeader().Slice();
        (bool lengthValid, bool csumValid) = Valid(pkt, hdr);
        if (!lengthValid)
        {
            // Malformed packet.
            Stack.Stats().UDP.MalformedPacketsReceived.Increment();
            _stats.ReceiveErrors.MalformedPacketsReceived.Increment();
            return;
        }

        if (!csumValid)
        {
            Stack.Stats().UDP.ChecksumErrors.Increment();
            _stats.ReceiveErrors.ChecksumErrors.Increment();
            return;
        }

        Stack.Stats().UDP.PacketsReceived.Increment();
        _stats.PacketsReceived.Increment();

        bool wasEmpty;
        lock (_rcvMu)
        {
            // Drop the packet if our buffer is not ready to receive packets.
            if (!_rcvReady || _rcvClosed)
            {
                Stack.Stats().UDP.ReceiveBufferErrors.Increment();
                _stats.ReceiveErrors.ClosedReceiver.Increment();
                return;
            }

            long rcvBufSize = _ops.GetReceiveBufferSize();
            // Drop the packet if our buffer is currently full.
            if (_frozen || _rcvBufSize >= rcvBufSize)
            {
                Stack.Stats().UDP.ReceiveBufferErrors.Increment();
                _stats.ReceiveErrors.ReceiveBufferOverflow.Increment();
                return;
            }

            wasEmpty = _rcvBufSize == 0;

            // Push new packet into receive list and increment the buffer size.
            var packet = new UdpPacket
            {
                NetProto = pkt.NetworkProtocolNumber,
                SenderAddress = new FullAddress { NIC = pkt.NICID, Addr = id.RemoteAddress, Port = hdr.SourcePort() },
                DestinationAddress = new FullAddress { NIC = pkt.NICID, Addr = id.LocalAddress, Port = hdr.DestinationPort() },
                // Clone because ReadTo moves the read index of the underlying
                // buffer. Clone copies only the metadata.
                Pkt = pkt.Clone(),
            };
            _rcvList.PushBack(packet);
            _rcvBufSize += packet.Pkt.MemSize();

            // Save any useful information from the network header to the packet.
            Span<byte> net = PacketBuffer.NetworkFor(pkt);
            Address localAddr;
            switch (pkt.NetworkProtocolNumber)
            {
                case H.IPv4ProtocolNumber:
                {
                    var h = new IPv4View(net);
                    packet.TosOrTClass = h.TOS().Tos;
                    packet.TtlOrHopLimit = h.TTL();
                    localAddr = h.DestinationAddress();
                    break;
                }
                default:
                {
                    var h = new IPv6View(net);
                    packet.TosOrTClass = h.TOS().Tos;
                    packet.TtlOrHopLimit = h.HopLimit();
                    localAddr = h.DestinationAddress();
                    break;
                }
            }

            // TODO(gvisor.dev/issue/3556): localAddr may be a multicast or
            // broadcast address. LocalAddr should hold a unicast address that
            // can answer the packet.
            packet.PacketInfo.LocalAddr = localAddr;
            packet.PacketInfo.DestinationAddr = localAddr;
            packet.PacketInfo.NIC = pkt.NICID;
            packet.ReceivedAt = Stack.Clock().Now();
        }

        // Notify any waiters that there's data to be read now.
        if (wasEmpty)
        {
            _waiterQueue.Notify(EventMask.ReadableEvents);
        }
    }

    private void OnICMPError(Error err, ITransportError transErr, PacketBuffer pkt)
    {
        // Update last error first.
        lock (_lastErrorMu)
        {
            _lastError = err;
        }

        bool recvErr = pkt.NetworkProtocolNumber switch
        {
            H.IPv4ProtocolNumber => _ops.GetIPv4RecvError(),
            H.IPv6ProtocolNumber => _ops.GetIPv6RecvError(),
            _ => throw new InvalidOperationException($"unhandled network protocol number = {(ulong)pkt.NetworkProtocolNumber}"),
        };

        if (recvErr)
        {
            // Linux passes the payload without the UDP header.
            View? payload = pkt.Data().AsRange().ToView();
            if (payload is not null && payload.Size >= H.UDPMinimumSize)
            {
                payload.TrimFront(H.UDPMinimumSize);
            }

            TransportEndpointID id = Net.Info().ID;
            Mu.RLock();
            _ops.QueueErr(new SockError
            {
                Err = err,
                Cause = transErr,
                Payload = payload,
                Dst = new FullAddress { NIC = pkt.NICID, Addr = id.RemoteAddress, Port = RemotePort },
                Offender = new FullAddress { NIC = pkt.NICID, Addr = id.LocalAddress, Port = LocalPort },
                NetProto = pkt.NetworkProtocolNumber,
            });
            Mu.RUnlock();
        }

        // Notify of the error.
        _waiterQueue.Notify(EventMask.EventErr);
    }

    /// <summary>Records an ICMP error for a connected endpoint (HandleError).</summary>
    public void HandleError(ITransportError transErr, PacketBuffer pkt)
    {
        // TODO(gvisor.dev/issues/5270): Handle all transport errors.
        if (transErr.Kind() == TransportErrorKind.DestinationPortUnreachableTransportError &&
            Net.State() == DatagramEndpointState.DatagramEndpointStateConnected)
        {
            OnICMPError(ErrConnectionRefused.Instance, transErr, pkt);
        }
    }

    public uint State() => (uint)Net.State();

    public IEndpointInfo Info()
    {
        Mu.RLock();
        TransportEndpointInfo info = Net.Info();
        info.ID = info.ID with { LocalPort = LocalPort, RemotePort = RemotePort };
        Mu.RUnlock();
        return info;
    }

    public IEndpointStats Stats() => _stats;

    public void Wait()
    {
    }

    public void SetOwner(IPacketOwner owner) => Net.SetOwner(owner);

    /// <summary>The owner of an endpoint the private NAT relay created, or null (NATRelayOwner).</summary>
    public NATRelayOwner? NATRelayOwner() => Net.PacketOwner() as NATRelayOwner;

    public SocketOptions SocketOptions() => _ops;

    /// <summary>Lets the receive queue accept packets (the rcvReady store of the forwarder).</summary>
    internal void SetRcvReady()
    {
        lock (_rcvMu)
        {
            _rcvReady = true;
        }
    }

    /// <summary>Stops packet delivery during save (freeze).</summary>
    internal void Freeze()
    {
        lock (_rcvMu)
        {
            _frozen = true;
        }
    }

    /// <summary>Allows packet delivery again after Freeze (thaw).</summary>
    internal void Thaw()
    {
        lock (_rcvMu)
        {
            _frozen = false;
        }
    }

    /// <summary>Restores the endpoint on a new stack (Restore).</summary>
    public void Restore(StackT s)
    {
        Mu.Lock();
        try
        {
            try
            {
                Net.Resume(s);
            }
            catch (InvalidOperationException ex)
            {
                Gvx.Log.Warningf($"Closing the UDP endpoint as it cannot be restored, err: {ex.Message}");
                CloseLocked();
                return;
            }
            Thaw();
            _ops.InitHandler(this, Stack, Tcpip.GetStackSendBufferLimits, Tcpip.GetStackReceiveBufferLimits);
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Allows delivery after a save (Resume).</summary>
    public void Resume() => Thaw();
}

/// <summary>An empty payloader, the bytes.Reader of Preflight.</summary>
internal sealed class EmptyPayloader : IPayloader
{
    public static readonly EmptyPayloader Instance = new();

    public long Len() => 0;

    public Errno Read(Span<byte> p, out int n)
    {
        n = 0;
        return GoErr.EOF;
    }
}
