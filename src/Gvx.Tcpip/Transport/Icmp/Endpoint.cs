// Port of pkg/tcpip/transport/icmp/endpoint.go, endpoint_state.go (freeze,
// thaw, Restore, Resume), and icmp_packet_list.go: ICMP echo ("ping")
// sockets for IPv4 and IPv6.
//
// Not ported: stateify save and load.

using Gvx.Errors;
using Gvx.Io;
using Gvx.Sync;
using Gvx.Tcpip.Ports;
using Gvx.Tcpip.Stack;
using Gvx.Waiter;
using H = Gvx.Tcpip.Header.Header;
using ICMPv4View = Gvx.Tcpip.Header.ICMPv4;
using ICMPv6View = Gvx.Tcpip.Header.ICMPv6;
using IPv4View = Gvx.Tcpip.Header.IPv4;
using IPv6View = Gvx.Tcpip.Header.IPv6;
using NetEndpoint = Gvx.Tcpip.Transport.Internal.Network.Endpoint;
using StackT = Gvx.Tcpip.Stack.Stack;
using WriteContext = Gvx.Tcpip.Transport.Internal.Network.WriteContext;
using Xsum = Gvx.Tcpip.Checksum;

namespace Gvx.Tcpip.Transport.Icmp;

/// <summary>A received echo reply (icmp.icmpPacket).</summary>
internal sealed class IcmpPacket : IDatagramEntry<IcmpPacket>
{
    public IcmpPacket? Next { get; set; }

    internal FullAddress SenderAddress;
    internal IPPacketInfo PacketInfo;
    internal PacketBuffer Data = null!;
    internal DateTime ReceivedAt;

    /// <summary>The IPv4 type of service or the IPv6 traffic class.</summary>
    internal byte TosOrTClass;

    /// <summary>The IPv4 TTL or the IPv6 hop limit.</summary>
    internal byte TtlOrHopLimit;
}

/// <summary>An ICMP echo endpoint (icmp.endpoint). It is safe for concurrent use.</summary>
internal sealed class Endpoint : DefaultSocketOptionsHandler, IEndpoint, ITransportEndpoint
{
    internal readonly StackT Stack;
    private readonly TransportProtocolNumber _transProto;
    private readonly Queue _waiterQueue;
    internal readonly NetEndpoint Net = new();
    private readonly TransportEndpointStats _stats = new();
    private readonly SocketOptions _ops = new();

    private readonly Lock _rcvMu = new();
    private bool _rcvReady;
    private DatagramList<IcmpPacket> _rcvList;
    private long _rcvBufSize;
    private bool _rcvClosed;
    private bool _frozen;

    private RWMutex _mu;
    private ushort _ident;

    internal Endpoint(StackT s, NetworkProtocolNumber netProto, TransportProtocolNumber transProto, Queue waiterQueue)
    {
        Stack = s;
        _transProto = transProto;
        _waiterQueue = waiterQueue;
        _ops.InitHandler(this, s, Tcpip.GetStackSendBufferLimits, Tcpip.GetStackReceiveBufferLimits);
        _ops.SetSendBufferSize(32 * 1024, false);
        _ops.SetReceiveBufferSize(32 * 1024, false);
        Net.Init(s, netProto, transProto, _ops, waiterQueue);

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

    public void Abort() => Close();

    public void Close()
    {
        bool notify;
        _mu.Lock();
        try
        {
            notify = CloseLocked();
        }
        finally
        {
            _mu.Unlock();
        }

        if (notify)
        {
            _waiterQueue.Notify(EventMask.EventHUp | EventMask.EventErr | EventMask.ReadableEvents | EventMask.WritableEvents);
        }
    }

    private bool CloseLocked()
    {
        DatagramEndpointState state = Net.State();
        switch (state)
        {
            case DatagramEndpointState.DatagramEndpointStateInitial:
                break;
            case DatagramEndpointState.DatagramEndpointStateClosed:
                return false;
            case DatagramEndpointState.DatagramEndpointStateBound:
            case DatagramEndpointState.DatagramEndpointStateConnected:
            {
                TransportEndpointInfo info = Net.Info();
                TransportEndpointID id = info.ID with { LocalPort = _ident };
                Stack.UnregisterTransportEndpoint([info.NetProto], _transProto, id, this, default, (NICID)_ops.GetBindToDevice());
                break;
            }
            default:
                throw new InvalidOperationException($"unhandled state = {state.String()}");
        }

        Net.Shutdown();
        Net.Close();

        lock (_rcvMu)
        {
            _rcvClosed = true;
            _rcvBufSize = 0;
            while (!_rcvList.Empty())
            {
                _rcvList.PopFront().Data.DecRef();
            }
        }
        return true;
    }

    public void ModerateRecvBuf(long copied)
    {
    }

    public void SetOwner(IPacketOwner owner) => Net.SetOwner(owner);

    public Error? Read(IWriter dst, ReadOptions opts, out ReadResult result)
    {
        result = default;
        IcmpPacket p;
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
                p.Data.IncRef();
            }
            else
            {
                _rcvList.PopFront();
                _rcvBufSize -= p.Data.Data().Size();
            }
        }

        try
        {
            ReceivableControlMessages cm = default;
            cm.HasTimestamp = true;
            cm.Timestamp = p.ReceivedAt;
            NetworkProtocolNumber netProto = Net.NetProto();
            switch (netProto)
            {
                case H.IPv4ProtocolNumber:
                    if (_ops.GetReceiveTOS())
                    {
                        cm.HasTOS = true;
                        cm.TOS = p.TosOrTClass;
                    }
                    if (_ops.GetReceivePacketInfo())
                    {
                        cm.HasIPPacketInfo = true;
                        cm.PacketInfo = p.PacketInfo;
                    }
                    if (_ops.GetReceiveTTL())
                    {
                        cm.HasTTL = true;
                        cm.TTL = p.TtlOrHopLimit;
                    }
                    break;
                case H.IPv6ProtocolNumber:
                    if (_ops.GetReceiveTClass())
                    {
                        cm.HasTClass = true;
                        // Although TClass is an 8-bit value it's read in the CMsg as a uint32.
                        cm.TClass = p.TosOrTClass;
                    }
                    if (_ops.GetIPv6ReceivePacketInfo())
                    {
                        cm.HasIPv6PacketInfo = true;
                        cm.IPv6PacketInfo = new IPv6PacketInfo { NIC = p.PacketInfo.NIC, Addr = p.PacketInfo.DestinationAddr };
                    }
                    if (_ops.GetReceiveHopLimit())
                    {
                        cm.HasHopLimit = true;
                        cm.HopLimit = p.TtlOrHopLimit;
                    }
                    break;
                default:
                    throw new InvalidOperationException($"unrecognized network protocol = {(ulong)netProto}");
            }

            result.Total = p.Data.Data().Size();
            result.ControlMessages = cm;
            if (opts.NeedRemoteAddr)
            {
                result.RemoteAddr = p.SenderAddress;
            }

            Errno err = p.Data.Data().ReadTo(dst, opts.Peek, out int n);
            if (n == 0 && err != Errno.NOERRNO)
            {
                return ErrBadBuffer.Instance;
            }
            result.Count = n;
            return null;
        }
        finally
        {
            p.Data.DecRef();
        }
    }

    /// <summary>
    /// Binds an endpoint in the initial state. The caller holds the lock for
    /// reading; retry asks it to look at the state again (prepareForWriteInner).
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

        _mu.RUnlock();
        _mu.Lock();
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
            _mu.DowngradeLock();
        }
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

    private Error? PrepareForWrite(WriteOptions opts, out WriteContext ctx, out ushort ident)
    {
        ctx = default;
        _mu.RLock();
        try
        {
            ident = 0;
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

            Error? err = Net.AcquireContextForWrite(opts, out ctx);
            ident = _ident;
            return err;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    private Error? WriteInner(IPayloader p, WriteOptions opts, out long n)
    {
        n = 0;
        Error? err = PrepareForWrite(opts, out WriteContext ctx, out ushort ident);
        if (err is not null)
        {
            return err;
        }
        try
        {
            // Prevents giant buffer allocations.
            long len = p.Len();
            if (len > H.DatagramMaximumSize)
            {
                return ErrMessageTooLong.Instance;
            }

            // io.CopyN into a fresh view: a short or failing read is a bad buffer.
            View v = View.NewSize((int)len);
            try
            {
                Span<byte> dst = v.AsSlice();
                int total = 0;
                while (total < dst.Length)
                {
                    Errno rerr = p.Read(dst[total..], out int rn);
                    total += rn;
                    if (rerr != Errno.NOERRNO && (rerr != GoErr.EOF || total < dst.Length))
                    {
                        return ErrBadBuffer.Instance;
                    }
                    if (rn == 0 && rerr == Errno.NOERRNO)
                    {
                        // A reader that makes no progress: io.CopyN keeps
                        // reading; treat it as EOF.
                        return ErrBadBuffer.Instance;
                    }
                }
                int size = v.Size;

                NetworkProtocolNumber netProto = Net.NetProto();
                var pktInfo = ctx.PacketInfo();
                switch (netProto)
                {
                    case H.IPv4ProtocolNumber:
                        err = Send4(Stack, ref ctx, ident, v, pktInfo.MaxHeaderLength);
                        break;
                    case H.IPv6ProtocolNumber:
                        err = Send6(Stack, ref ctx, ident, v, pktInfo.LocalAddress, pktInfo.RemoteAddress, pktInfo.MaxHeaderLength);
                        break;
                    default:
                        throw new InvalidOperationException($"unhandled network protocol = {(ulong)netProto}");
                }
                if (err is not null)
                {
                    return err;
                }
                n = size;
                return null;
            }
            finally
            {
                v.Release();
            }
        }
        finally
        {
            ctx.Release();
        }
    }

    /// <inheritdoc/>
    public override bool HasNIC(int id) => Stack.HasNIC((NICID)id);

    public Error? SetSockOpt(ISettableSocketOption opt) => Net.SetSockOpt(opt);

    public Error? SetSockOptInt(SockOptInt opt, long v) => Net.SetSockOptInt(opt, v);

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
                        v = _rcvList.Front()!.Data.Data().Size();
                    }
                }
                return null;
            default:
                return Net.GetSockOptInt(opt, out v);
        }
    }

    public Error? GetSockOpt(IGettableSocketOption opt) => Net.GetSockOpt(opt);

    /// <summary>Sends an ICMPv4 echo request from data, which holds the header and payload (send4).</summary>
    private static Error? Send4(StackT s, ref WriteContext ctx, ushort ident, View data, ushort maxHeaderLength)
    {
        if (data.Size < H.ICMPv4MinimumSize)
        {
            return ErrInvalidEndpointState.Instance;
        }

        PacketBuffer? pkt = ctx.TryNewPacketBuffer(H.ICMPv4MinimumSize + maxHeaderLength, default);
        if (pkt is null)
        {
            return ErrWouldBlock.Instance;
        }
        try
        {
            ICMPv4View icmpv4 = pkt.TransportHeader().Push(H.ICMPv4MinimumSize);
            pkt.TransportProtocolNumber = H.ICMPv4ProtocolNumber;
            data.AsSlice()[..H.ICMPv4MinimumSize].CopyTo(icmpv4.AsSpan());
            // Set the ident to the user-specified port. Sequence number should
            // already be set by the user.
            icmpv4.SetIdent(ident);
            data.TrimFront(H.ICMPv4MinimumSize);

            // Linux performs these basic checks.
            if (icmpv4.Type() != Header.ICMPv4Type.ICMPv4Echo || icmpv4.Code() != 0)
            {
                return ErrInvalidEndpointState.Instance;
            }

            icmpv4.SetChecksum(0);
            icmpv4.SetChecksum((ushort)~Xsum.Calculate(icmpv4.AsSpan(), Xsum.Calculate(data.AsSlice(), 0)));
            pkt.Data().AppendView(data.Clone());

            // Because this icmp endpoint is implemented in the transport layer, we can
            // only increment the 'stack-wide' stats but we can't increment the
            // 'per-NetworkEndpoint' stats.
            ICMPv4SentPacketStats stats = s.Stats().ICMP.V4.PacketsSent;
            Error? err = ctx.WritePacket(pkt, false);
            if (err is not null)
            {
                stats.Dropped.Increment();
                return err;
            }
            stats.EchoRequest.Increment();
            return null;
        }
        finally
        {
            pkt.DecRef();
        }
    }

    /// <summary>Sends an ICMPv6 echo request from data, which holds the header and payload (send6).</summary>
    private static Error? Send6(StackT s, ref WriteContext ctx, ushort ident, View data, Address src, Address dst, ushort maxHeaderLength)
    {
        if (data.Size < H.ICMPv6EchoMinimumSize)
        {
            return ErrInvalidEndpointState.Instance;
        }

        PacketBuffer? pkt = ctx.TryNewPacketBuffer(H.ICMPv6MinimumSize + maxHeaderLength, default);
        if (pkt is null)
        {
            return ErrWouldBlock.Instance;
        }
        try
        {
            ICMPv6View icmpv6 = pkt.TransportHeader().Push(H.ICMPv6MinimumSize);
            pkt.TransportProtocolNumber = H.ICMPv6ProtocolNumber;
            data.AsSlice()[..H.ICMPv6MinimumSize].CopyTo(icmpv6.AsSpan());
            // Set the ident. Sequence number is provided by the user.
            icmpv6.SetIdent(ident);
            data.TrimFront(H.ICMPv6MinimumSize);

            if (icmpv6.Type() != Header.ICMPv6Type.ICMPv6EchoRequest || icmpv6.Code() != 0)
            {
                return ErrInvalidEndpointState.Instance;
            }

            pkt.Data().AppendView(data.Clone());
            PacketData pktData = pkt.Data();
            icmpv6.SetChecksum(H.ICMPv6Checksum(new Header.ICMPv6ChecksumParams
            {
                Header = icmpv6,
                Src = src,
                Dst = dst,
                PayloadCsum = pktData.Checksum(),
                PayloadLen = pktData.Size(),
            }));

            // Because this icmp endpoint is implemented in the transport layer, we can
            // only increment the 'stack-wide' stats but we can't increment the
            // 'per-NetworkEndpoint' stats.
            ICMPv6SentPacketStats stats = s.Stats().ICMP.V6.PacketsSent;
            Error? err = ctx.WritePacket(pkt, false);
            if (err is not null)
            {
                stats.Dropped.Increment();
                return err;
            }
            stats.EchoRequest.Increment();
            return null;
        }
        finally
        {
            pkt.DecRef();
        }
    }

    public Error? Disconnect() => ErrNotSupported.Instance;

    public Error? Connect(FullAddress addr)
    {
        _mu.Lock();
        try
        {
            ushort ident = _ident;
            Error? err = Net.ConnectAndThen(addr, (netProto, previousID, nextID) =>
            {
                nextID = nextID with { LocalPort = ident };
                Error? rerr = RegisterWithStack(netProto, ref nextID);
                if (rerr is not null)
                {
                    return rerr;
                }
                ident = nextID.LocalPort;
                return null;
            });
            if (err is not null)
            {
                return err;
            }
            _ident = ident;

            lock (_rcvMu)
            {
                _rcvReady = true;
            }
            return null;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Not supported (ConnectEndpoint).</summary>
    public Error? ConnectEndpoint(IEndpoint ep) => ErrInvalidEndpointState.Instance;

    public Error? Shutdown(ShutdownFlags flags)
    {
        _mu.Lock();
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
            return null;
        }
        finally
        {
            _mu.Unlock();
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

    /// <summary>Registers id, picking an ident if it has none (registerWithStack).</summary>
    private Error? RegisterWithStack(NetworkProtocolNumber netProto, ref TransportEndpointID id)
    {
        var bindToDevice = (NICID)_ops.GetBindToDevice();
        if (id.LocalPort != 0)
        {
            // The endpoint already has a local port, just attempt to
            // register it.
            return Stack.RegisterTransportEndpoint([netProto], _transProto, id, this, default, bindToDevice);
        }

        // We need to find a port for the endpoint.
        TransportEndpointID cur = id;
        Error? err = Stack.PortManager.PickEphemeralPort(Stack.SecureRNG(), (ushort p, out bool good) =>
        {
            cur = cur with { LocalPort = p };
            Error? rerr = Stack.RegisterTransportEndpoint([netProto], _transProto, cur, this, default, bindToDevice);
            switch (rerr)
            {
                case null:
                    good = true;
                    return null;
                case ErrPortInUse:
                    good = false;
                    return null;
                default:
                    good = false;
                    return rerr;
            }
        }, out _);
        id = cur;
        return err;
    }

    private Error? BindLocked(FullAddress addr)
    {
        // Don't allow binding once endpoint is not in the initial state
        // anymore.
        if (Net.State() != DatagramEndpointState.DatagramEndpointStateInitial)
        {
            return ErrInvalidEndpointState.Instance;
        }

        ushort ident = 0;
        Error? err = Net.BindAndThen(addr, (boundNetProto, boundAddr) =>
        {
            var id = new TransportEndpointID(addr.Port, addr.Addr, 0, default);
            Error? rerr = RegisterWithStack(boundNetProto, ref id);
            if (rerr is not null)
            {
                return rerr;
            }
            ident = id.LocalPort;
            return null;
        });
        if (err is not null)
        {
            return err;
        }
        _ident = ident;

        lock (_rcvMu)
        {
            _rcvReady = true;
        }
        return null;
    }

    private bool IsBroadcastOrMulticast(NICID nicID, Address addr) =>
        addr == H.IPv4Broadcast || H.IsV4MulticastAddress(addr) || H.IsV6MulticastAddress(addr) ||
        Stack.IsSubnetBroadcast(nicID, Net.NetProto(), addr);

    public Error? Bind(FullAddress addr)
    {
        if (addr.Addr.BitLen() != 0 && IsBroadcastOrMulticast(addr.NIC, addr.Addr))
        {
            return ErrBadLocalAddress.Instance;
        }

        _mu.Lock();
        try
        {
            return BindLocked(addr);
        }
        finally
        {
            _mu.Unlock();
        }
    }

    public Error? GetLocalAddress(out FullAddress address)
    {
        _mu.RLock();
        address = Net.GetLocalAddress();
        address.Port = _ident;
        _mu.RUnlock();
        return null;
    }

    public Error? GetRemoteAddress(out FullAddress address)
    {
        _mu.RLock();
        try
        {
            if (Net.GetRemoteAddress(out address))
            {
                return null;
            }
            address = default;
            return ErrNotConnected.Instance;
        }
        finally
        {
            _mu.RUnlock();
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
        return result;
    }

    /// <summary>Queues an echo reply the stack delivered to this endpoint (HandlePacket).</summary>
    public void HandlePacket(TransportEndpointID id, PacketBuffer pkt)
    {
        // Only accept echo replies.
        switch (Net.NetProto())
        {
            case H.IPv4ProtocolNumber:
            {
                ICMPv4View h = pkt.TransportHeader().Slice();
                if (h.AsSpan().Length < H.ICMPv4MinimumSize || h.Type() != Header.ICMPv4Type.ICMPv4EchoReply)
                {
                    Stack.Stats().DroppedPackets.Increment();
                    _stats.ReceiveErrors.MalformedPacketsReceived.Increment();
                    return;
                }
                break;
            }
            case H.IPv6ProtocolNumber:
            {
                ICMPv6View h = pkt.TransportHeader().Slice();
                if (h.AsSpan().Length < H.ICMPv6MinimumSize || h.Type() != Header.ICMPv6Type.ICMPv6EchoReply)
                {
                    Stack.Stats().DroppedPackets.Increment();
                    _stats.ReceiveErrors.MalformedPacketsReceived.Increment();
                    return;
                }
                break;
            }
        }

        bool wasEmpty;
        lock (_rcvMu)
        {
            // Drop the packet if our buffer is currently full.
            if (!_rcvReady || _rcvClosed)
            {
                Stack.Stats().DroppedPackets.Increment();
                _stats.ReceiveErrors.ClosedReceiver.Increment();
                return;
            }

            long rcvBufSize = _ops.GetReceiveBufferSize();
            if (_frozen || _rcvBufSize >= rcvBufSize)
            {
                Stack.Stats().DroppedPackets.Increment();
                _stats.ReceiveErrors.ReceiveBufferOverflow.Increment();
                return;
            }

            wasEmpty = _rcvBufSize == 0;

            Span<byte> net = PacketBuffer.NetworkFor(pkt);
            var packet = new IcmpPacket { SenderAddress = new FullAddress { NIC = pkt.NICID, Addr = id.RemoteAddress } };

            // Linux does not 'prepare' in_pktinfo on socket buffers destined to
            // ping sockets (unlike UDP/RAW sockets). However the interface index
            // and the header destination address are always filled.
            switch (pkt.NetworkProtocolNumber)
            {
                case H.IPv4ProtocolNumber:
                {
                    var h = new IPv4View(net);
                    packet.PacketInfo = new IPPacketInfo { NIC = pkt.NICID, DestinationAddr = h.DestinationAddress() };
                    packet.TosOrTClass = h.TOS().Tos;
                    packet.TtlOrHopLimit = h.TTL();
                    break;
                }
                default:
                {
                    var h = new IPv6View(net);
                    packet.PacketInfo = new IPPacketInfo { NIC = pkt.NICID, DestinationAddr = h.DestinationAddress() };
                    packet.TosOrTClass = h.TOS().Tos;
                    packet.TtlOrHopLimit = h.HopLimit();
                    break;
                }
            }

            // ICMP socket's data includes ICMP header but no others. Trim all other
            // headers from the front of the packet.
            Gvx.Buffer pktBuf = pkt.ToBuffer();
            pktBuf.TrimFront(pkt.HeaderSize() - pkt.TransportHeader().Slice().Length);
            packet.Data = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = pktBuf });

            _rcvList.PushBack(packet);
            _rcvBufSize += packet.Data.Data().Size();

            packet.ReceivedAt = Stack.Clock().Now();
        }

        _stats.PacketsReceived.Increment();
        // Notify any waiters that there's data to be read now.
        if (wasEmpty)
        {
            _waiterQueue.Notify(EventMask.ReadableEvents);
        }
    }

    /// <summary>ICMP sockets ignore transport errors (HandleError).</summary>
    public void HandleError(ITransportError transErr, PacketBuffer pkt)
    {
    }

    public uint State() => (uint)Net.State();

    public IEndpointInfo Info()
    {
        _mu.RLock();
        TransportEndpointInfo ret = Net.Info();
        ret.ID = ret.ID with { LocalPort = _ident };
        _mu.RUnlock();
        return ret;
    }

    public IEndpointStats Stats() => _stats;

    public void Wait()
    {
    }

    /// <summary>ICMP sockets keep no last error (LastError).</summary>
    public override Error? LastError() => null;

    public SocketOptions SocketOptions() => _ops;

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
        try
        {
            Net.Resume(s);
        }
        catch (InvalidOperationException ex)
        {
            Gvx.Log.Warningf($"Closing the ICMP endpoint as it cannot be restored, err: {ex.Message}");
            Close();
            return;
        }
        Thaw();
        _ops.InitHandler(this, Stack, Tcpip.GetStackSendBufferLimits, Tcpip.GetStackReceiveBufferLimits);
    }

    /// <summary>Allows delivery after a save (Resume).</summary>
    public void Resume() => Thaw();
}
