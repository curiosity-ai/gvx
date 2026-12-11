// Port of pkg/tcpip/transport/raw/endpoint.go, endpoint_state.go
// (setReceiveDisabled, Restore, Resume), and raw_packet_list.go.
//
// Raw sockets receive all traffic of one transport protocol on one network
// protocol, and can send packets with or without the network header. They
// are associated with a transport protocol, or unassociated, in which case
// they only write header-included packets.
//
// Not ported: stateify save and load.

using Gvx.Errors;
using Gvx.Io;
using Gvx.Sync;
using Gvx.Tcpip.Stack;
using Gvx.Waiter;
using H = Gvx.Tcpip.Header.Header;
using ICMPv6View = Gvx.Tcpip.Header.ICMPv6;
using IPv4View = Gvx.Tcpip.Header.IPv4;
using IPv6View = Gvx.Tcpip.Header.IPv6;
using NetEndpoint = Gvx.Tcpip.Transport.Internal.Network.Endpoint;
using StackT = Gvx.Tcpip.Stack.Stack;
using WriteContext = Gvx.Tcpip.Transport.Internal.Network.WriteContext;
using Xsum = Gvx.Tcpip.Checksum;

namespace Gvx.Tcpip.Transport.Raw;

/// <summary>A received packet with its network header (raw.rawPacket).</summary>
internal sealed class RawPacket : IDatagramEntry<RawPacket>
{
    public RawPacket? Next { get; set; }

    internal PacketBuffer Data = null!;
    internal DateTime ReceivedAt;
    internal FullAddress SenderAddr;
    internal IPPacketInfo PacketInfo;

    /// <summary>The IPv4 type of service or the IPv6 traffic class.</summary>
    internal byte TosOrTClass;

    /// <summary>The IPv4 TTL or the IPv6 hop limit.</summary>
    internal byte TtlOrHopLimit;
}

/// <summary>A raw socket endpoint (raw.endpoint). It is safe for concurrent use.</summary>
internal sealed class Endpoint : DefaultSocketOptionsHandler, IEndpoint, IRawTransportEndpoint, IRestoredEndpoint
{
    internal readonly StackT Stack;
    internal readonly TransportProtocolNumber _transProto;
    internal readonly Queue? _waiterQueue;
    internal readonly bool _associated;
    internal readonly NetEndpoint Net = new();
    internal readonly TransportEndpointStats _stats = new();
    internal readonly SocketOptions _ops = new();

    internal readonly Lock _rcvMu = new();
    internal DatagramList<RawPacket> _rcvList;
    internal long _rcvBufSize;
    internal bool _rcvClosed;
    internal bool _rcvDisabled;

    internal RWMutex _mu;

    // The offset of the checksum in the transport data of IPv6 packets; -1
    // means no checksum (IPV6_CHECKSUM).
    internal long _ipv6ChecksumOffset;
    internal readonly uint[] _icmpv6Filter = new uint[8];

    internal Endpoint(StackT s, NetworkProtocolNumber netProto, TransportProtocolNumber transProto, Queue waiterQueue, bool associated)
    {
        long ipv6ChecksumOffset = -1;
        if (netProto == H.IPv6ProtocolNumber && transProto == H.ICMPv6ProtocolNumber)
        {
            ipv6ChecksumOffset = H.ICMPv6ChecksumOffset;
        }

        Stack = s;
        _transProto = transProto;
        _waiterQueue = waiterQueue;
        _associated = associated;
        _ipv6ChecksumOffset = ipv6ChecksumOffset;
        _ops.InitHandler(this, s, Tcpip.GetStackSendBufferLimits, Tcpip.GetStackReceiveBufferLimits);
        _ops.SetMulticastLoop(true);
        _ops.SetHeaderIncluded(!associated);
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

        // Unassociated endpoints are write-only and users call Write with IP
        // headers included. Because they're write-only, they don't need to
        // register with the stack.
        if (!associated)
        {
            _ops.SetReceiveBufferSize(0, false);
            _waiterQueue = null;
        }
    }

    /// <summary>Creates a raw endpoint, registering associated ones with the stack (newEndpoint).</summary>
    internal static Error? NewEndpoint(StackT s, NetworkProtocolNumber netProto, TransportProtocolNumber transProto, Queue waiterQueue, bool associated, out IEndpoint? ep)
    {
        var e = new Endpoint(s, netProto, transProto, waiterQueue, associated);
        if (associated)
        {
            Error? err = s.RegisterRawTransportEndpoint(netProto, transProto, e);
            if (err is not null)
            {
                ep = null;
                return err;
            }
        }
        ep = e;
        return null;
    }

    /// <inheritdoc/>
    public override void WakeupWriters() => Net.MaybeSignalWritable();

    /// <inheritdoc/>
    public override bool HasNIC(int id) => Stack.HasNIC((NICID)id);

    public void Abort() => Close();

    public void Close()
    {
        _mu.Lock();
        try
        {
            if (Net.State() == DatagramEndpointState.DatagramEndpointStateClosed)
            {
                return;
            }

            Net.Close();

            if (!_associated)
            {
                return;
            }

            Stack.UnregisterRawTransportEndpoint(Net.NetProto(), _transProto, this);

            lock (_rcvMu)
            {
                // Clear the receive list.
                _rcvClosed = true;
                _rcvBufSize = 0;
                while (!_rcvList.Empty())
                {
                    _rcvList.PopFront().Data.DecRef();
                }
                _waiterQueue!.Notify(EventMask.EventHUp | EventMask.EventErr | EventMask.ReadableEvents | EventMask.WritableEvents);
            }
        }
        finally
        {
            _mu.Unlock();
        }
    }

    public void ModerateRecvBuf(long copied)
    {
    }

    public void SetOwner(IPacketOwner owner) => Net.SetOwner(owner);

    public Error? Read(IWriter dst, ReadOptions opts, out ReadResult result)
    {
        result = default;
        RawPacket pkt;
        lock (_rcvMu)
        {
            // If there's no data to read, return that read would block or that
            // the endpoint is closed.
            if (_rcvList.Empty())
            {
                if (_rcvClosed)
                {
                    _stats.ReadErrors.ReadClosed.Increment();
                    return ErrClosedForReceive.Instance;
                }
                return ErrWouldBlock.Instance;
            }

            pkt = _rcvList.Front()!;
            if (opts.Peek)
            {
                pkt.Data.IncRef();
            }
            else
            {
                _rcvList.PopFront();
                _rcvBufSize -= pkt.Data.Data().Size();
            }
        }

        try
        {
            ReceivableControlMessages cm = default;
            cm.HasTimestamp = true;
            cm.Timestamp = pkt.ReceivedAt;
            NetworkProtocolNumber netProto = Net.NetProto();
            switch (netProto)
            {
                case H.IPv4ProtocolNumber:
                    if (_ops.GetReceiveTOS())
                    {
                        cm.HasTOS = true;
                        cm.TOS = pkt.TosOrTClass;
                    }
                    if (_ops.GetReceiveTTL())
                    {
                        cm.HasTTL = true;
                        cm.TTL = pkt.TtlOrHopLimit;
                    }
                    if (_ops.GetReceivePacketInfo())
                    {
                        cm.HasIPPacketInfo = true;
                        cm.PacketInfo = pkt.PacketInfo;
                    }
                    break;
                case H.IPv6ProtocolNumber:
                    if (_ops.GetReceiveTClass())
                    {
                        cm.HasTClass = true;
                        // Although TClass is an 8-bit value it's read in the CMsg as a uint32.
                        cm.TClass = pkt.TosOrTClass;
                    }
                    if (_ops.GetReceiveHopLimit())
                    {
                        cm.HasHopLimit = true;
                        cm.HopLimit = pkt.TtlOrHopLimit;
                    }
                    if (_ops.GetIPv6ReceivePacketInfo())
                    {
                        cm.HasIPv6PacketInfo = true;
                        cm.IPv6PacketInfo = new IPv6PacketInfo { NIC = pkt.PacketInfo.NIC, Addr = pkt.PacketInfo.DestinationAddr };
                    }
                    break;
                default:
                    throw new InvalidOperationException($"unrecognized network protocol = {(ulong)netProto}");
            }

            result.Total = pkt.Data.Data().Size();
            result.ControlMessages = cm;
            if (opts.NeedRemoteAddr)
            {
                result.RemoteAddr = pkt.SenderAddr;
            }

            Errno err = pkt.Data.Data().ReadTo(dst, opts.Peek, out int n);
            if (n == 0 && err != Errno.NOERRNO)
            {
                return ErrBadBuffer.Instance;
            }
            result.Count = n;
            return null;
        }
        finally
        {
            pkt.Data.DecRef();
        }
    }

    public Error? Write(IPayloader p, WriteOptions opts, out long n)
    {
        n = 0;
        NetworkProtocolNumber netProto = Net.NetProto();
        // We can create, but not write to, unassociated IPv6 endpoints.
        if (!_associated && netProto == H.IPv6ProtocolNumber)
        {
            return ErrInvalidOptionValue.Instance;
        }

        if (opts.To is FullAddress to && netProto == H.IPv6ProtocolNumber && to.Addr.BitLen() != H.IPv6AddressSizeBits)
        {
            return ErrInvalidOptionValue.Instance;
        }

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

    private Error? WriteInner(IPayloader p, WriteOptions opts, out long n)
    {
        n = 0;
        _mu.Lock();
        Error? err = Net.AcquireContextForWrite(opts, out WriteContext ctx);
        long ipv6ChecksumOffset = _ipv6ChecksumOffset;
        _mu.Unlock();
        if (err is not null)
        {
            return err;
        }
        try
        {
            // If this is an unassociated socket and callee provided a nonzero
            // destination address, route using that address.
            long len = p.Len();
            if (len > ctx.MTU())
            {
                return ErrMessageTooLong.Instance;
            }

            // Prevents giant buffer allocations.
            if (len > H.DatagramMaximumSize)
            {
                return ErrMessageTooLong.Instance;
            }

            // buffer.WriteFromReader: copy up to len bytes, stopping at EOF.
            byte[] bytes = new byte[len];
            int total = 0;
            while (total < bytes.Length)
            {
                Errno rerr = p.Read(bytes.AsSpan(total), out int rn);
                total += rn;
                if (rerr != Errno.NOERRNO)
                {
                    if (rerr == GoErr.EOF)
                    {
                        break;
                    }
                    return ErrBadBuffer.Instance;
                }
                if (rn == 0)
                {
                    break;
                }
            }
            Gvx.Buffer payload = Gvx.Buffer.MakeWithData(bytes.AsSpan(0, total));
            try
            {
                long payloadSz = payload.Size;

                var packetInfo = ctx.PacketInfo();
                if (packetInfo.NetProto == H.IPv6ProtocolNumber && ipv6ChecksumOffset >= 0)
                {
                    // Make sure we can fit the checksum.
                    if (payload.Size < ipv6ChecksumOffset + Xsum.Size)
                    {
                        return ErrInvalidOptionValue.Instance;
                    }

                    payload.TryPullUp(ipv6ChecksumOffset, (int)(payload.Size - ipv6ChecksumOffset), out ArraySegment<byte> payloadView);
                    ushort xsum = H.PseudoHeaderChecksum(_transProto, packetInfo.LocalAddress, packetInfo.RemoteAddress, (ushort)payload.Size);
                    Xsum.Put(payloadView.AsSpan(), 0);
                    xsum = Xsum.Combine(payload.Checksum(0), xsum);
                    Xsum.Put(payloadView.AsSpan(), (ushort)~xsum);
                }

                PacketBuffer? pkt = ctx.TryNewPacketBuffer(ctx.PacketInfo().MaxHeaderLength, payload.Clone());
                if (pkt is null)
                {
                    return ErrWouldBlock.Instance;
                }
                try
                {
                    err = ctx.WritePacket(pkt, _ops.GetHeaderIncluded());
                    if (err is not null)
                    {
                        return err;
                    }
                }
                finally
                {
                    pkt.DecRef();
                }
                n = payloadSz;
                return null;
            }
            finally
            {
                payload.Release();
            }
        }
        finally
        {
            ctx.Release();
        }
    }

    public Error? Disconnect() => ErrNotSupported.Instance;

    public Error? Connect(FullAddress addr)
    {
        NetworkProtocolNumber netProto = Net.NetProto();

        // Raw sockets do not support connecting to a IPv4 address on a IPv6
        // endpoint.
        if (netProto == H.IPv6ProtocolNumber && addr.Addr.BitLen() != H.IPv6AddressSizeBits)
        {
            return ErrAddressFamilyNotSupported.Instance;
        }

        return Net.ConnectAndThen(addr, (_, _, _) =>
        {
            if (_associated)
            {
                // Re-register the endpoint with the appropriate NIC.
                Error? err = Stack.RegisterRawTransportEndpoint(netProto, _transProto, this);
                if (err is not null)
                {
                    return err;
                }
                Stack.UnregisterRawTransportEndpoint(netProto, _transProto, this);
            }
            return null;
        });
    }

    public Error? Shutdown(ShutdownFlags flags) =>
        Net.State() != DatagramEndpointState.DatagramEndpointStateConnected ? ErrNotConnected.Instance : null;

    public Error? Listen(long backlog) => ErrNotSupported.Instance;

    public Error? Accept(out FullAddress peerAddr, out IEndpoint? endpoint, out Queue? queue)
    {
        peerAddr = default;
        endpoint = null;
        queue = null;
        return ErrNotSupported.Instance;
    }

    public Error? Bind(FullAddress addr) =>
        Net.BindAndThen(addr, (netProto, _) =>
        {
            if (!_associated)
            {
                return null;
            }

            // Re-register the endpoint with the appropriate NIC.
            Error? err = Stack.RegisterRawTransportEndpoint(netProto, _transProto, this);
            if (err is not null)
            {
                return err;
            }
            Stack.UnregisterRawTransportEndpoint(netProto, _transProto, this);
            return null;
        });

    public Error? GetLocalAddress(out FullAddress address)
    {
        address = Net.GetLocalAddress();
        // Linux returns the protocol in the port field.
        address.Port = (ushort)_transProto;
        return null;
    }

    public Error? GetRemoteAddress(out FullAddress address)
    {
        // Even a connected socket doesn't return a remote address.
        address = default;
        return ErrNotConnected.Instance;
    }

    public EventMask Readiness(EventMask mask)
    {
        EventMask result = 0;
        if (Net.HasSendSpace())
        {
            result |= EventMask.WritableEvents & mask;
        }

        // Determine whether the endpoint is readable.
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

    public Error? SetSockOpt(ISettableSocketOption opt)
    {
        switch (opt)
        {
            case SocketDetachFilterOption:
                return null;
            case ICMPv6Filter f:
                if (Net.NetProto() != H.IPv6ProtocolNumber)
                {
                    return ErrUnknownProtocolOption.Instance;
                }
                if (_transProto != H.ICMPv6ProtocolNumber)
                {
                    return ErrInvalidOptionValue.Instance;
                }
                _mu.Lock();
                f.DenyType.CopyTo(_icmpv6Filter, 0);
                _mu.Unlock();
                return null;
            default:
                return Net.SetSockOpt(opt);
        }
    }

    public Error? SetSockOptInt(SockOptInt opt, long v)
    {
        switch (opt)
        {
            case SockOptInt.IPv6Checksum:
                if (Net.NetProto() != H.IPv6ProtocolNumber)
                {
                    return ErrUnknownProtocolOption.Instance;
                }
                if (_transProto == H.ICMPv6ProtocolNumber)
                {
                    // As per RFC 3542, ICMPv6 raw sockets always compute the
                    // checksum.
                    return ErrInvalidOptionValue.Instance;
                }
                // Make sure the offset is aligned properly if checksum is
                // requested.
                if (v > 0 && v % Xsum.Size != 0)
                {
                    return ErrInvalidOptionValue.Instance;
                }
                _mu.Lock();
                _ipv6ChecksumOffset = v;
                _mu.Unlock();
                return null;
            default:
                return Net.SetSockOptInt(opt, v);
        }
    }

    public Error? GetSockOpt(IGettableSocketOption opt)
    {
        switch (opt)
        {
            case ICMPv6Filter f:
                if (Net.NetProto() != H.IPv6ProtocolNumber)
                {
                    return ErrUnknownProtocolOption.Instance;
                }
                if (_transProto != H.ICMPv6ProtocolNumber)
                {
                    return ErrInvalidOptionValue.Instance;
                }
                _mu.RLock();
                _icmpv6Filter.CopyTo(f.DenyType, 0);
                _mu.RUnlock();
                return null;
            default:
                return Net.GetSockOpt(opt);
        }
    }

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
            case SockOptInt.IPv6Checksum:
                if (Net.NetProto() != H.IPv6ProtocolNumber)
                {
                    v = 0;
                    return ErrUnknownProtocolOption.Instance;
                }
                _mu.Lock();
                v = _ipv6ChecksumOffset;
                _mu.Unlock();
                return null;
            default:
                return Net.GetSockOptInt(opt, out v);
        }
    }

    private bool ShouldDenyICMPv6(byte icmpType) => (_icmpv6Filter[icmpType / 32] & (1u << (icmpType % 32))) != 0;

    /// <summary>Queues a copy of a packet of the endpoint's protocol (HandlePacket).</summary>
    public void HandlePacket(PacketBuffer pkt)
    {
        bool notifyReadableEvents = HandlePacketLocked(pkt);
        if (notifyReadableEvents)
        {
            _waiterQueue!.Notify(EventMask.ReadableEvents);
        }
    }

    private bool HandlePacketLocked(PacketBuffer pkt)
    {
        _mu.RLock();
        try
        {
            lock (_rcvMu)
            {
                // Drop the packet if our buffer is currently full or if this is
                // an unassociated endpoint (i.e endpoint created with
                // IPPROTO_RAW). Such endpoints are send only.
                if (_rcvClosed || !_associated)
                {
                    Stack.Stats().DroppedPackets.Increment();
                    _stats.ReceiveErrors.ClosedReceiver.Increment();
                    return false;
                }

                long rcvBufSize = _ops.GetReceiveBufferSize();
                if (_rcvDisabled || _rcvBufSize >= rcvBufSize)
                {
                    Stack.Stats().DroppedPackets.Increment();
                    _stats.ReceiveErrors.ReceiveBufferOverflow.Increment();
                    return false;
                }

                Span<byte> net = PacketBuffer.NetworkFor(pkt);
                Address dstAddr;
                Address srcAddr;
                byte tos;
                byte ttl;
                if (pkt.NetworkProtocolNumber == H.IPv4ProtocolNumber)
                {
                    var h = new IPv4View(net);
                    dstAddr = h.DestinationAddress();
                    srcAddr = h.SourceAddress();
                    tos = h.TOS().Tos;
                    ttl = h.TTL();
                }
                else
                {
                    var h = new IPv6View(net);
                    dstAddr = h.DestinationAddress();
                    srcAddr = h.SourceAddress();
                    tos = h.TOS().Tos;
                    ttl = h.HopLimit();
                }
                TransportEndpointInfo info = Net.Info();

                DatagramEndpointState state = Net.State();
                switch (state)
                {
                    case DatagramEndpointState.DatagramEndpointStateInitial:
                        break;
                    case DatagramEndpointState.DatagramEndpointStateConnected:
                    case DatagramEndpointState.DatagramEndpointStateBound:
                        // If connected, only accept packets from the remote
                        // address we connected to.
                        if (state == DatagramEndpointState.DatagramEndpointStateConnected && info.ID.RemoteAddress != srcAddr)
                        {
                            return false;
                        }

                        // If bound to a NIC, only accept data for that NIC.
                        if (info.BindNICID != 0 && info.BindNICID != pkt.NICID)
                        {
                            return false;
                        }

                        // If bound to an address, only accept data for that address.
                        if (info.BindAddr != default && info.BindAddr != dstAddr)
                        {
                            return false;
                        }
                        break;
                    default:
                        throw new InvalidOperationException($"unhandled state = {state.String()}");
                }

                bool wasEmpty = _rcvBufSize == 0;

                // Push new packet into receive list and increment the buffer size.
                var packet = new RawPacket
                {
                    SenderAddr = new FullAddress { NIC = pkt.NICID, Addr = srcAddr },
                    PacketInfo = new IPPacketInfo
                    {
                        // TODO(gvisor.dev/issue/3556): dstAddr may be a multicast or
                        // broadcast address. LocalAddr should hold a unicast address
                        // that can be used to respond to the incoming packet.
                        LocalAddr = dstAddr,
                        DestinationAddr = dstAddr,
                        NIC = pkt.NICID,
                    },
                    TosOrTClass = tos,
                    TtlOrHopLimit = ttl,
                };

                // Raw IPv4 endpoints return the IP header, but IPv6 endpoints do
                // not. We copy headers' underlying bytes because pkt.*Header may
                // point to the middle of a slice, and another struct may point to
                // the "outer" slice. Save/restore doesn't support overlapping
                // slices and will fail.
                Span<byte> transportHeader = pkt.TransportHeader().Slice();
                Gvx.Buffer combinedBuf = default;
                try
                {
                    switch (info.NetProto)
                    {
                        case H.IPv4ProtocolNumber:
                        {
                            Span<byte> networkHeader = pkt.NetworkHeader().Slice();
                            View headers = View.New(networkHeader.Length + transportHeader.Length);
                            headers.Write(networkHeader);
                            headers.Write(transportHeader);
                            combinedBuf = Gvx.Buffer.MakeWithView(headers);
                            Gvx.Buffer pktBuf = pkt.Data().ToBuffer();
                            combinedBuf.Merge(ref pktBuf);
                            break;
                        }
                        case H.IPv6ProtocolNumber:
                        {
                            if (_transProto == H.ICMPv6ProtocolNumber)
                            {
                                if (transportHeader.Length < H.ICMPv6MinimumSize)
                                {
                                    return false;
                                }
                                if (ShouldDenyICMPv6((byte)new ICMPv6View(transportHeader).Type()))
                                {
                                    return false;
                                }
                            }

                            combinedBuf = Gvx.Buffer.MakeWithView(pkt.TransportHeader().View());
                            Gvx.Buffer pktBuf = pkt.Data().ToBuffer();
                            combinedBuf.Merge(ref pktBuf);

                            long checksumOffset = _ipv6ChecksumOffset;
                            if (checksumOffset >= 0)
                            {
                                long bufSize = combinedBuf.Size;
                                if (bufSize < checksumOffset + Xsum.Size)
                                {
                                    // Message too small to fit checksum.
                                    return false;
                                }

                                ushort xsum = H.PseudoHeaderChecksum(_transProto, srcAddr, dstAddr, (ushort)bufSize);
                                xsum = Xsum.Combine(combinedBuf.Checksum(0), xsum);
                                if (xsum != 0xFFFF)
                                {
                                    // Invalid checksum.
                                    return false;
                                }
                            }
                            break;
                        }
                        default:
                            throw new InvalidOperationException($"unrecognized protocol number = {(ulong)info.NetProto}");
                    }

                    packet.Data = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = combinedBuf.Clone() });
                }
                finally
                {
                    combinedBuf.Release();
                }
                packet.ReceivedAt = Stack.Clock().Now();

                _rcvList.PushBack(packet);
                _rcvBufSize += packet.Data.Data().Size();
                _stats.PacketsReceived.Increment();

                // Notify waiters that there is data to be read now.
                return wasEmpty;
            }
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    public uint State() => (uint)Net.State();

    public IEndpointInfo Info() => Net.Info();

    public IEndpointStats Stats() => _stats;

    public void Wait()
    {
    }

    /// <summary>Raw sockets keep no last error (LastError).</summary>
    public override Error? LastError() => null;

    public SocketOptions SocketOptions() => _ops;

    /// <summary>Stops or restarts packet delivery around a save (setReceiveDisabled).</summary>
    internal void SetReceiveDisabled(bool v)
    {
        lock (_rcvMu)
        {
            _rcvDisabled = v;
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
            Gvx.Log.Warningf($"Closing the raw endpoint as it cannot be restored, err: {ex.Message}");
            Close();
            return;
        }
        SetReceiveDisabled(false);
        _ops.InitHandler(this, Stack, Tcpip.GetStackSendBufferLimits, Tcpip.GetStackReceiveBufferLimits);
    }

    /// <summary>Allows delivery after a save (Resume).</summary>
    public void Resume() => SetReceiveDisabled(false);
}
