// Port of pkg/tcpip/transport/packet/endpoint.go and endpoint_state.go.
//
// Packet sockets (packet(7)) let applications write and inspect link,
// network, and transport headers, and receive all traffic of one network
// protocol or of every protocol. They skip the iptables input and output
// chains. The generated lock wrappers become plain locks; packet_list.go
// becomes a Queue, since the endpoint only pushes at the back and takes from
// the front.

using System.Buffers;
using Gvx.Errors;
using Gvx.Io;
using Gvx.Sync;
using Gvx.Tcpip.Stack;
using Gvx.Waiter;
using static Gvx.Tcpip.Header.Header;
using StackType = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Tcpip.Transport.Packet;

/// <summary>Package functions of packet.</summary>
public static class Packet
{
    /// <summary>Creates a packet endpoint registered on every NIC for netProto (NewEndpoint).</summary>
    public static IEndpoint NewEndpoint(StackType s, bool cooked, NetworkProtocolNumber netProto, Queue waiterQueue) =>
        Endpoint.Create(s, cooked, netProto, waiterQueue);
}

/// <summary>A received packet (packet).</summary>
internal struct ReceivedPacket
{
    /// <summary>The packet bytes, headers included.</summary>
    public PacketBuffer Data;
    public DateTime ReceivedAt;

    /// <summary>The network address of the sender.</summary>
    public FullAddress SenderAddr;
    public LinkPacketInfo PacketInfo;
}

/// <summary>
/// The packet socket implementation of IEndpoint (endpoint). Concurrent calls
/// are safe. Lock order: _mu, then _rcvMu, then _packetMmapMu.
/// </summary>
public sealed class Endpoint : DefaultSocketOptionsHandler, IEndpoint, IMappablePacketEndpoint, IRestoredEndpoint
{
    private const long TpacketVersion1 = 0;
    private const long TpacketVersion2 = 1;

    internal readonly StackType _stack;
    internal readonly Queue _waiterQueue;
    internal readonly bool _cooked;
    internal readonly SocketOptions _ops = new();
    internal readonly TransportEndpointStats _stats = new();

    internal readonly Lock _rcvMu = new();
    internal readonly Queue<ReceivedPacket> _rcvList = new();
    internal long _rcvBufSize;
    internal bool _rcvClosed;
    internal bool _rcvDisabled;

    internal RWMutex _mu;
    internal bool _closed;
    internal NetworkProtocolNumber _boundNetProto;
    internal NICID _boundNIC;

    internal readonly Lock _lastErrorMu = new();
    internal Error? _lastError;

    internal RWMutex _packetMmapMu;
    internal long _packetMMapVersion;
    internal long _packetMMapReserve;
    internal IPacketMMapEndpoint? _packetMMapEp;

    internal Endpoint(StackType s, bool cooked, NetworkProtocolNumber netProto, Queue waiterQueue)
    {
        _stack = s;
        _cooked = cooked;
        _boundNetProto = netProto;
        _waiterQueue = waiterQueue;
    }

    internal static Endpoint Create(StackType s, bool cooked, NetworkProtocolNumber netProto, Queue waiterQueue)
    {
        var ep = new Endpoint(s, cooked, netProto, waiterQueue);
        ep._ops.InitHandler(ep, s, Tcpip.GetStackSendBufferLimits, Tcpip.GetStackReceiveBufferLimits);
        ep._ops.SetReceiveBufferSize(32 * 1024, false);

        // Override with stack defaults.
        var ss = new SendBufferSizeOption();
        if (s.Option(ss) is null)
        {
            ep._ops.SetSendBufferSize(ss.Default, false);
        }
        var rs = new ReceiveBufferSizeOption();
        if (s.Option(rs) is null)
        {
            ep._ops.SetReceiveBufferSize(rs.Default, false);
        }

        s.RegisterPacketEndpoint(0, netProto, ep);
        return ep;
    }

    /// <inheritdoc/>
    public void Abort() => Close();

    /// <inheritdoc/>
    public void Close()
    {
        _mu.Lock();
        try
        {
            if (_closed)
            {
                return;
            }
            _stack.UnregisterPacketEndpoint(_boundNIC, _boundNetProto, this);

            _packetMmapMu.Lock();
            if (_packetMMapEp is not null)
            {
                _packetMMapEp.Close();
                _packetMMapEp = null;
            }
            _packetMmapMu.Unlock();

            lock (_rcvMu)
            {
                // Clear the receive list.
                _rcvClosed = true;
                _rcvBufSize = 0;
                while (_rcvList.TryDequeue(out ReceivedPacket p))
                {
                    p.Data.DecRef();
                }

                _closed = true;
                _waiterQueue.Notify(EventMask.EventHUp | EventMask.EventErr | EventMask.ReadableEvents | EventMask.WritableEvents);
            }
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <inheritdoc/>
    public void ModerateRecvBuf(long copied)
    {
    }

    /// <inheritdoc/>
    public Error? Read(IWriter dst, ReadOptions opts, out ReadResult result)
    {
        result = default;
        ReceivedPacket packet;
        lock (_rcvMu)
        {
            // With no data, report that the read would block or that the
            // endpoint is closed.
            if (!_rcvList.TryPeek(out packet))
            {
                if (_rcvClosed)
                {
                    _stats.ReadErrors.ReadClosed.Increment();
                    return ErrClosedForReceive.Instance;
                }
                return ErrWouldBlock.Instance;
            }
            if (opts.Peek)
            {
                packet.Data.IncRef();
            }
            else
            {
                _rcvList.Dequeue();
                _rcvBufSize -= packet.Data.Size();
            }
        }
        try
        {
            result.Total = packet.Data.Size();
            result.ControlMessages.HasTimestamp = true;
            result.ControlMessages.Timestamp = packet.ReceivedAt;
            if (opts.NeedRemoteAddr)
            {
                result.RemoteAddr = packet.SenderAddr;
            }
            if (opts.NeedLinkPacketInfo)
            {
                result.LinkPacketInfo = packet.PacketInfo;
            }
            Errno err = packet.Data.Data().ReadTo(dst, opts.Peek, out int n);
            if (n == 0 && err != Errno.NOERRNO)
            {
                return ErrBadBuffer.Instance;
            }
            result.Count = n;
            return null;
        }
        finally
        {
            packet.Data.DecRef();
        }
    }

    /// <inheritdoc/>
    public Error? Write(IPayloader p, WriteOptions opts, out long n)
    {
        n = 0;
        if (!_stack.PacketEndpointWriteSupported())
        {
            return ErrNotSupported.Instance;
        }

        bool closed;
        NICID nicID;
        NetworkProtocolNumber proto;
        _mu.Lock();
        closed = _closed;
        nicID = _boundNIC;
        proto = _boundNetProto;
        _mu.Unlock();
        if (closed)
        {
            return ErrClosedForSend.Instance;
        }

        LinkAddress remote = default;
        if (opts.To is { } to)
        {
            remote = to.LinkAddr;
            if (to.NIC != 0)
            {
                nicID = to.NIC;
            }
            if (to.Port != 0)
            {
                proto = (NetworkProtocolNumber)to.Port;
            }
        }

        if (nicID == 0)
        {
            return ErrInvalidOptionValue.Instance;
        }

        // Prevents giant buffer allocations.
        long len = p.Len();
        if (len > DatagramMaximumSize)
        {
            return ErrMessageTooLong.Instance;
        }

        if (!TryReadPayload(p, (int)len, out Buffer payload))
        {
            return ErrBadBuffer.Instance;
        }
        long payloadSz = payload.Size;

        uint mark = _ops.GetMark();
        Error? err = _cooked
            ? _stack.WritePacketToRemoteWithMark(nicID, remote, proto, payload, mark)
            : _stack.WriteRawPacketWithMark(nicID, proto, payload, mark);
        if (err is not null)
        {
            return err;
        }
        n = payloadSz;
        return null;
    }

    /// <summary>Go's Buffer.WriteFromReader over the payloader: copies len bytes, stopping at EOF.</summary>
    private static bool TryReadPayload(IPayloader p, int len, out Buffer payload)
    {
        byte[] bytes = ArrayPool<byte>.Shared.Rent(Math.Max(len, 1));
        try
        {
            int total = 0;
            while (total < len)
            {
                Errno err = p.Read(bytes.AsSpan(total, len - total), out int n);
                total += n;
                if (err != Errno.NOERRNO)
                {
                    if (err == GoErr.EOF)
                    {
                        break;
                    }
                    payload = default;
                    return false;
                }
                if (n == 0)
                {
                    break;
                }
            }
            payload = Buffer.MakeWithData(bytes.AsSpan(0, total));
            return true;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(bytes);
        }
    }

    /// <summary>Packet sockets cannot be disconnected.</summary>
    public Error? Disconnect() => ErrNotSupported.Instance;

    /// <summary>Packet sockets cannot be connected.</summary>
    public Error? Connect(FullAddress address) => ErrNotSupported.Instance;

    /// <summary>Packet sockets cannot be shut down.</summary>
    public Error? Shutdown(ShutdownFlags flags) => ErrNotSupported.Instance;

    /// <summary>Packet sockets cannot listen.</summary>
    public Error? Listen(long backlog) => ErrNotSupported.Instance;

    /// <summary>Packet sockets cannot accept.</summary>
    public Error? Accept(out FullAddress peerAddr, out IEndpoint? endpoint, out Queue? queue)
    {
        peerAddr = default;
        endpoint = null;
        queue = null;
        return ErrNotSupported.Instance;
    }

    /// <summary>
    /// Binds to a NIC and network protocol. Port 0 keeps the bound protocol.
    /// As in Go, the old registration goes before the new one is made.
    /// </summary>
    public Error? Bind(FullAddress addr)
    {
        _mu.Lock();
        try
        {
            var netProto = (NetworkProtocolNumber)addr.Port;
            if (netProto == 0)
            {
                // Do not allow unbinding the network protocol.
                netProto = _boundNetProto;
            }

            if (_boundNIC == addr.NIC && _boundNetProto == netProto)
            {
                // Already bound to the requested NIC and network protocol.
                return null;
            }

            _stack.UnregisterPacketEndpoint(_boundNIC, _boundNetProto, this);
            _boundNIC = 0;
            _boundNetProto = 0;

            // Bind the endpoint to receive packets from one interface.
            if (_stack.RegisterPacketEndpoint(addr.NIC, netProto, this) is { } err)
            {
                return err;
            }

            _boundNIC = addr.NIC;
            _boundNetProto = netProto;
            return null;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <inheritdoc/>
    public Error? GetLocalAddress(out FullAddress address)
    {
        _mu.RLock();
        address = new FullAddress { NIC = _boundNIC, Port = (ushort)_boundNetProto };
        _mu.RUnlock();
        return null;
    }

    /// <summary>Even a connected socket has no remote address.</summary>
    public Error? GetRemoteAddress(out FullAddress address)
    {
        address = default;
        return ErrNotConnected.Instance;
    }

    /// <inheritdoc/>
    public EventMask Readiness(EventMask mask)
    {
        // The endpoint is always writable.
        EventMask result = EventMask.WritableEvents & mask;

        if ((mask & EventMask.ReadableEvents) != 0)
        {
            _packetMmapMu.RLock();
            if (_packetMMapEp is not null)
            {
                result |= _packetMMapEp.Readiness(mask);
            }
            _packetMmapMu.RUnlock();
            lock (_rcvMu)
            {
                if (_rcvList.Count != 0 || _rcvClosed)
                {
                    result |= EventMask.ReadableEvents;
                }
            }
        }
        return result;
    }

    /// <inheritdoc/>
    public Error? SetSockOpt(ISettableSocketOption opt)
    {
        switch (opt)
        {
            case SocketDetachFilterOption:
                return null;
            case TpacketReq:
                lock (_rcvMu)
                {
                    return _rcvList.Count != 0 ? ErrWouldBlock.Instance : null;
                }
            default:
                return ErrUnknownProtocolOption.Instance;
        }
    }

    /// <inheritdoc/>
    public Error? SetSockOptInt(SockOptInt opt, long v)
    {
        switch (opt)
        {
            case SockOptInt.PacketMMapVersionOption:
                _packetMmapMu.Lock();
                try
                {
                    // Up to TPACKET_V2 is supported.
                    if (v is TpacketVersion1 or TpacketVersion2)
                    {
                        if (_packetMMapEp is not null)
                        {
                            return ErrEndpointBusy.Instance;
                        }
                        _packetMMapVersion = v;
                        return null;
                    }
                    return ErrInvalidOptionValue.Instance;
                }
                finally
                {
                    _packetMmapMu.Unlock();
                }
            case SockOptInt.PacketMMapReserveOption:
                _packetMmapMu.Lock();
                try
                {
                    if (_packetMMapEp is not null)
                    {
                        return ErrEndpointBusy.Instance;
                    }
                    if ((uint)v > int.MaxValue)
                    {
                        return ErrInvalidOptionValue.Instance;
                    }
                    _packetMMapReserve = v;
                    return null;
                }
                finally
                {
                    _packetMmapMu.Unlock();
                }
            default:
                return ErrUnknownProtocolOption.Instance;
        }
    }

    /// <inheritdoc/>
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

    /// <inheritdoc/>
    public Error? GetSockOpt(IGettableSocketOption opt)
    {
        switch (opt)
        {
            case TpacketStats o:
                _packetMmapMu.RLock();
                try
                {
                    if (_packetMMapEp is null)
                    {
                        return null;
                    }
                    TpacketStats s = _packetMMapEp.Stats();
                    o.Packets = s.Packets;
                    o.Dropped = s.Dropped;
                    return null;
                }
                finally
                {
                    _packetMmapMu.RUnlock();
                }
            default:
                return ErrUnknownProtocolOption.Instance;
        }
    }

    /// <inheritdoc/>
    public Error? GetSockOptInt(SockOptInt opt, out long v)
    {
        switch (opt)
        {
            case SockOptInt.ReceiveQueueSizeOption:
                lock (_rcvMu)
                {
                    v = _rcvList.TryPeek(out ReceivedPacket p) ? p.Data.Size() : 0;
                }
                return null;
            default:
                v = -1;
                return ErrUnknownProtocolOption.Instance;
        }
    }

    /// <summary>Receives a packet from the stack (HandlePacket).</summary>
    public void HandlePacket(NICID nicID, NetworkProtocolNumber netProto, PacketBuffer pkt)
    {
        _packetMmapMu.RLock();
        if (_packetMMapEp is not null && _packetMMapEp.HandlePacket(nicID, netProto, pkt))
        {
            _packetMmapMu.RUnlock();
            return;
        }
        _packetMmapMu.RUnlock();

        bool wasEmpty = HandlePacketInner(nicID, netProto, pkt);

        _stats.PacketsReceived.Increment();
        // Notify waiters that there is data to read.
        if (wasEmpty)
        {
            _waiterQueue.Notify(EventMask.ReadableEvents);
        }
    }

    /// <inheritdoc/>
    public void HandlePacketMMapCopy(NICID nicID, NetworkProtocolNumber netProto, PacketBuffer pkt) =>
        HandlePacketInner(nicID, netProto, pkt);

    private bool HandlePacketInner(NICID nicID, NetworkProtocolNumber netProto, PacketBuffer pkt)
    {
        ReceivedPacket rcvdPkt;
        lock (_rcvMu)
        {
            // Drop the packet when the buffer is full or the endpoint is closed.
            if (_rcvClosed)
            {
                DropClosed();
                return false;
            }

            long rcvBufSize = _ops.GetReceiveBufferSize();
            if (_rcvDisabled || _rcvBufSize >= rcvBufSize)
            {
                DropOverflow();
                return false;
            }

            bool wasEmpty = _rcvBufSize == 0;

            rcvdPkt = new ReceivedPacket
            {
                PacketInfo = new LinkPacketInfo { Protocol = netProto, PktType = pkt.PktType },
                SenderAddr = new FullAddress { NIC = nicID },
                ReceivedAt = _stack.Clock().Now(),
            };

            Span<byte> hdr = pkt.LinkHeader().Slice();
            if (hdr.Length != 0)
            {
                rcvdPkt.SenderAddr.LinkAddr = new Header.Ethernet(hdr).SourceAddress();
            }

            // Cooked sockets receive the network packet; raw sockets also
            // receive the link headers.
            Buffer pktBuf = _cooked ? StackType.BufferSince(pkt.NetworkHeader()) : pkt.ToBuffer();
            rcvdPkt.Data = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = pktBuf });

            _rcvList.Enqueue(rcvdPkt);
            _rcvBufSize += rcvdPkt.Data.Size();
            return wasEmpty;
        }
    }

    private void DropClosed()
    {
        _stack.Stats().DroppedPackets.Increment();
        _stats.ReceiveErrors.ClosedReceiver.Increment();
    }

    private void DropOverflow()
    {
        _stack.Stats().DroppedPackets.Increment();
        _stats.ReceiveErrors.ReceiveBufferOverflow.Increment();
    }

    /// <inheritdoc/>
    public uint State() => 0;

    /// <inheritdoc/>
    public IEndpointInfo Info()
    {
        _mu.RLock();
        try
        {
            return new TransportEndpointInfo { NetProto = _boundNetProto };
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <inheritdoc/>
    public IEndpointStats Stats() => _stats;

    /// <inheritdoc/>
    public void SetOwner(IPacketOwner owner)
    {
    }

    /// <inheritdoc/>
    public SocketOptions SocketOptions() => _ops;

    /// <inheritdoc/>
    public PacketMMapOpts GetPacketMMapOpts(TpacketReq req, bool isRx)
    {
        _packetMmapMu.Lock();
        try
        {
            return new PacketMMapOpts
            {
                Req = req,
                IsRx = isRx,
                Cooked = _cooked,
                Stack = _stack,
                Wq = _waiterQueue,
                PacketEndpoint = this,
                Version = _packetMMapVersion,
                Reserve = (uint)_packetMMapReserve,
            };
        }
        finally
        {
            _packetMmapMu.Unlock();
        }
    }

    /// <inheritdoc/>
    public void SetPacketMMapEndpoint(IPacketMMapEndpoint? ep)
    {
        _packetMmapMu.Lock();
        _packetMMapEp = ep;
        _packetMmapMu.Unlock();
    }

    /// <inheritdoc/>
    public IPacketMMapEndpoint? GetPacketMMapEndpoint()
    {
        _packetMmapMu.RLock();
        try
        {
            return _packetMMapEp;
        }
        finally
        {
            _packetMmapMu.RUnlock();
        }
    }

    /// <summary>Stops receiving before a save (beforeSave, without the stack registration).</summary>
    public void DisableReceive()
    {
        lock (_rcvMu)
        {
            _rcvDisabled = true;
        }
    }

    /// <summary>Registers the endpoint again after a restore (Restore).</summary>
    public void Restore(StackType s)
    {
        _mu.Lock();
        try
        {
            _ops.InitHandler(this, _stack, Tcpip.GetStackSendBufferLimits, Tcpip.GetStackReceiveBufferLimits);
            if (_stack.RegisterPacketEndpoint(_boundNIC, _boundNetProto, this) is { } err)
            {
                Gvx.Log.Warningf($"RegisterPacketEndpoint({(uint)_boundNIC}, {(uint)_boundNetProto}, _) failed during restore with error: {err}");
                return;
            }
            lock (_rcvMu)
            {
                _rcvDisabled = false;
            }
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Resumes receiving after a save (Resume).</summary>
    public void Resume()
    {
        lock (_rcvMu)
        {
            _rcvDisabled = false;
        }
    }
}
