// Port of pkg/sentry/socket/netstack/packetmmap/endpoint.go: the PACKET_MMAP
// endpoint that writes received packets into a ring the application maps.

using System.Buffers;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Memmap;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using Gvx.Waiter;
using TcpipBuffer = Gvx.Buffer;
using H = Gvx.Tcpip.Header.Header;
using SocketPkg = Gvx.Sentry.Socket.Socket;
using StackT = Gvx.Tcpip.Stack.Stack;
using TpacketReq = Gvx.Tcpip.TpacketReq;
using TpacketStats = Gvx.Tcpip.TpacketStats;

namespace Gvx.Sentry.Socket.Netstack.Packetmmap;

/// <summary>A PACKET_MMAP endpoint (Go: packetmmap.Endpoint).</summary>
public sealed partial class Endpoint : IPacketMMapEndpoint, IMappable
{
    private const uint RxRingBufferMode = 1;
    private const uint TxRingBufferMode = 2;
    private const uint MinMacLen = 16;

    private readonly System.Threading.Lock _mu = new();
    private readonly RingBuffer _rxRingBuffer = new();
    private readonly RingBuffer _txRingBuffer = new();
    private uint _mapped;
    private uint _mode;
    private bool _cooked;
    private StackT? _stack;
    private IMappablePacketEndpoint? _packetEP;
    private uint _reserve;
    private long _version;
    private uint _headerLen;
    private uint _received;
    private uint _dropped;
    private Queue? _wq;

    /// <summary>Initializes the endpoint for a ring request (Go: Init).</summary>
    public Errno Init(IContext ctx, PacketMMapOpts opts)
    {
        lock (_mu)
        {
            if (Volatile.Read(ref _mapped) != 0)
            {
                return Errno.EINVAL;
            }
            _stack = opts.Stack;
            _wq = opts.Wq;
            _cooked = opts.Cooked;
            _packetEP = opts.PacketEndpoint;
            _version = opts.Version;
            _reserve = opts.Reserve;
            _headerLen = _version switch
            {
                Linux.TPACKET_V1 => Linux.TPACKET_HDRLEN,
                Linux.TPACKET_V2 => Linux.TPACKET2_HDRLEN,
                _ => throw new InvalidOperationException($"invalid version {_version} supplied to InitPacketMMap"),
            };
            TpacketReq req = opts.Req!;
            if (req.TpBlockNr != 0)
            {
                if (req.TpBlockSize <= 0 || req.TpBlockSize % HostArch.PageSize != 0 ||
                    req.TpFrameSize < _headerLen + _reserve || (req.TpFrameSize & (Linux.TPACKET_ALIGNMENT - 1)) != 0)
                {
                    return Errno.EINVAL;
                }
                uint framesPerBlock = req.TpBlockSize / req.TpFrameSize;
                if (framesPerBlock == 0 || framesPerBlock > uint.MaxValue / req.TpFrameSize ||
                    framesPerBlock * req.TpBlockNr != req.TpFrameNr)
                {
                    return Errno.EINVAL;
                }
            }
            else if (req.TpFrameNr != 0)
            {
                return Errno.EINVAL;
            }
            if (opts.IsRx)
            {
                Errno err = _rxRingBuffer.Init(ctx, req);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                _mode |= RxRingBufferMode;
            }
            else
            {
                Errno err = _txRingBuffer.Init(ctx, req);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                _mode |= TxRingBufferMode;
            }
            return Errno.NOERRNO;
        }
    }

    /// <inheritdoc/>
    public void Close()
    {
        lock (_mu)
        {
            if ((_mode & RxRingBufferMode) != 0)
            {
                _rxRingBuffer.Destroy();
            }
            if ((_mode & TxRingBufferMode) != 0)
            {
                _txRingBuffer.Destroy();
            }
            Volatile.Write(ref _mapped, 0);
        }
    }

    /// <inheritdoc/>
    public EventMask Readiness(EventMask mask)
    {
        lock (_mu)
        {
            EventMask result = EventMask.WritableEvents & mask;
            if ((_mode & RxRingBufferMode) != 0)
            {
                if (_rxRingBuffer.PrevFrameStatus(out uint st) != Errno.NOERRNO)
                {
                    return result;
                }
                if (st != Linux.TP_STATUS_KERNEL)
                {
                    result |= EventMask.ReadableEvents;
                }
            }
            return result;
        }
    }

    /// <summary>Whether the ring is mapped (Go: Mapped).</summary>
    public bool Mapped() => Volatile.Read(ref _mapped) != 0;

    /// <inheritdoc/>
    public TpacketStats Stats()
    {
        uint rcv = Interlocked.Exchange(ref _received, 0);
        uint drop = Interlocked.Exchange(ref _dropped, 0);
        return new TpacketStats { Packets = rcv + drop, Dropped = drop };
    }

    /// <inheritdoc/>
    public bool HandlePacket(NICID nicID, NetworkProtocolNumber netProto, PacketBuffer pkt)
    {
        if (!Mapped())
        {
            return false;
        }
        uint status = Linux.TP_STATUS_USER;
        uint macOffset, netOffset, dataLength;
        PacketBuffer? clone = null;

        bool cooked;
        StatCounter dropped;
        uint hdrLen, reserve;
        lock (_mu)
        {
            cooked = _cooked;
            dropped = _stack!.Stats().DroppedPackets;
            hdrLen = _headerLen;
            reserve = _reserve;
            if (!_rxRingBuffer.HasRoom())
            {
                return Drop(dropped);
            }
        }

        if (pkt.GSOOptions.Type != GSOType.GSONone && pkt.GSOOptions.NeedsCsum)
        {
            status |= Linux.TP_STATUS_CSUM_NOT_READY;
        }
        if (pkt.GSOOptions.Type is GSOType.GSOTCPv4 or GSOType.GSOTCPv6)
        {
            status |= Linux.TP_STATUS_GSO_TCP;
        }

        TcpipBuffer pktBuf = pkt.ToBuffer();
        try
        {
            if (cooked)
            {
                pktBuf.TrimFront(pkt.LinkHeader().Slice().Length + pkt.VirtioNetHeader().Slice().Length);
                netOffset = Linux.TPacketAlign(hdrLen + MinMacLen) + reserve;
                macOffset = netOffset;
            }
            else
            {
                uint virtioNetHdrLen = (uint)pkt.VirtioNetHeader().Slice().Length;
                uint macLen = (uint)pkt.LinkHeader().Slice().Length + virtioNetHdrLen;
                netOffset = Linux.TPacketAlign(hdrLen + macLen) + reserve;
                if (macLen < MinMacLen)
                {
                    netOffset = Linux.TPacketAlign(hdrLen + MinMacLen) + reserve;
                }
                if (virtioNetHdrLen > 0)
                {
                    netOffset += virtioNetHdrLen;
                }
                macOffset = netOffset - macLen;
            }
            if (netOffset > ushort.MaxValue)
            {
                return Drop(dropped);
            }
            uint pktLen = (uint)pktBuf.Size;
            dataLength = pktLen;
            try
            {
                if (macOffset + dataLength > _rxRingBuffer.FrameSize())
                {
                    clone = pkt.Clone();
                    // Go clamps int(dataLength) < 0, which never holds for a
                    // 64-bit int, so a wrapped length stays.
                    dataLength = _rxRingBuffer.FrameSize() - macOffset;
                }

                uint slot;
                DateTime t;
                long version;
                lock (_mu)
                {
                    if (_rxRingBuffer.CurrFrameStatus(out uint tpStatus) != Errno.NOERRNO || tpStatus != Linux.TP_STATUS_KERNEL)
                    {
                        return Drop(dropped);
                    }
                    if (!_rxRingBuffer.TestAndMarkHead(out slot))
                    {
                        return Drop(dropped);
                    }
                    _rxRingBuffer.IncHead();
                    if (clone is not null)
                    {
                        status |= Linux.TP_STATUS_COPY;
                        _packetEP!.HandlePacketMMapCopy(nicID, netProto, clone);
                    }
                    t = _stack.Clock().Now();
                    version = _version;
                }

                pktBuf.Truncate(dataLength);
                long copied = pktBuf.Size;
                int frameLen = (int)(macOffset + copied);
                byte[] frame = ArrayPool<byte>.Shared.Rent(frameLen);
                try
                {
                    Span<byte> hdrView = frame.AsSpan(0, (int)macOffset);
                    hdrView.Clear();
                    MarshalFrameHeader(version, t, pktLen, macOffset, netOffset, dataLength, hdrView);
                    MarshalSockAddr(version, pkt, netProto, nicID, hdrView);
                    pktBuf.ReadAt(frame.AsSpan((int)macOffset, (int)copied), 0);
                    if (_rxRingBuffer.WriteFrame(slot, frame, frameLen) != Errno.NOERRNO)
                    {
                        return Drop(dropped);
                    }
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(frame);
                }

                lock (_mu)
                {
                    if (_rxRingBuffer.WriteStatus(slot, status) != Errno.NOERRNO)
                    {
                        return Drop(dropped);
                    }
                    Interlocked.Increment(ref _received);
                    _wq!.Notify(EventMask.ReadableEvents);
                    return true;
                }
            }
            finally
            {
                clone?.DecRef();
            }
        }
        finally
        {
            pktBuf.Release();
        }
    }

    private bool Drop(StatCounter dropped)
    {
        dropped.Increment();
        Interlocked.Increment(ref _dropped);
        return true;
    }

    /// <inheritdoc/>
    public Errno AddMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable) => Errno.NOERRNO;

    /// <inheritdoc/>
    public void RemoveMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
    }

    /// <inheritdoc/>
    public Errno CopyMapping(IContext ctx, IMappingSpace ms, AddrRange srcAR, AddrRange dstAR, ulong offset, bool writable) => Errno.NOERRNO;

    /// <inheritdoc/>
    public bool MayUseHugepages() => false;

    /// <inheritdoc/>
    public Errno InvalidateUnsavable(IContext ctx) => Errno.NOERRNO;

    /// <inheritdoc/>
    public Errno Translate(IContext ctx, MappableRange required, MappableRange optional, AccessType at, out Translation[] ts, out bool busError)
    {
        lock (_mu)
        {
            var list = new List<Translation>(2);
            Errno err = Errno.NOERRNO;
            busError = false;
            if ((_mode & RxRingBufferMode) != 0)
            {
                err = _rxRingBuffer.AppendTranslation(required, optional, list, out busError);
            }
            if ((_mode & TxRingBufferMode) != 0)
            {
                if (err != Errno.NOERRNO && list.Count > 0)
                {
                    ulong end = list[^1].Source.End;
                    required = required with { Start = end };
                    optional = optional with { Start = end };
                }
                err = _txRingBuffer.AppendTranslation(required, optional, list, out busError);
            }
            ts = [.. list];
            return err;
        }
    }

    /// <summary>Checks an mmap request against the ring size (Go: ConfigureMMap).</summary>
    public Errno ConfigureMMap(IContext ctx, MMapOpts opts)
    {
        lock (_mu)
        {
            if (opts.Offset != 0)
            {
                return Errno.EINVAL;
            }
            ulong size = 0;
            if ((_mode & RxRingBufferMode) != 0)
            {
                size += _rxRingBuffer.BufferSize();
            }
            if ((_mode & TxRingBufferMode) != 0)
            {
                size += _txRingBuffer.BufferSize();
            }
            if (size != opts.Length)
            {
                return Errno.EINVAL;
            }
            Volatile.Write(ref _mapped, 1);
            return Errno.NOERRNO;
        }
    }

    private static byte ToLinuxPacketType(PacketType pktType) => pktType switch
    {
        PacketType.PacketHost => Linux.PACKET_HOST,
        PacketType.PacketOtherHost => Linux.PACKET_OTHERHOST,
        PacketType.PacketOutgoing => Linux.PACKET_OUTGOING,
        PacketType.PacketBroadcast => Linux.PACKET_BROADCAST,
        PacketType.PacketMulticast => Linux.PACKET_MULTICAST,
        _ => throw new InvalidOperationException($"unknown packet type: {(byte)pktType}"),
    };

    private static void MarshalSockAddr(long version, PacketBuffer pkt, NetworkProtocolNumber netProto, NICID nicID, Span<byte> view)
    {
        var sll = new SockAddrLink
        {
            Family = Linux.AF_PACKET,
            Protocol = SocketPkg.Htons((ushort)netProto),
            PacketType = ToLinuxPacketType(pkt.PktType),
            InterfaceIndex = (int)nicID,
            HardwareAddrLen = H.EthernetAddressSize,
        };
        Span<byte> link = pkt.LinkHeader().Slice();
        if (link.Length != 0)
        {
            Span<byte> hw = sll.HardwareAddr;
            link.Slice(6, H.EthernetAddressSize).CopyTo(hw);
        }
        uint hdrSize = version == Linux.TPACKET_V2 ? (uint)Marshaller.SizeBytes<Tpacket2Hdr>() : (uint)Marshaller.SizeBytes<TpacketHdr>();
        Marshaller.AsBytes(ref sll).CopyTo(view[(int)Linux.TPacketAlign(hdrSize)..]);
    }

    private static void MarshalFrameHeader(long version, DateTime t, uint pktLen, uint macOffset, uint netOffset, uint dataLength, Span<byte> view)
    {
        long ticks = t.Ticks - DateTime.UnixEpoch.Ticks;
        long sec = Math.DivRem(ticks, TimeSpan.TicksPerSecond, out long rem);
        if (rem < 0)
        {
            sec--;
            rem += TimeSpan.TicksPerSecond;
        }
        switch (version)
        {
            case Linux.TPACKET_V1:
                {
                    var hdr = new TpacketHdr
                    {
                        TpStatus = Linux.TP_STATUS_KERNEL,
                        TpLen = pktLen,
                        TpSnaplen = dataLength,
                        TpMac = (ushort)macOffset,
                        TpNet = (ushort)netOffset,
                        TpSec = (uint)sec,
                        TpUsec = (uint)(rem / 10),
                    };
                    Marshaller.AsBytes(ref hdr).CopyTo(view);
                    break;
                }
            case Linux.TPACKET_V2:
                {
                    var hdr = new Tpacket2Hdr
                    {
                        TpStatus = Linux.TP_STATUS_KERNEL,
                        TpLen = pktLen,
                        TpSnaplen = dataLength,
                        TpMac = (ushort)macOffset,
                        TpNet = (ushort)netOffset,
                        TpSec = (uint)sec,
                        TpNSec = (uint)(rem * 100),
                    };
                    Marshaller.AsBytes(ref hdr).CopyTo(view);
                    break;
                }
            default:
                throw new InvalidOperationException($"invalid version {version} supplied to HandlePacket");
        }
    }
}
