// Port of pkg/tcpip/stack/gro/gro.go and gro_packet_list.go.
//
// Go keeps slices of the IP and TCP headers of each coalesced packet. Spans
// cannot live in objects, so a groPacket keeps the header lengths and reads
// the headers again with PullUp, which returns the same bytes: merges only
// append views after the first one.

using System.Text;
using Gvx.Tcpip.Header;
using static Gvx.Tcpip.Header.Header;

namespace Gvx.Tcpip.Stack;

/// <summary>A packet undergoing GRO; it may be several packets coalesced (gro.groPacket).</summary>
internal sealed class GroPacket(int idx)
{
    internal GroPacket? Next;
    internal GroPacket? Prev;

    /// <summary>The coalesced packet.</summary>
    internal PacketBuffer? Pkt;

    /// <summary>The length of the IP header, extension headers included.</summary>
    internal int IpHdrLen;

    /// <summary>The length of the TCP header.</summary>
    internal int TcpHdrLen;

    /// <summary>The length of the first packet: a guess at the MSS.</summary>
    internal int InitialLength;

    /// <summary>The index in the bucket's preallocated packets; immutable.</summary>
    internal readonly int Idx = idx;

    /// <summary>Resets every mutable field (reset).</summary>
    internal void Reset()
    {
        Next = null;
        Prev = null;
        Pkt = null;
        IpHdrLen = 0;
        TcpHdrLen = 0;
        InitialLength = 0;
    }

    /// <summary>The IP and TCP headers, read again from the packet.</summary>
    internal Span<byte> Headers()
    {
        Pkt!.Data().PullUp(IpHdrLen + TcpHdrLen, out Span<byte> b);
        return b;
    }

    /// <summary>The payload size, without network and transport headers (payloadSize).</summary>
    internal int PayloadSize() => Pkt!.Data().Size() - IpHdrLen - TcpHdrLen;
}

/// <summary>A bucket of packets undergoing GRO (gro.groBucket).</summary>
internal sealed class GroBucket
{
    internal const int Size = 8;

    internal int Count;
    private GroPacket? _head;
    private GroPacket? _tail;
    private readonly GroPacket[] _prealloc = new GroPacket[Size];
    private readonly int[] _allocIdxs = new int[Size];

    internal GroBucket()
    {
        for (int j = 0; j < Size; j++)
        {
            _allocIdxs[j] = j;
            _prealloc[j] = new GroPacket(j);
        }
    }

    internal GroPacket? Front() => _head;

    internal bool Full() => Count == Size;

    private void PushBack(GroPacket e)
    {
        e.Next = null;
        e.Prev = _tail;
        if (_tail is not null)
        {
            _tail.Next = e;
        }
        else
        {
            _head = e;
        }
        _tail = e;
    }

    private void Remove(GroPacket e)
    {
        if (e.Prev is not null)
        {
            e.Prev.Next = e.Next;
        }
        else if (_head == e)
        {
            _head = e.Next;
        }
        if (e.Next is not null)
        {
            e.Next.Prev = e.Prev;
        }
        else if (_tail == e)
        {
            _tail = e.Prev;
        }
        e.Next = null;
        e.Prev = null;
    }

    /// <summary>Inserts pkt into the bucket (insert).</summary>
    internal void Insert(PacketBuffer pkt, int ipHdrLen, int tcpHdrLen)
    {
        GroPacket g = _prealloc[_allocIdxs[Count]];
        g.Reset();
        g.Pkt = pkt;
        g.IpHdrLen = ipHdrLen;
        g.TcpHdrLen = tcpHdrLen;
        // pkt.Data() holds the network header.
        g.InitialLength = pkt.Data().Size();
        Count++;
        PushBack(g);
    }

    /// <summary>Removes the oldest packet and returns its PacketBuffer (removeOldest).</summary>
    internal PacketBuffer RemoveOldest()
    {
        GroPacket g = _head!;
        Remove(g);
        Count--;
        _allocIdxs[Count] = g.Idx;
        PacketBuffer ret = g.Pkt!;
        g.Reset();
        return ret;
    }

    /// <summary>Removes a packet and resets it (removeOne).</summary>
    internal void RemoveOne(GroPacket g)
    {
        Remove(g);
        Count--;
        _allocIdxs[Count] = g.Idx;
        g.Reset();
    }

    /// <summary>The packet of the flow of the headers and whether to flush it (findGROPacket4).</summary>
    internal GroPacket? FindGROPacket4(PacketBuffer pkt, IPv4 ipHdr, TCP tcpHdr, out bool flush)
    {
        flush = false;
        for (GroPacket? g = _head; g is not null; g = g.Next)
        {
            Span<byte> hb = g.Headers();
            var groIPHdr = new IPv4(hb[..g.IpHdrLen]);
            var groTCP = new TCP(hb[g.IpHdrLen..]);
            // Do the addresses match?
            if (ipHdr.SourceAddress() != groIPHdr.SourceAddress() || ipHdr.DestinationAddress() != groIPHdr.DestinationAddress())
            {
                continue;
            }
            // Do the ports match?
            if (tcpHdr.SourcePort() != groTCP.SourcePort() || tcpHdr.DestinationPort() != groTCP.DestinationPort())
            {
                continue;
            }

            // A packet of the same flow. IP checks.
            if (ipHdr.TTL() != groIPHdr.TTL() || ipHdr.TOS().Tos != groIPHdr.TOS().Tos)
            {
                flush = true;
                return g;
            }
            // TCP checks.
            if (ShouldFlushTCP(g, groTCP, tcpHdr))
            {
                flush = true;
                return g;
            }
            // The coalesced packet has a size limit.
            if (pkt.Data().Size() - IPv4MinimumSize - tcpHdr.DataOffset() + g.Pkt!.Data().Size() >= GRO.MaxPacketSize)
            {
                flush = true;
                return g;
            }
            return g;
        }
        return null;
    }

    /// <summary>The packet of the flow of the headers and whether to flush it (findGROPacket6).</summary>
    internal GroPacket? FindGROPacket6(PacketBuffer pkt, IPv6 ipHdr, TCP tcpHdr, out bool flush)
    {
        flush = false;
        for (GroPacket? g = _head; g is not null; g = g.Next)
        {
            Span<byte> hb = g.Headers();
            Span<byte> groIP = hb[..g.IpHdrLen];
            // Go views the 20-byte header of an IPv4 packet in the bucket as
            // IPv6 and reads past its length, within the slice capacity, into
            // the TCP header. Reading the whole header span does the same.
            var groIPHdr = new IPv6(g.IpHdrLen < IPv6MinimumSize ? hb : groIP);
            var groTCP = new TCP(hb[g.IpHdrLen..]);
            // Do the addresses match?
            if (ipHdr.SourceAddress() != groIPHdr.SourceAddress() || ipHdr.DestinationAddress() != groIPHdr.DestinationAddress())
            {
                continue;
            }

            // The headers must match except for the traffic class and hop
            // limit (which flush), the length, and the version.
            (byte trafficClass, uint flowLabel) = ipHdr.TOS();
            (byte groTrafficClass, uint groFlowLabel) = groIPHdr.TOS();
            if (flowLabel != groFlowLabel || ipHdr.NextHeader() != groIPHdr.NextHeader())
            {
                continue;
            }
            // IPv6 packets with extension headers can be coalesced.
            if (!ipHdr.AsSpan()[IPv6MinimumSize..].SequenceEqual(groIP[IPv6MinimumSize..]))
            {
                continue;
            }
            // Do the ports match?
            if (tcpHdr.SourcePort() != groTCP.SourcePort() || tcpHdr.DestinationPort() != groTCP.DestinationPort())
            {
                continue;
            }

            // A packet of the same flow. TCP checks.
            if (ShouldFlushTCP(g, groTCP, tcpHdr))
            {
                flush = true;
                return g;
            }
            if (trafficClass != groTrafficClass || ipHdr.HopLimit() != groIPHdr.HopLimit())
            {
                flush = true;
                return g;
            }
            // An artificial limit for IPv6: jumbograms could go further.
            if (pkt.Data().Size() - ipHdr.AsSpan().Length - tcpHdr.DataOffset() + g.Pkt!.Data().Size() >= GRO.MaxPacketSize)
            {
                flush = true;
                return g;
            }
            return g;
        }
        return null;
    }

    /// <summary>Merges or flushes after a lookup (found).</summary>
    internal void Found(GRO gd, GroPacket? g, bool flushGROPkt, PacketBuffer? pkt, int ipHdrLen, TCP tcpHdr, bool v6)
    {
        int pktSize = pkt!.Data().Size();
        TCPFlags flags = tcpHdr.Flags();
        int dataOff = tcpHdr.DataOffset();
        int tcpPayloadSize = pkt.Data().Size() - ipHdrLen - dataOff;
        if (flushGROPkt)
        {
            // Flush the existing GRO packet.
            PacketBuffer p = g!.Pkt!;
            RemoveOne(g);
            gd.HandlePacket(p);
            p.DecRef();
            g = null;
        }
        else if (g is not null)
        {
            // Merge pkt into the GRO packet.
            if (g.Pkt!.GROSegmentSize == 0)
            {
                g.Pkt.GROSegmentSize = (ushort)g.PayloadSize();
            }
            pkt.Data().TrimFront(ipHdrLen + dataOff);
            g.Pkt.Data().Merge(pkt.Data());
            Span<byte> hb = g.Headers();
            // Update the IP length.
            if (v6)
            {
                var ip = new IPv6(hb);
                ip.SetPayloadLength((ushort)(ip.PayloadLength() + tcpPayloadSize));
            }
            else
            {
                var ip = new IPv4(hb);
                ip.SetTotalLength((ushort)(ip.TotalLength() + tcpPayloadSize));
            }
            // Add the FIN and PSH flags of the packet.
            var groTCP = new TCP(hb[g.IpHdrLen..]);
            groTCP.SetFlags((byte)(groTCP.Flags() | (flags & (TCPFlagFin | TCPFlagPsh))).Value);
            pkt = null;
        }

        // Flush when the size differs from the previous packets or for some
        // flags. A smaller packet likely ends a message; a larger one is
        // malformed, a local GSO packet, or already coalesced by the host.
        bool flush = (flags & (TCPFlagUrg | TCPFlagPsh | TCPFlagRst | TCPFlagSyn | TCPFlagFin)).Value != 0;
        flush = flush || tcpPayloadSize == 0;
        if (g is not null)
        {
            flush = flush || pktSize != g.InitialLength;
        }

        if (flush && g is not null)
        {
            // A merge happened and groPkt must go.
            PacketBuffer p = g.Pkt!;
            RemoveOne(g);
            gd.HandlePacket(p);
            p.DecRef();
        }
        else if (flush)
        {
            // No merge; the incoming packet goes up at once.
            gd.HandlePacket(pkt!);
        }
        else if (g is null)
        {
            // A new flow that need not flush: insert it.
            if (Full())
            {
                // The head is the oldest packet.
                PacketBuffer toFlush = RemoveOldest();
                Insert(pkt!.IncRef(), ipHdrLen, dataOff);
                gd.HandlePacket(toFlush);
                toFlush.DecRef();
            }
            else
            {
                Insert(pkt!.IncRef(), ipHdrLen, dataOff);
            }
        }
        // Otherwise a merge happened and nothing flushes.
    }

    /// <summary>Reports whether the TCP headers require a flush of g (shouldFlushTCP).</summary>
    private static bool ShouldFlushTCP(GroPacket g, TCP groTCP, TCP tcpHdr)
    {
        TCPFlags flags = tcpHdr.Flags();
        TCPFlags groFlags = groTCP.Flags();
        byte dataOff = tcpHdr.DataOffset();
        byte ignore = (TCPFlagCwr | TCPFlagFin | TCPFlagPsh).Value;
        if ((flags & TCPFlagCwr).Value != 0 || // Congestion control?
            ((flags.Value ^ groFlags.Value) & ~ignore & 0xff) != 0 || // Other flags differ?
            tcpHdr.AckNumber() != groTCP.AckNumber() || // ACKs differ?
            dataOff != groTCP.DataOffset() || // Header lengths differ?
            groTCP.SequenceNumber() + (uint)g.PayloadSize() != tcpHdr.SequenceNumber()) // Unexpected sequence number?
        {
            return true;
        }
        // The options, timestamps included, must be identical.
        return !tcpHdr.AsSpan()[TCPMinimumSize..].SequenceEqual(groTCP.AsSpan()[TCPMinimumSize..]);
    }
}

/// <summary>Coalesces incoming packets to increase throughput (gro.GRO).</summary>
public sealed class GRO
{
    /// <summary>The number of buckets (groNBuckets).</summary>
    private const int NBuckets = 8;

    private const int NBucketsMask = NBuckets - 1;

    /// <summary>The maximum size of a coalesced packet (groMaxPacketSize).</summary>
    internal const int MaxPacketSize = 1 << 16;

    private bool _enabled;
    private readonly GroBucket[] _buckets = new GroBucket[NBuckets];

    /// <summary>Receives the packets that leave GRO.</summary>
    public INetworkDispatcher? Dispatcher;

    /// <summary>Initializes GRO (Init).</summary>
    public void Init(bool enabled)
    {
        _enabled = enabled;
        for (int i = 0; i < NBuckets; i++)
        {
            _buckets[i] = new GroBucket();
        }
    }

    /// <summary>
    /// Queues the packet. Flush sends packets up (Enqueue). The caller keeps
    /// its reference. NetworkProtocolNumber and RXChecksumValidated must be set.
    /// </summary>
    public void Enqueue(PacketBuffer pkt)
    {
        if (!_enabled)
        {
            HandlePacket(pkt);
            return;
        }
        switch (pkt.NetworkProtocolNumber)
        {
            case IPv4ProtocolNumber:
                Dispatch4(pkt);
                break;
            case IPv6ProtocolNumber:
                Dispatch6(pkt);
                break;
            default:
                HandlePacket(pkt);
                break;
        }
    }

    private void Dispatch4(PacketBuffer pkt)
    {
        // Hash on addresses and ports; pull up both headers at once. Only
        // TCP is coalesced; the protocol is checked below.
        if (!pkt.Data().PullUp(IPv4MinimumSize + TCPMinimumSize, out Span<byte> hdrBytes))
        {
            HandlePacket(pkt);
            return;
        }
        var ipHdr = new IPv4(hdrBytes);

        // Fragments are not coalesced.
        if (ipHdr.FragmentOffset() != 0 || (ipHdr.Flags() & IPv4FlagMoreFragments) != 0)
        {
            HandlePacket(pkt);
            return;
        }
        // Only TCP without IP options.
        if (ipHdr.HeaderLength() != IPv4MinimumSize || (TransportProtocolNumber)ipHdr.Protocol() != TCPProtocolNumber)
        {
            HandlePacket(pkt);
            return;
        }
        int dataOff = new TCP(hdrBytes[IPv4MinimumSize..]).DataOffset();
        if (dataOff < TCPMinimumSize)
        {
            // Malformed; handled further up the stack.
            HandlePacket(pkt);
            return;
        }
        if (!pkt.Data().PullUp(IPv4MinimumSize + dataOff, out hdrBytes))
        {
            HandlePacket(pkt);
            return;
        }
        ipHdr = new IPv4(hdrBytes[..IPv4MinimumSize]);
        var tcpHdr = new TCP(hdrBytes[IPv4MinimumSize..]);

        // Flush a packet with a bad checksum: flipped bits hide its flow.
        if (!pkt.RXChecksumValidated)
        {
            if (!ipHdr.IsValid(pkt.Data().Size()) || !ipHdr.IsChecksumValid())
            {
                HandlePacket(pkt);
                return;
            }
            ushort payloadChecksum = pkt.Data().ChecksumAtOffset(IPv4MinimumSize + dataOff);
            int tcpPayloadSize = pkt.Data().Size() - IPv4MinimumSize - dataOff;
            if (!tcpHdr.IsChecksumValid(ipHdr.SourceAddress(), ipHdr.DestinationAddress(), payloadChecksum, (ushort)tcpPayloadSize))
            {
                HandlePacket(pkt);
                return;
            }
            // Others need not validate again.
            pkt.RXChecksumValidated = true;
        }

        GroBucket bucket = _buckets[BucketForPacket(ipHdr.SourceAddress(), ipHdr.DestinationAddress(), tcpHdr) & NBucketsMask];
        GroPacket? g = bucket.FindGROPacket4(pkt, ipHdr, tcpHdr, out bool flush);
        bucket.Found(this, g, flush, pkt, IPv4MinimumSize, tcpHdr, v6: false);
    }

    private void Dispatch6(PacketBuffer pkt)
    {
        if (!pkt.Data().PullUp(IPv6MinimumSize, out Span<byte> hdrBytes))
        {
            HandlePacket(pkt);
            return;
        }
        var ipHdr = new IPv6(hdrBytes);

        // Find the size of the IP header with its extension headers.
        var transProto = (TransportProtocolNumber)ipHdr.NextHeader();
        Buffer buf = pkt.Data().ToBuffer();
        buf.TrimFront(IPv6MinimumSize);
        IPv6PayloadIterator it = MakeIPv6PayloadIterator((IPv6ExtensionHeaderIdentifier)transProto, buf);
        int ipHdrSize = IPv6MinimumSize;
        while (true)
        {
            transProto = (TransportProtocolNumber)it.NextHeaderIdentifier();
            if (it.Next(out IPv6PayloadHeader? extHdr, out bool done) is not null)
            {
                HandlePacket(pkt);
                return;
            }
            if (done)
            {
                break;
            }
            switch (extHdr)
            {
                // These can be coalesced; skip them.
                case IPv6HopByHopOptionsExtHdr:
                case IPv6RoutingExtHdr:
                case IPv6DestinationOptionsExtHdr:
                case IPv6ExperimentExtHdr:
                    break;
                default:
                    // A TCP header or something we cannot handle.
                    ipHdrSize = (int)it.HeaderOffset();
                    done = true;
                    break;
            }
            extHdr!.Release();
            if (done)
            {
                break;
            }
        }

        if (!pkt.Data().PullUp(ipHdrSize + TCPMinimumSize, out hdrBytes))
        {
            HandlePacket(pkt);
            return;
        }
        ipHdr = new IPv6(hdrBytes[..ipHdrSize]);

        // Only TCP.
        if (transProto != TCPProtocolNumber)
        {
            HandlePacket(pkt);
            return;
        }
        int dataOff = new TCP(hdrBytes[ipHdrSize..]).DataOffset();
        if (dataOff < TCPMinimumSize)
        {
            HandlePacket(pkt);
            return;
        }
        if (!pkt.Data().PullUp(ipHdrSize + dataOff, out hdrBytes))
        {
            HandlePacket(pkt);
            return;
        }
        ipHdr = new IPv6(hdrBytes[..ipHdrSize]);
        var tcpHdr = new TCP(hdrBytes[ipHdrSize..]);

        if (!pkt.RXChecksumValidated)
        {
            if (!ipHdr.IsValid(pkt.Data().Size()))
            {
                HandlePacket(pkt);
                return;
            }
            ushort payloadChecksum = pkt.Data().ChecksumAtOffset(ipHdrSize + dataOff);
            int tcpPayloadSize = pkt.Data().Size() - ipHdrSize - dataOff;
            if (!tcpHdr.IsChecksumValid(ipHdr.SourceAddress(), ipHdr.DestinationAddress(), payloadChecksum, (ushort)tcpPayloadSize))
            {
                HandlePacket(pkt);
                return;
            }
            pkt.RXChecksumValidated = true;
        }

        GroBucket bucket = _buckets[BucketForPacket(ipHdr.SourceAddress(), ipHdr.DestinationAddress(), tcpHdr) & NBucketsMask];
        GroPacket? g = bucket.FindGROPacket6(pkt, ipHdr, tcpHdr, out bool flush);
        bucket.Found(this, g, flush, pkt, ipHdrSize, tcpHdr, v6: true);
    }

    /// <summary>The sum of the address bytes and ports (bucketForPacket4, bucketForPacket6).</summary>
    private static int BucketForPacket(Address src, Address dst, TCP tcpHdr)
    {
        long sum = 0;
        foreach (byte v in src.AsSlice())
        {
            sum += v;
        }
        foreach (byte v in dst.AsSlice())
        {
            sum += v;
        }
        sum += tcpHdr.SourcePort();
        sum += tcpHdr.DestinationPort();
        return (int)sum;
    }

    /// <summary>Sends every packet up the stack (Flush).</summary>
    public void Flush()
    {
        foreach (GroBucket b in _buckets)
        {
            while (b.Count > 0)
            {
                PacketBuffer pkt = b.RemoveOldest();
                HandlePacket(pkt);
                pkt.DecRef();
            }
        }
    }

    internal void HandlePacket(PacketBuffer pkt) => Dispatcher!.DeliverNetworkPacket(pkt.NetworkProtocolNumber, pkt);

    /// <summary>The state of the buckets, as Go's String.</summary>
    public override string ToString()
    {
        var sb = new StringBuilder("GRO state: \n");
        for (int i = 0; i < _buckets.Length; i++)
        {
            GroBucket b = _buckets[i];
            sb.Append(System.Globalization.CultureInfo.InvariantCulture, $"bucket {i}: {b.Count} packets: ");
            for (GroPacket? g = b.Front(); g is not null; g = g.Next)
            {
                sb.Append(System.Globalization.CultureInfo.InvariantCulture, $"{g.Pkt!.Data().Size()}, ");
            }
            sb.Append('\n');
        }
        return sb.ToString();
    }
}
