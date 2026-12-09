// Port of pkg/tcpip/transport/tcp/segment.go, segment_queue.go,
// segment_heap.go, segment_unsafe.go, tcp_segment_list.go, and
// tcp_segment_refs.go.
//
// Go keeps a slice of the TCP header's options; the port copies them into an
// inline array. Go's sync.Pool becomes a TieredPool.


using System.Runtime.CompilerServices;

using Gvx.Errors;
using Gvx.Io;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Seqnum;
using Gvx.Tcpip.Stack;
using H = Gvx.Tcpip.Header.Header;
using IPv4View = Gvx.Tcpip.Header.IPv4;
using IPv6View = Gvx.Tcpip.Header.IPv6;
using TCPView = Gvx.Tcpip.Header.TCP;

namespace Gvx.Tcpip.Transport.Tcp;

/// <summary>The queue a segment is accounted to (queueFlags).</summary>
internal enum QueueFlags : byte
{
    None = 0,
    RecvQ = 1 << 1,
    SendQ = 1 << 2,
}

/// <summary>The inline copy of a segment's TCP options.</summary>
[InlineArray(H.TCPOptionsMaximumSize)]
internal struct TcpOptionBytes
{
    private byte _e0;
}

/// <summary>A TCP segment (tcp.segment). It is reference counted; the last DecRef recycles it.</summary>
internal sealed class Segment
{
    // The size of Go's segment struct on 64-bit hosts (segSize).
    internal const int SegSize = 248;

    // segmentPool: per-thread stacks that spill to a shared array, since
    // processors free segments that writers allocate.
    private static readonly TieredPool<Segment> s_pool = new(64, 1024);

    // segmentEntry.
    internal Segment? NextSeg;
    internal Segment? PrevSeg;

    internal long _refs;
    internal Endpoint? Ep;
    internal QueueFlags QFlags;
    internal TransportEndpointID Id;
    internal PacketBuffer Pkt = null!;
    internal Value SequenceNumber;
    internal Value AckNumber;
    internal TCPFlags Flags;
    internal Size Window;
    internal ushort Csum;
    internal bool CsumValid;
    internal TCPOptions ParsedOptions;
    private TcpOptionBytes _options;
    private int _optionsLen;
    internal bool HasNewSACKInfo;
    internal MonotonicTime RcvdTime;
    internal MonotonicTime XmitTime;
    internal uint XmitCount;
    internal bool Acked;
    internal int DataMemSize;
    internal bool Lost;

    // The capacity of Go's options slice, which a checkpoint saves.
    internal int OptionsCap;

    // Whether the segment is in a sender's write list (protectedWriteList.set).
    internal bool InWriteList;

    /// <summary>The next segment in the list (segmentEntry.Next).</summary>
    internal Segment? Next() => NextSeg;

    /// <summary>The previous segment in the list (segmentEntry.Prev).</summary>
    internal Segment? Prev() => PrevSeg;

    /// <summary>The raw options of the TCP header.</summary>
    internal ReadOnlySpan<byte> Options => ((ReadOnlySpan<byte>)_options)[.._optionsLen];

    internal void SetOptions(ReadOnlySpan<byte> o)
    {
        o.CopyTo(_options);
        _optionsLen = o.Length;
    }

    /// <summary>Returns a zeroed segment with one reference (newSegment).</summary>
    internal static Segment NewSegment()
    {
        Segment s = s_pool.Get() ?? new Segment();
        s._refs = 1;
        return s;
    }

    private void Recycle()
    {
        NextSeg = null;
        PrevSeg = null;
        Ep = null;
        QFlags = QueueFlags.None;
        Id = default;
        Pkt = null!;
        SequenceNumber = default;
        AckNumber = default;
        Flags = default;
        Window = default;
        Csum = 0;
        CsumValid = false;
        ParsedOptions = default;
        _optionsLen = 0;
        OptionsCap = 0;
        HasNewSACKInfo = false;
        RcvdTime = default;
        XmitTime = default;
        XmitCount = 0;
        Acked = false;
        DataMemSize = 0;
        Lost = false;
        InWriteList = false;
        s_pool.Put(this);
    }

    /// <summary>
    /// Parses an incoming packet; null means the header's data offset is
    /// invalid (newIncomingSegment).
    /// </summary>
    internal static Segment? NewIncomingSegment(TransportEndpointID id, IClock clock, PacketBuffer pkt)
    {
        ArraySegment<byte> hdrSeg = pkt.TransportHeader().SliceSegment();
        TCPView hdr = hdrSeg.AsSpan();
        Address srcAddr;
        Address dstAddr;
        switch (pkt.NetworkProtocolNumber)
        {
            case H.IPv4ProtocolNumber:
            {
                var ip = new IPv4View(pkt.NetworkHeader().Slice());
                srcAddr = ip.SourceAddress();
                dstAddr = ip.DestinationAddress();
                break;
            }
            case H.IPv6ProtocolNumber:
            {
                var ip = new IPv6View(pkt.NetworkHeader().Slice());
                srcAddr = ip.SourceAddress();
                dstAddr = ip.DestinationAddress();
                break;
            }
            default:
                throw new InvalidOperationException($"unknown network protocol number {(ulong)pkt.NetworkProtocolNumber}");
        }

        // header.TCPValid, inlined so the payload checksum needs no closure.
        int offset = hdr.DataOffset();
        if (offset < H.TCPMinimumSize || offset > hdr.AsSpan().Length)
        {
            return null;
        }
        ushort csum = 0;
        bool csumValid = true;
        if (!pkt.RXChecksumValidated)
        {
            csum = hdr.Checksum();
            csumValid = hdr.IsChecksumValid(srcAddr, dstAddr, pkt.Data().Checksum(), (ushort)pkt.Data().Size());
        }
        Segment s = NewSegment();
        s.Id = id;
        Span<byte> opts = hdr.AsSpan()[H.TCPMinimumSize..hdr.DataOffset()];
        s.SetOptions(opts);
        // Go's options slice reaches to the end of the header's chunk.
        s.OptionsCap = hdrSeg.Count == 0 ? 0 : hdrSeg.Array!.Length - hdrSeg.Offset - H.TCPMinimumSize;
        H.ParseTCPOptions(opts, ref s.ParsedOptions);
        s.SequenceNumber = new Value(hdr.SequenceNumber());
        s.AckNumber = new Value(hdr.AckNumber());
        s.Flags = hdr.Flags();
        s.Window = new Size(hdr.WindowSize());
        s.RcvdTime = clock.NowMonotonic();
        s.DataMemSize = pkt.MemSize();
        s.Pkt = pkt.Clone();
        s.CsumValid = csumValid;
        if (!s.Pkt.RXChecksumValidated)
        {
            s.Csum = csum;
        }
        return s;
    }

    /// <summary>Creates a segment for outgoing data (newOutgoingSegment).</summary>
    internal static Segment NewOutgoingSegment(TransportEndpointID id, IClock clock, Gvx.Buffer buf, uint mark)
    {
        Segment s = NewSegment();
        s.Id = id;
        s.RcvdTime = clock.NowMonotonic();
        s.Pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = buf, Mark = mark });
        s.DataMemSize = s.Pkt.MemSize();
        return s;
    }

    /// <summary>A copy sharing the payload (clone).</summary>
    internal Segment Clone()
    {
        Segment t = NewSegment();
        t.Id = Id;
        t.SequenceNumber = SequenceNumber;
        t.AckNumber = AckNumber;
        t.Flags = Flags;
        t.Window = Window;
        t.RcvdTime = RcvdTime;
        t.XmitTime = XmitTime;
        t.XmitCount = XmitCount;
        t.Ep = Ep;
        t.QFlags = QFlags;
        t.DataMemSize = DataMemSize;
        t.Pkt = Pkt.Clone();
        return t;
    }

    /// <summary>Appends oth's payload (merge).</summary>
    internal void Merge(Segment oth)
    {
        Pkt.Data().Merge(oth.Pkt.Data());
        DataMemSize = Pkt.MemSize();
        oth.DataMemSize = oth.Pkt.MemSize();
    }

    /// <summary>Accounts the segment to ep's queue (setOwner).</summary>
    internal void SetOwner(Endpoint ep, QueueFlags qFlags)
    {
        if (Ep is not null && QFlags == QueueFlags.RecvQ)
        {
            Ep.UpdateReceiveMemUsed(-SegMemSize());
        }
        switch (qFlags)
        {
            case QueueFlags.RecvQ:
                ep.UpdateReceiveMemUsed(SegMemSize());
                break;
            case QueueFlags.SendQ:
                break;
            default:
                throw new InvalidOperationException($"unexpected queue flag {(int)qFlags}");
        }
        Ep = ep;
        QFlags = qFlags;
    }

    internal void IncRef()
    {
        long v = Interlocked.Increment(ref _refs);
        if (v <= 1)
        {
            throw new InvalidOperationException("Incrementing non-positive count on tcp.segment");
        }
    }

    internal void DecRef()
    {
        long v = Interlocked.Decrement(ref _refs);
        if (v < 0)
        {
            throw new InvalidOperationException("Decrementing non-positive ref count, owned by tcp.segment");
        }
        if (v != 0)
        {
            return;
        }
        if (Ep is not null)
        {
            switch (QFlags)
            {
                case QueueFlags.RecvQ:
                    Ep.UpdateReceiveMemUsed(-SegMemSize());
                    break;
                case QueueFlags.SendQ:
                    break;
                default:
                    throw new InvalidOperationException($"unexpected queue flag {(int)QFlags} set for segment");
            }
        }
        Pkt.DecRef();
        Recycle();
    }

    /// <summary>The sequence space the segment uses (logicalLen).</summary>
    internal Size LogicalLen()
    {
        uint l = (uint)PayloadSize();
        if (Flags.Contains(H.TCPFlagSyn))
        {
            l++;
        }
        if (Flags.Contains(H.TCPFlagFin))
        {
            l++;
        }
        return new Size(l);
    }

    internal int PayloadSize() => Pkt.Data().Size();

    /// <summary>The memory the segment charges to its queue (segMemSize).</summary>
    internal int SegMemSize() => SegSize + DataMemSize;

    internal SACKBlock SackBlock() => new(SequenceNumber, SequenceNumber.Add(LogicalLen()));

    internal void TrimFront(Size ackLeft) => Pkt.Data().TrimFront((int)ackLeft.Raw);

    internal Errno ReadTo(IWriter dst, bool peek, out int n) => Pkt.Data().ReadTo(dst, peek, out n);
}

/// <summary>An intrusive list of segments (segmentList).</summary>
internal struct SegmentList
{
    private Segment? _head;
    private Segment? _tail;

    internal readonly bool Empty() => _head is null;

    internal readonly Segment? Front() => _head;

    internal readonly Segment? Back() => _tail;

    internal readonly int Len()
    {
        int n = 0;
        for (Segment? s = _head; s is not null; s = s.NextSeg)
        {
            n++;
        }
        return n;
    }

    internal void PushBack(Segment e)
    {
        e.NextSeg = null;
        e.PrevSeg = _tail;
        if (_tail is not null)
        {
            _tail.NextSeg = e;
        }
        else
        {
            _head = e;
        }
        _tail = e;
    }

    internal void InsertAfter(Segment b, Segment e)
    {
        Segment? a = b.NextSeg;
        e.NextSeg = a;
        e.PrevSeg = b;
        b.NextSeg = e;
        if (a is not null)
        {
            a.PrevSeg = e;
        }
        else
        {
            _tail = e;
        }
    }

    internal void Remove(Segment e)
    {
        Segment? prev = e.PrevSeg;
        Segment? next = e.NextSeg;
        if (prev is not null)
        {
            prev.NextSeg = next;
        }
        else if (_head == e)
        {
            _head = next;
        }
        if (next is not null)
        {
            next.PrevSeg = prev;
        }
        else if (_tail == e)
        {
            _tail = prev;
        }
        e.NextSeg = null;
        e.PrevSeg = null;
    }

    internal void Reset()
    {
        _head = null;
        _tail = null;
    }
}

/// <summary>A queue of received segments bounded by the receive buffer (segmentQueue).</summary>
internal sealed class SegmentQueue
{
    // Headroom for segments without payload, such as ACKs (zeroPayloadHeadroom).
    private const long ZeroPayloadHeadroom = 64 << 10;

    internal readonly Lock Mu = new();
    internal SegmentList List;
    internal Endpoint Ep = null!;
    internal bool _frozen;
    internal long _memUsed;

    internal bool EmptyLocked() => List.Empty();

    internal bool Empty()
    {
        lock (Mu)
        {
            return List.Empty();
        }
    }

    /// <summary>Adds s unless the queue is frozen or over its limit (enqueue).</summary>
    internal bool Enqueue(Segment s)
    {
        lock (Mu)
        {
            if (_frozen)
            {
                return false;
            }
            long rcvBufSize = Ep.Ops.GetReceiveBufferSize();
            if (s.PayloadSize() == 0)
            {
                if (_memUsed > rcvBufSize + Ep.Ops.GetSendBufferSize() + ZeroPayloadHeadroom)
                {
                    return false;
                }
            }
            else if (Ep.ReceiveMemUsed() > rcvBufSize)
            {
                return false;
            }
            s.IncRef();
            List.PushBack(s);
            _memUsed += s.SegMemSize();
            s.SetOwner(Ep, QueueFlags.RecvQ);
            return true;
        }
    }

    internal Segment? Dequeue()
    {
        lock (Mu)
        {
            Segment? s = List.Front();
            if (s is not null)
            {
                List.Remove(s);
                _memUsed -= s.SegMemSize();
            }
            return s;
        }
    }

    internal void Freeze()
    {
        lock (Mu)
        {
            _frozen = true;
        }
    }

    internal void Thaw()
    {
        lock (Mu)
        {
            _frozen = false;
        }
    }
}

/// <summary>
/// A min-heap of segments by sequence number with the algorithms of Go's
/// container/heap (segmentHeap).
/// </summary>
internal sealed class SegmentHeap
{
    private readonly List<Segment> _h = [];

    internal int Len() => _h.Count;

    internal Segment this[int i] => _h[i];

    private bool Less(int i, int j) => _h[i].SequenceNumber.LessThan(_h[j].SequenceNumber);

    private void Swap(int i, int j) => (_h[i], _h[j]) = (_h[j], _h[i]);

    internal void Push(Segment s)
    {
        _h.Add(s);
        Up(_h.Count - 1);
    }

    internal Segment Pop()
    {
        int n = _h.Count - 1;
        Swap(0, n);
        Down(0, n);
        Segment x = _h[n];
        _h.RemoveAt(n);
        return x;
    }

    /// <summary>Appends s without reordering, for a checkpoint load of a saved heap.</summary>
    internal void AppendLoaded(Segment s) => _h.Add(s);

    /// <summary>Keeps the first n elements (pendingRcvdSegments[:n]).</summary>
    internal void Truncate(int n) => _h.RemoveRange(n, _h.Count - n);

    private void Up(int j)
    {
        while (true)
        {
            int i = (j - 1) / 2;
            if (i == j || !Less(j, i))
            {
                break;
            }
            Swap(i, j);
            j = i;
        }
    }

    private void Down(int i0, int n)
    {
        int i = i0;
        while (true)
        {
            int j1 = 2 * i + 1;
            if (j1 >= n || j1 < 0)
            {
                break;
            }
            int j = j1;
            int j2 = j1 + 1;
            if (j2 < n && Less(j2, j1))
            {
                j = j2;
            }
            if (!Less(j, i))
            {
                break;
            }
            Swap(i, j);
            i = j;
        }
    }
}
