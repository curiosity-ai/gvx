// Port of pkg/tcpip/stack/packet_buffer.go, packet_buffer_refs.go,
// packet_buffer_unsafe.go, packet_buffer_list.go, and headertype_string.go.
//
// The conntrack and NAT methods (GetHeaders, UpdateHeaders, and the tuple
// accessors) live in Nat.cs. Network() returns an interface of header views
// in Go; header views are ref structs here, so callers wrap
// NetworkHeader().Slice() themselves.

using System.Runtime.CompilerServices;
using Gvx.Errors;
using Gvx.Io;
using Gvx.Refs;
using Gvx.Tcpip.Header;

namespace Gvx.Tcpip.Stack;

/// <summary>The headers a packet buffer tracks (stack.headerType).</summary>
public enum HeaderType : long
{
    VirtioNetHeader,
    LinkHeader,
    NetworkHeader,
    TransportHeader,
    NumHeaderType,
}

/// <summary>Go String for <see cref="HeaderType"/> (stringer output).</summary>
public static class HeaderTypeExtensions
{
    public static string String(this HeaderType t) => t switch
    {
        HeaderType.VirtioNetHeader => "virtioNetHeader",
        HeaderType.LinkHeader => "linkHeader",
        HeaderType.NetworkHeader => "networkHeader",
        HeaderType.TransportHeader => "transportHeader",
        HeaderType.NumHeaderType => "numHeaderType",
        _ => $"headerType({(long)t})",
    };
}

/// <summary>Receives the release of a packet without a closure (see PacketBufferOptions.ReleaseHandler).</summary>
public interface IPacketReleaseHandler
{
    /// <summary>Runs when the last reference of a packet is dropped.</summary>
    void OnPacketRelease(long arg);
}

/// <summary>Options for <see cref="PacketBuffer.NewPacketBuffer"/> (stack.PacketBufferOptions).</summary>
public struct PacketBufferOptions
{
    /// <summary>Bytes to reserve in front of the payload for headers.</summary>
    public int ReserveHeaderBytes;

    /// <summary>The payload. The packet takes ownership of it.</summary>
    public Buffer Payload;

    /// <summary>The packet is being forwarded.</summary>
    public bool IsForwardedPacket;

    /// <summary>Runs when the last reference is dropped.</summary>
    public Action? OnRelease;

    /// <summary>
    /// Like OnRelease, but runs ReleaseHandler.OnPacketRelease(ReleaseArg), so
    /// hot paths need no closure. This has no Go counterpart.
    /// </summary>
    public IPacketReleaseHandler? ReleaseHandler;

    /// <summary>The argument passed to ReleaseHandler.</summary>
    public long ReleaseArg;

    /// <summary>The packet mark.</summary>
    public uint Mark;
}

internal struct HeaderInfo
{
    // Offset is relative to the end of the reserved area: negative for pushed
    // headers, non-negative for consumed ones.
    public int Offset;
    public int Length;
}

[InlineArray((int)HeaderType.NumHeaderType)]
internal struct HeaderInfos
{
    internal HeaderInfo _e0;
}

/// <summary>
/// A packet: a buffer with reserved space for outgoing headers and the
/// positions of parsed headers (stack.PacketBuffer). Reference counted and
/// pooled; call DecRef when done.
/// </summary>
public sealed partial class PacketBuffer : ICheckedObject
{
    private static readonly TieredPool<PacketBuffer> s_pool = new(64, 1024);

    internal AtomicRefCount _refs;
    internal Buffer _buf;
    internal int _reserved;
    internal int _pushed;
    internal int _consumed;
    internal HeaderInfos _headers;

    /// <summary>The network protocol of the packet.</summary>
    public NetworkProtocolNumber NetworkProtocolNumber;

    /// <summary>The transport protocol of the packet.</summary>
    public TransportProtocolNumber TransportProtocolNumber;

    /// <summary>The flow hash, used to pick a queue.</summary>
    public uint Hash;

    /// <summary>The owner of an outgoing packet.</summary>
    public IPacketOwner? Owner;

    /// <summary>The route of an outgoing packet.</summary>
    public RouteInfo EgressRoute;

    /// <summary>Segmentation offload options.</summary>
    public GSO GSOOptions;

    internal bool SnatDone;
    internal bool DnatDone;

    /// <summary>The link-level packet type.</summary>
    public PacketType PktType;

    /// <summary>The NIC the packet was received on or is sent by.</summary>
    public NICID NICID;

    /// <summary>The NIC the packet arrived on, kept across forwarding.</summary>
    public NICID InputNICID;

    /// <summary>The link layer already validated the transport checksum.</summary>
    public bool RXChecksumValidated;

    /// <summary>The segment size of a GRO packet.</summary>
    public ushort GROSegmentSize;

    /// <summary>Network layer information.</summary>
    public NetworkPacketInfo NetworkPacketInfo;

    /// <summary>The packet mark.</summary>
    public uint Mark;

    /// <summary>The packet went through a bridge.</summary>
    public bool Bridged;

    /// <summary>The bridge port the packet came from.</summary>
    public string? BridgedFrom;

    /// <summary>The bridge port the packet goes to.</summary>
    public string? BridgedTo;

    /// <summary>The conntrack tuple of the packet, if tracked (tuple).</summary>
    internal ConnTuple? Tuple;

    internal Action? _onRelease;
    internal IPacketReleaseHandler? _releaseHandler;
    internal long _releaseArg;

    private PacketBuffer()
    {
    }

    /// <summary>The Go struct size, reported by MemSize (PacketBufferStructSize).</summary>
    public const int PacketBufferStructSize = 368;

    /// <summary>Creates a packet with one reference (NewPacketBuffer). Takes ownership of opts.Payload.</summary>
    public static PacketBuffer NewPacketBuffer(PacketBufferOptions opts)
    {
        PacketBuffer pk = Rent();
        if (opts.ReserveHeaderBytes != 0)
        {
            pk._buf.Append(View.NewSize(opts.ReserveHeaderBytes));
            pk._reserved = opts.ReserveHeaderBytes;
        }
        if (opts.Payload.Size > 0)
        {
            pk._buf.Merge(ref opts.Payload);
        }
        pk.NetworkPacketInfo.IsForwardedPacket = opts.IsForwardedPacket;
        pk._onRelease = opts.OnRelease;
        pk._releaseHandler = opts.ReleaseHandler;
        pk._releaseArg = opts.ReleaseArg;
        pk.Mark = opts.Mark;
        pk._refs.InitRefs(pk);
        return pk;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static PacketBuffer Rent()
    {
        PacketBuffer pk = s_pool.Get() ?? new PacketBuffer();
        pk.Reset();
        return pk;
    }

    private void Reset()
    {
        _refs = default;
        _buf = default;
        _reserved = 0;
        _pushed = 0;
        _consumed = 0;
        _headers = default;
        NetworkProtocolNumber = 0;
        TransportProtocolNumber = 0;
        Hash = 0;
        Owner = null;
        EgressRoute = default;
        GSOOptions = default;
        SnatDone = false;
        DnatDone = false;
        PktType = 0;
        NICID = 0;
        InputNICID = 0;
        RXChecksumValidated = false;
        GROSegmentSize = 0;
        NetworkPacketInfo = default;
        Mark = 0;
        Bridged = false;
        BridgedFrom = null;
        BridgedTo = null;
        Tuple = null;
        _onRelease = null;
        _releaseHandler = null;
        _releaseArg = 0;
    }

    /// <summary>Adds a reference and returns the packet.</summary>
    public PacketBuffer IncRef()
    {
        _refs.IncRef(this);
        return this;
    }

    /// <summary>Adds a reference only if one is held.</summary>
    public bool TryIncRef() => _refs.TryIncRef(this);

    /// <summary>The reference count.</summary>
    public long ReadRefs() => _refs.ReadRefs();

    /// <summary>Drops a reference; the last one releases the buffer and returns the packet to the pool.</summary>
    public void DecRef()
    {
        if (_refs.DecRef(this))
        {
            _onRelease?.Invoke();
            _releaseHandler?.OnPacketRelease(_releaseArg);
            _buf.Release();
            s_pool.Put(this);
        }
    }

    public string RefType() => "stack.PacketBuffer";

    public string LeakMessage() => AtomicRefCount.LeakMessage(this, ReadRefs());

    public bool LogRefs() => false;

    /// <summary>The number of bytes reserved for headers.</summary>
    public int ReservedHeaderBytes() => _reserved;

    /// <summary>The number of reserved bytes not yet used by pushed headers.</summary>
    public int AvailableHeaderBytes() => _reserved - _pushed;

    public PacketHeader VirtioNetHeader() => new(this, HeaderType.VirtioNetHeader);

    public PacketHeader LinkHeader() => new(this, HeaderType.LinkHeader);

    public PacketHeader NetworkHeader() => new(this, HeaderType.NetworkHeader);

    public PacketHeader TransportHeader() => new(this, HeaderType.TransportHeader);

    /// <summary>The total size of pushed and consumed headers.</summary>
    public int HeaderSize() => _pushed + _consumed;

    /// <summary>The size of the packet: headers and data.</summary>
    public int Size() => (int)_buf.Size - HeaderOffset();

    /// <summary>The memory used by the packet.</summary>
    public int MemSize() => (int)_buf.Size + PacketBufferStructSize;

    /// <summary>The data after the headers.</summary>
    public PacketData Data() => new(this);

    /// <summary>The packet bytes, from the first header on, as one segment per view.</summary>
    public List<ArraySegment<byte>> AsSlices()
    {
        var views = new List<ArraySegment<byte>>(_buf.AsViewList().Len());
        int offset = HeaderOffset();
        var c = new SegmentCollector(views);
        _buf.SubApply(offset, _buf.Size - offset, ref c);
        return views;
    }

    private readonly struct SegmentCollector(List<ArraySegment<byte>> list) : IViewVisitor
    {
        public void Visit(View v) => list.Add(v.AsSegment());
    }

    /// <summary>The view list and the offset of the first header in it.</summary>
    public (ViewList Views, int Offset) AsViewList() => (_buf.AsViewList(), HeaderOffset());

    /// <summary>A buffer sharing the packet bytes from the first header on.</summary>
    public Buffer ToBuffer()
    {
        Buffer b = _buf.Clone();
        b.TrimFront(HeaderOffset());
        return b;
    }

    /// <summary>A new view with a copy of the packet bytes from the first header on.</summary>
    public View ToView()
    {
        View p = View.New((int)_buf.Size);
        int offset = HeaderOffset();
        var w = new ViewWriter(p);
        _buf.SubApply(offset, _buf.Size - offset, ref w);
        return p;
    }

    internal readonly struct ViewWriter(View dst) : IViewVisitor
    {
        public void Visit(View v) => dst.Write(v.AsSlice());
    }

    internal int HeaderOffset() => _reserved - _pushed;

    private int HeaderOffsetOf(HeaderType typ) => _reserved + _headers[(int)typ].Offset;

    internal int DataOffset() => _reserved + _consumed;

    internal void ConsumeData(int size) => _consumed += size;

    internal Span<byte> Push(HeaderType typ, int size)
    {
        ref HeaderInfo h = ref _headers[(int)typ];
        if (h.Length > 0)
        {
            ThrowPanic($"push({typ.String()}, {size}) called after previous push");
        }
        if (_pushed + size > _reserved)
        {
            ThrowPanic($"push({typ.String()}, {size}) overflows; pushed={_pushed} reserved={_reserved}");
        }
        _pushed += size;
        h.Offset = -_pushed;
        h.Length = size;
        return HeaderView(typ);
    }

    internal bool Consume(HeaderType typ, int size, out Span<byte> v)
    {
        ref HeaderInfo h = ref _headers[(int)typ];
        if (h.Length > 0)
        {
            ThrowPanic($"consume must not be called twice: type {typ.String()}");
        }
        if (_reserved + _consumed + size > _buf.Size)
        {
            v = default;
            return false;
        }
        h.Offset = _consumed;
        h.Length = size;
        _consumed += size;
        v = HeaderView(typ);
        return true;
    }

    internal int HeaderLength(HeaderType typ) => _headers[(int)typ].Length;

    /// <summary>
    /// Returns the packet bytes from skip bytes into the header typ to the end
    /// of the packet when one view holds them all. The memory borrows the
    /// packet's chunk and is valid while the packet is.
    /// </summary>
    internal bool TryContiguousFrom(HeaderType typ, int skip, out ReadOnlyMemory<byte> mem) =>
        TryContiguousFrom((long)HeaderOffsetOf(typ) + skip, out mem);

    /// <summary>Like TryContiguousFrom, for the data after the headers.</summary>
    internal bool TryContiguousData(out ReadOnlyMemory<byte> mem) => TryContiguousFrom(DataOffset(), out mem);

    private bool TryContiguousFrom(long start, out ReadOnlyMemory<byte> mem)
    {
        long end = _buf.Size;
        long pos = 0;
        for (View? v = _buf.AsViewList().Front; v is not null; v = v.Next)
        {
            int size = v.Size;
            if (start >= pos && end <= pos + size)
            {
                mem = v.AsSegment().AsMemory((int)(start - pos), (int)(end - start));
                return true;
            }
            if (start < pos + size)
            {
                break;
            }
            pos += size;
        }
        mem = default;
        return false;
    }

    internal Span<byte> HeaderView(HeaderType typ) => HeaderSegment(typ);

    internal ArraySegment<byte> HeaderSegment(HeaderType typ)
    {
        ref HeaderInfo h = ref _headers[(int)typ];
        if (h.Length == 0)
        {
            return default;
        }
        if (!_buf.TryPullUp(HeaderOffsetOf(typ), h.Length, out ArraySegment<byte> seg))
        {
            ThrowPanic("PullUp failed");
        }
        return seg;
    }

    /// <summary>A new packet sharing the bytes and copying the metadata, with one reference (Clone).</summary>
    public PacketBuffer Clone()
    {
        PacketBuffer n = Rent();
        n._buf = _buf.Clone();
        n._reserved = _reserved;
        n._pushed = _pushed;
        n._consumed = _consumed;
        n._headers = _headers;
        n.Hash = Hash;
        n.Owner = Owner;
        n.Mark = Mark;
        n.Bridged = Bridged;
        n.BridgedFrom = BridgedFrom;
        n.BridgedTo = BridgedTo;
        n.GSOOptions = GSOOptions;
        n.EgressRoute = EgressRoute;
        n.NetworkProtocolNumber = NetworkProtocolNumber;
        n.DnatDone = DnatDone;
        n.SnatDone = SnatDone;
        n.TransportProtocolNumber = TransportProtocolNumber;
        n.PktType = PktType;
        n.NICID = NICID;
        n.InputNICID = InputNICID;
        n.RXChecksumValidated = RXChecksumValidated;
        n.GROSegmentSize = GROSegmentSize;
        n.NetworkPacketInfo = NetworkPacketInfo;
        n.Tuple = Tuple;
        n._refs.InitRefs(n);
        return n;
    }

    /// <summary>Reserves header space on a packet that has none. Throws (Go panics) otherwise.</summary>
    public void ReserveHeaderBytes(int reserved)
    {
        if (_reserved != 0)
        {
            ThrowPanic($"ReserveHeaderBytes(...) called on packet with reserved={_reserved}, want reserved=0");
        }
        _reserved = reserved;
        _buf.Prepend(View.NewSize(reserved));
    }

    /// <summary>A new inbound packet with the outgoing bytes as its data (CloneToInbound).</summary>
    public PacketBuffer CloneToInbound()
    {
        PacketBuffer n = Rent();
        n._buf = _buf.Clone();
        n._refs.InitRefs(n);
        n._reserved = AvailableHeaderBytes();
        n.Mark = Mark;
        n.Tuple = Tuple;
        return n;
    }

    /// <summary>A deep copy from the network header on, for forwarding (DeepCopyForForwarding).</summary>
    public PacketBuffer DeepCopyForForwarding(int reservedHeaderBytes)
    {
        Buffer payload = Stack.BufferSince(NetworkHeader());
        Buffer deepPayload = payload.DeepClone();
        payload.Release();
        PacketBuffer n = NewPacketBuffer(new PacketBufferOptions
        {
            ReserveHeaderBytes = reservedHeaderBytes,
            Payload = deepPayload,
            IsForwardedPacket = true,
        });
        int consumeBytes = _headers[(int)HeaderType.NetworkHeader].Length;
        if (!n.NetworkHeader().Consume(consumeBytes, out _))
        {
            ThrowPanic($"expected to consume network header {consumeBytes} bytes from new packet");
        }
        n.NetworkProtocolNumber = NetworkProtocolNumber;
        consumeBytes = _headers[(int)HeaderType.TransportHeader].Length;
        if (!n.TransportHeader().Consume(consumeBytes, out _))
        {
            ThrowPanic($"expected to consume transport header {consumeBytes} bytes from new packet");
        }
        n.TransportProtocolNumber = TransportProtocolNumber;
        n.Tuple = Tuple;
        n.Mark = Mark;
        n.InputNICID = InputNICID;
        return n;
    }

    /// <summary>The value of the experiment option in the network header, if any (ExperimentOptionValue).</summary>
    public bool ExperimentOptionValue(out ushort value)
    {
        value = 0;
        switch (NetworkProtocolNumber)
        {
            case Header.Header.IPv4ProtocolNumber:
            {
                var h = new IPv4(NetworkHeader().Slice());
                IPv4OptionIterator iter = h.Options().MakeIterator();
                while (true)
                {
                    if (iter.Next(out IPv4Option opt, out bool done) is not null || done)
                    {
                        return false;
                    }
                    if (opt.Type() == IPv4OptionType.IPv4OptionExperimentType)
                    {
                        value = opt.AsExperiment().Value();
                        return true;
                    }
                }
            }
            case Header.Header.IPv6ProtocolNumber:
            {
                var h = new IPv6(NetworkHeader().Slice());
                View? v = NetworkHeader().View();
                v?.TrimFront(Header.Header.IPv6MinimumSize);
                Buffer buf = Buffer.MakeWithView(v);
                buf.Append(TransportHeader().View());
                Buffer dataBuf = Data().ToBuffer();
                buf.Merge(ref dataBuf);
                IPv6PayloadIterator it = Header.Header.MakeIPv6PayloadIterator((IPv6ExtensionHeaderIdentifier)h.NextHeader(), buf);
                try
                {
                    while (true)
                    {
                        if (it.Next(out IPv6PayloadHeader? hdr, out bool done) is not null || done)
                        {
                            break;
                        }
                        hdr!.Release();
                        if (hdr is IPv6ExperimentExtHdr x)
                        {
                            value = x.Value;
                            return true;
                        }
                    }
                }
                finally
                {
                    it.Release();
                }
                return false;
            }
            default:
                ThrowPanic($"Unexpected network protocol number {(uint)NetworkProtocolNumber}");
                return false;
        }
    }

    /// <summary>A stand-in for the Go packet address (ID).</summary>
    public ulong ID() => (ulong)RuntimeHelpers.GetHashCode(this);

    [MethodImpl(MethodImplOptions.NoInlining)]
    [System.Diagnostics.CodeAnalysis.DoesNotReturn]
    internal static void ThrowPanic(string msg) => throw new InvalidOperationException(msg);
}

/// <summary>One header of a packet (stack.PacketHeader).</summary>
public readonly struct PacketHeader
{
    internal readonly PacketBuffer _pk;
    internal readonly HeaderType _typ;

    internal PacketHeader(PacketBuffer pk, HeaderType typ)
    {
        _pk = pk;
        _typ = typ;
    }

    internal PacketBuffer Packet => _pk;

    internal HeaderType Type => _typ;

    /// <summary>A new view holding a copy of the header, or null if it is empty.</summary>
    public View? View()
    {
        Span<byte> s = _pk.HeaderView(_typ);
        return s.IsEmpty ? null : Gvx.View.NewWithData(s);
    }

    /// <summary>The header bytes. The span borrows the packet's memory.</summary>
    public Span<byte> Slice() => _pk.HeaderView(_typ);

    /// <summary>
    /// The header bytes within their chunk; the bytes after them up to the
    /// end of the chunk are the capacity of Go's header slice.
    /// </summary>
    internal ArraySegment<byte> SliceSegment() => _pk.HeaderSegment(_typ);

    /// <summary>Takes size bytes from the reserved area for this header and returns them.</summary>
    public Span<byte> Push(int size) => _pk.Push(_typ, size);

    /// <summary>Takes size bytes from the front of the data as this header. Returns false if there are too few.</summary>
    public bool Consume(int size, out Span<byte> v) => _pk.Consume(_typ, size, out v);
}

/// <summary>The data of a packet after its headers (stack.PacketData).</summary>
public readonly struct PacketData
{
    internal readonly PacketBuffer _pk;

    internal PacketData(PacketBuffer pk) => _pk = pk;

    /// <summary>Makes the first size bytes contiguous and returns them.</summary>
    public bool PullUp(int size, out Span<byte> b)
    {
        bool ok = _pk._buf.TryPullUp(_pk.DataOffset(), size, out ArraySegment<byte> seg);
        b = seg;
        return ok;
    }

    /// <summary>Like PullUp, and also moves the data start past the bytes.</summary>
    public bool Consume(int size, out Span<byte> b)
    {
        bool ok = PullUp(size, out b);
        if (ok)
        {
            _pk.ConsumeData(size);
        }
        return ok;
    }

    /// <summary>Writes the data to dst; consumes it unless peek. n is the count written.</summary>
    public Errno ReadTo(IWriter dst, bool peek, out int n)
    {
        int offset = _pk.DataOffset();
        var w = new WriterVisitor(dst);
        _pk._buf.SubApply(offset, _pk._buf.Size - offset, ref w);
        n = w.Done;
        if (!peek && n != 0)
        {
            TrimFront(n);
        }
        return w.Err;
    }

    private struct WriterVisitor(IWriter dst) : IViewVisitor
    {
        public Errno Err;
        public int Done;

        public void Visit(View v)
        {
            if (Err != Errno.NOERRNO)
            {
                return;
            }
            Err = dst.Write(v.AsSlice(), out int n);
            Done += n;
            if (Err != Errno.NOERRNO)
            {
                return;
            }
            if (n != v.Size)
            {
                PacketBuffer.ThrowPanic($"io.Writer.Write succeeded with incomplete write: {n} != {v.Size}");
            }
        }
    }

    /// <summary>Truncates the data to length bytes.</summary>
    public void CapLength(int length)
    {
        if (length < 0)
        {
            PacketBuffer.ThrowPanic("length < 0");
        }
        _pk._buf.Truncate(length + _pk.DataOffset());
    }

    /// <summary>A buffer sharing the data bytes.</summary>
    public Buffer ToBuffer()
    {
        Buffer buf = _pk._buf.Clone();
        buf.TrimFront(_pk.DataOffset());
        return buf;
    }

    /// <summary>Appends a view; the packet takes ownership.</summary>
    public void AppendView(View? v) => _pk._buf.Append(v);

    /// <summary>Moves b to the end of the data.</summary>
    public void MergeBuffer(ref Buffer b) => _pk._buf.Merge(ref b);

    /// <summary>Moves up to count bytes from src to the end of the data. Returns the count moved.</summary>
    public int ReadFrom(ref Buffer src, int count)
    {
        long toRead = Math.Min(count, src.Size);
        Buffer clone = src.Clone();
        clone.Truncate(toRead);
        _pk._buf.Merge(ref clone);
        src.TrimFront(toRead);
        return (int)toRead;
    }

    /// <summary>Moves count bytes from the front of oth to the end of this data.</summary>
    public void ReadFromPacketData(PacketData oth, int count)
    {
        Buffer buf = oth.ToBuffer();
        buf.Truncate(count);
        MergeBuffer(ref buf);
        oth.TrimFront(count);
        buf.Release();
    }

    /// <summary>Moves all of oth's data to the end of this data.</summary>
    public void Merge(PacketData oth)
    {
        oth._pk._buf.TrimFront(oth._pk.DataOffset());
        _pk._buf.Merge(ref oth._pk._buf);
    }

    /// <summary>Removes count bytes from the front of the data, keeping the headers.</summary>
    public void TrimFront(int count)
    {
        int offset = _pk.DataOffset();
        if (offset == 0)
        {
            _pk._buf.TrimFront(count);
            return;
        }
        if (count <= 0)
        {
            return;
        }
        if (count >= Size())
        {
            _pk._buf.Truncate(offset);
            return;
        }
        var headers = new HeaderCopier();
        _pk._buf.SubApply(0, offset, ref headers);
        _pk._buf.TrimFront(offset + count);
        headers.Buf.Merge(ref _pk._buf);
        _pk._buf = headers.Buf;
    }

    private struct HeaderCopier : IViewVisitor
    {
        public Buffer Buf;

        public void Visit(View v) => Buf.Append(v.Clone());
    }

    /// <summary>The number of data bytes.</summary>
    public int Size() => (int)_pk._buf.Size - _pk.DataOffset();

    /// <summary>A range over the data.</summary>
    public Range AsRange() => new(_pk, _pk.DataOffset(), Size());

    /// <summary>The checksum of the data.</summary>
    public ushort Checksum() => _pk._buf.Checksum(_pk.DataOffset());

    /// <summary>The checksum of the buffer from offset on.</summary>
    public ushort ChecksumAtOffset(int offset) => _pk._buf.Checksum(offset);
}

/// <summary>A range of packet bytes (stack.Range).</summary>
public readonly struct Range
{
    internal readonly PacketBuffer? _pk;
    internal readonly int _offset;
    internal readonly int _length;

    internal Range(PacketBuffer? pk, int offset, int length)
    {
        _pk = pk;
        _offset = offset;
        _length = length;
    }

    public int Size() => _length;

    /// <summary>The range from off on; empty if off is past the end.</summary>
    public Range SubRange(int off) => off > _length ? new Range(_pk, 0, 0) : new Range(_pk, _offset + off, _length - off);

    /// <summary>The range truncated to max bytes.</summary>
    public Range Capped(int max) => _length <= max ? this : new Range(_pk, _offset, max);

    /// <summary>A copy of the bytes, or null when empty.</summary>
    public byte[]? ToSlice()
    {
        if (_length == 0)
        {
            return null;
        }
        View v = ToView()!;
        byte[] all = v.AsSlice().ToArray();
        v.Release();
        return all;
    }

    /// <summary>A new view with a copy of the bytes, or null when empty.</summary>
    public View? ToView()
    {
        if (_length == 0)
        {
            return null;
        }
        View n = View.New(_length);
        var w = new PacketBuffer.ViewWriter(n);
        _pk!._buf.SubApply(_offset, _length, ref w);
        return n;
    }
}

/// <summary>Package-level functions of pkg/tcpip/stack.</summary>
public sealed partial class Stack
{
    /// <summary>A copy of the packet bytes from header h on (PayloadSince).</summary>
    public static View? PayloadSince(PacketHeader h)
    {
        PacketBuffer pk = h.Packet;
        int offset = pk.HeaderOffset();
        for (HeaderType i = 0; i < h.Type; i++)
        {
            offset += pk.HeaderLength(i);
        }
        return new Range(pk, offset, (int)pk._buf.Size - offset).ToView();
    }

    /// <summary>A buffer sharing the packet bytes from header h on (BufferSince).</summary>
    public static Buffer BufferSince(PacketHeader h)
    {
        PacketBuffer pk = h.Packet;
        int offset = pk.HeaderOffset();
        for (HeaderType i = 0; i < h.Type; i++)
        {
            offset += pk.HeaderLength(i);
        }
        Buffer clone = pk._buf.Clone();
        clone.TrimFront(offset);
        return clone;
    }

    /// <summary>Appends the data of frag to dst and merges their NAT input (MergeFragment).</summary>
    public static void MergeFragment(PacketBuffer dst, PacketBuffer frag)
    {
        NATPacketInput.Merge(dst, frag);
        frag._buf.TrimFront(frag.DataOffset());
        dst._buf.Merge(ref frag._buf);
    }
}

/// <summary>A list of packets that owns one reference to each (stack.PacketBufferList).</summary>
public struct PacketBufferList
{
    internal List<PacketBuffer>? _pbs;
    internal int _head;

    /// <summary>A list over pbs, which the caller lends for the list's lifetime.</summary>
    internal PacketBufferList(List<PacketBuffer> pbs) => _pbs = pbs;

    /// <summary>The packets, front first. Valid until the list changes.</summary>
    public readonly ReadOnlySpan<PacketBuffer> AsSlice() =>
        _pbs is null ? default : System.Runtime.InteropServices.CollectionsMarshal.AsSpan(_pbs)[_head..];

    /// <summary>Drops every reference and empties the list.</summary>
    public void Reset()
    {
        if (_pbs is not null)
        {
            for (int i = _head; i < _pbs.Count; i++)
            {
                _pbs[i].DecRef();
            }
            _pbs.Clear();
        }
        _head = 0;
    }

    public readonly int Len() => _pbs is null ? 0 : _pbs.Count - _head;

    public void PushBack(PacketBuffer pb) => (_pbs ??= []).Add(pb);

    /// <summary>Removes and returns the first packet, or null.</summary>
    public PacketBuffer? PopFront()
    {
        if (Len() == 0)
        {
            return null;
        }
        PacketBuffer pkt = _pbs![_head++];
        if (_head == _pbs.Count)
        {
            _pbs.Clear();
            _head = 0;
        }
        return pkt;
    }

    /// <summary>Drops a reference to every packet without emptying the list.</summary>
    public readonly void DecRef()
    {
        foreach (PacketBuffer pb in AsSlice())
        {
            pb.DecRef();
        }
    }
}
