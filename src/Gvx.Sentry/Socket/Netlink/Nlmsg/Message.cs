// Port of pkg/sentry/socket/netlink/nlmsg/message.go.

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Marshalling;

namespace Gvx.Sentry.Socket.Netlink.Nlmsg;

/// <summary>Package-level functions of nlmsg.</summary>
public static class Nlmsg
{
    /// <summary>Returns the padding that aligns length to align, a power of two.</summary>
    internal static long AlignPad(long length, long align) => ((length + align - 1) & ~(align - 1)) - length;

    /// <summary>
    /// Parses the first message in buf. Returns false if it is malformed.
    /// The last message may lack its padding; then all of buf is consumed.
    /// The message aliases buf.
    /// </summary>
    public static bool ParseMessage(ReadOnlyMemory<byte> buf, out Message? msg, out ReadOnlyMemory<byte> rest)
    {
        msg = null;
        rest = default;
        var b = new BytesView(buf);
        if (!b.Extract(Linux.NetlinkMessageHeaderSize, out ReadOnlyMemory<byte> hdrBytes))
        {
            return false;
        }
        NetlinkMessageHeader hdr = MemoryMarshal.Read<NetlinkMessageHeader>(hdrBytes.Span);

        long total = hdr.Length;
        if (!b.Extract(total - Linux.NetlinkMessageHeaderSize, out _))
        {
            return false;
        }

        // Linux permits the last message to be unaligned and consumes it all
        // (net/netlink/af_netlink.c:netlink_rcv_skb).
        long pad = Math.Min(AlignPad(total, Linux.NLMSG_ALIGNTO), b.Length);
        if (!b.Extract(pad, out _))
        {
            return false;
        }
        msg = new Message(hdr, buf[..(int)total]);
        rest = b.Memory;
        return true;
    }

    /// <summary>Reads the header at the start of buf without consuming it.</summary>
    public static bool PeekHeader(ReadOnlySpan<byte> buf, out NetlinkMessageHeader hdr)
    {
        if (buf.Length < Linux.NetlinkMessageHeaderSize)
        {
            hdr = default;
            return false;
        }
        hdr = MemoryMarshal.Read<NetlinkMessageHeader>(buf);
        return true;
    }

    /// <summary>Converts a network order value to host order.</summary>
    public static ushort NetToHostU16(ushort v) => BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(v) : v;

    /// <summary>Converts a network order value to host order.</summary>
    public static uint NetToHostU32(uint v) => BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(v) : v;

    /// <summary>Converts a network order value to host order.</summary>
    public static ulong NetToHostU64(ulong v) => BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(v) : v;

    /// <summary>Converts a host order value to network order.</summary>
    public static ushort HostToNetU16(ushort v) => NetToHostU16(v);

    /// <summary>Converts a host order value to network order.</summary>
    public static uint HostToNetU32(uint v) => NetToHostU32(v);

    /// <summary>Converts a host order value to network order.</summary>
    public static ulong HostToNetU64(ulong v) => NetToHostU64(v);

    /// <summary>Returns v for use as an attribute value (Go returns a primitive.Uint8).</summary>
    public static byte PutU8(byte v) => v;

    /// <summary>Returns v in network order for use as an attribute value.</summary>
    public static ushort PutU16(ushort v) => HostToNetU16(v);

    /// <summary>Returns v in network order for use as an attribute value.</summary>
    public static uint PutU32(uint v) => HostToNetU32(v);

    /// <summary>Returns v in network order for use as an attribute value.</summary>
    public static ulong PutU64(ulong v) => HostToNetU64(v);

    /// <summary>Appends a netlink attribute holding value to buf.</summary>
    internal static void PutAttr(GrowBuffer buf, ushort atype, ReadOnlySpan<byte> value)
    {
        long l = Linux.NetlinkAttrHeaderSize + value.Length;
        if (l > ushort.MaxValue)
        {
            throw new InvalidOperationException($"attribute too large: {l}");
        }
        buf.Append(new NetlinkAttrHeader { Type = atype, Length = (ushort)l });
        buf.Append(value);
        buf.AppendZeros(AlignPad(l, Linux.NLA_ALIGNTO));
    }

    /// <summary>Appends a NUL-terminated string attribute. The length field wraps like Go's uint16.</summary>
    internal static void PutAttrString(GrowBuffer buf, ushort atype, ReadOnlySpan<byte> s)
    {
        long l = Linux.NetlinkAttrHeaderSize + s.Length + 1;
        buf.Append(new NetlinkAttrHeader { Type = atype, Length = (ushort)l });
        buf.Append(s);
        buf.AppendZeros(1);
        buf.AppendZeros(AlignPad(l, Linux.NLA_ALIGNTO));
    }

    /// <summary>Marshals an <see cref="IMarshallable"/> into a new array.</summary>
    internal static byte[] Bytes(IMarshallable v)
    {
        var b = new byte[v.SizeBytes()];
        v.MarshalBytes(b);
        return b;
    }
}

/// <summary>A growable byte buffer (Go appends to a []byte).</summary>
internal sealed class GrowBuffer
{
    private byte[] _arr;
    private int _len;

    public GrowBuffer(int capacity = 0) => _arr = capacity == 0 ? [] : new byte[capacity];

    public GrowBuffer(ReadOnlySpan<byte> initial)
    {
        _arr = initial.ToArray();
        _len = _arr.Length;
    }

    public int Length => _len;

    public Span<byte> Span => _arr.AsSpan(0, _len);

    public Memory<byte> Memory => _arr.AsMemory(0, _len);

    private Span<byte> Grow(long n)
    {
        long need = _len + n;
        if (need > _arr.Length)
        {
            Array.Resize(ref _arr, (int)Math.Max(need, Math.Max(64, 2L * _arr.Length)));
        }
        Span<byte> s = _arr.AsSpan(_len, (int)n);
        _len = (int)need;
        return s;
    }

    public void Append(ReadOnlySpan<byte> b) => b.CopyTo(Grow(b.Length));

    public void Append<T>(in T v) where T : unmanaged => MemoryMarshal.Write(Grow(Marshaller.SizeBytes<T>()), in v);

    public void AppendZeros(long n) => Grow(n).Clear();
}

/// <summary>A complete serialized netlink message (Go: nlmsg.Message).</summary>
public sealed class Message
{
    private readonly NetlinkMessageHeader _hdr;

    // A built message owns _buf. A parsed message views its source in _parsed
    // until something is appended, which copies it first.
    private GrowBuffer? _buf;
    private readonly ReadOnlyMemory<byte> _parsed;

    /// <summary>Creates a message holding hdr. Finalize sets the header length.</summary>
    public Message(NetlinkMessageHeader hdr)
    {
        _hdr = hdr;
        _buf = new GrowBuffer(64);
        _buf.Append(in hdr);
    }

    internal Message(NetlinkMessageHeader hdr, ReadOnlyMemory<byte> parsed)
    {
        _hdr = hdr;
        _parsed = parsed;
    }

    /// <summary>Creates a message holding hdr (Go: NewMessage).</summary>
    public static Message NewMessage(NetlinkMessageHeader hdr) => new(hdr);

    /// <summary>Returns the header this message was created or parsed with.</summary>
    public NetlinkMessageHeader Header() => _hdr;

    /// <summary>Returns the message bytes.</summary>
    public ReadOnlyMemory<byte> Buffer() => _buf is null ? _parsed : _buf.Memory;

    private GrowBuffer Owned() => _buf ??= new GrowBuffer(_parsed.Span);

    /// <summary>
    /// Unmarshals the payload header into msg and returns the attributes
    /// after it. msg is unchanged on failure.
    /// </summary>
    public bool GetData<T>(ref T msg, out AttrsView attrs) where T : unmanaged
    {
        attrs = default;
        if (!SplitData(Marshaller.SizeBytes<T>(), out ReadOnlyMemory<byte> msgBytes, out ReadOnlyMemory<byte> rest))
        {
            return false;
        }
        msg = MemoryMarshal.Read<T>(msgBytes.Span);
        attrs = new AttrsView(rest);
        return true;
    }

    /// <summary>Like <see cref="GetData{T}"/> for a variable-size payload header.</summary>
    public bool GetData(IMarshallable msg, out AttrsView attrs)
    {
        attrs = default;
        if (!SplitData(msg.SizeBytes(), out ReadOnlyMemory<byte> msgBytes, out ReadOnlyMemory<byte> rest))
        {
            return false;
        }
        msg.UnmarshalBytes(msgBytes.Span);
        attrs = new AttrsView(rest);
        return true;
    }

    private bool SplitData(int size, out ReadOnlyMemory<byte> msgBytes, out ReadOnlyMemory<byte> rest)
    {
        rest = default;
        msgBytes = default;
        var b = new BytesView(Buffer());
        if (!b.Extract(Linux.NetlinkMessageHeaderSize, out _) || !b.Extract(size, out msgBytes))
        {
            return false;
        }
        // Linux permits the last message to be unaligned and consumes it all
        // (net/netlink/af_netlink.c:netlink_rcv_skb).
        long pad = Math.Min(Nlmsg.AlignPad(Linux.NetlinkMessageHeaderSize + size, Linux.NLMSG_ALIGNTO), b.Length);
        if (!b.Extract(pad, out _))
        {
            return false;
        }
        rest = b.Memory;
        return true;
    }

    /// <summary>
    /// Sets the header length to the message length, pads the message to
    /// NLMSG_ALIGNTO, and returns its bytes. The header length excludes the
    /// padding (net/netlink/af_netlink.c:__nlmsg_put).
    /// </summary>
    public ReadOnlyMemory<byte> Finalize()
    {
        GrowBuffer buf = Owned();
        BinaryPrimitives.WriteUInt32LittleEndian(buf.Span, (uint)buf.Length);
        buf.AppendZeros(Nlmsg.AlignPad(buf.Length, Linux.NLMSG_ALIGNTO));
        return buf.Memory;
    }

    /// <summary>Appends v.</summary>
    public void Put<T>(in T v) where T : unmanaged => Owned().Append(in v);

    /// <summary>Appends v.</summary>
    public void Put(IMarshallable v) => Owned().Append(Nlmsg.Bytes(v));

    /// <summary>Appends raw bytes (Go: Put(primitive.AsByteSlice(b))).</summary>
    public void PutBytes(ReadOnlySpan<byte> b) => Owned().Append(b);

    /// <summary>
    /// Appends v as an attribute. Throws <see cref="InvalidOperationException"/>
    /// if the attribute exceeds 65535 bytes, where Go panics.
    /// </summary>
    public void PutAttr<T>(ushort atype, in T v) where T : unmanaged =>
        Nlmsg.PutAttr(Owned(), atype, MemoryMarshal.AsBytes(new ReadOnlySpan<T>(in v)));

    /// <summary>Appends v as an attribute.</summary>
    public void PutAttr(ushort atype, IMarshallable v) => Nlmsg.PutAttr(Owned(), atype, Nlmsg.Bytes(v));

    /// <summary>Appends raw bytes as an attribute.</summary>
    public void PutAttrBytes(ushort atype, ReadOnlySpan<byte> v) => Nlmsg.PutAttr(Owned(), atype, v);

    /// <summary>Appends s, NUL-terminated, as an attribute.</summary>
    public void PutAttrString(ushort atype, ReadOnlySpan<byte> s) => Nlmsg.PutAttrString(Owned(), atype, s);

    /// <summary>Appends s, UTF-8 encoded and NUL-terminated, as an attribute.</summary>
    public void PutAttrString(ushort atype, string s) => PutAttrString(atype, System.Text.Encoding.UTF8.GetBytes(s));

    /// <summary>Appends a nested attribute.</summary>
    public void PutNestedAttr(ushort atype, NestedAttr v) => PutAttrBytes(atype, v.Span);
}

/// <summary>A nested netlink attribute under construction (Go: nlmsg.NestedAttr).</summary>
public sealed class NestedAttr
{
    private readonly GrowBuffer _buf = new();

    /// <summary>The attribute bytes so far.</summary>
    public ReadOnlySpan<byte> Span => _buf.Span;

    /// <summary>Appends v as a nested attribute.</summary>
    public void PutAttr<T>(ushort atype, in T v) where T : unmanaged =>
        Nlmsg.PutAttr(_buf, atype, MemoryMarshal.AsBytes(new ReadOnlySpan<T>(in v)));

    /// <summary>Appends v as a nested attribute.</summary>
    public void PutAttr(ushort atype, IMarshallable v) => Nlmsg.PutAttr(_buf, atype, Nlmsg.Bytes(v));

    /// <summary>Appends raw bytes as a nested attribute.</summary>
    public void PutAttrBytes(ushort atype, ReadOnlySpan<byte> v) => Nlmsg.PutAttr(_buf, atype, v);

    /// <summary>Appends s, NUL-terminated, as a nested attribute.</summary>
    public void PutAttrString(ushort atype, ReadOnlySpan<byte> s) => Nlmsg.PutAttrString(_buf, atype, s);

    /// <summary>Appends s, UTF-8 encoded and NUL-terminated, as a nested attribute.</summary>
    public void PutAttrString(ushort atype, string s) => PutAttrString(atype, System.Text.Encoding.UTF8.GetBytes(s));
}

/// <summary>A series of netlink messages (Go: nlmsg.MessageSet).</summary>
public sealed class MessageSet(int portID, uint seq)
{
    /// <summary>
    /// Marks a multi-part message terminated by NLMSG_DONE. Added messages
    /// get NLM_F_MULTI.
    /// </summary>
    public bool Multi { get; set; }

    /// <summary>The destination port of all messages.</summary>
    public int PortID { get; set; } = portID;

    /// <summary>The sequence number of all messages.</summary>
    public uint Seq { get; set; } = seq;

    /// <summary>The messages in the set.</summary>
    public List<Message> Messages { get; private set; } = [];

    /// <summary>Whether the set contains at least one error.</summary>
    public bool ContainsError { get; set; }

    /// <summary>Creates a set (Go: NewMessageSet).</summary>
    public static MessageSet NewMessageSet(int portID, uint seq) => new(portID, seq);

    /// <summary>Adds a message with Seq, PortID, and the multi flag set, and returns it.</summary>
    public Message AddMessage(NetlinkMessageHeader hdr)
    {
        hdr.Seq = Seq;
        hdr.PortID = (uint)PortID;
        if (Multi)
        {
            hdr.Flags |= Linux.NLM_F_MULTI;
        }
        var m = new Message(hdr);
        Messages.Add(m);
        return m;
    }

    /// <summary>Removes all messages.</summary>
    public void Clear() => Messages = [];
}

/// <summary>The attributes portion of a netlink message (Go: nlmsg.AttrsView).</summary>
public readonly struct AttrsView(ReadOnlyMemory<byte> bytes)
{
    /// <summary>The remaining attribute bytes.</summary>
    public ReadOnlyMemory<byte> Bytes { get; } = bytes;

    /// <summary>Reports whether no attribute bytes remain.</summary>
    public bool Empty() => Bytes.IsEmpty;

    /// <summary>
    /// Parses the first attribute. On failure, hdr keeps whatever was read,
    /// as Go's named results do.
    /// </summary>
    public bool ParseFirst(out NetlinkAttrHeader hdr, out ReadOnlyMemory<byte> value, out AttrsView rest)
    {
        hdr = default;
        value = default;
        rest = default;
        var b = new BytesView(Bytes);
        if (!b.Extract(Linux.NetlinkAttrHeaderSize, out ReadOnlyMemory<byte> hdrBytes))
        {
            Log.Debugf($"Failed to parse netlink attributes at header stage");
            return false;
        }
        hdr = MemoryMarshal.Read<NetlinkAttrHeader>(hdrBytes.Span);
        long n = hdr.Length - (long)Linux.NetlinkAttrHeaderSize;
        if (!b.Extract(n, out value))
        {
            Log.Debugf($"Failed to parse {n} bytes after {Linux.NetlinkAttrHeaderSize} header bytes");
            return false;
        }
        if (!b.Extract(Nlmsg.AlignPad(hdr.Length, Linux.NLA_ALIGNTO), out _))
        {
            Log.Debugf($"Failed to parse netlink attributes at aligning stage");
            return false;
        }
        rest = new AttrsView(b.Memory);
        return true;
    }

    /// <summary>Parses all attributes into a map from type to value. Later duplicates win.</summary>
    public bool Parse(out Dictionary<ushort, BytesView>? attrs)
    {
        var result = new Dictionary<ushort, BytesView>();
        AttrsView v = this;
        while (!v.Empty())
        {
            if (!v.ParseFirst(out NetlinkAttrHeader hdr, out ReadOnlyMemory<byte> value, out AttrsView rest))
            {
                attrs = null;
                return false;
            }
            v = rest;
            result[hdr.Type] = new BytesView(value);
        }
        attrs = result;
        return true;
    }
}

/// <summary>Bounds-checked reads from a byte slice (Go: nlmsg.BytesView).</summary>
public struct BytesView(ReadOnlyMemory<byte> bytes)
{
    /// <summary>The remaining bytes.</summary>
    public ReadOnlyMemory<byte> Memory { get; private set; } = bytes;

    /// <summary>The number of remaining bytes.</summary>
    public readonly int Length => Memory.Length;

    /// <summary>Removes and returns the first n bytes. Returns false if n is out of range.</summary>
    public bool Extract(long n, out ReadOnlyMemory<byte> extracted)
    {
        if (n < 0 || n > Memory.Length)
        {
            extracted = default;
            return false;
        }
        extracted = Memory[..(int)n];
        Memory = Memory[(int)n..];
        return true;
    }

    /// <summary>Returns the first n bytes without removing them.</summary>
    public readonly bool Retrieve(long n, out ReadOnlyMemory<byte> retrieved)
    {
        if (n < 0 || n > Memory.Length)
        {
            retrieved = default;
            return false;
        }
        retrieved = Memory[..(int)n];
        return true;
    }

    /// <summary>Returns the bytes without one trailing NUL (Go: String).</summary>
    public readonly ByteString ToByteString()
    {
        ReadOnlySpan<byte> b = Memory.Span;
        if (!b.IsEmpty && b[^1] == 0)
        {
            b = b[..^1];
        }
        return new ByteString(b);
    }

    /// <summary>Returns <see cref="ToByteString"/> decoded as UTF-8.</summary>
    public override readonly string ToString() => System.Text.Encoding.UTF8.GetString(ToByteString().Span);

    private readonly bool TryRead<T>(out T v) where T : unmanaged
    {
        if (Memory.Length != Marshaller.SizeBytes<T>())
        {
            v = default;
            return false;
        }
        v = MemoryMarshal.Read<T>(Memory.Span);
        return true;
    }

    /// <summary>Reads a host order uint8 if the view holds exactly one.</summary>
    public readonly bool TryUint8(out byte v) => TryRead(out v);

    /// <summary>Reads a host order uint16 if the view holds exactly one.</summary>
    public readonly bool TryUint16(out ushort v) => TryRead(out v);

    /// <summary>Reads a host order uint32 if the view holds exactly one.</summary>
    public readonly bool TryUint32(out uint v) => TryRead(out v);

    /// <summary>Reads a host order uint64 if the view holds exactly one.</summary>
    public readonly bool TryUint64(out ulong v) => TryRead(out v);

    /// <summary>Reads a host order int8 if the view holds exactly one.</summary>
    public readonly bool TryInt8(out sbyte v) => TryRead(out v);

    /// <summary>Reads a host order int16 if the view holds exactly one.</summary>
    public readonly bool TryInt16(out short v) => TryRead(out v);

    /// <summary>Reads a host order int32 if the view holds exactly one.</summary>
    public readonly bool TryInt32(out int v) => TryRead(out v);

    /// <summary>Reads a host order int64 if the view holds exactly one.</summary>
    public readonly bool TryInt64(out long v) => TryRead(out v);
}
