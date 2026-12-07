// Port of pkg/tcpip/header/icmpv4.go and icmpv6.go.

using System.Buffers.Binary;
using Gvx.Tcpip;
using Xsum = Gvx.Tcpip.Checksum;

namespace Gvx.Tcpip.Header;

public static partial class Header
{
    public const int ICMPv4PayloadOffset = 8;
    public const int ICMPv4MinimumSize = 8;
    public const int ICMPv4MinimumErrorPayloadSize = 8;
    public const TransportProtocolNumber ICMPv4ProtocolNumber = (TransportProtocolNumber)1;
    public const ICMPv4Code ICMPv4UnusedCode = 0;

    public const int ICMPv6HeaderSize = 4;
    public const int ICMPv6MinimumSize = 8;
    public const int ICMPv6PayloadOffset = 8;
    public const TransportProtocolNumber ICMPv6ProtocolNumber = (TransportProtocolNumber)58;
    public const int ICMPv6NeighborSolicitMinimumSize = ICMPv6HeaderSize + NDPNSMinimumSize;
    public const int ICMPv6NeighborAdvertMinimumSize = ICMPv6HeaderSize + NDPNAMinimumSize;
    public const int ICMPv6EchoMinimumSize = 8;
    public const int ICMPv6ErrorHeaderSize = 8;
    public const int ICMPv6DstUnreachableMinimumSize = ICMPv6MinimumSize;
    public const int ICMPv6PacketTooBigMinimumSize = ICMPv6MinimumSize;
    public const int ICMPv6ChecksumOffset = 2;

    /// <summary>The hop limit NDP packets must carry (RFC 4861).</summary>
    public const int NDPHopLimit = 255;

    public const ICMPv6Code ICMPv6UnusedCode = 0;

    /// <summary>The checksum of an ICMPv4 header given the payload checksum.</summary>
    public static ushort ICMPv4Checksum(ICMPv4 h, ushort payloadCsum)
    {
        ushort xsum = payloadCsum;
        xsum = Xsum.Calculate(h.AsSpan()[..2], xsum);
        xsum = Xsum.Calculate(h.AsSpan()[4..], xsum);
        return (ushort)~xsum;
    }

    /// <summary>The checksum of an ICMPv6 header including the pseudo-header.</summary>
    public static ushort ICMPv6Checksum(ICMPv6ChecksumParams p)
    {
        Span<byte> h = p.Header.AsSpan();
        ushort xsum = PseudoHeaderChecksum(ICMPv6ProtocolNumber, p.Src, p.Dst, (ushort)(h.Length + p.PayloadLen));
        xsum = Xsum.Combine(xsum, p.PayloadCsum);
        xsum = Xsum.Calculate(h[..2], xsum);
        xsum = Xsum.Calculate(h[4..], xsum);
        return (ushort)~xsum;
    }

    /// <summary>Reports whether the ICMPv6 type is an error message type.</summary>
    public static bool IsErrorType(this ICMPv6Type typ) => ((byte)typ & 0x80) == 0;
}

/// <summary>An ICMPv4 message type.</summary>
public enum ICMPv4Type : byte
{
    ICMPv4EchoReply = 0,
    ICMPv4DstUnreachable = 3,
    ICMPv4SrcQuench = 4,
    ICMPv4Redirect = 5,
    ICMPv4Echo = 8,
    ICMPv4TimeExceeded = 11,
    ICMPv4ParamProblem = 12,
    ICMPv4Timestamp = 13,
    ICMPv4TimestampReply = 14,
    ICMPv4InfoRequest = 15,
    ICMPv4InfoReply = 16,
}

/// <summary>An ICMPv4 message code. Values depend on the type.</summary>
public enum ICMPv4Code : byte
{
    ICMPv4TTLExceeded = 0,
    ICMPv4ReassemblyTimeout = 1,
    ICMPv4NetUnreachable = 0,
    ICMPv4HostUnreachable = 1,
    ICMPv4ProtoUnreachable = 2,
    ICMPv4PortUnreachable = 3,
    ICMPv4FragmentationNeeded = 4,
    ICMPv4SourceRouteFailed = 5,
    ICMPv4DestinationNetworkUnknown = 6,
    ICMPv4DestinationHostUnknown = 7,
    ICMPv4SourceHostIsolated = 8,
    ICMPv4NetProhibited = 9,
    ICMPv4HostProhibited = 10,
    ICMPv4NetUnreachableForTos = 11,
    ICMPv4HostUnreachableForTos = 12,
    ICMPv4AdminProhibited = 13,
    ICMPv4HostPrecedenceViolation = 14,
    ICMPv4PrecedenceCutInEffect = 15,
}

/// <summary>An ICMPv6 message type.</summary>
public enum ICMPv6Type : byte
{
    ICMPv6DstUnreachable = 1,
    ICMPv6PacketTooBig = 2,
    ICMPv6TimeExceeded = 3,
    ICMPv6ParamProblem = 4,
    ICMPv6EchoRequest = 128,
    ICMPv6EchoReply = 129,
    ICMPv6RouterSolicit = 133,
    ICMPv6RouterAdvert = 134,
    ICMPv6NeighborSolicit = 135,
    ICMPv6NeighborAdvert = 136,
    ICMPv6RedirectMsg = 137,
    ICMPv6MulticastListenerQuery = 130,
    ICMPv6MulticastListenerReport = 131,
    ICMPv6MulticastListenerDone = 132,
    ICMPv6MulticastListenerV2Report = 143,
}

/// <summary>An ICMPv6 message code. Values depend on the type.</summary>
public enum ICMPv6Code : byte
{
    ICMPv6NetworkUnreachable = 0,
    ICMPv6Prohibited = 1,
    ICMPv6BeyondScope = 2,
    ICMPv6AddressUnreachable = 3,
    ICMPv6PortUnreachable = 4,
    ICMPv6Policy = 5,
    ICMPv6RejectRoute = 6,
    ICMPv6HopLimitExceeded = 0,
    ICMPv6ReassemblyTimeout = 1,
    ICMPv6ErroneousHeader = 0,
    ICMPv6UnknownHeader = 1,
    ICMPv6UnknownOption = 2,
}

/// <summary>An ICMPv4 header view (header.ICMPv4).</summary>
public readonly ref struct ICMPv4(Span<byte> b) : ITransport
{
    private readonly Span<byte> _b = b;

    public static implicit operator ICMPv4(Span<byte> b) => new(b);

    public static implicit operator ICMPv4(byte[] b) => new(b);

    public Span<byte> AsSpan() => _b;

    public ICMPv4Type Type() => (ICMPv4Type)_b[0];

    public void SetType(ICMPv4Type t) => _b[0] = (byte)t;

    public ICMPv4Code Code() => (ICMPv4Code)_b[1];

    public void SetCode(ICMPv4Code c) => _b[1] = (byte)c;

    /// <summary>The pointer field of a parameter problem message.</summary>
    public byte Pointer() => _b[4];

    public void SetPointer(byte c) => _b[4] = c;

    public ushort Checksum() => BinaryPrimitives.ReadUInt16BigEndian(_b[2..]);

    public void SetChecksum(ushort cs) => Xsum.Put(_b[2..], cs);

    /// <summary>ICMP has no ports; always 0.</summary>
    public ushort SourcePort() => 0;

    /// <summary>ICMP has no ports; always 0.</summary>
    public ushort DestinationPort() => 0;

    /// <summary>ICMP has no ports; does nothing.</summary>
    public void SetSourcePort(ushort port)
    {
    }

    /// <summary>ICMP has no ports; does nothing.</summary>
    public void SetDestinationPort(ushort port)
    {
    }

    public Span<byte> Payload() => _b[Header.ICMPv4PayloadOffset..];

    /// <summary>The next-hop MTU of a fragmentation needed message.</summary>
    public ushort MTU() => BinaryPrimitives.ReadUInt16BigEndian(_b[6..]);

    public void SetMTU(ushort mtu) => BinaryPrimitives.WriteUInt16BigEndian(_b[6..], mtu);

    public ushort Ident() => BinaryPrimitives.ReadUInt16BigEndian(_b[4..]);

    public void SetIdent(ushort ident) => BinaryPrimitives.WriteUInt16BigEndian(_b[4..], ident);

    public void SetIdentWithChecksumUpdate(ushort @new)
    {
        ushort old = Ident();
        SetIdent(@new);
        SetChecksum((ushort)~Header.ChecksumUpdate2ByteAlignedUint16((ushort)~Checksum(), old, @new));
    }

    public ushort Sequence() => BinaryPrimitives.ReadUInt16BigEndian(_b[6..]);

    public void SetSequence(ushort sequence) => BinaryPrimitives.WriteUInt16BigEndian(_b[6..], sequence);
}

/// <summary>An ICMPv6 header view (header.ICMPv6).</summary>
public readonly ref struct ICMPv6(Span<byte> b) : ITransport
{
    private readonly Span<byte> _b = b;

    public static implicit operator ICMPv6(Span<byte> b) => new(b);

    public static implicit operator ICMPv6(byte[] b) => new(b);

    public Span<byte> AsSpan() => _b;

    public ICMPv6Type Type() => (ICMPv6Type)_b[0];

    public void SetType(ICMPv6Type t) => _b[0] = (byte)t;

    public ICMPv6Code Code() => (ICMPv6Code)_b[1];

    public void SetCode(ICMPv6Code c) => _b[1] = (byte)c;

    /// <summary>The 32-bit type-specific field.</summary>
    public uint TypeSpecific() => BinaryPrimitives.ReadUInt32BigEndian(_b[4..]);

    public void SetTypeSpecific(uint val) => BinaryPrimitives.WriteUInt32BigEndian(_b[4..], val);

    public ushort Checksum() => BinaryPrimitives.ReadUInt16BigEndian(_b[Header.ICMPv6ChecksumOffset..]);

    public void SetChecksum(ushort cs) => Xsum.Put(_b[Header.ICMPv6ChecksumOffset..], cs);

    /// <summary>ICMP has no ports; always 0.</summary>
    public ushort SourcePort() => 0;

    /// <summary>ICMP has no ports; always 0.</summary>
    public ushort DestinationPort() => 0;

    /// <summary>ICMP has no ports; does nothing.</summary>
    public void SetSourcePort(ushort port)
    {
    }

    /// <summary>ICMP has no ports; does nothing.</summary>
    public void SetDestinationPort(ushort port)
    {
    }

    /// <summary>The MTU of a packet too big message.</summary>
    public uint MTU() => BinaryPrimitives.ReadUInt32BigEndian(_b[4..]);

    public void SetMTU(uint mtu) => BinaryPrimitives.WriteUInt32BigEndian(_b[4..], mtu);

    public ushort Ident() => BinaryPrimitives.ReadUInt16BigEndian(_b[4..]);

    public void SetIdent(ushort ident) => BinaryPrimitives.WriteUInt16BigEndian(_b[4..], ident);

    public void SetIdentWithChecksumUpdate(ushort @new)
    {
        ushort old = Ident();
        SetIdent(@new);
        SetChecksum((ushort)~Header.ChecksumUpdate2ByteAlignedUint16((ushort)~Checksum(), old, @new));
    }

    public ushort Sequence() => BinaryPrimitives.ReadUInt16BigEndian(_b[6..]);

    public void SetSequence(ushort sequence) => BinaryPrimitives.WriteUInt16BigEndian(_b[6..], sequence);

    /// <summary>The message body: everything after the 4-byte header.</summary>
    public Span<byte> MessageBody() => _b[Header.ICMPv6HeaderSize..];

    public Span<byte> Payload() => _b[Header.ICMPv6PayloadOffset..];

    public void UpdateChecksumPseudoHeaderAddress(Address old, Address @new) =>
        SetChecksum((ushort)~Header.ChecksumUpdate2ByteAlignedAddress((ushort)~Checksum(), old, @new));
}

/// <summary>The inputs of ICMPv6Checksum (header.ICMPv6ChecksumParams).</summary>
public ref struct ICMPv6ChecksumParams
{
    public ICMPv6 Header;
    public Address Src;
    public Address Dst;
    public ushort PayloadCsum;
    public long PayloadLen;
}
