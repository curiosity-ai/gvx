// Port of pkg/tcpip/header/ipv6.go.

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Gvx.Tcpip;

namespace Gvx.Tcpip.Header;

public static partial class Header
{
    private const int VersTCFL = 0;

    /// <summary>Offset of the payload length field.</summary>
    public const int IPv6PayloadLenOffset = 4;

    /// <summary>Offset of the next header field.</summary>
    public const int IPv6NextHeaderOffset = 6;

    private const int HopLimitOff = 7;
    private const int V6SrcAddr = 8;
    private const int V6DstAddr = V6SrcAddr + IPv6AddressSize;

    /// <summary>The size of the fixed header.</summary>
    public const int IPv6FixedHeaderSize = V6DstAddr + IPv6AddressSize;

    /// <summary>The minimum size of a valid IPv6 packet.</summary>
    public const int IPv6MinimumSize = IPv6FixedHeaderSize;

    /// <summary>The size, in bytes, of an IPv6 address.</summary>
    public const int IPv6AddressSize = 16;

    /// <summary>The size, in bits, of an IPv6 address.</summary>
    public const int IPv6AddressSizeBits = 128;

    /// <summary>The maximum size of a valid IPv6 payload (RFC 8200 section 4.5).</summary>
    public const int IPv6MaximumPayloadSize = 65535;

    /// <summary>The IPv6 network protocol number.</summary>
    public const NetworkProtocolNumber IPv6ProtocolNumber = (NetworkProtocolNumber)0x86dd;

    /// <summary>The version of the IPv6 protocol.</summary>
    public const int IPv6Version = 6;

    /// <summary>The size of an interface identifier, in bytes (RFC 4291 section 2.5.1).</summary>
    public const int IIDSize = 8;

    /// <summary>The minimum MTU required by IPv6 (RFC 8200 section 5).</summary>
    public const int IPv6MinimumMTU = 1280;

    /// <summary>The offset of the interface identifier in an IPv6 address.</summary>
    public const int IIDOffsetInIPv6Address = 8;

    /// <summary>The recommended minimum secret key size for opaque IIDs (RFC 7217).</summary>
    public const int OpaqueIIDSecretKeyMinBytes = 16;

    private const int Ipv6MulticastAddressScopeByteIdx = 1;
    private const int Ipv6MulticastAddressScopeMask = 0xF;

    /// <summary>ff02::1.</summary>
    public static readonly Address IPv6AllNodesMulticastAddress = Address.AddrFrom16([0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01]);

    /// <summary>ff01::2.</summary>
    public static readonly Address IPv6AllRoutersInterfaceLocalMulticastAddress = Address.AddrFrom16([0xff, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02]);

    /// <summary>ff02::2.</summary>
    public static readonly Address IPv6AllRoutersLinkLocalMulticastAddress = Address.AddrFrom16([0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02]);

    /// <summary>ff05::2.</summary>
    public static readonly Address IPv6AllRoutersSiteLocalMulticastAddress = Address.AddrFrom16([0xff, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02]);

    /// <summary>The IPv6 loopback address (::1).</summary>
    public static readonly Address IPv6Loopback = Address.AddrFrom16([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01]);

    /// <summary>The unspecified IPv6 address (::).</summary>
    public static readonly Address IPv6Any = Address.AddrFrom16([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

    /// <summary>The subnet that contains all IPv6 addresses.</summary>
    public static readonly Subnet IPv6EmptySubnet = new AddressWithPrefix(IPv6Any, 0).Subnet();

    /// <summary>::ffff:0:0/96 (RFC 4291 section 2.5.5).</summary>
    public static readonly Subnet IPv4MappedIPv6Subnet =
        new AddressWithPrefix(Address.AddrFrom16([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0]), 96).Subnet();

    /// <summary>fe80::/64 (RFC 4291 section 2.5.6).</summary>
    public static readonly AddressWithPrefix IPv6LinkLocalPrefix =
        new(Address.AddrFrom16([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), 64);

    private static ReadOnlySpan<byte> SolicitedNodeMulticastPrefix => [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0xff];

    /// <summary>Reports whether nextHdr is a known extension header.</summary>
    public static bool IsExtensionHeader(byte nextHdr) => (IPv6ExtensionHeaderIdentifier)nextHdr switch
    {
        IPv6ExtensionHeaderIdentifier.IPv6HopByHopOptionsExtHdrIdentifier
            or IPv6ExtensionHeaderIdentifier.IPv6RoutingExtHdrIdentifier
            or IPv6ExtensionHeaderIdentifier.IPv6FragmentExtHdrIdentifier
            or IPv6ExtensionHeaderIdentifier.IPv6DestinationOptionsExtHdrIdentifier
            or IPv6ExtensionHeaderIdentifier.IPv6AuthenticationExtHdrIdentifier
            or IPv6ExtensionHeaderIdentifier.IPv6NoNextHeaderIdentifier => true,
        _ => false,
    };

    /// <summary>Reports whether addr is in ::ffff:0:0/96.</summary>
    public static bool IsV4MappedAddress(Address addr) =>
        addr.BitLen() == IPv6AddressSizeBits && IPv4MappedIPv6Subnet.Contains(addr);

    /// <summary>Reports whether addr is an IPv6 multicast address.</summary>
    public static bool IsV6MulticastAddress(Address addr) =>
        addr.BitLen() == IPv6AddressSizeBits && addr.AsSlice()[0] == 0xff;

    /// <summary>Reports whether addr is a specified, non-multicast IPv6 address.</summary>
    public static bool IsV6UnicastAddress(Address addr)
    {
        if (addr.BitLen() != IPv6AddressSizeBits)
        {
            return false;
        }
        if (addr == IPv6Any)
        {
            return false;
        }
        return addr.AsSlice()[0] != 0xff;
    }

    /// <summary>The solicited-node multicast address of addr (RFC 4291).</summary>
    public static Address SolicitedNodeAddr(Address addr)
    {
        Array16 a16 = addr.As16();
        Span<byte> b = stackalloc byte[IPv6AddressSize];
        SolicitedNodeMulticastPrefix.CopyTo(b);
        ((ReadOnlySpan<byte>)a16)[13..].CopyTo(b[13..]);
        return Address.AddrFrom16(b);
    }

    /// <summary>Reports whether addr is a solicited-node multicast address.</summary>
    public static bool IsSolicitedNodeAddr(Address addr)
    {
        Array16 a16 = addr.As16();
        return ((ReadOnlySpan<byte>)a16)[..13].SequenceEqual(SolicitedNodeMulticastPrefix);
    }

    /// <summary>Writes the modified EUI-64 of a 48-bit MAC address into buf (RFC 4291 section 2.5.1).</summary>
    public static void EthernetAdddressToModifiedEUI64IntoBuf(LinkAddress linkAddr, Span<byte> buf)
    {
        buf[0] = (byte)(linkAddr[0] ^ 2);
        buf[1] = linkAddr[1];
        buf[2] = linkAddr[2];
        buf[3] = 0xFF;
        buf[4] = 0xFE;
        buf[5] = linkAddr[3];
        buf[6] = linkAddr[4];
        buf[7] = linkAddr[5];
    }

    /// <summary>The modified EUI-64 of a 48-bit MAC address.</summary>
    public static byte[] EthernetAddressToModifiedEUI64(LinkAddress linkAddr)
    {
        var buf = new byte[IIDSize];
        EthernetAdddressToModifiedEUI64IntoBuf(linkAddr, buf);
        return buf;
    }

    /// <summary>The default link-local address for a MAC address.</summary>
    public static Address LinkLocalAddr(LinkAddress linkAddr)
    {
        Span<byte> b = stackalloc byte[IPv6AddressSize];
        b.Clear();
        b[0] = 0xFE;
        b[1] = 0x80;
        EthernetAdddressToModifiedEUI64IntoBuf(linkAddr, b[IIDOffsetInIPv6Address..]);
        return Address.AddrFrom16(b);
    }

    /// <summary>Reports whether addr is an IPv6 link-local unicast address (fe80::/10).</summary>
    public static bool IsV6LinkLocalUnicastAddress(Address addr)
    {
        if (addr.BitLen() != IPv6AddressSizeBits)
        {
            return false;
        }
        ReadOnlySpan<byte> b = addr.AsSlice();
        return b[0] == 0xfe && (b[1] & 0xc0) == 0x80;
    }

    /// <summary>Reports whether addr is ::1.</summary>
    public static bool IsV6LoopbackAddress(Address addr) => addr == IPv6Loopback;

    /// <summary>Reports whether addr is an IPv6 link-local multicast address.</summary>
    public static bool IsV6LinkLocalMulticastAddress(Address addr) =>
        IsV6MulticastAddress(addr) && V6MulticastScope(addr) == IPv6MulticastScope.IPv6LinkLocalMulticastScope;

    /// <summary>
    /// Appends a 64-bit opaque interface identifier (RFC 7217) to buf and
    /// returns the new array. nicName holds the Go string bytes.
    /// </summary>
    public static byte[] AppendOpaqueInterfaceIdentifier(ReadOnlySpan<byte> buf, Subnet prefix, ReadOnlySpan<byte> nicName, byte dadCounter, ReadOnlySpan<byte> secretKey)
    {
        var result = new byte[buf.Length + IIDSize];
        buf.CopyTo(result);
        OpaqueInterfaceIdentifier(result.AsSpan(buf.Length), prefix, nicName, dadCounter, secretKey);
        return result;
    }

    /// <summary>AppendOpaqueInterfaceIdentifier with a UTF-8 NIC name.</summary>
    public static byte[] AppendOpaqueInterfaceIdentifier(ReadOnlySpan<byte> buf, Subnet prefix, string nicName, byte dadCounter, ReadOnlySpan<byte> secretKey) =>
        AppendOpaqueInterfaceIdentifier(buf, prefix, Encoding.UTF8.GetBytes(nicName), dadCounter, secretKey);

    private static void OpaqueInterfaceIdentifier(Span<byte> dst, Subnet prefix, ReadOnlySpan<byte> nicName, byte dadCounter, ReadOnlySpan<byte> secretKey)
    {
        using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Address prefixID = prefix.ID();
        h.AppendData(prefixID.AsSlice()[..IIDOffsetInIPv6Address]);
        h.AppendData(nicName);
        h.AppendData([dadCounter]);
        h.AppendData(secretKey);
        Span<byte> sum = stackalloc byte[32];
        h.GetHashAndReset(sum);
        sum[..IIDSize].CopyTo(dst);
    }

    /// <summary>The default link-local address with an opaque IID. nicName holds the Go string bytes.</summary>
    public static Address LinkLocalAddrWithOpaqueIID(ReadOnlySpan<byte> nicName, byte dadCounter, ReadOnlySpan<byte> secretKey)
    {
        Span<byte> b = stackalloc byte[IPv6AddressSize];
        b.Clear();
        b[0] = 0xFE;
        b[1] = 0x80;
        OpaqueInterfaceIdentifier(b[IIDOffsetInIPv6Address..], IPv6LinkLocalPrefix.Subnet(), nicName, dadCounter, secretKey);
        return Address.AddrFrom16(b);
    }

    /// <summary>LinkLocalAddrWithOpaqueIID with a UTF-8 NIC name.</summary>
    public static Address LinkLocalAddrWithOpaqueIID(string nicName, byte dadCounter, ReadOnlySpan<byte> secretKey) =>
        LinkLocalAddrWithOpaqueIID(Encoding.UTF8.GetBytes(nicName), dadCounter, secretKey);

    /// <summary>The scope of an IPv6 address. Returns ErrBadAddress if addr is not 16 bytes.</summary>
    public static Error? ScopeForIPv6Address(Address addr, out IPv6AddressScope scope)
    {
        if (addr.BitLen() != IPv6AddressSizeBits)
        {
            scope = IPv6AddressScope.GlobalScope;
            return ErrBadAddress.Instance;
        }
        scope = IsV6LinkLocalMulticastAddress(addr) || IsV6LinkLocalUnicastAddress(addr)
            ? IPv6AddressScope.LinkLocalScope
            : IPv6AddressScope.GlobalScope;
        return null;
    }

    /// <summary>Generates the initial temporary IID history value. Throws if the history is shorter than 8 bytes.</summary>
    public static void InitialTempIID(Span<byte> initialTempIIDHistory, ReadOnlySpan<byte> seed, NICID nicID)
    {
        using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        h.AppendData(seed);
        Span<byte> nicIDBuf = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(nicIDBuf, (uint)(int)nicID);
        h.AppendData(nicIDBuf);
        Span<byte> sum = stackalloc byte[32];
        h.GetHashAndReset(sum);
        int n = Ethernet.Copy(initialTempIIDHistory, sum[(32 - IIDSize)..]);
        if (n != IIDSize)
        {
            ThrowPanic($"copied {n} bytes, expected {IIDSize} bytes");
        }
    }

    /// <summary>
    /// Generates a temporary SLAAC address for stableAddr and updates the
    /// IID history. Throws if the history is shorter than 8 bytes.
    /// </summary>
    public static AddressWithPrefix GenerateTempIPv6SLAACAddr(Span<byte> tempIIDHistory, Address stableAddr)
    {
        Span<byte> addrBytes = stackalloc byte[IPv6AddressSize];
        Array16 a16 = stableAddr.As16();
        ((ReadOnlySpan<byte>)a16).CopyTo(addrBytes);
        using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        h.AppendData(tempIIDHistory);
        h.AppendData(addrBytes[IIDOffsetInIPv6Address..]);
        Span<byte> sum = stackalloc byte[32];
        h.GetHashAndReset(sum);
        int n = Ethernet.Copy(tempIIDHistory, sum[(32 - IIDSize)..]);
        if (n != IIDSize)
        {
            ThrowPanic($"copied {n} bytes, expected {IIDSize} bytes");
        }
        sum[..IIDSize].CopyTo(addrBytes[IIDOffsetInIPv6Address..]);
        return new AddressWithPrefix(Address.AddrFrom16(addrBytes), IIDOffsetInIPv6Address * 8);
    }

    /// <summary>The scope of a multicast address.</summary>
    public static IPv6MulticastScope V6MulticastScope(Address addr)
    {
        Array16 a16 = addr.As16();
        return (IPv6MulticastScope)(a16[Ipv6MulticastAddressScopeByteIdx] & Ipv6MulticastAddressScopeMask);
    }
}

/// <summary>The scope of an IPv6 address.</summary>
public enum IPv6AddressScope : long
{
    /// <summary>A link-local address.</summary>
    LinkLocalScope = 0,

    /// <summary>A global address.</summary>
    GlobalScope = 1,
}

/// <summary>The scope of a multicast IPv6 address (RFC 7346 section 2).</summary>
public enum IPv6MulticastScope : byte
{
    IPv6Reserved0MulticastScope = 0x0,
    IPv6InterfaceLocalMulticastScope = 0x1,
    IPv6LinkLocalMulticastScope = 0x2,
    IPv6RealmLocalMulticastScope = 0x3,
    IPv6AdminLocalMulticastScope = 0x4,
    IPv6SiteLocalMulticastScope = 0x5,
    IPv6OrganizationLocalMulticastScope = 0x8,
    IPv6GlobalMulticastScope = 0xE,
    IPv6ReservedFMulticastScope = 0xF,
}

/// <summary>The fields of an IPv6 header (header.IPv6Fields).</summary>
public struct IPv6Fields
{
    /// <summary>The "traffic class" field.</summary>
    public byte TrafficClass;

    /// <summary>The "flow label" field.</summary>
    public uint FlowLabel;

    /// <summary>The "payload length" field, including extension headers.</summary>
    public ushort PayloadLength;

    /// <summary>The transport protocol, written as the last "next header".</summary>
    public TransportProtocolNumber TransportProtocol;

    /// <summary>The "hop limit" field.</summary>
    public byte HopLimit;

    /// <summary>The source address.</summary>
    public Address SrcAddr;

    /// <summary>The destination address.</summary>
    public Address DstAddr;

    /// <summary>The extension headers that follow the fixed header.</summary>
    public IPv6ExtHdrSerializer ExtensionHeaders;
}

/// <summary>An IPv6 header view (header.IPv6).</summary>
public readonly ref struct IPv6(Span<byte> b) : INetwork
{
    private readonly Span<byte> _b = b;

    public static implicit operator IPv6(Span<byte> b) => new(b);

    public static implicit operator IPv6(byte[] b) => new(b);

    /// <summary>The underlying bytes.</summary>
    public Span<byte> AsSpan() => _b;

    public ushort PayloadLength() => BinaryPrimitives.ReadUInt16BigEndian(_b[Header.IPv6PayloadLenOffset..]);

    public byte HopLimit() => _b[7];

    public byte NextHeader() => _b[Header.IPv6NextHeaderOffset];

    /// <summary>The next header field. Use TryParseTransportProtocol to skip extension headers.</summary>
    public TransportProtocolNumber TransportProtocol() => (TransportProtocolNumber)NextHeader();

    /// <summary>Skips known extension headers to find the transport protocol (Linux ipv6_skip_exthdr).</summary>
    public bool TryParseTransportProtocol(out TransportProtocolNumber proto)
    {
        proto = 0;
        if (_b.Length < Header.IPv6MinimumSize)
        {
            return false;
        }
        ReadOnlySpan<byte> data = _b[Header.IPv6MinimumSize..];
        byte nxtHdr = NextHeader();
        proto = (TransportProtocolNumber)nxtHdr;
        while (Header.IsExtensionHeader(nxtHdr))
        {
            int dataLen = data.Length;
            if (dataLen < 2)
            {
                return false;
            }
            int currHdrLen;
            switch ((IPv6ExtensionHeaderIdentifier)nxtHdr)
            {
                case IPv6ExtensionHeaderIdentifier.IPv6FragmentExtHdrIdentifier:
                    if (dataLen < 8)
                    {
                        return false;
                    }
                    if ((BinaryPrimitives.ReadUInt16BigEndian(data[2..]) & ~7 & 0xffff) != 0)
                    {
                        proto = (TransportProtocolNumber)data[0];
                        return false;
                    }
                    currHdrLen = 8;
                    break;
                case IPv6ExtensionHeaderIdentifier.IPv6HopByHopOptionsExtHdrIdentifier
                    or IPv6ExtensionHeaderIdentifier.IPv6RoutingExtHdrIdentifier
                    or IPv6ExtensionHeaderIdentifier.IPv6DestinationOptionsExtHdrIdentifier:
                    // Go computes data[1]+1 in uint8, so 255 wraps to a zero length.
                    currHdrLen = (byte)(data[1] + 1) * 8;
                    break;
                case IPv6ExtensionHeaderIdentifier.IPv6AuthenticationExtHdrIdentifier:
                    currHdrLen = (byte)(data[1] + 2) * 4;
                    break;
                default:
                    return false;
            }
            if (currHdrLen > data.Length)
            {
                return false;
            }
            nxtHdr = data[0];
            proto = (TransportProtocolNumber)nxtHdr;
            data = data[currHdrLen..];
        }
        return data.Length != 0;
    }

    public Span<byte> Payload() => _b[Header.IPv6MinimumSize..][..PayloadLength()];

    public Address SourceAddress() => Address.AddrFrom16Slice(_b.Slice(8, Header.IPv6AddressSize));

    public Address DestinationAddress() => Address.AddrFrom16Slice(_b.Slice(24, Header.IPv6AddressSize));

    public Span<byte> SourceAddressSlice() => _b.Slice(8, Header.IPv6AddressSize);

    public Span<byte> DestinationAddressSlice() => _b.Slice(24, Header.IPv6AddressSize);

    /// <summary>IPv6 has no checksum; always 0.</summary>
    public ushort Checksum() => 0;

    public (byte Tos, uint FlowLabel) TOS()
    {
        uint v = BinaryPrimitives.ReadUInt32BigEndian(_b);
        return ((byte)(v >> 20), v & 0xfffff);
    }

    public void SetTOS(byte t, uint l) => BinaryPrimitives.WriteUInt32BigEndian(_b, (6u << 28) | ((uint)t << 20) | (l & 0xfffff));

    public void SetPayloadLength(ushort payloadLength) => BinaryPrimitives.WriteUInt16BigEndian(_b[Header.IPv6PayloadLenOffset..], payloadLength);

    public void SetSourceAddress(Address addr) => Ethernet.Copy(_b.Slice(8, Header.IPv6AddressSize), addr.AsSlice());

    public void SetDestinationAddress(Address addr) => Ethernet.Copy(_b.Slice(24, Header.IPv6AddressSize), addr.AsSlice());

    public void SetHopLimit(byte v) => _b[7] = v;

    public void SetNextHeader(byte v) => _b[Header.IPv6NextHeaderOffset] = v;

    /// <summary>IPv6 has no checksum; does nothing.</summary>
    public void SetChecksum(ushort xsum)
    {
    }

    /// <summary>Encodes all header fields and the extension headers.</summary>
    public void Encode(in IPv6Fields i)
    {
        Span<byte> extHdr = _b[Header.IPv6MinimumSize..];
        SetTOS(i.TrafficClass, i.FlowLabel);
        SetPayloadLength(i.PayloadLength);
        _b[7] = i.HopLimit;
        SetSourceAddress(i.SrcAddr);
        SetDestinationAddress(i.DstAddr);
        (byte nextHeader, _) = i.ExtensionHeaders.Serialize(i.TransportProtocol, extHdr);
        _b[Header.IPv6NextHeaderOffset] = nextHeader;
    }

    /// <summary>Performs basic validation on the packet.</summary>
    public bool IsValid(int pktSize)
    {
        if (_b.Length < Header.IPv6MinimumSize)
        {
            return false;
        }
        int dlen = PayloadLength();
        if (dlen > pktSize - Header.IPv6MinimumSize)
        {
            return false;
        }
        return Header.IPVersion(_b) == Header.IPv6Version;
    }
}

/// <summary>An IPv6 fragment header view (header.IPv6Fragment).</summary>
public readonly ref struct IPv6Fragment(Span<byte> b) : INetwork
{
    private readonly Span<byte> _b = b;

    public static implicit operator IPv6Fragment(Span<byte> b) => new(b);

    public static implicit operator IPv6Fragment(byte[] b) => new(b);

    public Span<byte> AsSpan() => _b;

    public bool IsValid() => _b.Length >= Header.IPv6FragmentHeaderSize;

    public byte NextHeader() => _b[0];

    /// <summary>The fragment offset in 8-byte units.</summary>
    public ushort FragmentOffset() => (ushort)(BinaryPrimitives.ReadUInt16BigEndian(_b[2..]) >> 3);

    public bool More() => (_b[3] & 1) > 0;

    public Span<byte> Payload() => _b[Header.IPv6FragmentHeaderSize..];

    public uint ID() => BinaryPrimitives.ReadUInt32BigEndian(_b[4..]);

    public TransportProtocolNumber TransportProtocol() => (TransportProtocolNumber)NextHeader();

    /// <summary>Throws (Go panics "not supported").</summary>
    public ushort Checksum() => NotSupported<ushort>();

    public Address SourceAddress() => NotSupported<Address>();

    public Address DestinationAddress() => NotSupported<Address>();

    public void SetSourceAddress(Address addr) => NotSupported<bool>();

    public void SetDestinationAddress(Address addr) => NotSupported<bool>();

    public void SetChecksum(ushort xsum) => NotSupported<bool>();

    public (byte Tos, uint FlowLabel) TOS() => NotSupported<(byte, uint)>();

    public void SetTOS(byte t, uint l) => NotSupported<bool>();

    private static T NotSupported<T>()
    {
        Header.ThrowPanic("not supported");
        return default;
    }
}
