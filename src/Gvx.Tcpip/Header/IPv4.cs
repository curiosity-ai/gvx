// Port of the IPv4 header in pkg/tcpip/header/ipv4.go. IPv4 options are in
// IPv4Options.cs.

using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using Gvx.Tcpip;
using Xsum = Gvx.Tcpip.Checksum;

namespace Gvx.Tcpip.Header;

public static partial class Header
{
    /// <summary>Offset of the total length field.</summary>
    public const int IPv4TotalLenOffset = 2;

    /// <summary>The minimum size of a valid IPv4 packet (header without options).</summary>
    public const int IPv4MinimumSize = 20;

    /// <summary>The maximum size of an IPv4 header.</summary>
    public const int IPv4MaximumHeaderSize = 60;

    /// <summary>The largest size of the IPv4 options.</summary>
    public const int IPv4MaximumOptionsSize = IPv4MaximumHeaderSize - IPv4MinimumSize;

    /// <summary>The maximum size of a valid IPv4 payload (Total Length is 16 bits).</summary>
    public const int IPv4MaximumPayloadSize = 65536;

    /// <summary>The minimum number of payload bytes the first fragment must carry.</summary>
    public const int MinIPFragmentPayloadSize = 8;

    /// <summary>The size, in bytes, of an IPv4 address.</summary>
    public const int IPv4AddressSize = 4;

    /// <summary>The size, in bits, of an IPv4 address.</summary>
    public const int IPv4AddressSizeBits = 32;

    /// <summary>The IPv4 network protocol number.</summary>
    public const NetworkProtocolNumber IPv4ProtocolNumber = (NetworkProtocolNumber)0x0800;

    /// <summary>The version of the IPv4 protocol.</summary>
    public const int IPv4Version = 4;

    /// <summary>The minimum size of a datagram every IPv4 host must process (RFC 791).</summary>
    public const int IPv4MinimumProcessableDatagramSize = 576;

    /// <summary>The minimum MTU required by IPv4 (RFC 791 section 3.2).</summary>
    public const int IPv4MinimumMTU = 68;

    /// <summary>The "more fragments" flag.</summary>
    public const int IPv4FlagMoreFragments = 1 << 0;

    /// <summary>The "don't fragment" flag.</summary>
    public const int IPv4FlagDontFragment = 1 << 1;

    /// <summary>The number of bytes each unit of the IHL field stands for.</summary>
    public const int IPv4IHLStride = 4;

    /// <summary>The address of all multicast systems (224.0.0.1).</summary>
    public static readonly Address IPv4AllSystems = Address.AddrFrom4(0xe0, 0x00, 0x00, 0x01);

    /// <summary>The limited broadcast address (255.255.255.255).</summary>
    public static readonly Address IPv4Broadcast = Address.AddrFrom4(0xff, 0xff, 0xff, 0xff);

    /// <summary>The unspecified IPv4 address (0.0.0.0).</summary>
    public static readonly Address IPv4Any = Address.AddrFrom4(0x00, 0x00, 0x00, 0x00);

    /// <summary>The all-routers multicast group (224.0.0.2).</summary>
    public static readonly Address IPv4AllRoutersGroup = Address.AddrFrom4(0xe0, 0x00, 0x00, 0x02);

    /// <summary>The IPv4 loopback address (127.0.0.1).</summary>
    public static readonly Address IPv4Loopback = Address.AddrFrom4(0x7f, 0x00, 0x00, 0x01);

    private static readonly Subnet s_ipv4LinkLocalUnicastSubnet = Subnet.MustNew(Address.AddrFrom4(0xa9, 0xfe, 0x00, 0x00), AddressMask.MaskFrom([0xff, 0xff, 0x00, 0x00]));

    private static readonly Subnet s_ipv4LinkLocalMulticastSubnet = Subnet.MustNew(Address.AddrFrom4(0xe0, 0x00, 0x00, 0x00), AddressMask.MaskFrom([0xff, 0xff, 0xff, 0x00]));

    /// <summary>The subnet that contains all IPv4 addresses.</summary>
    public static readonly Subnet IPv4EmptySubnet = Subnet.MustNew(IPv4Any, AddressMask.MaskFrom([0x00, 0x00, 0x00, 0x00]));

    /// <summary>The 0.0.0.0/8 "this network" subnet (RFC 1122 section 3.2.1.3).</summary>
    public static readonly Subnet IPv4CurrentNetworkSubnet = Subnet.MustNew(IPv4Any, AddressMask.MaskFrom([0xff, 0x00, 0x00, 0x00]));

    /// <summary>The 127.0.0.0/8 loopback subnet.</summary>
    public static readonly Subnet IPv4LoopbackSubnet = Subnet.MustNew(Address.AddrFrom4(0x7f, 0x00, 0x00, 0x00), AddressMask.MaskFrom([0xff, 0x00, 0x00, 0x00]));

    /// <summary>Reports whether addr is an IPv4 link-local unicast address (169.254.0.0/16).</summary>
    public static bool IsV4LinkLocalUnicastAddress(Address addr) => s_ipv4LinkLocalUnicastSubnet.Contains(addr);

    /// <summary>Reports whether addr is an IPv4 link-local multicast address (224.0.0.0/24).</summary>
    public static bool IsV4LinkLocalMulticastAddress(Address addr) => s_ipv4LinkLocalMulticastSubnet.Contains(addr);

    /// <summary>Reports whether addr is an IPv4 multicast address.</summary>
    public static bool IsV4MulticastAddress(Address addr)
    {
        if (addr.BitLen() != IPv4AddressSizeBits)
        {
            return false;
        }
        return (addr.AsSlice()[0] & 0xf0) == 0xe0;
    }

    /// <summary>Reports whether addr is an IPv4 loopback address.</summary>
    public static bool IsV4LoopbackAddress(Address addr)
    {
        if (addr.BitLen() != IPv4AddressSizeBits)
        {
            return false;
        }
        return addr.AsSlice()[0] == 0x7f;
    }

    /// <summary>padIPv4OptionsLength: rounds length up to a multiple of 4 (uint8 arithmetic).</summary>
    internal static byte PadIPv4OptionsLength(byte length) => (byte)((length + IPv4IHLStride - 1) & ~(IPv4IHLStride - 1));
}

/// <summary>The fields of an IPv4 header (header.IPv4Fields).</summary>
public struct IPv4Fields
{
    /// <summary>The "type of service" field.</summary>
    public byte TOS;

    /// <summary>The "total length" field.</summary>
    public ushort TotalLength;

    /// <summary>The "identification" field.</summary>
    public ushort ID;

    /// <summary>The "flags" field.</summary>
    public byte Flags;

    /// <summary>The "fragment offset" field, in bytes.</summary>
    public ushort FragmentOffset;

    /// <summary>The "time to live" field.</summary>
    public byte TTL;

    /// <summary>The "protocol" field.</summary>
    public byte Protocol;

    /// <summary>The "checksum" field.</summary>
    public ushort Checksum;

    /// <summary>The "source ip address" field.</summary>
    public Address SrcAddr;

    /// <summary>The "destination ip address" field.</summary>
    public Address DstAddr;

    /// <summary>The options to serialize, if any.</summary>
    public IPv4OptionsSerializer Options;
}

/// <summary>An IPv4 header view (header.IPv4).</summary>
public readonly ref struct IPv4(Span<byte> b) : IChecksummableNetwork
{
    private const int VersIHL = 0;
    private const int TosOff = 1;
    private const int IdOff = 4;
    private const int FlagsFO = 6;
    private const int TtlOff = 8;
    private const int ProtocolOff = 9;
    private const int XsumOff = 10;
    private const int SrcAddrOff = 12;
    private const int DstAddrOff = 16;
    private const int OptionsOff = 20;
    private const int IPIHLMask = 0x0f;

    private readonly Span<byte> _b = b;

    public static implicit operator IPv4(Span<byte> b) => new(b);

    public static implicit operator IPv4(byte[] b) => new(b);

    /// <summary>The underlying bytes.</summary>
    public Span<byte> AsSpan() => _b;

    /// <summary>The length of the IPv4 header in bytes.</summary>
    public byte HeaderLength() => (byte)((_b[VersIHL] & IPIHLMask) * Header.IPv4IHLStride);

    /// <summary>Sets the IHL field. Throws (Go panics) if hdrLen exceeds 60.</summary>
    public void SetHeaderLength(byte hdrLen)
    {
        if (hdrLen > Header.IPv4MaximumHeaderSize)
        {
            Header.ThrowPanic($"got IPv4 Header size = {hdrLen}, want <= {Header.IPv4MaximumHeaderSize}");
        }
        _b[VersIHL] = (byte)(Header.IPv4Version << 4 | (hdrLen / Header.IPv4IHLStride & IPIHLMask));
    }

    public ushort ID() => BinaryPrimitives.ReadUInt16BigEndian(_b[IdOff..]);

    public byte Protocol() => _b[ProtocolOff];

    /// <summary>The "flags" field.</summary>
    public byte Flags() => (byte)(BinaryPrimitives.ReadUInt16BigEndian(_b[FlagsFO..]) >> 13);

    /// <summary>Reports whether the "more fragments" flag is set.</summary>
    public bool More() => (Flags() & Header.IPv4FlagMoreFragments) != 0;

    public byte TTL() => _b[TtlOff];

    /// <summary>The fragment offset in bytes.</summary>
    public ushort FragmentOffset() => (ushort)(BinaryPrimitives.ReadUInt16BigEndian(_b[FlagsFO..]) << 3);

    public ushort TotalLength() => BinaryPrimitives.ReadUInt16BigEndian(_b[Header.IPv4TotalLenOffset..]);

    public ushort Checksum() => BinaryPrimitives.ReadUInt16BigEndian(_b[XsumOff..]);

    public Address SourceAddress() => Address.AddrFrom4Slice(_b.Slice(SrcAddrOff, Header.IPv4AddressSize));

    public Address DestinationAddress() => Address.AddrFrom4Slice(_b.Slice(DstAddrOff, Header.IPv4AddressSize));

    public Span<byte> SourceAddressSlice() => _b.Slice(SrcAddrOff, Header.IPv4AddressSize);

    public Span<byte> DestinationAddressSlice() => _b.Slice(DstAddrOff, Header.IPv4AddressSize);

    /// <summary>Sets the source address and updates the checksum.</summary>
    public void SetSourceAddressWithChecksumUpdate(Address @new)
    {
        SetChecksum((ushort)~Header.ChecksumUpdate2ByteAlignedAddress((ushort)~Checksum(), SourceAddress(), @new));
        SetSourceAddress(@new);
    }

    /// <summary>Sets the destination address and updates the checksum.</summary>
    public void SetDestinationAddressWithChecksumUpdate(Address @new)
    {
        SetChecksum((ushort)~Header.ChecksumUpdate2ByteAlignedAddress((ushort)~Checksum(), DestinationAddress(), @new));
        SetDestinationAddress(@new);
    }

    /// <summary>The options field (bytes 20 up to the header length).</summary>
    public IPv4Options Options() => new(_b[OptionsOff..HeaderLength()]);

    public TransportProtocolNumber TransportProtocol() => (TransportProtocolNumber)Protocol();

    /// <summary>The payload: bytes after the header, up to the total length.</summary>
    public Span<byte> Payload() => _b[HeaderLength()..][..PayloadLength()];

    /// <summary>TotalLength minus HeaderLength (uint16 arithmetic, as in Go).</summary>
    public ushort PayloadLength() => (ushort)(TotalLength() - HeaderLength());

    /// <summary>The "type of service" field; IPv4 has no flow label.</summary>
    public (byte Tos, uint FlowLabel) TOS() => (_b[TosOff], 0);

    public void SetTOS(byte v, uint l) => _b[TosOff] = v;

    public void SetTTL(byte v) => _b[TtlOff] = v;

    public void SetTotalLength(ushort totalLength) => BinaryPrimitives.WriteUInt16BigEndian(_b[Header.IPv4TotalLenOffset..], totalLength);

    public void SetChecksum(ushort v) => Xsum.Put(_b[XsumOff..], v);

    /// <summary>Sets the flags and the fragment offset (in bytes).</summary>
    public void SetFlagsFragmentOffset(byte flags, ushort offset) =>
        BinaryPrimitives.WriteUInt16BigEndian(_b[FlagsFO..], (ushort)(flags << 13 | offset >> 3));

    public void SetID(ushort v) => BinaryPrimitives.WriteUInt16BigEndian(_b[IdOff..], v);

    /// <summary>Copies the address bytes into the source field (Go copy semantics).</summary>
    public void SetSourceAddress(Address addr) => Ethernet.Copy(_b.Slice(SrcAddrOff, Header.IPv4AddressSize), addr.AsSlice());

    /// <summary>Copies the address bytes into the destination field (Go copy semantics).</summary>
    public void SetDestinationAddress(Address addr) => Ethernet.Copy(_b.Slice(DstAddrOff, Header.IPv4AddressSize), addr.AsSlice());

    /// <summary>The checksum of the header bytes.</summary>
    public ushort CalculateChecksum() => Xsum.Calculate(_b[..HeaderLength()], 0);

    /// <summary>Encodes all header fields, serializing options if present. Throws (Go panics) if the header exceeds 60 bytes.</summary>
    public void Encode(in IPv4Fields i)
    {
        byte hdrLen = Header.IPv4MinimumSize;
        if (i.Options.Count != 0)
        {
            hdrLen += i.Options.Serialize(_b[OptionsOff..]);
        }
        if (hdrLen > Header.IPv4MaximumHeaderSize)
        {
            Header.ThrowPanic($"{hdrLen} is larger than maximum IPv4 header size of {Header.IPv4MaximumHeaderSize}");
        }
        // Slicing once lets the JIT drop the per-field bounds checks. Go panics on a
        // short buffer too; only the partial writes before the panic differ.
        Span<byte> h = _b[..Header.IPv4MinimumSize];
        // Whole-word stores let the checksum that usually follows forward from the store buffer.
        ulong w0 = (ulong)(byte)(Header.IPv4Version << 4 | (hdrLen / Header.IPv4IHLStride & IPIHLMask))
            | (ulong)i.TOS << 8
            | (ulong)BinaryPrimitives.ReverseEndianness(i.TotalLength) << 16
            | (ulong)BinaryPrimitives.ReverseEndianness(i.ID) << 32
            | (ulong)BinaryPrimitives.ReverseEndianness((ushort)(i.Flags << 13 | i.FragmentOffset >> 3)) << 48;
        uint w1 = i.TTL | (uint)i.Protocol << 8 | (uint)BinaryPrimitives.ReverseEndianness(i.Checksum) << 16;
        BinaryPrimitives.WriteUInt64LittleEndian(h, w0);
        BinaryPrimitives.WriteUInt32LittleEndian(h[TtlOff..], w1);
        PutAddress(h.Slice(SrcAddrOff, Header.IPv4AddressSize), i.SrcAddr.AsSlice());
        PutAddress(h.Slice(DstAddrOff, Header.IPv4AddressSize), i.DstAddr.AsSlice());
    }

    /// <summary>Go copy of an address into a 4-byte field, with a single store for the common case.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void PutAddress(Span<byte> dst, ReadOnlySpan<byte> src)
    {
        if (src.Length >= Header.IPv4AddressSize)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(dst, BinaryPrimitives.ReadUInt32LittleEndian(src));
        }
        else
        {
            src.CopyTo(dst);
        }
    }

    /// <summary>Updates the total length and checksum fields from a partial checksum.</summary>
    public void EncodePartial(ushort partialChecksum, ushort totalLength)
    {
        SetTotalLength(totalLength);
        ushort xsum = Xsum.Calculate(_b.Slice(Header.IPv4TotalLenOffset, 2), partialChecksum);
        SetChecksum((ushort)~xsum);
    }

    /// <summary>Performs basic validation on the packet.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool IsValid(int pktSize)
    {
        if (_b.Length < Header.IPv4MinimumSize)
        {
            return false;
        }
        int hlen = HeaderLength();
        int tlen = TotalLength();
        if (hlen < Header.IPv4MinimumSize || hlen > tlen || tlen > pktSize)
        {
            return false;
        }
        return _b[VersIHL] >> 4 == Header.IPv4Version;
    }

    /// <summary>Reports whether the header checksum is valid.</summary>
    public bool IsChecksumValid() => CalculateChecksum() == 0xffff;
}
