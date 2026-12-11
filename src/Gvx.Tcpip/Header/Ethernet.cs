// Port of pkg/tcpip/header/eth.go, arp.go, gue.go, and virtionet.go.

using System.Buffers.Binary;
using Gvx.Tcpip;

namespace Gvx.Tcpip.Header;

public static partial class Header
{
    /// <summary>The minimum size of a valid ethernet frame.</summary>
    public const int EthernetMinimumSize = 14;

    /// <summary>The maximum size of an ethernet frame, including the VLAN tag.</summary>
    public const int EthernetMaximumSize = 18;

    /// <summary>The size, in bytes, of an ethernet address.</summary>
    public const int EthernetAddressSize = 6;

    /// <summary>A pseudo network protocol that receives all EtherTypes.</summary>
    public const NetworkProtocolNumber EthernetProtocolAll = (NetworkProtocolNumber)0x0003;

    /// <summary>The PARC Universal Packet protocol EtherType.</summary>
    public const NetworkProtocolNumber EthernetProtocolPUP = (NetworkProtocolNumber)0x0200;

    /// <summary>The ARP network protocol number.</summary>
    public const NetworkProtocolNumber ARPProtocolNumber = (NetworkProtocolNumber)0x0806;

    /// <summary>The size of an IPv4-over-Ethernet ARP packet.</summary>
    public const int ARPSize = 28;

    /// <summary>The minimum size of a GUE header.</summary>
    public const int GUEMinimumSize = 4;

    /// <summary>The size of a virtio net header.</summary>
    public const int VirtioNetHeaderSize = 10;

    /// <summary>The all-zero ethernet address.</summary>
    public static LinkAddress UnspecifiedEthernetAddress => new([0, 0, 0, 0, 0, 0]);

    /// <summary>The ethernet broadcast address.</summary>
    public static LinkAddress EthernetBroadcastAddress => new([0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);

    /// <summary>The supported pseudo EtherTypes (header.Ethertypes).</summary>
    public static ReadOnlySpan<NetworkProtocolNumber> Ethertypes => [EthernetProtocolAll, EthernetProtocolPUP];

    /// <summary>Reports whether addr is a multicast ethernet address.</summary>
    public static bool IsMulticastEthernetAddress(LinkAddress addr)
    {
        if (addr.Length != EthernetAddressSize)
        {
            return false;
        }
        return (addr[0] & 1) != 0;
    }

    /// <summary>Reports whether addr is a valid unicast ethernet address.</summary>
    public static bool IsValidUnicastEthernetAddress(LinkAddress addr)
    {
        if (addr.Length != EthernetAddressSize)
        {
            return false;
        }
        if (addr == UnspecifiedEthernetAddress)
        {
            return false;
        }
        return (addr[0] & 1) == 0;
    }

    /// <summary>The ethernet multicast address for an IPv4 multicast address (RFC 1112 section 6.4).</summary>
    public static LinkAddress EthernetAddressFromMulticastIPv4Address(Address addr)
    {
        Array4 a = addr.As4();
        return new LinkAddress([0x01, 0x00, 0x5e, (byte)(a[1] & 0x7f), a[2], a[3]]);
    }

    /// <summary>The ethernet multicast address for an IPv6 multicast address (RFC 2464 section 7).</summary>
    public static LinkAddress EthernetAddressFromMulticastIPv6Address(Address addr)
    {
        Array16 a = addr.As16();
        return new LinkAddress([0x33, 0x33, a[12], a[13], a[14], a[15]]);
    }
}

/// <summary>The fields of an ethernet frame header (header.EthernetFields).</summary>
public struct EthernetFields
{
    public LinkAddress SrcAddr;
    public LinkAddress DstAddr;
    public NetworkProtocolNumber Type;
}

/// <summary>An ethernet frame header view (header.Ethernet).</summary>
public readonly ref struct Ethernet(Span<byte> b)
{
    private const int DstMAC = 0;
    private const int SrcMAC = 6;
    private const int EthType = 12;

    private readonly Span<byte> _b = b;

    public static implicit operator Ethernet(Span<byte> b) => new(b);

    public static implicit operator Ethernet(byte[] b) => new(b);

    /// <summary>The underlying bytes.</summary>
    public Span<byte> AsSpan() => _b;

    public LinkAddress SourceAddress() => new(_b.Slice(SrcMAC, Header.EthernetAddressSize));

    public LinkAddress DestinationAddress() => new(_b.Slice(DstMAC, Header.EthernetAddressSize));

    public NetworkProtocolNumber Type() => (NetworkProtocolNumber)BinaryPrimitives.ReadUInt16BigEndian(_b[EthType..]);

    /// <summary>Encodes the header. Link addresses longer than 6 bytes are truncated; shorter ones leave the rest unchanged.</summary>
    public void Encode(in EthernetFields e)
    {
        BinaryPrimitives.WriteUInt16BigEndian(_b[EthType..], (ushort)e.Type);
        Copy(_b.Slice(SrcMAC, Header.EthernetAddressSize), e.SrcAddr.AsSpan());
        Copy(_b.Slice(DstMAC, Header.EthernetAddressSize), e.DstAddr.AsSpan());
    }

    /// <summary>Go copy: copies min(len(dst), len(src)) bytes.</summary>
    internal static int Copy(Span<byte> dst, ReadOnlySpan<byte> src)
    {
        int n = Math.Min(dst.Length, src.Length);
        src[..n].CopyTo(dst);
        return n;
    }
}

/// <summary>An ARP hardware type.</summary>
public enum ARPHardwareType : ushort
{
    /// <summary>Not a valid hardware type; the absence of one.</summary>
    ARPHardwareNone = 0,

    /// <summary>Ethernet (10 Mb).</summary>
    ARPHardwareEther = 1,

    /// <summary>The loopback device.</summary>
    ARPHardwareLoopback = 2,
}

/// <summary>An ARP opcode.</summary>
public enum ARPOp : ushort
{
    ARPRequest = 1,
    ARPReply = 2,
}

/// <summary>An ARP packet view for IPv4 over Ethernet (header.ARP).</summary>
public readonly ref struct ARP(Span<byte> b)
{
    private const int HTypeOffset = 0;
    private const int ProtocolOffset = 2;
    private const int HaAddressSizeOffset = 4;
    private const int ProtoAddressSizeOffset = 5;
    private const int OpCodeOffset = 6;
    private const int SenderHAAddressOffset = 8;
    private const int SenderProtocolAddressOffset = SenderHAAddressOffset + Header.EthernetAddressSize;
    private const int TargetHAAddressOffset = SenderProtocolAddressOffset + Header.IPv4AddressSize;
    private const int TargetProtocolAddressOffset = TargetHAAddressOffset + Header.EthernetAddressSize;

    private readonly Span<byte> _b = b;

    public static implicit operator ARP(Span<byte> b) => new(b);

    public static implicit operator ARP(byte[] b) => new(b);

    public Span<byte> AsSpan() => _b;

    private ARPHardwareType HardwareAddressType() => (ARPHardwareType)BinaryPrimitives.ReadUInt16BigEndian(_b[HTypeOffset..]);

    private ushort ProtocolAddressSpace() => BinaryPrimitives.ReadUInt16BigEndian(_b[ProtocolOffset..]);

    private int HardwareAddressSize() => _b[HaAddressSizeOffset];

    private int ProtocolAddressSize() => _b[ProtoAddressSizeOffset];

    /// <summary>The ARP opcode.</summary>
    public ARPOp Op() => (ARPOp)BinaryPrimitives.ReadUInt16BigEndian(_b[OpCodeOffset..]);

    public void SetOp(ARPOp op) => BinaryPrimitives.WriteUInt16BigEndian(_b[OpCodeOffset..], (ushort)op);

    /// <summary>Configures the packet for IPv4 over Ethernet.</summary>
    public void SetIPv4OverEthernet()
    {
        BinaryPrimitives.WriteUInt16BigEndian(_b[HTypeOffset..], (ushort)ARPHardwareType.ARPHardwareEther);
        BinaryPrimitives.WriteUInt16BigEndian(_b[ProtocolOffset..], (ushort)Header.IPv4ProtocolNumber);
        _b[HaAddressSizeOffset] = Header.EthernetAddressSize;
        _b[ProtoAddressSizeOffset] = Header.IPv4AddressSize;
    }

    public Span<byte> HardwareAddressSender() => _b[SenderHAAddressOffset..(SenderHAAddressOffset + Header.EthernetAddressSize)];

    public Span<byte> ProtocolAddressSender() => _b[SenderProtocolAddressOffset..(SenderProtocolAddressOffset + Header.IPv4AddressSize)];

    public Span<byte> HardwareAddressTarget() => _b[TargetHAAddressOffset..(TargetHAAddressOffset + Header.EthernetAddressSize)];

    public Span<byte> ProtocolAddressTarget() => _b[TargetProtocolAddressOffset..(TargetProtocolAddressOffset + Header.IPv4AddressSize)];

    /// <summary>Reports whether this is an IPv4-over-Ethernet request or reply.</summary>
    public bool IsValid()
    {
        if (_b.Length < Header.ARPSize)
        {
            return false;
        }
        return HardwareAddressType() == ARPHardwareType.ARPHardwareEther &&
            ProtocolAddressSpace() == (ushort)Header.IPv4ProtocolNumber &&
            HardwareAddressSize() == Header.EthernetAddressSize &&
            ProtocolAddressSize() == Header.IPv4AddressSize;
    }
}

/// <summary>The fields of a GUE header (header.GUEFields).</summary>
public struct GUEFields
{
    /// <summary>The "type" field; only 0 is supported.</summary>
    public byte Type;

    /// <summary>Whether this is a control packet.</summary>
    public bool Control;

    /// <summary>The header length in bytes; at least 4 and a multiple of 4.</summary>
    public byte HeaderLength;

    /// <summary>The encapsulated protocol, or the control type for control packets.</summary>
    public byte Protocol;
}

/// <summary>A Generic UDP Encapsulation header view (header.GUE).</summary>
public readonly ref struct GUE(Span<byte> b)
{
    private readonly Span<byte> _b = b;

    public static implicit operator GUE(Span<byte> b) => new(b);

    public static implicit operator GUE(byte[] b) => new(b);

    public Span<byte> AsSpan() => _b;

    /// <summary>The GUE packet type (top 3 bits of the first byte).</summary>
    public byte TypeAndControl() => (byte)(_b[0] >> 5);

    /// <summary>The total header length in bytes.</summary>
    public byte HeaderLength() => (byte)(4 + 4 * (_b[0] & 0x1f));

    /// <summary>The encapsulated protocol (or control type).</summary>
    public byte Protocol() => _b[1];

    public void Encode(in GUEFields i)
    {
        byte ctl = i.Control ? (byte)(1 << 5) : (byte)0;
        _b[0] = (byte)(ctl | i.Type << 6 | (byte)(i.HeaderLength - 4) / 4);
        _b[1] = i.Protocol;
    }
}

/// <summary>The fields of a virtio net header (header.VirtioNetHeaderFields).</summary>
public struct VirtioNetHeaderFields
{
    public byte Flags;
    public byte GSOType;
    public ushort HdrLen;
    public ushort GSOSize;
    public ushort CSumStart;
    public ushort CSumOffset;
}

/// <summary>
/// A virtio net header view (header.VirtioNetHeader). As in Go, the getters
/// read big-endian and Encode writes little-endian.
/// </summary>
public readonly ref struct VirtioNetHeader(Span<byte> b)
{
    private const int FlagsOff = 0;
    private const int GsoTypeOff = 1;
    private const int HdrLenOff = 2;
    private const int GsoSizeOff = 4;
    private const int CsumStartOff = 6;
    private const int CsumOffsetOff = 8;

    private readonly Span<byte> _b = b;

    public static implicit operator VirtioNetHeader(Span<byte> b) => new(b);

    public static implicit operator VirtioNetHeader(byte[] b) => new(b);

    public Span<byte> AsSpan() => _b;

    public byte Flags() => _b[FlagsOff];

    public byte GSOType() => _b[GsoTypeOff];

    public ushort HdrLen() => BinaryPrimitives.ReadUInt16BigEndian(_b[HdrLenOff..]);

    public ushort GSOSize() => BinaryPrimitives.ReadUInt16BigEndian(_b[GsoSizeOff..]);

    public ushort CSumStart() => BinaryPrimitives.ReadUInt16BigEndian(_b[CsumStartOff..]);

    public ushort CSumOffset() => BinaryPrimitives.ReadUInt16BigEndian(_b[CsumOffsetOff..]);

    public void Encode(in VirtioNetHeaderFields f)
    {
        _b[FlagsOff] = f.Flags;
        _b[GsoTypeOff] = f.GSOType;
        BinaryPrimitives.WriteUInt16LittleEndian(_b[HdrLenOff..], f.HdrLen);
        BinaryPrimitives.WriteUInt16LittleEndian(_b[GsoSizeOff..], f.GSOSize);
        BinaryPrimitives.WriteUInt16LittleEndian(_b[CsumStartOff..], f.CSumStart);
        BinaryPrimitives.WriteUInt16LittleEndian(_b[CsumOffsetOff..], f.CSumOffset);
    }
}
