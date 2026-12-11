// Port of pkg/tcpip/header/udp.go.

using System.Buffers.Binary;
using Gvx.Tcpip;
using Xsum = Gvx.Tcpip.Checksum;

namespace Gvx.Tcpip.Header;

public static partial class Header
{
    /// <summary>The largest UDP packet.</summary>
    public const int UDPMaximumPacketSize = 0xffff;

    /// <summary>The minimum size of a valid UDP packet.</summary>
    public const int UDPMinimumSize = 8;

    /// <summary>The maximum size of a UDP packet.</summary>
    public const int UDPMaximumSize = ushort.MaxValue;

    /// <summary>The UDP transport protocol number.</summary>
    public const TransportProtocolNumber UDPProtocolNumber = (TransportProtocolNumber)17;

    /// <summary>
    /// Validates the length field and, unless skipped, the checksum.
    /// payloadChecksum runs only when the checksum is checked.
    /// </summary>
    public static (bool LengthValid, bool CsumValid) UDPValid(UDP hdr, Func<ushort> payloadChecksum, ushort payloadSize, NetworkProtocolNumber netProto, Address srcAddr, Address dstAddr, bool skipChecksumValidation)
    {
        ushort length = hdr.Length();
        // Go adds in uint16, so payloadSize+8 can wrap.
        if (length > (ushort)(payloadSize + UDPMinimumSize) || length < UDPMinimumSize)
        {
            return (false, false);
        }
        if (skipChecksumValidation)
        {
            return (true, true);
        }
        if (netProto == IPv4ProtocolNumber && hdr.Checksum() == 0)
        {
            return (true, true);
        }
        return (true, hdr.IsChecksumValid(srcAddr, dstAddr, payloadChecksum()));
    }

    /// <summary>Maps 0 to 0xffff: a computed UDP checksum of zero is sent as all ones.</summary>
    internal static ushort NormalizeChecksum(ushort xsum) => xsum == 0 ? (ushort)0xFFFF : xsum;
}

/// <summary>The fields of a UDP header (header.UDPFields).</summary>
public struct UDPFields
{
    public ushort SrcPort;
    public ushort DstPort;
    public ushort Length;
    public ushort Checksum;
}

/// <summary>A UDP header view (header.UDP).</summary>
public readonly ref struct UDP(Span<byte> b) : IChecksummableTransport
{
    private readonly Span<byte> _b = b;

    public static implicit operator UDP(Span<byte> b) => new(b);

    public static implicit operator UDP(byte[] b) => new(b);

    public Span<byte> AsSpan() => _b;

    public ushort SourcePort() => BinaryPrimitives.ReadUInt16BigEndian(_b);

    public ushort DestinationPort() => BinaryPrimitives.ReadUInt16BigEndian(_b[2..]);

    public ushort Length() => BinaryPrimitives.ReadUInt16BigEndian(_b[4..]);

    public Span<byte> Payload() => _b[Header.UDPMinimumSize..];

    public ushort Checksum() => BinaryPrimitives.ReadUInt16BigEndian(_b[6..]);

    public void SetSourcePort(ushort port) => BinaryPrimitives.WriteUInt16BigEndian(_b, port);

    public void SetDestinationPort(ushort port) => BinaryPrimitives.WriteUInt16BigEndian(_b[2..], port);

    public void SetChecksum(ushort xsum) => Xsum.Put(_b[6..], xsum);

    public void SetLength(ushort length) => BinaryPrimitives.WriteUInt16BigEndian(_b[4..], length);

    /// <summary>The checksum of the header bytes, seeded with partialChecksum.</summary>
    public ushort CalculateChecksum(ushort partialChecksum) => Xsum.Calculate(_b[..Header.UDPMinimumSize], partialChecksum);

    /// <summary>Reports whether the checksum over pseudo-header, header, and payload is valid.</summary>
    public bool IsChecksumValid(Address src, Address dst, ushort payloadChecksum)
    {
        ushort xsum = Header.PseudoHeaderChecksum(Header.UDPProtocolNumber, dst, src, Length());
        xsum = Xsum.Combine(xsum, payloadChecksum);
        return CalculateChecksum(xsum) == 0xffff;
    }

    /// <summary>Encodes all header fields.</summary>
    public void Encode(in UDPFields u)
    {
        SetSourcePort(u.SrcPort);
        SetDestinationPort(u.DstPort);
        SetLength(u.Length);
        SetChecksum(u.Checksum);
    }

    public void SetSourcePortWithChecksumUpdate(ushort @new)
    {
        if (Checksum() == 0)
        {
            SetSourcePort(@new);
            return;
        }
        ushort old = SourcePort();
        SetSourcePort(@new);
        ushort xsum = (ushort)~Header.ChecksumUpdate2ByteAlignedUint16((ushort)~Checksum(), old, @new);
        SetChecksum(Header.NormalizeChecksum(xsum));
    }

    public void SetDestinationPortWithChecksumUpdate(ushort @new)
    {
        if (Checksum() == 0)
        {
            SetDestinationPort(@new);
            return;
        }
        ushort old = DestinationPort();
        SetDestinationPort(@new);
        ushort xsum = (ushort)~Header.ChecksumUpdate2ByteAlignedUint16((ushort)~Checksum(), old, @new);
        SetChecksum(Header.NormalizeChecksum(xsum));
    }

    public void UpdateChecksumPseudoHeaderAddress(Address old, Address @new, bool fullChecksum)
    {
        if (fullChecksum && Checksum() == 0)
        {
            return;
        }
        ushort xsum = Checksum();
        if (fullChecksum)
        {
            xsum = (ushort)~xsum;
        }
        xsum = Header.ChecksumUpdate2ByteAlignedAddress(xsum, old, @new);
        if (fullChecksum)
        {
            xsum = Header.NormalizeChecksum((ushort)~xsum);
        }
        SetChecksum(xsum);
    }
}
