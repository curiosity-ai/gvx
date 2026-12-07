// Port of pkg/tcpip/header/igmp.go, igmpv3.go, and mldv2_igmpv3_common.go.

using System.Buffers.Binary;
using Gvx.Tcpip;
using Gvx.Time;
using Xsum = Gvx.Tcpip.Checksum;

namespace Gvx.Tcpip.Header;

/// <summary>An IGMP message type.</summary>
public enum IGMPType : byte
{
    IGMPMembershipQuery = 0x11,
    IGMPv1MembershipReport = 0x12,
    IGMPv2MembershipReport = 0x16,
    IGMPLeaveGroup = 0x17,
    IGMPv3MembershipReport = 0x22,
}

/// <summary>An IGMPv3 group record type (RFC 3376 section 4.2.12).</summary>
public enum IGMPv3ReportRecordType : long
{
    IGMPv3ReportRecordModeIsInclude = 1,
    IGMPv3ReportRecordModeIsExclude = 2,
    IGMPv3ReportRecordChangeToIncludeMode = 3,
    IGMPv3ReportRecordChangeToExcludeMode = 4,
    IGMPv3ReportRecordAllowNewSources = 5,
    IGMPv3ReportRecordBlockOldSources = 6,
}

/// <summary>The result of IGMPv3ReportGroupAddressRecordIterator.Next.</summary>
public enum IGMPv3ReportGroupAddressRecordIteratorNextDisposition : long
{
    IGMPv3ReportGroupAddressRecordIteratorNextOk = 0,
    IGMPv3ReportGroupAddressRecordIteratorNextDone = 1,
    IGMPv3ReportGroupAddressRecordIteratorNextErrBufferTooShort = 2,
}

public static partial class Header
{
    public const int IGMPMinimumSize = 8;
    public const int IGMPQueryMinimumSize = 8;
    public const int IGMPReportMinimumSize = 8;
    public const int IGMPLeaveMessageMinimumSize = 8;

    /// <summary>The TTL of all IGMP messages (RFC 2236 section 2).</summary>
    public const int IGMPTTL = 1;

    public const TransportProtocolNumber IGMPProtocolNumber = (TransportProtocolNumber)2;

    public const int IGMPv3QueryMinimumSize = 12;

    internal const int IgmpChecksumOffset = 2;

    /// <summary>224.0.0.22, the IGMPv3 routers group.</summary>
    public static readonly Address IGMPv3RoutersAddress = Address.AddrFrom4(0xe0, 0x00, 0x00, 0x16);

    /// <summary>The IGMP checksum of h, computed with the checksum field zeroed.</summary>
    public static ushort IGMPCalculateChecksum(IGMP h)
    {
        ushort existingXsum = h.Checksum();
        h.SetChecksum(0);
        ushort xsum = (ushort)~Xsum.Calculate(h.AsSpan(), 0);
        h.SetChecksum(existingXsum);
        return xsum;
    }

    /// <summary>Converts tenths of a second to a duration.</summary>
    public static Duration DecisecondToDuration(ushort ds) => new(ds * Duration.SecondNs / 10);

    /// <summary>Decodes an IGMPv3 Max Resp Code (RFC 3376 section 4.1.1).</summary>
    public static Duration IGMPv3MaximumResponseDelay(byte codeRaw)
    {
        ushort code = codeRaw;
        if (code < 128)
        {
            return DecisecondToDuration(code);
        }
        int exp = (code >> 4) & 0b111;
        int mant = code & 0xf;
        return DecisecondToDuration((ushort)((mant | 0x10) << (exp + 3)));
    }

    /// <summary>Decodes a QQIC field shared by MLDv2 and IGMPv3.</summary>
    internal static Duration Mldv2AndIGMPv3QuerierQueryCodeToInterval(byte code)
    {
        long interval = code;
        if (interval < 128)
        {
            return new Duration(interval * Duration.SecondNs);
        }
        long mant = interval & 0xf;
        long exp = (interval >> 4) & 0b111;
        return new Duration(((mant | 0x10) << (int)(exp + 3)) * Duration.SecondNs);
    }

    /// <summary>An iterator over addresses of addressSize bytes in buf.</summary>
    public static AddressIterator MakeAddressIterator(int addressSize, ReadOnlySpan<byte> buf) => new(addressSize, buf);

    internal static bool MakeAddressIterator(ReadOnlySpan<byte> b, ushort expectedAddresses, int addressSize, out AddressIterator it)
    {
        int expectedLen = expectedAddresses * addressSize;
        if (b.Length < expectedLen)
        {
            it = default;
            return false;
        }
        it = new AddressIterator(addressSize, b[..expectedLen]);
        return true;
    }

    internal static void CopyIPv4Address(Span<byte> dst, Address src)
    {
        Array4 srcBytes = src.As4();
        int n = Ethernet.Copy(dst, srcBytes);
        if (n != IPv4AddressSize)
        {
            ThrowPanic($"got copy(...) = {n}, want = {IPv4AddressSize}");
        }
    }
}

/// <summary>Iterates over fixed-size addresses (header.AddressIterator).</summary>
public ref struct AddressIterator
{
    private readonly int _addressSize;
    private ReadOnlySpan<byte> _buf;

    internal AddressIterator(int addressSize, ReadOnlySpan<byte> buf)
    {
        _addressSize = addressSize;
        _buf = buf;
    }

    /// <summary>Reports whether all addresses were returned.</summary>
    public readonly bool Done() => _buf.Length == 0;

    /// <summary>Returns the next address. Throws (Go panics) if the buffer holds a partial address.</summary>
    public bool Next(out Address addr)
    {
        if (Done())
        {
            addr = default;
            return false;
        }
        int take = Math.Min(_addressSize, _buf.Length);
        ReadOnlySpan<byte> b = _buf[..take];
        _buf = _buf[take..];
        if (b.Length != _addressSize)
        {
            Header.ThrowPanic($"got len(buf.Next({_addressSize})) = {b.Length}, want = {_addressSize}");
        }
        addr = Address.AddrFromSlice(b);
        return true;
    }
}

/// <summary>An IGMP message view (header.IGMP).</summary>
public readonly ref struct IGMP(Span<byte> b) : ITransport
{
    private readonly Span<byte> _b = b;

    public static implicit operator IGMP(Span<byte> b) => new(b);

    public static implicit operator IGMP(byte[] b) => new(b);

    public Span<byte> AsSpan() => _b;

    public IGMPType Type() => (IGMPType)_b[0];

    public void SetType(IGMPType t) => _b[0] = (byte)t;

    /// <summary>The Max Resp Time field as a duration.</summary>
    public Duration MaxRespTime() => Header.DecisecondToDuration(_b[1]);

    public void SetMaxRespTime(byte m) => _b[1] = m;

    public ushort Checksum() => BinaryPrimitives.ReadUInt16BigEndian(_b[Header.IgmpChecksumOffset..]);

    public void SetChecksum(ushort checksum) => BinaryPrimitives.WriteUInt16BigEndian(_b[Header.IgmpChecksumOffset..], checksum);

    public Address GroupAddress() => Address.AddrFrom4Slice(_b.Slice(4, Header.IPv4AddressSize));

    /// <summary>Sets the group address. Throws (Go panics) if fewer than 4 bytes fit.</summary>
    public void SetGroupAddress(Address address)
    {
        Array4 addrBytes = address.As4();
        int n = Ethernet.Copy(_b[4..], addrBytes);
        if (n != Header.IPv4AddressSize)
        {
            Header.ThrowPanic($"copied {n} bytes, expected {Header.IPv4AddressSize}");
        }
    }

    /// <summary>IGMP has no ports; always 0.</summary>
    public ushort SourcePort() => 0;

    /// <summary>IGMP has no ports; always 0.</summary>
    public ushort DestinationPort() => 0;

    /// <summary>IGMP has no ports; does nothing.</summary>
    public void SetSourcePort(ushort port)
    {
    }

    /// <summary>IGMP has no ports; does nothing.</summary>
    public void SetDestinationPort(ushort port)
    {
    }

    /// <summary>IGMP has no payload; returns an empty span (nil in Go).</summary>
    public Span<byte> Payload() => default;
}

/// <summary>An IGMPv3 membership query view (header.IGMPv3Query).</summary>
public readonly ref struct IGMPv3Query(Span<byte> b)
{
    private readonly Span<byte> _b = b;

    public static implicit operator IGMPv3Query(Span<byte> b) => new(b);

    public static implicit operator IGMPv3Query(byte[] b) => new(b);

    public Span<byte> AsSpan() => _b;

    public byte MaximumResponseCode() => _b[1];

    public Address GroupAddress() => Address.AddrFrom4Slice(_b.Slice(4, Header.IPv4AddressSize));

    public byte QuerierRobustnessVariable() => (byte)(_b[8] & 0b111);

    public Duration QuerierQueryInterval() => Header.Mldv2AndIGMPv3QuerierQueryCodeToInterval(_b[9]);

    /// <summary>An iterator over the source addresses; false if the buffer is too short.</summary>
    public bool Sources(out AddressIterator it) =>
        Header.MakeAddressIterator(_b[12..], BinaryPrimitives.ReadUInt16BigEndian(_b[10..]), Header.IPv4AddressSize, out it);
}

/// <summary>Serializes an IGMPv3 group record (header.IGMPv3ReportGroupAddressRecordSerializer).</summary>
public sealed class IGMPv3ReportGroupAddressRecordSerializer
{
    public IGMPv3ReportRecordType RecordType;
    public Address GroupAddress;
    public Address[]? Sources;

    public int Length() => 8 + (Sources?.Length ?? 0) * Header.IPv4AddressSize;

    public void SerializeInto(Span<byte> b)
    {
        b[0] = (byte)RecordType;
        b[1] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(b[2..], (ushort)(Sources?.Length ?? 0));
        Header.CopyIPv4Address(b[4..], GroupAddress);
        b = b[8..];
        foreach (Address source in Sources ?? [])
        {
            Header.CopyIPv4Address(b, source);
            b = b[Header.IPv4AddressSize..];
        }
    }
}

/// <summary>Serializes an IGMPv3 report (header.IGMPv3ReportSerializer).</summary>
public sealed class IGMPv3ReportSerializer
{
    public IGMPv3ReportGroupAddressRecordSerializer[]? Records;

    public int Length()
    {
        int ret = 8;
        foreach (IGMPv3ReportGroupAddressRecordSerializer record in Records ?? [])
        {
            ret += record.Length();
        }
        return ret;
    }

    /// <summary>Writes the report, including its checksum.</summary>
    public void SerializeInto(Span<byte> b)
    {
        b[0] = (byte)IGMPType.IGMPv3MembershipReport;
        b[1] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(b[4..], 0);
        BinaryPrimitives.WriteUInt16BigEndian(b[6..], (ushort)(Records?.Length ?? 0));
        Span<byte> recordsBytes = b[8..];
        foreach (IGMPv3ReportGroupAddressRecordSerializer record in Records ?? [])
        {
            int len = record.Length();
            record.SerializeInto(recordsBytes[..len]);
            recordsBytes = recordsBytes[len..];
        }
        BinaryPrimitives.WriteUInt16BigEndian(b[Header.IgmpChecksumOffset..], Header.IGMPCalculateChecksum(b));
    }
}

/// <summary>An IGMPv3 group record view (header.IGMPv3ReportGroupAddressRecord).</summary>
public readonly ref struct IGMPv3ReportGroupAddressRecord(Span<byte> b)
{
    private readonly Span<byte> _b = b;

    public Span<byte> AsSpan() => _b;

    public IGMPv3ReportRecordType RecordType() => (IGMPv3ReportRecordType)_b[0];

    /// <summary>The auxiliary data length in bytes.</summary>
    public long AuxDataLen() => _b[1] * 4;

    internal ushort NumberOfSources() => BinaryPrimitives.ReadUInt16BigEndian(_b[2..]);

    public Address GroupAddress() => Address.AddrFrom4Slice(_b.Slice(4, Header.IPv4AddressSize));

    /// <summary>An iterator over the sources; false if the record is too short.</summary>
    public bool Sources(out AddressIterator it) =>
        Header.MakeAddressIterator(_b[8..], NumberOfSources(), Header.IPv4AddressSize, out it);
}

/// <summary>An IGMPv3 report view (header.IGMPv3Report).</summary>
public readonly ref struct IGMPv3Report(Span<byte> b)
{
    private readonly Span<byte> _b = b;

    public static implicit operator IGMPv3Report(Span<byte> b) => new(b);

    public static implicit operator IGMPv3Report(byte[] b) => new(b);

    public Span<byte> AsSpan() => _b;

    public ushort Checksum() => BinaryPrimitives.ReadUInt16BigEndian(_b[Header.IgmpChecksumOffset..]);

    /// <summary>An iterator over the group records.</summary>
    public IGMPv3ReportGroupAddressRecordIterator GroupAddressRecords() =>
        new(BinaryPrimitives.ReadUInt16BigEndian(_b[6..]), _b[8..]);
}

/// <summary>Iterates over IGMPv3 group records (header.IGMPv3ReportGroupAddressRecordIterator).</summary>
public ref struct IGMPv3ReportGroupAddressRecordIterator
{
    private ushort _recordsLeft;
    private Span<byte> _buf;

    internal IGMPv3ReportGroupAddressRecordIterator(ushort recordsLeft, Span<byte> buf)
    {
        _recordsLeft = recordsLeft;
        _buf = buf;
    }

    /// <summary>Returns the next record and whether it is valid, the end, or truncated.</summary>
    public IGMPv3ReportGroupAddressRecordIteratorNextDisposition Next(out IGMPv3ReportGroupAddressRecord record)
    {
        record = default;
        if (_recordsLeft == 0)
        {
            return IGMPv3ReportGroupAddressRecordIteratorNextDisposition.IGMPv3ReportGroupAddressRecordIteratorNextDone;
        }
        if (_buf.Length < 8)
        {
            return IGMPv3ReportGroupAddressRecordIteratorNextDisposition.IGMPv3ReportGroupAddressRecordIteratorNextErrBufferTooShort;
        }
        var hdr = new IGMPv3ReportGroupAddressRecord(_buf);
        int expectedLen = 8 + (int)hdr.AuxDataLen() + hdr.NumberOfSources() * Header.IPv4AddressSize;
        // bytes.Buffer.Next consumes what is left when the buffer is short.
        int take = Math.Min(expectedLen, _buf.Length);
        Span<byte> bytes = _buf[..take];
        _buf = _buf[take..];
        if (bytes.Length < expectedLen)
        {
            return IGMPv3ReportGroupAddressRecordIteratorNextDisposition.IGMPv3ReportGroupAddressRecordIteratorNextErrBufferTooShort;
        }
        _recordsLeft--;
        record = new IGMPv3ReportGroupAddressRecord(bytes);
        return IGMPv3ReportGroupAddressRecordIteratorNextDisposition.IGMPv3ReportGroupAddressRecordIteratorNextOk;
    }
}
