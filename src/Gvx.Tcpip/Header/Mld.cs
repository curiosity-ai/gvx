// Port of pkg/tcpip/header/mld.go and mldv2.go.

using System.Buffers.Binary;
using Gvx.Tcpip;
using Gvx.Time;

namespace Gvx.Tcpip.Header;

/// <summary>An MLDv2 multicast address record type (RFC 3810 section 5.2.12).</summary>
public enum MLDv2ReportRecordType : long
{
    MLDv2ReportRecordModeIsInclude = 1,
    MLDv2ReportRecordModeIsExclude = 2,
    MLDv2ReportRecordChangeToIncludeMode = 3,
    MLDv2ReportRecordChangeToExcludeMode = 4,
    MLDv2ReportRecordAllowNewSources = 5,
    MLDv2ReportRecordBlockOldSources = 6,
}

/// <summary>The result of MLDv2ReportMulticastAddressRecordIterator.Next.</summary>
public enum MLDv2ReportMulticastAddressRecordIteratorNextDisposition : long
{
    MLDv2ReportMulticastAddressRecordIteratorNextOk = 0,
    MLDv2ReportMulticastAddressRecordIteratorNextDone = 1,
    MLDv2ReportMulticastAddressRecordIteratorNextErrBufferTooShort = 2,
}

public static partial class Header
{
    /// <summary>The minimum size of an MLD message body.</summary>
    public const int MLDMinimumSize = 20;

    /// <summary>The hop limit of all MLD messages (RFC 2710 section 3).</summary>
    public const int MLDHopLimit = 1;

    public const int MLDv2QueryMinimumSize = 24;

    public const int MLDv2ReportMinimumSize = 24;

    /// <summary>ff02::16, the MLDv2 routers group.</summary>
    public static readonly Address MLDv2RoutersAddress = Address.AddrFrom16([0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x16]);

    /// <summary>Decodes an MLDv2 Maximum Response Code (RFC 3810 section 5.1.3).</summary>
    public static Duration MLDv2MaximumResponseDelay(ushort codeRaw)
    {
        long code = codeRaw;
        if (code < 32768)
        {
            return new Duration(code * Duration.MillisecondNs);
        }
        long exp = (code >> 12) & 0b111;
        long mant = code & 0xfff;
        return new Duration(((mant | 0x1000) << (int)(exp + 3)) * Duration.MillisecondNs);
    }

    internal static void CopyIPv6Address(Span<byte> dst, Address src)
    {
        int n = Ethernet.Copy(dst, src.AsSlice());
        if (n != IPv6AddressSize)
        {
            ThrowPanic($"got copy(...) = {n}, want = {IPv6AddressSize}");
        }
    }
}

/// <summary>An MLD message body view (header.MLD).</summary>
public readonly ref struct MLD(Span<byte> b)
{
    private readonly Span<byte> _b = b;

    public static implicit operator MLD(Span<byte> b) => new(b);

    public static implicit operator MLD(byte[] b) => new(b);

    public Span<byte> AsSpan() => _b;

    public Duration MaximumResponseDelay() => new(BinaryPrimitives.ReadUInt16BigEndian(_b) * Duration.MillisecondNs);

    public void SetMaximumResponseDelay(ushort maxRespDelayMS) => BinaryPrimitives.WriteUInt16BigEndian(_b, maxRespDelayMS);

    public Address MulticastAddress() => Address.AddrFrom16Slice(_b.Slice(4, Header.IPv6AddressSize));

    /// <summary>Sets the multicast address. Throws (Go panics) unless 16 bytes are copied.</summary>
    public void SetMulticastAddress(Address multicastAddress)
    {
        int n = Ethernet.Copy(_b[4..], multicastAddress.AsSlice());
        if (n != Header.IPv6AddressSize)
        {
            Header.ThrowPanic($"copied {n} bytes, expected to copy {Header.IPv6AddressSize} bytes");
        }
    }
}

/// <summary>An MLDv2 query view (header.MLDv2Query).</summary>
public readonly ref struct MLDv2Query(Span<byte> b)
{
    private readonly Span<byte> _b = b;

    public static implicit operator MLDv2Query(Span<byte> b) => new(b);

    public static implicit operator MLDv2Query(byte[] b) => new(b);

    public Span<byte> AsSpan() => _b;

    public ushort MaximumResponseCode() => BinaryPrimitives.ReadUInt16BigEndian(_b);

    public Address MulticastAddress() => Address.AddrFrom16Slice(_b.Slice(4, Header.IPv6AddressSize));

    public byte QuerierRobustnessVariable() => (byte)(_b[20] & 0b111);

    public Duration QuerierQueryInterval() => Header.Mldv2AndIGMPv3QuerierQueryCodeToInterval(_b[21]);

    /// <summary>An iterator over the source addresses; false if the buffer is too short.</summary>
    public bool Sources(out AddressIterator it) =>
        Header.MakeAddressIterator(_b[24..], BinaryPrimitives.ReadUInt16BigEndian(_b[22..]), Header.IPv6AddressSize, out it);
}

/// <summary>Serializes an MLDv2 multicast address record (header.MLDv2ReportMulticastAddressRecordSerializer).</summary>
public sealed class MLDv2ReportMulticastAddressRecordSerializer
{
    public MLDv2ReportRecordType RecordType;
    public Address MulticastAddress;
    public Address[]? Sources;

    public int Length() => 20 + (Sources?.Length ?? 0) * Header.IPv6AddressSize;

    public void SerializeInto(Span<byte> b)
    {
        b[0] = (byte)RecordType;
        b[1] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(b[2..], (ushort)(Sources?.Length ?? 0));
        Header.CopyIPv6Address(b[4..], MulticastAddress);
        b = b[20..];
        foreach (Address source in Sources ?? [])
        {
            Header.CopyIPv6Address(b, source);
            b = b[Header.IPv6AddressSize..];
        }
    }
}

/// <summary>Serializes an MLDv2 report body (header.MLDv2ReportSerializer).</summary>
public sealed class MLDv2ReportSerializer
{
    public MLDv2ReportMulticastAddressRecordSerializer[]? Records;

    public int Length()
    {
        int ret = 4;
        foreach (MLDv2ReportMulticastAddressRecordSerializer record in Records ?? [])
        {
            ret += record.Length();
        }
        return ret;
    }

    public void SerializeInto(Span<byte> b)
    {
        BinaryPrimitives.WriteUInt16BigEndian(b, 0);
        BinaryPrimitives.WriteUInt16BigEndian(b[2..], (ushort)(Records?.Length ?? 0));
        b = b[4..];
        foreach (MLDv2ReportMulticastAddressRecordSerializer record in Records ?? [])
        {
            int len = record.Length();
            record.SerializeInto(b[..len]);
            b = b[len..];
        }
    }
}

/// <summary>An MLDv2 multicast address record view (header.MLDv2ReportMulticastAddressRecord).</summary>
public readonly ref struct MLDv2ReportMulticastAddressRecord(Span<byte> b)
{
    private readonly Span<byte> _b = b;

    public Span<byte> AsSpan() => _b;

    public MLDv2ReportRecordType RecordType() => (MLDv2ReportRecordType)_b[0];

    /// <summary>The auxiliary data length in bytes.</summary>
    public long AuxDataLen() => _b[1] * 4;

    internal ushort NumberOfSources() => BinaryPrimitives.ReadUInt16BigEndian(_b[2..]);

    public Address MulticastAddress() => Address.AddrFrom16Slice(_b.Slice(4, Header.IPv6AddressSize));

    /// <summary>An iterator over the sources; false if the record is too short.</summary>
    public bool Sources(out AddressIterator it) =>
        Header.MakeAddressIterator(_b[20..], NumberOfSources(), Header.IPv6AddressSize, out it);
}

/// <summary>An MLDv2 report body view (header.MLDv2Report).</summary>
public readonly ref struct MLDv2Report(Span<byte> b)
{
    private readonly Span<byte> _b = b;

    public static implicit operator MLDv2Report(Span<byte> b) => new(b);

    public static implicit operator MLDv2Report(byte[] b) => new(b);

    public Span<byte> AsSpan() => _b;

    /// <summary>An iterator over the multicast address records.</summary>
    public MLDv2ReportMulticastAddressRecordIterator MulticastAddressRecords() =>
        new(BinaryPrimitives.ReadUInt16BigEndian(_b[2..]), _b[4..]);
}

/// <summary>Iterates over MLDv2 multicast address records (header.MLDv2ReportMulticastAddressRecordIterator).</summary>
public ref struct MLDv2ReportMulticastAddressRecordIterator
{
    private ushort _recordsLeft;
    private Span<byte> _buf;

    internal MLDv2ReportMulticastAddressRecordIterator(ushort recordsLeft, Span<byte> buf)
    {
        _recordsLeft = recordsLeft;
        _buf = buf;
    }

    /// <summary>Returns the next record and whether it is valid, the end, or truncated.</summary>
    public MLDv2ReportMulticastAddressRecordIteratorNextDisposition Next(out MLDv2ReportMulticastAddressRecord record)
    {
        record = default;
        if (_recordsLeft == 0)
        {
            return MLDv2ReportMulticastAddressRecordIteratorNextDisposition.MLDv2ReportMulticastAddressRecordIteratorNextDone;
        }
        if (_buf.Length < 20)
        {
            return MLDv2ReportMulticastAddressRecordIteratorNextDisposition.MLDv2ReportMulticastAddressRecordIteratorNextErrBufferTooShort;
        }
        var hdr = new MLDv2ReportMulticastAddressRecord(_buf);
        int expectedLen = 20 + (int)hdr.AuxDataLen() + hdr.NumberOfSources() * Header.IPv6AddressSize;
        int take = Math.Min(expectedLen, _buf.Length);
        Span<byte> bytes = _buf[..take];
        _buf = _buf[take..];
        if (bytes.Length < expectedLen)
        {
            return MLDv2ReportMulticastAddressRecordIteratorNextDisposition.MLDv2ReportMulticastAddressRecordIteratorNextErrBufferTooShort;
        }
        _recordsLeft--;
        record = new MLDv2ReportMulticastAddressRecord(bytes);
        return MLDv2ReportMulticastAddressRecordIteratorNextDisposition.MLDv2ReportMulticastAddressRecordIteratorNextOk;
    }
}
