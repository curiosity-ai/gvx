// Port of pkg/tcpip/header/tcp.go.

using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using Gvx.Tcpip;
using SeqSize = Gvx.Tcpip.Seqnum.Size;
using SeqValue = Gvx.Tcpip.Seqnum.Value;
using Xsum = Gvx.Tcpip.Checksum;

namespace Gvx.Tcpip.Header;

public static partial class Header
{
    public const int TCPSrcPortOffset = 0;
    public const int TCPDstPortOffset = 2;
    public const int TCPSeqNumOffset = 4;
    public const int TCPAckNumOffset = 8;
    public const int TCPDataOffset = 12;
    public const int TCPFlagsOffset = 13;
    public const int TCPWinSizeOffset = 14;
    public const int TCPChecksumOffset = 16;
    public const int TCPUrgentPtrOffset = 18;

    /// <summary>The maximum window scale (RFC 7323).</summary>
    public const int MaxWndScale = 14;

    /// <summary>The maximum number of SACK blocks in one option.</summary>
    public const int TCPMaxSACKBlocks = 4;

    public const int TCPOptionEOL = 0;
    public const int TCPOptionNOP = 1;
    public const int TCPOptionMSS = 2;
    public const int TCPOptionWS = 3;
    public const int TCPOptionTS = 8;
    public const int TCPOptionSACKPermitted = 4;
    public const int TCPOptionSACK = 5;

    public const int TCPOptionMSSLength = 4;
    public const int TCPOptionTSLength = 10;
    public const int TCPOptionWSLength = 3;
    public const int TCPOptionSackPermittedLength = 2;

    /// <summary>The minimum size of a valid TCP packet.</summary>
    public const int TCPMinimumSize = 20;

    /// <summary>The maximum size of TCP options.</summary>
    public const int TCPOptionsMaximumSize = 40;

    /// <summary>The maximum size of a TCP header.</summary>
    public const int TCPHeaderMaximumSize = TCPMinimumSize + TCPOptionsMaximumSize;

    /// <summary>The maximum size of a TCP header plus the IP header.</summary>
    public const int TCPTotalHeaderMaximumSize = 160;

    /// <summary>The TCP transport protocol number.</summary>
    public const TransportProtocolNumber TCPProtocolNumber = (TransportProtocolNumber)6;

    /// <summary>The minimum acceptable MSS.</summary>
    public const int TCPMinimumMSS = IPv4MaximumHeaderSize + TCPHeaderMaximumSize + MinIPFragmentPayloadSize - IPv4MinimumSize - TCPMinimumSize;

    /// <summary>The minimum MSS used when sending.</summary>
    public const int TCPMinimumSendMSS = TCPOptionsMaximumSize + MinIPFragmentPayloadSize;

    /// <summary>The maximum acceptable MSS.</summary>
    public const int TCPMaximumMSS = 0xffff;

    /// <summary>The default MSS (RFC 1122).</summary>
    public const int TCPDefaultMSS = 536;

    public static readonly TCPFlags TCPFlagFin = new(1 << 0);
    public static readonly TCPFlags TCPFlagSyn = new(1 << 1);
    public static readonly TCPFlags TCPFlagRst = new(1 << 2);
    public static readonly TCPFlags TCPFlagPsh = new(1 << 3);
    public static readonly TCPFlags TCPFlagAck = new(1 << 4);
    public static readonly TCPFlags TCPFlagUrg = new(1 << 5);
    public static readonly TCPFlags TCPFlagEce = new(1 << 6);
    public static readonly TCPFlags TCPFlagCwr = new(1 << 7);

    /// <summary>Parses the options of a SYN or SYN-ACK segment.</summary>
    public static TCPSynOptions ParseSynOptions(ReadOnlySpan<byte> opts, bool isAck)
    {
        int limit = opts.Length;
        var synOpts = new TCPSynOptions { MSS = TCPDefaultMSS, WS = -1 };
        for (int i = 0; i < limit;)
        {
            switch (opts[i])
            {
                case TCPOptionEOL:
                    i = limit;
                    break;
                case TCPOptionNOP:
                    i++;
                    break;
                case TCPOptionMSS:
                {
                    if (i + 4 > limit || opts[i + 1] != 4)
                    {
                        return synOpts;
                    }
                    ushort mss = (ushort)(opts[i + 2] << 8 | opts[i + 3]);
                    if (mss == 0)
                    {
                        return synOpts;
                    }
                    synOpts.MSS = mss < TCPMinimumSendMSS ? (ushort)TCPMinimumSendMSS : mss;
                    i += 4;
                    break;
                }
                case TCPOptionWS:
                {
                    if (i + 3 > limit || opts[i + 1] != 3)
                    {
                        return synOpts;
                    }
                    synOpts.WS = Math.Min((int)opts[i + 2], MaxWndScale);
                    i += 3;
                    break;
                }
                case TCPOptionTS:
                    if (i + 10 > limit || opts[i + 1] != 10)
                    {
                        return synOpts;
                    }
                    synOpts.TSVal = BinaryPrimitives.ReadUInt32BigEndian(opts[(i + 2)..]);
                    if (isAck)
                    {
                        synOpts.TSEcr = BinaryPrimitives.ReadUInt32BigEndian(opts[(i + 6)..]);
                    }
                    synOpts.TS = true;
                    i += 10;
                    break;
                case TCPOptionSACKPermitted:
                    if (i + 2 > limit || opts[i + 1] != 2)
                    {
                        return synOpts;
                    }
                    synOpts.SACKPermitted = true;
                    i += 2;
                    break;
                default:
                {
                    if (i + 2 > limit)
                    {
                        return synOpts;
                    }
                    int l = opts[i + 1];
                    if (l < 2 || i + l > limit)
                    {
                        return synOpts;
                    }
                    i += l;
                    break;
                }
            }
        }
        return synOpts;
    }

    /// <summary>Parses the options of a non-SYN segment: timestamps and SACK blocks.</summary>
    public static TCPOptions ParseTCPOptions(ReadOnlySpan<byte> b)
    {
        TCPOptions opts = default;
        ParseTCPOptions(b, ref opts);
        return opts;
    }

    /// <summary>ParseTCPOptions into an existing value, which is reset first.</summary>
    public static void ParseTCPOptions(ReadOnlySpan<byte> b, ref TCPOptions opts)
    {
        opts = default;
        int limit = b.Length;
        for (int i = 0; i < limit;)
        {
            switch (b[i])
            {
                case TCPOptionEOL:
                    i = limit;
                    break;
                case TCPOptionNOP:
                    i++;
                    break;
                case TCPOptionTS:
                    if (i + 10 > limit || b[i + 1] != 10)
                    {
                        return;
                    }
                    opts.TS = true;
                    opts.TSVal = BinaryPrimitives.ReadUInt32BigEndian(b[(i + 2)..]);
                    opts.TSEcr = BinaryPrimitives.ReadUInt32BigEndian(b[(i + 6)..]);
                    i += 10;
                    break;
                case TCPOptionSACK:
                {
                    if (i + 2 > limit)
                    {
                        return;
                    }
                    int sackOptionLen = b[i + 1];
                    if (i + sackOptionLen > limit || (sackOptionLen - 2) % 8 != 0)
                    {
                        return;
                    }
                    int numBlocks = (sackOptionLen - 2) / 8;
                    opts.SACKBlocks.Reset(numBlocks);
                    for (int j = 0; j < numBlocks; j++)
                    {
                        uint start = BinaryPrimitives.ReadUInt32BigEndian(b[(i + 2 + j * 8)..]);
                        uint end = BinaryPrimitives.ReadUInt32BigEndian(b[(i + 2 + j * 8 + 4)..]);
                        opts.SACKBlocks.Set(j, new SACKBlock((SeqValue)start, (SeqValue)end));
                    }
                    i += sackOptionLen;
                    break;
                }
                default:
                {
                    if (i + 2 > limit)
                    {
                        return;
                    }
                    int l = b[i + 1];
                    if (l < 2 || i + l > limit)
                    {
                        return;
                    }
                    i += l;
                    break;
                }
            }
        }
    }

    /// <summary>Writes an MSS option; returns its length, or 0 if b is too short.</summary>
    public static int EncodeMSSOption(uint mss, Span<byte> b)
    {
        if (b.Length < TCPOptionMSSLength)
        {
            return 0;
        }
        b[0] = TCPOptionMSS;
        b[1] = TCPOptionMSSLength;
        b[2] = (byte)(mss >> 8);
        b[3] = (byte)mss;
        return TCPOptionMSSLength;
    }

    /// <summary>Writes a window scale option; returns its length, or 0 if b is too short.</summary>
    public static int EncodeWSOption(long ws, Span<byte> b)
    {
        if (b.Length < TCPOptionWSLength)
        {
            return 0;
        }
        b[0] = TCPOptionWS;
        b[1] = TCPOptionWSLength;
        b[2] = (byte)ws;
        return b[1];
    }

    /// <summary>Writes a timestamp option; returns its length, or 0 if b is too short.</summary>
    public static int EncodeTSOption(uint tsVal, uint tsEcr, Span<byte> b)
    {
        if (b.Length < TCPOptionTSLength)
        {
            return 0;
        }
        b[0] = TCPOptionTS;
        b[1] = TCPOptionTSLength;
        BinaryPrimitives.WriteUInt32BigEndian(b[2..], tsVal);
        BinaryPrimitives.WriteUInt32BigEndian(b[6..], tsEcr);
        return b[1];
    }

    /// <summary>Writes a SACK-permitted option; returns its length, or 0 if b is too short.</summary>
    public static int EncodeSACKPermittedOption(Span<byte> b)
    {
        if (b.Length < TCPOptionSackPermittedLength)
        {
            return 0;
        }
        b[0] = TCPOptionSACKPermitted;
        b[1] = TCPOptionSackPermittedLength;
        return b[1];
    }

    /// <summary>Writes as many SACK blocks as fit (at most 4); returns the option length.</summary>
    public static int EncodeSACKBlocks(ReadOnlySpan<SACKBlock> sackBlocks, Span<byte> b)
    {
        if (sackBlocks.Length == 0)
        {
            return 0;
        }
        int l = Math.Min(sackBlocks.Length, TCPMaxSACKBlocks);
        // Go integer division truncates toward zero, as C# does.
        int ll = (b.Length - 2) / 8;
        if (ll < l)
        {
            l = ll;
        }
        if (l == 0)
        {
            return 0;
        }
        b[0] = TCPOptionSACK;
        b[1] = (byte)(l * 8 + 2);
        for (int i = 0; i < l; i++)
        {
            BinaryPrimitives.WriteUInt32BigEndian(b[(i * 8 + 2)..], (uint)sackBlocks[i].Start);
            BinaryPrimitives.WriteUInt32BigEndian(b[(i * 8 + 6)..], (uint)sackBlocks[i].End);
        }
        return b[1];
    }

    /// <summary>Writes a NOP option; returns 1, or 0 if b is empty.</summary>
    public static int EncodeNOP(Span<byte> b)
    {
        if (b.Length == 0)
        {
            return 0;
        }
        b[0] = TCPOptionNOP;
        return 1;
    }

    /// <summary>Pads options from offset to a multiple of 4 with NOPs; returns the padding added.</summary>
    public static int AddTCPOptionPadding(Span<byte> options, int offset)
    {
        int paddingToAdd = -offset & 3;
        for (int i = offset; i < offset + paddingToAdd; i++)
        {
            options[i] = TCPOptionNOP;
        }
        return paddingToAdd;
    }

    /// <summary>Reports whether a segment is acceptable in the receive window (RFC 793 page 69).</summary>
    public static bool Acceptable(SeqValue segSeq, SeqSize segLen, SeqValue rcvNxt, SeqValue rcvAcc)
    {
        if (rcvNxt == rcvAcc)
        {
            return segLen == (SeqSize)0 && segSeq == rcvNxt;
        }
        if (segLen == (SeqSize)0)
        {
            return segSeq.InRange(rcvNxt, rcvAcc.Add((SeqSize)1));
        }
        return rcvNxt.LessThan(segSeq.Add(segLen)) && segSeq.LessThanEq(rcvAcc);
    }

    /// <summary>
    /// Validates the header and, unless skipped, the checksum. payloadChecksum
    /// runs only when the checksum is checked.
    /// </summary>
    public static (ushort Csum, bool CsumValid, bool Ok) TCPValid(TCP hdr, Func<ushort> payloadChecksum, ushort payloadSize, Address srcAddr, Address dstAddr, bool skipChecksumValidation)
    {
        int offset = hdr.DataOffset();
        if (offset < TCPMinimumSize || offset > hdr.AsSpan().Length)
        {
            return (0, false, false);
        }
        if (skipChecksumValidation)
        {
            return (0, true, true);
        }
        ushort csum = hdr.Checksum();
        return (csum, hdr.IsChecksumValid(srcAddr, dstAddr, payloadChecksum(), payloadSize), true);
    }
}

/// <summary>TCP header flags (header.TCPFlags).</summary>
public readonly struct TCPFlags(byte value) : IEquatable<TCPFlags>
{
    /// <summary>The raw flag bits.</summary>
    public readonly byte Value = value;

    public static explicit operator TCPFlags(byte v) => new(v);

    public static explicit operator byte(TCPFlags f) => f.Value;

    public static TCPFlags operator |(TCPFlags a, TCPFlags b) => new((byte)(a.Value | b.Value));

    public static TCPFlags operator &(TCPFlags a, TCPFlags b) => new((byte)(a.Value & b.Value));

    public static TCPFlags operator ^(TCPFlags a, TCPFlags b) => new((byte)(a.Value ^ b.Value));

    public static TCPFlags operator ~(TCPFlags a) => new((byte)~a.Value);

    public static bool operator ==(TCPFlags a, TCPFlags b) => a.Value == b.Value;

    public static bool operator !=(TCPFlags a, TCPFlags b) => a.Value != b.Value;

    /// <summary>Reports whether any flag in o is set.</summary>
    public bool Intersects(TCPFlags o) => (Value & o.Value) != 0;

    /// <summary>Reports whether all flags in o are set.</summary>
    public bool Contains(TCPFlags o) => (Value & o.Value) == o.Value;

    public bool Equals(TCPFlags other) => Value == other.Value;

    public override bool Equals(object? obj) => obj is TCPFlags f && f.Value == Value;

    public override int GetHashCode() => Value;

    /// <summary>"FSRPAUEC" with a space for each unset flag.</summary>
    public override string ToString() => string.Create(8, Value, static (span, v) =>
    {
        ReadOnlySpan<char> all = "FSRPAUEC";
        for (int i = 0; i < 8; i++)
        {
            span[i] = (v & (1 << i)) == 0 ? ' ' : all[i];
        }
    });
}

/// <summary>The fields of a TCP header (header.TCPFields).</summary>
public struct TCPFields
{
    public ushort SrcPort;
    public ushort DstPort;
    public uint SeqNum;
    public uint AckNum;

    /// <summary>The header length in bytes.</summary>
    public byte DataOffset;
    public TCPFlags Flags;
    public ushort WindowSize;
    public ushort Checksum;
    public ushort UrgentPointer;
}

/// <summary>The options of a SYN segment (header.TCPSynOptions).</summary>
public struct TCPSynOptions
{
    public ushort MSS;

    /// <summary>The window scale, or -1 if absent.</summary>
    public long WS;
    public bool TS;
    public uint TSVal;
    public uint TSEcr;
    public bool SACKPermitted;
    public TCPFlags Flags;
}

/// <summary>A SACK block (header.SACKBlock).</summary>
public record struct SACKBlock(SeqValue Start, SeqValue End)
{
    /// <summary>Reports whether b lies within r.</summary>
    public readonly bool Contains(SACKBlock b) => Start.LessThanEq(b.Start) && b.End.LessThanEq(End);
}

/// <summary>Four inline SACK blocks.</summary>
[InlineArray(Header.TCPMaxSACKBlocks)]
public struct SACKBlockArray4
{
    private SACKBlock _e0;
}

/// <summary>
/// A Go []SACKBlock that keeps the nil versus empty distinction. Up to four
/// blocks live inline; more spill to a heap array.
/// </summary>
public struct SACKBlockList
{
    private SACKBlockArray4 _inline;
    private SACKBlock[]? _heap;
    private int _countPlusOne;

    /// <summary>Reports whether the Go slice is nil.</summary>
    public readonly bool IsNil => _countPlusOne == 0;

    /// <summary>The number of blocks.</summary>
    public readonly int Count => _countPlusOne == 0 ? 0 : _countPlusOne - 1;

    /// <summary>The blocks.</summary>
    [UnscopedRef]
    public ReadOnlySpan<SACKBlock> AsSpan() => _heap is not null ? _heap.AsSpan(0, Count) : ((ReadOnlySpan<SACKBlock>)_inline)[..Count];

    public readonly SACKBlock this[int i] => _heap is not null ? _heap[..Count][i] : ((ReadOnlySpan<SACKBlock>)_inline)[..Count][i];

    /// <summary>A copy of the blocks, or null for a nil slice.</summary>
    public readonly SACKBlock[]? ToArray()
    {
        if (IsNil)
        {
            return null;
        }
        var a = new SACKBlock[Count];
        for (int i = 0; i < a.Length; i++)
        {
            a[i] = this[i];
        }
        return a;
    }

    internal void Reset(int count)
    {
        _countPlusOne = count + 1;
        _heap = count > Header.TCPMaxSACKBlocks ? new SACKBlock[count] : null;
    }

    internal void Set(int i, SACKBlock b)
    {
        if (_heap is not null)
        {
            _heap[i] = b;
        }
        else
        {
            _inline[i] = b;
        }
    }
}

/// <summary>The parsed options of a non-SYN segment (header.TCPOptions).</summary>
public struct TCPOptions
{
    public bool TS;
    public uint TSVal;
    public uint TSEcr;

    /// <summary>The blocks of the last SACK option, or nil if there was none.</summary>
    public SACKBlockList SACKBlocks;
}

/// <summary>A TCP header view (header.TCP).</summary>
public readonly ref struct TCP(Span<byte> b) : IChecksummableTransport
{
    private readonly Span<byte> _b = b;

    public static implicit operator TCP(Span<byte> b) => new(b);

    public static implicit operator TCP(byte[] b) => new(b);

    public Span<byte> AsSpan() => _b;

    public ushort SourcePort() => BinaryPrimitives.ReadUInt16BigEndian(_b);

    public ushort DestinationPort() => BinaryPrimitives.ReadUInt16BigEndian(_b[Header.TCPDstPortOffset..]);

    public uint SequenceNumber() => BinaryPrimitives.ReadUInt32BigEndian(_b[Header.TCPSeqNumOffset..]);

    public uint AckNumber() => BinaryPrimitives.ReadUInt32BigEndian(_b[Header.TCPAckNumOffset..]);

    /// <summary>The header length in bytes.</summary>
    public byte DataOffset() => (byte)((_b[Header.TCPDataOffset] >> 4) * 4);

    public Span<byte> Payload() => _b[DataOffset()..];

    public TCPFlags Flags() => new(_b[Header.TCPFlagsOffset]);

    public ushort WindowSize() => BinaryPrimitives.ReadUInt16BigEndian(_b[Header.TCPWinSizeOffset..]);

    public ushort Checksum() => BinaryPrimitives.ReadUInt16BigEndian(_b[Header.TCPChecksumOffset..]);

    public ushort UrgentPointer() => BinaryPrimitives.ReadUInt16BigEndian(_b[Header.TCPUrgentPtrOffset..]);

    public void SetSourcePort(ushort port) => BinaryPrimitives.WriteUInt16BigEndian(_b, port);

    public void SetDestinationPort(ushort port) => BinaryPrimitives.WriteUInt16BigEndian(_b[Header.TCPDstPortOffset..], port);

    public void SetChecksum(ushort xsum) => Xsum.Put(_b[Header.TCPChecksumOffset..], xsum);

    /// <summary>Sets the data offset from a header length in bytes (uint8 arithmetic).</summary>
    public void SetDataOffset(byte headerLen) => _b[Header.TCPDataOffset] = (byte)((headerLen / 4) << 4);

    public void SetSequenceNumber(uint seqNum) => BinaryPrimitives.WriteUInt32BigEndian(_b[Header.TCPSeqNumOffset..], seqNum);

    public void SetAckNumber(uint ackNum) => BinaryPrimitives.WriteUInt32BigEndian(_b[Header.TCPAckNumOffset..], ackNum);

    public void SetFlags(byte flags) => _b[Header.TCPFlagsOffset] = flags;

    public void SetWindowSize(ushort rcvwnd) => BinaryPrimitives.WriteUInt16BigEndian(_b[Header.TCPWinSizeOffset..], rcvwnd);

    public void SetUrgentPointer(ushort urgentPointer) => BinaryPrimitives.WriteUInt16BigEndian(_b[Header.TCPUrgentPtrOffset..], urgentPointer);

    /// <summary>The checksum of the header bytes, seeded with partialChecksum.</summary>
    public ushort CalculateChecksum(ushort partialChecksum) => Xsum.Calculate(_b[..DataOffset()], partialChecksum);

    /// <summary>Reports whether the checksum over pseudo-header, header, and payload is valid.</summary>
    public bool IsChecksumValid(Address src, Address dst, ushort payloadChecksum, ushort payloadLength)
    {
        ushort xsum = Header.PseudoHeaderChecksum(Header.TCPProtocolNumber, src, dst, (ushort)(DataOffset() + payloadLength));
        xsum = Xsum.Combine(xsum, payloadChecksum);
        return CalculateChecksum(xsum) == 0xffff;
    }

    /// <summary>The options bytes.</summary>
    public Span<byte> Options() => _b[Header.TCPMinimumSize..DataOffset()];

    /// <summary>The parsed options.</summary>
    public TCPOptions ParsedOptions() => Header.ParseTCPOptions(Options());

    private void EncodeSubset(uint seq, uint ack, TCPFlags flags, ushort rcvwnd)
    {
        BinaryPrimitives.WriteUInt32BigEndian(_b[Header.TCPSeqNumOffset..], seq);
        BinaryPrimitives.WriteUInt32BigEndian(_b[Header.TCPAckNumOffset..], ack);
        _b[Header.TCPFlagsOffset] = flags.Value;
        BinaryPrimitives.WriteUInt16BigEndian(_b[Header.TCPWinSizeOffset..], rcvwnd);
    }

    /// <summary>Encodes all header fields.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Encode(in TCPFields t)
    {
        EncodeSubset(t.SeqNum, t.AckNum, t.Flags, t.WindowSize);
        SetSourcePort(t.SrcPort);
        SetDestinationPort(t.DstPort);
        SetDataOffset(t.DataOffset);
        SetChecksum(t.Checksum);
        SetUrgentPointer(t.UrgentPointer);
    }

    /// <summary>Encodes a subset of the fields and finishes a partial checksum.</summary>
    public void EncodePartial(ushort partialChecksum, ushort length, uint seqnum, uint acknum, TCPFlags flags, ushort rcvwnd)
    {
        Span<byte> tmp = stackalloc byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(tmp, length);
        BinaryPrimitives.WriteUInt16BigEndian(tmp[2..], flags.Value);
        ushort xsum = Xsum.Calculate(tmp, partialChecksum);
        EncodeSubset(seqnum, acknum, flags, rcvwnd);
        xsum = Xsum.Calculate(_b.Slice(Header.TCPSeqNumOffset, 8), xsum);
        xsum = Xsum.Calculate(_b.Slice(Header.TCPWinSizeOffset, 2), xsum);
        SetChecksum((ushort)~xsum);
    }

    public void SetSourcePortWithChecksumUpdate(ushort @new)
    {
        ushort old = SourcePort();
        SetSourcePort(@new);
        SetChecksum((ushort)~Header.ChecksumUpdate2ByteAlignedUint16((ushort)~Checksum(), old, @new));
    }

    public void SetDestinationPortWithChecksumUpdate(ushort @new)
    {
        ushort old = DestinationPort();
        SetDestinationPort(@new);
        SetChecksum((ushort)~Header.ChecksumUpdate2ByteAlignedUint16((ushort)~Checksum(), old, @new));
    }

    public void UpdateChecksumPseudoHeaderAddress(Address old, Address @new, bool fullChecksum)
    {
        ushort xsum = Checksum();
        if (fullChecksum)
        {
            xsum = (ushort)~xsum;
        }
        xsum = Header.ChecksumUpdate2ByteAlignedAddress(xsum, old, @new);
        if (fullChecksum)
        {
            xsum = (ushort)~xsum;
        }
        SetChecksum(xsum);
    }
}
