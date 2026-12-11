// Port of pkg/tcpip/nftables/nft_payload.go, nft_payload_load.go,
// nft_payload_set.go, nft_meta.go, nft_metaload.go, nft_metaset.go, and
// nft_route.go.

using System.Buffers.Binary;
using Gvx.Abi;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Stack;
using static Gvx.Syserr;
using Hdr = Gvx.Tcpip.Header.Header;
using IPv4View = Gvx.Tcpip.Header.IPv4;
using IPv6View = Gvx.Tcpip.Header.IPv6;

namespace Gvx.Tcpip.Nftables;

/// <summary>Clock readings with Go's nanosecond precision where the clock offers it.</summary>
internal static class NftClock
{
    /// <summary>time.Now().UnixNano(). A ManualClock keeps nanoseconds; other clocks give 100 ns ticks.</summary>
    public static long UnixNano(IClock clock) =>
        clock is ManualClock m ? m.NowNanoseconds() : (clock.Now() - DateTime.UnixEpoch).Ticks * 100;

    /// <summary>The local wall time of the clock, as Go's time.Now() in time.Local.</summary>
    public static DateTime Local(IClock clock)
    {
        DateTime utc = DateTime.SpecifyKind(DateTime.UnixEpoch.AddTicks(UnixNano(clock) / 100), DateTimeKind.Utc);
        return TimeZoneInfo.ConvertTimeFromUtc(utc, ZoneOverride ?? TimeZoneInfo.Local);
    }

    /// <summary>Replaces time.Local for tests; the oracle pins time.Local to UTC.</summary>
    internal static TimeZoneInfo? ZoneOverride;
}

/// <summary>Payload helpers (nft_payload.go).</summary>
internal static class PayloadOps
{
    internal static AnnotatedError? ValidatePayloadBase(ushort b) => b switch
    {
        Linux.NFT_PAYLOAD_LL_HEADER or Linux.NFT_PAYLOAD_NETWORK_HEADER or Linux.NFT_PAYLOAD_TRANSPORT_HEADER => null,
        Linux.NFT_PAYLOAD_INNER_HEADER => NewAnnotatedError(ErrInvalidArgument, "unsupported payload base: Inner Header"),
        Linux.NFT_PAYLOAD_TUN_HEADER => NewAnnotatedError(ErrInvalidArgument, "unsupported payload base: Tunneling Header"),
        _ => NewAnnotatedError(ErrInvalidArgument, $"unknown payload base: {b}"),
    };

    internal static readonly NlaPolicy[] Policy = NftAttrs.Policy(
        (Linux.NFTA_PAYLOAD_SREG, new NlaPolicy((byte)Linux.NLA_U32)),
        (Linux.NFTA_PAYLOAD_DREG, new NlaPolicy((byte)Linux.NLA_U32)),
        (Linux.NFTA_PAYLOAD_BASE, new NlaPolicy((byte)Linux.NLA_U32)),
        (Linux.NFTA_PAYLOAD_OFFSET, new NlaPolicy((byte)Linux.NLA_BE32, NftAttrs.AttrMaxValidator<uint>(255))),
        (Linux.NFTA_PAYLOAD_LEN, new NlaPolicy((byte)Linux.NLA_BE32, NftAttrs.AttrMaxValidator<uint>(255))),
        (Linux.NFTA_PAYLOAD_CSUM_TYPE, new NlaPolicy((byte)Linux.NLA_U32)),
        (Linux.NFTA_PAYLOAD_CSUM_OFFSET, new NlaPolicy((byte)Linux.NLA_BE32, NftAttrs.AttrMaxValidator<uint>(255))),
        (Linux.NFTA_PAYLOAD_CSUM_FLAGS, new NlaPolicy((byte)Linux.NLA_U32)));

    internal static AnnotatedError? InitPayload(Table tab, ExprInfo exprInfo, out Operation? op)
    {
        op = null;
        AnnotatedError? err = NftAttrs.NfParseWithOpts(exprInfo.ExprData, new NfParseOpts { Policy = Policy }, out Dictionary<ushort, BytesView>? attrs);
        if (err is not null)
        {
            return err;
        }
        if (attrs!.ContainsKey(Linux.NFTA_PAYLOAD_SREG))
        {
            if (attrs.ContainsKey(Linux.NFTA_PAYLOAD_DREG))
            {
                return NewAnnotatedError(ErrInvalidArgument, "only one of NFTA_PAYLOAD_SREG and NFTA_PAYLOAD_DREG can be set");
            }
            err = PayloadSet.Init(attrs, out PayloadSet? ps);
            op = ps;
            return err;
        }
        if (attrs.ContainsKey(Linux.NFTA_PAYLOAD_DREG))
        {
            err = PayloadLoad.Init(attrs, out PayloadLoad? pl);
            op = pl;
            return err;
        }
        return NewAnnotatedError(ErrInvalidArgument, "NFTA_PAYLOAD_SREG or NFTA_PAYLOAD_DREG attribute is not found");
    }

    /// <summary>The header bytes the base names, or an empty span (getPayloadBuffer).</summary>
    internal static Span<byte> GetPayloadBuffer(PacketBuffer pkt, ushort b)
    {
        switch (b)
        {
            case Linux.NFT_PAYLOAD_LL_HEADER:
                return pkt.LinkHeader().Slice();
            case Linux.NFT_PAYLOAD_NETWORK_HEADER:
                return pkt.NetworkHeader().Slice();
            case Linux.NFT_PAYLOAD_TRANSPORT_HEADER:
                Span<byte> net = pkt.NetworkHeader().Slice();
                if (net.Length > 0 && pkt.NetworkProtocolNumber == Hdr.IPv4ProtocolNumber)
                {
                    var h = new IPv4View(net);
                    if (h.More() || h.FragmentOffset() != 0)
                    {
                        return default;
                    }
                }
                return pkt.TransportHeader().Slice();
        }
        return default;
    }
}

/// <summary>Loads packet bytes into a register (nftables.payloadLoad).</summary>
public sealed class PayloadLoad : Operation
{
    internal ushort Base;
    internal byte Offset;
    internal int Blen;
    internal int DregIdx;

    internal static AnnotatedError? New(ushort b, byte offset, int blen, byte dreg, out PayloadLoad? op)
    {
        op = null;
        if (Nft.IsVerdictRegister(dreg))
        {
            return NewAnnotatedError(ErrInvalidArgument, "payload load operation does not support verdict register as destination register");
        }
        if (blen > Linux.NFT_REG_SIZE || (blen > Linux.NFT_REG32_SIZE && Nft.Is4ByteRegister(dreg)))
        {
            return NewAnnotatedError(ErrInvalidArgument, $"payload size {blen} is not supported for register {dreg}");
        }
        AnnotatedError? err = PayloadOps.ValidatePayloadBase(b) ?? Nft.RegNumToIdx(dreg, blen, out int dregIdx);
        if (err is not null)
        {
            return err;
        }
        Nft.RegNumToIdx(dreg, blen, out dregIdx);
        op = new PayloadLoad { Base = b, Offset = offset, Blen = blen, DregIdx = dregIdx };
        return null;
    }

    internal override Operation DeepCopy() => (PayloadLoad)MemberwiseClone();

    public override void Evaluate(ref RegisterSet regs, in OpEvalCtx evalCtx)
    {
        Span<byte> payload = PayloadOps.GetPayloadBuffer(evalCtx.Pkt, Base);
        if (payload.Length < Offset + Blen)
        {
            regs.Verdict = new Verdict(NftConsts.VC(Linux.NFT_BREAK));
            return;
        }
        payload.Slice(Offset, Blen).CopyTo(regs.Bytes[DregIdx..]);
    }

    internal static AnnotatedError? Init(Dictionary<ushort, BytesView> attrs, out PayloadLoad? op)
    {
        op = null;
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_PAYLOAD_BASE, attrs, out uint b))
        {
            return NewAnnotatedError(ErrInvalidArgument, "failed to parse NFTA_PAYLOAD_BASE attribute value");
        }
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_PAYLOAD_OFFSET, attrs, out uint offset))
        {
            return NewAnnotatedError(ErrInvalidArgument, "failed to parse NFTA_PAYLOAD_OFFSET attribute value");
        }
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_PAYLOAD_LEN, attrs, out uint blen))
        {
            return NewAnnotatedError(ErrInvalidArgument, "failed to parse NFTA_PAYLOAD_LEN attribute value");
        }
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_PAYLOAD_DREG, attrs, out uint dreg))
        {
            return NewAnnotatedError(ErrInvalidArgument, "failed to parse NFTA_PAYLOAD_DREG attribute value");
        }
        return New((ushort)b, (byte)offset, (int)blen, (byte)dreg, out op);
    }

    public override string GetExprName() => OpType.OpTypePayload.String();

    public override AnnotatedError? Dump(out byte[]? data)
    {
        var m = new NestedAttr();
        m.PutAttr(Linux.NFTA_PAYLOAD_DREG, Nft.FormatRegIdxForDump(DregIdx));
        m.PutAttr(Linux.NFTA_PAYLOAD_BASE, Nlmsg.PutU32(Base));
        m.PutAttr(Linux.NFTA_PAYLOAD_OFFSET, Nlmsg.PutU32(Offset));
        m.PutAttr(Linux.NFTA_PAYLOAD_LEN, Nlmsg.PutU32((uint)Blen));
        data = Nft.Buf(m);
        return null;
    }
}

/// <summary>Writes a register into the packet and fixes checksums (nftables.payloadSet).</summary>
public sealed class PayloadSet : Operation
{
    internal ushort Base;
    internal byte Offset;
    internal int Blen;
    internal int SregIdx;
    internal byte CsumType;
    internal byte CsumOffset;
    internal byte CsumFlags;

    internal static AnnotatedError? New(ushort b, byte offset, byte blen, byte sreg, byte csumType, byte csumOffset, byte csumFlags, out PayloadSet? op)
    {
        op = null;
        if (Nft.IsVerdictRegister(sreg))
        {
            return NewAnnotatedError(ErrInvalidArgument, "payload set operation does not support verdict register as source register");
        }
        if (blen > Linux.NFT_REG_SIZE || (blen > Linux.NFT_REG32_SIZE && Nft.Is4ByteRegister(sreg)))
        {
            return NewAnnotatedError(ErrInvalidArgument, $"payload size {blen} is not supported for register {sreg}");
        }
        AnnotatedError? err = PayloadOps.ValidatePayloadBase(b);
        if (err is not null)
        {
            return err;
        }
        switch (csumType)
        {
            case (byte)Linux.NFT_PAYLOAD_CSUM_NONE:
            case (byte)Linux.NFT_PAYLOAD_CSUM_INET:
                break;
            case (byte)Linux.NFT_PAYLOAD_CSUM_SCTP:
                return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "sctp checksum type not supported");
            default:
                return NewAnnotatedError(ErrInvalidArgument, $"invalid checksum type: {csumType}");
        }
        if ((csumFlags & ~Linux.NFT_PAYLOAD_L4CSUM_PSEUDOHDR) != 0)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"invalid checksum flags: {csumFlags}");
        }
        err = Nft.RegNumToIdx(sreg, blen, out int sregIdx);
        if (err is not null)
        {
            return err;
        }
        op = new PayloadSet { Base = b, Offset = offset, Blen = blen, SregIdx = sregIdx, CsumType = csumType, CsumOffset = csumOffset, CsumFlags = csumFlags };
        return null;
    }

    internal override Operation DeepCopy() => (PayloadSet)MemberwiseClone();

    public override void Evaluate(ref RegisterSet regs, in OpEvalCtx evalCtx)
    {
        PacketBuffer pkt = evalCtx.Pkt;
        Span<byte> payload = PayloadOps.GetPayloadBuffer(pkt, Base);
        int offset = Offset;
        if (payload.Length < offset + Blen)
        {
            regs.Verdict = new Verdict(NftConsts.VC(Linux.NFT_BREAK));
            return;
        }
        ReadOnlySpan<byte> regData = regs.Bytes.Slice(SregIdx, Blen);
        if (regData.SequenceEqual(payload.Slice(offset, Blen)))
        {
            return;
        }
        if (CsumType == Linux.NFT_PAYLOAD_CSUM_INET && CsumOffset + 2 > payload.Length)
        {
            regs.Verdict = new Verdict(NftConsts.VC(Linux.NFT_BREAK));
            return;
        }
        try
        {
            UpdateChecksums(pkt, payload, regData, offset);
        }
        finally
        {
            // Go defers the copy, so the checksums see the old bytes.
            regData.CopyTo(payload.Slice(offset, Blen));
        }
    }

    private void UpdateChecksums(PacketBuffer pkt, Span<byte> payload, ReadOnlySpan<byte> regData, int offset)
    {
        if (CsumType != Linux.NFT_PAYLOAD_CSUM_INET && CsumFlags == 0)
        {
            return;
        }
        int begin = offset;
        int end = offset + Blen;
        if (begin % 2 != 0)
        {
            begin--;
        }
        if (end % 2 != 0 && end != payload.Length)
        {
            end++;
        }
        Span<byte> tempOld = stackalloc byte[end - begin];
        payload[begin..end].CopyTo(tempOld);
        Span<byte> tempNew = stackalloc byte[end - begin];
        tempNew.Clear();
        if (begin != offset)
        {
            tempNew[0] = payload[begin];
        }
        regData.CopyTo(tempNew[(offset - begin)..]);
        if (end != offset + Blen)
        {
            tempNew[^1] = payload[end - 1];
        }
        ushort oldDataCsum = Checksum.Calculate(tempOld, 0);
        ushort newDataCsum = Checksum.Calculate(tempNew, 0);
        if (CsumType == Linux.NFT_PAYLOAD_CSUM_INET)
        {
            ushort oldTotal = BinaryPrimitives.ReadUInt16BigEndian(payload[CsumOffset..]);
            bool updateUDP = Base == Linux.NFT_PAYLOAD_TRANSPORT_HEADER && pkt.TransportProtocolNumber == Hdr.UDPProtocolNumber;
            if (updateUDP && oldTotal == 0)
            {
                return;
            }
            ushort newTotal = Checksum.Combine((ushort)~oldTotal, Checksum.Combine(newDataCsum, (ushort)~oldDataCsum));
            ushort csum = (ushort)~newTotal;
            if (updateUDP && csum == 0)
            {
                csum = 0xFFFF;
            }
            Checksum.Put(payload[CsumOffset..], csum);
        }
        if ((CsumFlags & Linux.NFT_PAYLOAD_L4CSUM_PSEUDOHDR) != 0)
        {
            Span<byte> t = pkt.TransportHeader().Slice();
            if (pkt.TransportProtocolNumber == 0 || t.Length == 0)
            {
                return;
            }
            int csumOff = pkt.TransportProtocolNumber switch
            {
                Hdr.TCPProtocolNumber => 16,
                Hdr.UDPProtocolNumber => 6,
                Hdr.ICMPv4ProtocolNumber or Hdr.ICMPv6ProtocolNumber or Hdr.IGMPProtocolNumber => 2,
                _ => -1,
            };
            if (csumOff < 0)
            {
                return;
            }
            bool isUDP = pkt.TransportProtocolNumber == Hdr.UDPProtocolNumber;
            ushort cur = BinaryPrimitives.ReadUInt16BigEndian(t[csumOff..]);
            if (isUDP && cur == 0)
            {
                return;
            }
            ushort c = (ushort)~Checksum.Combine((ushort)~cur, Checksum.Combine(newDataCsum, (ushort)~oldDataCsum));
            if (isUDP && c == 0)
            {
                c = 0xFFFF;
            }
            Checksum.Put(t[csumOff..], c);
        }
    }

    internal static AnnotatedError? Init(Dictionary<ushort, BytesView> attrs, out PayloadSet? op)
    {
        op = null;
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_PAYLOAD_BASE, attrs, out uint b))
        {
            return NewAnnotatedError(ErrInvalidArgument, "failed to parse NFTA_PAYLOAD_BASE attribute value");
        }
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_PAYLOAD_OFFSET, attrs, out uint offset))
        {
            return NewAnnotatedError(ErrInvalidArgument, "failed to parse NFTA_PAYLOAD_OFFSET attribute value");
        }
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_PAYLOAD_LEN, attrs, out uint blen))
        {
            return NewAnnotatedError(ErrInvalidArgument, "failed to parse NFTA_PAYLOAD_LEN attribute value");
        }
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_PAYLOAD_SREG, attrs, out uint sreg))
        {
            return NewAnnotatedError(ErrInvalidArgument, "failed to parse NFTA_PAYLOAD_SREG attribute value");
        }
        NftAttrs.AttrNetToHostU32(Linux.NFTA_PAYLOAD_CSUM_TYPE, attrs, out uint csumType);
        NftAttrs.AttrNetToHostU32(Linux.NFTA_PAYLOAD_CSUM_OFFSET, attrs, out uint csumOffset);
        NftAttrs.AttrNetToHostU32(Linux.NFTA_PAYLOAD_CSUM_FLAGS, attrs, out uint csumFlags);
        return New((ushort)b, (byte)offset, (byte)blen, (byte)sreg, (byte)csumType, (byte)csumOffset, (byte)csumFlags, out op);
    }

    public override string GetExprName() => OpType.OpTypePayload.String();

    public override AnnotatedError? Dump(out byte[]? data)
    {
        var m = new NestedAttr();
        m.PutAttr(Linux.NFTA_PAYLOAD_SREG, Nft.FormatRegIdxForDump(SregIdx));
        m.PutAttr(Linux.NFTA_PAYLOAD_BASE, Nlmsg.PutU32(Base));
        m.PutAttr(Linux.NFTA_PAYLOAD_OFFSET, Nlmsg.PutU32(Offset));
        m.PutAttr(Linux.NFTA_PAYLOAD_LEN, Nlmsg.PutU32((uint)Blen));
        m.PutAttr(Linux.NFTA_PAYLOAD_CSUM_TYPE, Nlmsg.PutU32(CsumType));
        m.PutAttr(Linux.NFTA_PAYLOAD_CSUM_OFFSET, Nlmsg.PutU32(CsumOffset));
        m.PutAttr(Linux.NFTA_PAYLOAD_CSUM_FLAGS, Nlmsg.PutU32(CsumFlags));
        data = Nft.Buf(m);
        return null;
    }
}

/// <summary>Meta helpers (nft_meta.go).</summary>
internal static class MetaOps
{
    internal static string MetaKeyString(int key) => key switch
    {
        Linux.NFT_META_LEN => "NFT_META_LEN",
        Linux.NFT_META_PROTOCOL => "NFT_META_PROTOCOL",
        Linux.NFT_META_PRIORITY => "NFT_META_PRIORITY",
        Linux.NFT_META_MARK => "NFT_META_MARK",
        Linux.NFT_META_IIF => "NFT_META_IIF",
        Linux.NFT_META_OIF => "NFT_META_OIF",
        Linux.NFT_META_IIFNAME => "NFT_META_IIFNAME",
        Linux.NFT_META_OIFNAME => "NFT_META_OIFNAME",
        Linux.NFT_META_IIFTYPE => "NFT_META_IIFTYPE",
        Linux.NFT_META_OIFTYPE => "NFT_META_OIFTYPE",
        Linux.NFT_META_SKUID => "NFT_META_SKUID",
        Linux.NFT_META_SKGID => "NFT_META_SKGID",
        Linux.NFT_META_NFTRACE => "NFT_META_NFTRACE",
        Linux.NFT_META_RTCLASSID => "NFT_META_RTCLASSID",
        Linux.NFT_META_SECMARK => "NFT_META_SECMARK",
        Linux.NFT_META_NFPROTO => "NFT_META_NFPROTO",
        Linux.NFT_META_L4PROTO => "NFT_META_L4PROTO",
        Linux.NFT_META_BRI_IIFNAME => "NFT_META_BRI_IIFNAME",
        Linux.NFT_META_BRI_OIFNAME => "NFT_META_BRI_OIFNAME",
        Linux.NFT_META_PKTTYPE => "NFT_META_PKTTYPE",
        Linux.NFT_META_CPU => "NFT_META_CPU",
        Linux.NFT_META_IIFGROUP => "NFT_META_IIFGROUP",
        Linux.NFT_META_OIFGROUP => "NFT_META_OIFGROUP",
        Linux.NFT_META_CGROUP => "NFT_META_CGROUP",
        Linux.NFT_META_PRANDOM => "NFT_META_PRANDOM",
        Linux.NFT_META_SECPATH => "NFT_META_SECPATH",
        Linux.NFT_META_IIFKIND => "NFT_META_IIFKIND",
        Linux.NFT_META_OIFKIND => "NFT_META_OIFKIND",
        Linux.NFT_META_BRI_IIFPVID => "NFT_META_BRI_IIFPVID",
        Linux.NFT_META_BRI_IIFVPROTO => "NFT_META_BRI_IIFVPROTO",
        Linux.NFT_META_TIME_NS => "NFT_META_TIME_NS",
        Linux.NFT_META_TIME_DAY => "NFT_META_TIME_DAY",
        Linux.NFT_META_TIME_HOUR => "NFT_META_TIME_HOUR",
        Linux.NFT_META_SDIF => "NFT_META_SDIF",
        Linux.NFT_META_SDIFNAME => "NFT_META_SDIFNAME",
        Linux.NFT_META_BRI_BROUTE => "NFT_META_BRI_BROUTE",
        _ => throw new InvalidOperationException($"invalid meta key: {key}"),
    };

    /// <summary>The data length of a supported key, or 0 (metaDataLengths).</summary>
    internal static int MetaDataLength(int key) => key switch
    {
        Linux.NFT_META_LEN => 4,
        Linux.NFT_META_PROTOCOL => 2,
        Linux.NFT_META_NFPROTO => 1,
        Linux.NFT_META_L4PROTO => 1,
        Linux.NFT_META_SKUID => 4,
        Linux.NFT_META_SKGID => 4,
        Linux.NFT_META_MARK => 4,
        Linux.NFT_META_RTCLASSID => 4,
        Linux.NFT_META_PKTTYPE => 1,
        Linux.NFT_META_PRANDOM => 4,
        Linux.NFT_META_TIME_NS => 8,
        Linux.NFT_META_TIME_DAY => 1,
        Linux.NFT_META_TIME_HOUR => 4,
        Linux.NFT_META_OIF => 4,
        Linux.NFT_META_OIFNAME => Linux.IFNAMSIZ,
        Linux.NFT_META_IIFNAME => Linux.IFNAMSIZ,
        _ => 0,
    };

    internal static AnnotatedError? ValidateMetaKey(int key) => MetaDataLength(key) != 0
        ? null
        : NewAnnotatedError(ErrInvalidArgument, $"meta key {MetaKeyString(key)} is not supported");

    private static readonly NlaPolicy[] s_policy = NftAttrs.Policy(
        (Linux.NFTA_META_DREG, new NlaPolicy((byte)Linux.NLA_U32)),
        (Linux.NFTA_META_KEY, new NlaPolicy((byte)Linux.NLA_BE32, NftAttrs.AttrMaxValidator<uint>(255))),
        (Linux.NFTA_META_SREG, new NlaPolicy((byte)Linux.NLA_U32)));

    internal static AnnotatedError? InitMeta(Table tab, ExprInfo exprInfo, out Operation? op)
    {
        op = null;
        AnnotatedError? err = NftAttrs.NfParseWithOpts(exprInfo.ExprData, new NfParseOpts { Policy = s_policy }, out Dictionary<ushort, BytesView>? attrs);
        if (err is not null)
        {
            return err;
        }
        if (attrs!.ContainsKey(Linux.NFTA_META_SREG))
        {
            if (attrs.ContainsKey(Linux.NFTA_META_DREG))
            {
                return NewAnnotatedError(ErrInvalidArgument, "Nftables: Only one of NFTA_PAYLOAD_SREG and NFTA_PAYLOAD_DREG should be set");
            }
            err = MetaSet.Init(attrs, out MetaSet? ms);
            op = ms;
            return err;
        }
        if (attrs.ContainsKey(Linux.NFTA_META_DREG))
        {
            err = MetaLoad.Init(attrs, out MetaLoad? ml);
            op = ml;
            return err;
        }
        return NewAnnotatedError(ErrInvalidArgument, "Nftables: NFTA_PAYLOAD_SREG or NFTA_PAYLOAD_DREG attribute is not found");
    }
}

/// <summary>Loads packet metadata into a register (nftables.metaLoad).</summary>
public sealed class MetaLoad : Operation
{
    internal int Key;
    internal int DregIdx;

    internal static AnnotatedError? New(int key, byte dreg, out MetaLoad? op)
    {
        op = null;
        if (Nft.IsVerdictRegister(dreg))
        {
            return NewAnnotatedError(ErrInvalidArgument, "meta load operation does not support verdict register as destination register");
        }
        AnnotatedError? err = MetaOps.ValidateMetaKey(key);
        if (err is not null)
        {
            return err;
        }
        int blen = MetaOps.MetaDataLength(key);
        if (blen > 4 && !Nft.Is16ByteRegister(dreg))
        {
            return NewAnnotatedError(ErrInvalidArgument, $"meta load operation cannot use 4-byte register as destination for key {MetaOps.MetaKeyString(key)}");
        }
        err = Nft.RegNumToIdx(dreg, blen, out int dregIdx);
        if (err is not null)
        {
            return err;
        }
        op = new MetaLoad { Key = key, DregIdx = dregIdx };
        return null;
    }

    internal override Operation DeepCopy() => (MetaLoad)MemberwiseClone();

    private static void CopyName(Span<byte> dst, string name)
    {
        dst[..Linux.IFNAMSIZ].Clear();
        // Go copies the whole name, even past IFNAMSIZ.
        int n = System.Text.Encoding.UTF8.GetByteCount(name);
        Span<byte> b = n <= 64 ? stackalloc byte[n] : new byte[n];
        System.Text.Encoding.UTF8.GetBytes(name, b);
        b[..Math.Min(b.Length, dst.Length)].CopyTo(dst);
    }

    public override void Evaluate(ref RegisterSet regs, in OpEvalCtx evalCtx)
    {
        Span<byte> target = stackalloc byte[8];
        int tlen = -1;
        PacketBuffer pkt = evalCtx.Pkt;
        Span<byte> dst = regs.Bytes[DregIdx..];
        switch (Key)
        {
            case Linux.NFT_META_LEN:
                BinaryPrimitives.WriteUInt32LittleEndian(target, (uint)pkt.Size());
                tlen = 4;
                break;
            case Linux.NFT_META_PROTOCOL:
                if (pkt.NetworkHeader().Slice().IsEmpty)
                {
                    break;
                }
                BinaryPrimitives.WriteUInt16BigEndian(target, (ushort)pkt.NetworkProtocolNumber);
                tlen = 2;
                break;
            case Linux.NFT_META_NFPROTO:
                target[0] = pkt.NetworkProtocolNumber switch
                {
                    Hdr.IPv4ProtocolNumber => (byte)Linux.NFPROTO_IPV4,
                    Hdr.IPv6ProtocolNumber => (byte)Linux.NFPROTO_IPV6,
                    _ => Nft.AfProtocol(evalCtx.Rule!.Chain!.GetAddressFamily()),
                };
                tlen = 1;
                break;
            case Linux.NFT_META_L4PROTO:
                if (pkt.TransportProtocolNumber == 0)
                {
                    break;
                }
                target[0] = (byte)pkt.TransportProtocolNumber;
                tlen = 1;
                break;
            case Linux.NFT_META_SKUID:
                if (pkt.Owner is null)
                {
                    break;
                }
                BinaryPrimitives.WriteUInt32LittleEndian(target, pkt.Owner.KUID());
                tlen = 4;
                break;
            case Linux.NFT_META_SKGID:
                if (pkt.Owner is null)
                {
                    break;
                }
                BinaryPrimitives.WriteUInt32LittleEndian(target, pkt.Owner.KGID());
                tlen = 4;
                break;
            case Linux.NFT_META_MARK:
                BinaryPrimitives.WriteUInt32LittleEndian(target, pkt.Mark);
                tlen = 4;
                break;
            case Linux.NFT_META_RTCLASSID:
                if (pkt.NetworkProtocolNumber != Hdr.IPv6ProtocolNumber)
                {
                    break;
                }
                if (!pkt.NetworkHeader().Slice().IsEmpty)
                {
                    (byte tos, _) = new IPv6View(pkt.NetworkHeader().Slice()).TOS();
                    BinaryPrimitives.WriteUInt32LittleEndian(target, tos);
                    tlen = 4;
                }
                break;
            case Linux.NFT_META_PKTTYPE:
                target[0] = (byte)pkt.PktType;
                tlen = 1;
                break;
            case Linux.NFT_META_PRANDOM:
                BinaryPrimitives.WriteUInt32BigEndian(target, evalCtx.Rule!.Chain!.Table!.AfFilter!.NftState.Rng.Uint32());
                tlen = 4;
                break;
            case Linux.NFT_META_TIME_NS:
                BinaryPrimitives.WriteUInt64LittleEndian(target, (ulong)NftClock.UnixNano(evalCtx.Rule!.Chain!.Table!.AfFilter!.NftState.Clock));
                tlen = 8;
                break;
            case Linux.NFT_META_TIME_DAY:
                target[0] = (byte)NftClock.Local(evalCtx.Rule!.Chain!.Table!.AfFilter!.NftState.Clock).DayOfWeek;
                tlen = 1;
                break;
            case Linux.NFT_META_TIME_HOUR:
            {
                DateTime now = NftClock.Local(evalCtx.Rule!.Chain!.Table!.AfFilter!.NftState.Clock);
                BinaryPrimitives.WriteUInt32LittleEndian(target, (uint)((now.Hour * 3600) + (now.Minute * 60) + now.Second));
                tlen = 4;
                break;
            }
            case Linux.NFT_META_OIF:
                BinaryPrimitives.WriteUInt32LittleEndian(target, (uint)evalCtx.OutNICID);
                tlen = 4;
                break;
            case Linux.NFT_META_OIFNAME:
                dst[..Linux.IFNAMSIZ].Clear();
                if (evalCtx.OutNICID != 0)
                {
                    CopyName(dst, evalCtx.NftState.Stack!.FindNICNameFromID(evalCtx.OutNICID));
                }
                return;
            case Linux.NFT_META_IIFNAME:
                CopyName(dst, evalCtx.NftState.Stack!.FindNICNameFromID(pkt.InputNICID));
                return;
        }
        if (tlen < 0)
        {
            regs.Verdict = new Verdict(NftConsts.VC(Linux.NFT_BREAK));
            return;
        }
        int blen = MetaOps.MetaDataLength(Key);
        int rem = blen % 4;
        if (rem != 0)
        {
            dst.Slice(blen, 4 - rem).Clear();
        }
        target[..tlen].CopyTo(dst);
    }

    public override string GetExprName() => OpType.OpTypeMeta.String();

    public override AnnotatedError? Dump(out byte[]? data)
    {
        var m = new NestedAttr();
        m.PutAttr(Linux.NFTA_META_KEY, Nlmsg.PutU32((uint)Key));
        m.PutAttr(Linux.NFTA_META_DREG, Nft.FormatRegIdxForDump(DregIdx));
        data = Nft.Buf(m);
        return null;
    }

    internal static AnnotatedError? Init(Dictionary<ushort, BytesView> attrs, out MetaLoad? op)
    {
        op = null;
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_META_KEY, attrs, out uint key))
        {
            return NewAnnotatedError(ErrInvalidArgument, "Nftables: Failed to parse NFTA_META_KEY attribute");
        }
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_META_DREG, attrs, out uint reg))
        {
            return NewAnnotatedError(ErrInvalidArgument, "Nftables: Failed to parse NFTA_META_DREG attribute");
        }
        return New((int)key, (byte)reg, out op);
    }
}

/// <summary>Sets packet metadata from a register (nftables.metaSet).</summary>
public sealed class MetaSet : Operation
{
    internal int Key;
    internal int SregIdx;

    internal static AnnotatedError? New(int key, byte sreg, out MetaSet? op)
    {
        op = null;
        if (Nft.IsVerdictRegister(sreg))
        {
            return NewAnnotatedError(ErrInvalidArgument, "meta set operation does not support verdict register as source register");
        }
        AnnotatedError? err = MetaOps.ValidateMetaKey(key);
        if (err is not null)
        {
            return err;
        }
        switch (key)
        {
            case Linux.NFT_META_PKTTYPE:
                break;
            case Linux.NFT_META_MARK:
            case Linux.NFT_META_PRIORITY:
            case Linux.NFT_META_NFTRACE:
            case Linux.NFT_META_SECMARK:
                return NewAnnotatedError(SyserrNetstack.ErrNotSupported, $"meta key {MetaOps.MetaKeyString(key)} is not supported");
            default:
                return NewAnnotatedError(ErrInvalidArgument, $"meta key {MetaOps.MetaKeyString(key)} is not supported for meta set");
        }
        int blen = MetaOps.MetaDataLength(key);
        if (blen > 4 && !Nft.Is16ByteRegister(sreg))
        {
            return NewAnnotatedError(ErrInvalidArgument, $"meta load operation cannot use 4-byte register as destination for key {MetaOps.MetaKeyString(key)}");
        }
        err = Nft.RegNumToIdx(sreg, blen, out int sregIdx);
        if (err is not null)
        {
            return err;
        }
        op = new MetaSet { Key = key, SregIdx = sregIdx };
        return null;
    }

    internal override Operation DeepCopy() => (MetaSet)MemberwiseClone();

    public override void Evaluate(ref RegisterSet regs, in OpEvalCtx evalCtx)
    {
        ReadOnlySpan<byte> src = regs.Bytes.Slice(SregIdx, MetaOps.MetaDataLength(Key));
        if (Key == Linux.NFT_META_PKTTYPE)
        {
            evalCtx.Pkt.PktType = (PacketType)src[0];
        }
    }

    public override string GetExprName() => OpType.OpTypeMeta.String();

    public override AnnotatedError? Dump(out byte[]? data)
    {
        var m = new NestedAttr();
        m.PutAttr(Linux.NFTA_META_KEY, Nlmsg.PutU32((uint)Key));
        m.PutAttr(Linux.NFTA_META_SREG, Nft.FormatRegIdxForDump(SregIdx));
        data = Nft.Buf(m);
        return null;
    }

    internal static AnnotatedError? Init(Dictionary<ushort, BytesView> attrs, out MetaSet? op)
    {
        op = null;
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_META_KEY, attrs, out uint key))
        {
            return NewAnnotatedError(ErrInvalidArgument, "Nftables: Failed to parse NFTA_META_KEY attribute");
        }
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_META_SREG, attrs, out uint reg))
        {
            return NewAnnotatedError(ErrInvalidArgument, "Nftables: Failed to parse NFTA_META_SREG attribute");
        }
        return New((int)key, (byte)reg, out op);
    }
}

/// <summary>Loads route data into a register (nftables.route).</summary>
public sealed class RouteOp : Operation
{
    internal int Key;
    internal int DregIdx;

    internal static int RouteKeyLength(int key) => key switch
    {
        Linux.NFT_RT_CLASSID => 4,
        Linux.NFT_RT_NEXTHOP4 => 4,
        Linux.NFT_RT_NEXTHOP6 => 16,
        Linux.NFT_RT_TCPMSS => 2,
        Linux.NFT_RT_XFRM => 1,
        _ => throw new IndexOutOfRangeException(),
    };

    internal static AnnotatedError? New(int key, byte dreg, out RouteOp? op)
    {
        op = null;
        if (Nft.IsVerdictRegister(dreg))
        {
            return NewAnnotatedError(ErrInvalidArgument, "route operation does not support verdict register as destination register");
        }
        switch (key)
        {
            case Linux.NFT_RT_NEXTHOP4:
            case Linux.NFT_RT_NEXTHOP6:
            case Linux.NFT_RT_TCPMSS:
                break;
            case Linux.NFT_RT_CLASSID:
                return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "traffic class id not supported");
            case Linux.NFT_RT_XFRM:
                return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "xfrm transformation not supported");
            default:
                return NewAnnotatedError(ErrInvalidArgument, $"unknown route key: {key}");
        }
        AnnotatedError? err = Nft.RegNumToIdx(dreg, RouteKeyLength(key), out int dregIdx);
        if (err is not null)
        {
            return err;
        }
        op = new RouteOp { Key = key, DregIdx = dregIdx };
        return null;
    }

    internal override Operation DeepCopy() => (RouteOp)MemberwiseClone();

    public override void Evaluate(ref RegisterSet regs, in OpEvalCtx evalCtx)
    {
        PacketBuffer pkt = evalCtx.Pkt;
        Span<byte> tcpmss = stackalloc byte[2];
        scoped ReadOnlySpan<byte> target;
        switch (Key)
        {
            case Linux.NFT_RT_NEXTHOP4 when pkt.NetworkProtocolNumber == Hdr.IPv4ProtocolNumber:
            case Linux.NFT_RT_NEXTHOP6 when pkt.NetworkProtocolNumber == Hdr.IPv6ProtocolNumber:
                // Go's AsSlice of a zero address is empty but not nil.
                target = pkt.EgressRoute.NextHop.AsSlice();
                break;
            case Linux.NFT_RT_TCPMSS:
                BinaryPrimitives.WriteUInt16LittleEndian(tcpmss, (ushort)pkt.GSOOptions.MSS);
                target = tcpmss;
                break;
            default:
                regs.Verdict = new Verdict(NftConsts.VC(Linux.NFT_BREAK));
                return;
        }
        int len = RouteKeyLength(Key);
        target[..Math.Min(target.Length, len)].CopyTo(regs.Bytes.Slice(DregIdx, len));
    }

    public override string GetExprName() => OpType.OpTypeRoute.String();

    public override AnnotatedError? Dump(out byte[]? data)
    {
        Log.Warningf($"Nftables: Dumping route operation is not implemented");
        data = null;
        return null;
    }
}
