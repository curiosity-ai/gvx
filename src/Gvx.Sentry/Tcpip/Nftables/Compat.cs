// Port of pkg/tcpip/nftables/nft_xt_match.go, nft_xt_target.go,
// nft_xt_addrtype.go, nft_xt_conntrack.go, nft_xt_masq.go, and
// nft_xt_nat.go: the iptables-nft compat matches and targets.

using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using Gvx.Tcpip.Stack;
using static Gvx.Syserr;
using Hdr = Gvx.Tcpip.Header.Header;
using TcpView = Gvx.Tcpip.Header.TCP;
using UdpView = Gvx.Tcpip.Header.UDP;

namespace Gvx.Tcpip.Nftables;

/// <summary>Compat names and parsers (nftables_compat.go and nft_xt_*.go).</summary>
public static class Compat
{
    public const string TableNameNAT = "nat";
    public const string TargetMASQUERADE = "MASQUERADE";
    public const string TargetSNAT = "SNAT";
    public const string TargetDNAT = "DNAT";
    public const string MatchComment = "comment";
    public const string MatchConntrack = "conntrack";
    public const string MatchAddrtype = "addrtype";
    public const string MatchTCP = "tcp";
    public const string MatchUDP = "udp";

    private const uint TcpudpMaxRevision = 1;

    private static AnnotatedError? LookupTCPUDPRevision(string name, uint rev, AddressFamily family, out uint best)
    {
        best = 0;
        if (family != AddressFamily.IP && family != AddressFamily.IP6)
        {
            return NewAnnotatedError(SyserrNetstack.ErrNoSuchFile, $"{name} match not supported for family {family.String()}");
        }
        if (rev > TcpudpMaxRevision)
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, $"{name} revision {rev} not supported");
        }
        best = TcpudpMaxRevision;
        return null;
    }

    internal static AnnotatedError? LookupCompatMatchRevision(string name, uint rev, AddressFamily family, out uint best)
    {
        best = 0;
        switch (name)
        {
            case MatchComment:
                return rev != 0 ? NewAnnotatedError(ErrProtocolNotSupported, $"comment revision {rev} not supported") : null;
            case MatchAddrtype:
                return AddrtypeMatch.LookupRevision(rev, family, out best);
            case MatchConntrack:
                return CTMatch.LookupRevision(rev, out best);
            case MatchTCP:
            case MatchUDP:
                return LookupTCPUDPRevision(name, rev, family, out best);
            default:
                return NewAnnotatedError(SyserrNetstack.ErrNoSuchFile, $"match extension {name} not supported");
        }
    }

    internal static AnnotatedError? LookupCompatTargetRevision(string name, uint rev, AddressFamily family, out uint best)
    {
        best = 0;
        switch (name)
        {
            case TargetMASQUERADE:
                if (family != AddressFamily.IP && family != AddressFamily.IP6)
                {
                    return NewAnnotatedError(SyserrNetstack.ErrNoSuchFile, $"masquerade target not supported for family {family.String()}");
                }
                return rev != 0 ? NewAnnotatedError(SyserrNetstack.ErrNotSupported, $"masquerade revision {rev} not supported") : null;
            case TargetSNAT:
            case TargetDNAT:
                if (rev == 0 && family != AddressFamily.IP)
                {
                    return NewAnnotatedError(SyserrNetstack.ErrNoSuchFile, $"{name} revision 0 only supported for IPv4");
                }
                if (rev > 2)
                {
                    return NewAnnotatedError(SyserrNetstack.ErrNotSupported, $"{name} revision {rev} not supported");
                }
                best = 2;
                return null;
            default:
                return NewAnnotatedError(SyserrNetstack.ErrNoSuchFile, $"target extension {name} not supported");
        }
    }

    private static readonly NlaPolicy[] s_matchPolicy = NftAttrs.Policy(
        (Linux.NFTA_MATCH_NAME, new NlaPolicy((byte)Linux.NLA_NUL_STRING)),
        (Linux.NFTA_MATCH_REV, new NlaPolicy((byte)Linux.NLA_BE32, NftAttrs.AttrMaxValidator<uint>(255))),
        (Linux.NFTA_MATCH_INFO, new NlaPolicy((byte)Linux.NLA_BINARY)));

    private static readonly NlaPolicy[] s_targetPolicy = NftAttrs.Policy(
        (Linux.NFTA_TARGET_NAME, new NlaPolicy((byte)Linux.NLA_NUL_STRING)),
        (Linux.NFTA_TARGET_REV, new NlaPolicy((byte)Linux.NLA_BE32, NftAttrs.AttrMaxValidator<uint>(255))),
        (Linux.NFTA_TARGET_INFO, new NlaPolicy((byte)Linux.NLA_BINARY)));

    internal static AnnotatedError? InitMatch(Table tab, ExprInfo exprInfo, out Operation? op)
    {
        op = null;
        AnnotatedError? err = NftAttrs.NfParseWithOpts(exprInfo.ExprData, new NfParseOpts { Policy = s_matchPolicy }, out Dictionary<ushort, BytesView>? attrs);
        if (err is not null)
        {
            return err;
        }
        if (!attrs!.TryGetValue(Linux.NFTA_MATCH_NAME, out BytesView nameAttr))
        {
            return NewAnnotatedError(ErrInvalidArgument, "NFTA_MATCH_NAME attribute is not found");
        }
        string name = nameAttr.ToString();
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_MATCH_REV, attrs, out uint rev))
        {
            return NewAnnotatedError(ErrInvalidArgument, "NFTA_MATCH_REV attribute is not found");
        }
        if (!attrs.TryGetValue(Linux.NFTA_MATCH_INFO, out BytesView infoAttr))
        {
            return NewAnnotatedError(ErrInvalidArgument, "NFTA_MATCH_INFO attribute is not found");
        }
        byte[] infoData = infoAttr.Memory.ToArray();
        switch (name)
        {
            case MatchComment:
                if (rev != 0)
                {
                    return NewAnnotatedError(SyserrNetstack.ErrNoSuchFile, $"comment revision {rev} not supported");
                }
                if (infoData.Length != Linux.SizeOfXTCommentInfo)
                {
                    return NewAnnotatedError(ErrInvalidArgument, $"comment info size {infoData.Length}, want {Linux.SizeOfXTCommentInfo}");
                }
                op = new NoopMatch { Name = name, Revision = rev, InfoData = infoData };
                return null;
            case MatchAddrtype:
                err = AddrtypeMatch.Parse(tab, rev, infoData, out AddrtypeMatch? am);
                op = am;
                return err;
            case MatchConntrack:
                err = CTMatch.Parse(rev, infoData, out CTMatch? cm);
                op = cm;
                return err;
            case MatchTCP:
            case MatchUDP:
                if (tab.GetAddressFamily() != AddressFamily.IP && tab.GetAddressFamily() != AddressFamily.IP6)
                {
                    return NewAnnotatedError(SyserrNetstack.ErrNoSuchFile, $"{name} match not supported for address family: {tab.GetAddressFamily().String()}");
                }
                if (rev > TcpudpMaxRevision)
                {
                    return NewAnnotatedError(SyserrNetstack.ErrNoSuchFile, $"{name} revision {rev} not supported");
                }
                op = new NoopMatch { Name = name, Revision = rev, InfoData = infoData };
                return null;
            default:
                return NewAnnotatedError(SyserrNetstack.ErrNoSuchFile, $"match extension {name} not supported");
        }
    }

    internal static AnnotatedError? InitTarget(Table tab, ExprInfo exprInfo, out Operation? op)
    {
        op = null;
        AnnotatedError? err = NftAttrs.NfParseWithOpts(exprInfo.ExprData, new NfParseOpts { Policy = s_targetPolicy }, out Dictionary<ushort, BytesView>? attrs);
        if (err is not null)
        {
            return err;
        }
        if (!attrs!.TryGetValue(Linux.NFTA_TARGET_NAME, out BytesView nameAttr))
        {
            return NewAnnotatedError(ErrInvalidArgument, "NFTA_TARGET_NAME attribute is not found");
        }
        string name = nameAttr.ToString();
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_TARGET_REV, attrs, out uint rev))
        {
            return NewAnnotatedError(ErrInvalidArgument, "NFTA_TARGET_REV attribute is not found");
        }
        if (!attrs.TryGetValue(Linux.NFTA_TARGET_INFO, out BytesView infoAttr))
        {
            return NewAnnotatedError(ErrInvalidArgument, "NFTA_TARGET_INFO attribute is not found");
        }
        byte[] infoData = infoAttr.Memory.ToArray();
        switch (name)
        {
            case TargetMASQUERADE:
                err = MasqTarget.Parse(tab, rev, infoData, out MasqTarget? mt);
                op = mt;
                return err;
            case TargetSNAT:
            case TargetDNAT:
                err = NatTarget.Parse(name, tab, rev, infoData, out NatTarget? nt);
                op = nt;
                return err;
            default:
                return NewAnnotatedError(SyserrNetstack.ErrNoSuchFile, $"target extension {name} not supported");
        }
    }

    internal static byte[]? DumpXt(ushort nameAttr, string name, ushort revAttr, uint revision, ushort infoAttr, byte[] infoData)
    {
        var m = new NestedAttr();
        m.PutAttrString(nameAttr, name);
        m.PutAttr(revAttr, Nlmsg.PutU32(revision));
        if (infoData.Length > 0)
        {
            m.PutAttrBytes(infoAttr, infoData);
        }
        return Nft.Buf(m);
    }

    internal static T Read<T>(byte[] infoData) where T : unmanaged => MemoryMarshal.Read<T>(infoData);
}

/// <summary>A match that always continues (nftables.compatNoopMatch).</summary>
public sealed class NoopMatch : Operation
{
    internal string Name = "";
    internal uint Revision;
    internal byte[] InfoData = [];

    public override void Evaluate(ref RegisterSet regs, in OpEvalCtx evalCtx) =>
        regs.Verdict = new Verdict(NftConsts.VC(Linux.NFT_CONTINUE));

    internal override Operation DeepCopy()
    {
        var c = (NoopMatch)MemberwiseClone();
        c.InfoData = InfoData.ToArray();
        return c;
    }

    public override string GetExprName() => OpType.OpTypeMatch.String();

    public override AnnotatedError? Dump(out byte[]? data)
    {
        data = Compat.DumpXt(Linux.NFTA_MATCH_NAME, Name, Linux.NFTA_MATCH_REV, Revision, Linux.NFTA_MATCH_INFO, InfoData);
        return null;
    }
}

/// <summary>The xt addrtype match (nftables.compatAddrtypeMatch).</summary>
public sealed class AddrtypeMatch : Operation
{
    internal uint Revision;
    internal byte[] InfoData = [];
    internal ushort SourceMask;
    internal ushort DestMask;
    internal bool CheckSrc;
    internal bool InvertSrcMatch;
    internal bool LimitIfaceIn;
    internal bool CheckDst;
    internal bool InvertDstMatch;
    internal bool LimitIfaceOut;

    private bool Match(in OpEvalCtx evalCtx)
    {
        PacketBuffer pkt = evalCtx.Pkt;
        if (!Fib.ValidatePktHeader(pkt) || !Fib.GetSrcDstAddr(pkt, out Address src, out Address dst))
        {
            return false;
        }
        NICID nicID = 0;
        if (LimitIfaceIn)
        {
            nicID = pkt.InputNICID;
        }
        else if (LimitIfaceOut)
        {
            nicID = evalCtx.OutNICID;
        }
        if (CheckSrc)
        {
            ushort t = RouteAddrTypeToXTAddrType(Fib.GetAddrRouteType(pkt.NetworkProtocolNumber, evalCtx.NftState.Stack!, src, nicID, evalCtx.Route));
            if (((t & SourceMask) != 0) == InvertSrcMatch)
            {
                return false;
            }
        }
        if (CheckDst)
        {
            ushort t = RouteAddrTypeToXTAddrType(Fib.GetAddrRouteType(pkt.NetworkProtocolNumber, evalCtx.NftState.Stack!, dst, nicID, evalCtx.Route));
            if (((t & DestMask) != 0) == InvertDstMatch)
            {
                return false;
            }
        }
        return true;
    }

    public override void Evaluate(ref RegisterSet regs, in OpEvalCtx evalCtx) =>
        regs.Verdict = new Verdict(NftConsts.VC(Match(in evalCtx) ? Linux.NFT_CONTINUE : Linux.NFT_BREAK));

    internal override AnnotatedError? CheckCompatibility(in OpCompatCtx cCtx)
    {
        Chain chain = cCtx.Chain;
        if (!chain.IsBaseChain())
        {
            return null;
        }
        NFHook hook = chain.BaseChainInfoValue!.Hook;
        if (LimitIfaceOut && hook is NFHook.NFPrerouting or NFHook.NFInput)
        {
            return NewAnnotatedError(ErrInvalidArgument, "output interface limitation not valid in PREROUTING and INPUT");
        }
        if (LimitIfaceIn && hook is NFHook.NFPostrouting or NFHook.NFOutput)
        {
            return NewAnnotatedError(ErrInvalidArgument, "input interface limitation not valid in POSTROUTING and OUTPUT");
        }
        return null;
    }

    internal override Operation DeepCopy()
    {
        var c = (AddrtypeMatch)MemberwiseClone();
        c.InfoData = InfoData.ToArray();
        return c;
    }

    public override string GetExprName() => OpType.OpTypeMatch.String();

    public override AnnotatedError? Dump(out byte[]? data)
    {
        data = Compat.DumpXt(Linux.NFTA_MATCH_NAME, Compat.MatchAddrtype, Linux.NFTA_MATCH_REV, Revision, Linux.NFTA_MATCH_INFO, InfoData);
        return null;
    }

    private static readonly ushort[] s_routeToXTAddrType =
    [
        Linux.XT_ADDRTYPE_UNSPEC, Linux.XT_ADDRTYPE_UNICAST, Linux.XT_ADDRTYPE_LOCAL, Linux.XT_ADDRTYPE_BROADCAST,
        Linux.XT_ADDRTYPE_ANYCAST, Linux.XT_ADDRTYPE_MULTICAST, Linux.XT_ADDRTYPE_BLACKHOLE, Linux.XT_ADDRTYPE_UNREACHABLE,
        Linux.XT_ADDRTYPE_PROHIBIT, Linux.XT_ADDRTYPE_THROW, Linux.XT_ADDRTYPE_NAT, Linux.XT_ADDRTYPE_XRESOLVE,
    ];

    internal static ushort RouteAddrTypeToXTAddrType(uint rtAddrType) =>
        rtAddrType < (uint)s_routeToXTAddrType.Length ? s_routeToXTAddrType[rtAddrType] : (ushort)Linux.XT_ADDRTYPE_UNSPEC;

    internal static AnnotatedError? LookupRevision(uint rev, AddressFamily family, out uint best)
    {
        best = 0;
        if (family != AddressFamily.IP && family != AddressFamily.IP6)
        {
            return NewAnnotatedError(SyserrNetstack.ErrNoSuchFile, $"addrtype match not supported for family {family.String()}");
        }
        if (rev == 0 && family != AddressFamily.IP)
        {
            return NewAnnotatedError(SyserrNetstack.ErrNoSuchFile, "addrtype revision 0 only supported for IPv4");
        }
        if (rev > 1)
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, $"addrtype revision {rev} not supported");
        }
        best = 1;
        return null;
    }

    internal static AnnotatedError? Parse(Table tab, uint rev, byte[] infoData, out AddrtypeMatch? op)
    {
        op = null;
        AddressFamily af = tab.GetAddressFamily();
        if (af != AddressFamily.IP && af != AddressFamily.IP6)
        {
            return NewAnnotatedError(SyserrNetstack.ErrNoSuchFile, $"addrtype match not supported for address family: {af.String()}");
        }
        var m = new AddrtypeMatch { Revision = rev, InfoData = infoData };
        switch (rev)
        {
            case 0:
            {
                if (af != AddressFamily.IP)
                {
                    return NewAnnotatedError(SyserrNetstack.ErrNoSuchFile, "addrtype revision 0 is only supported for IPv4");
                }
                if (infoData.Length < 12)
                {
                    return NewAnnotatedError(ErrInvalidArgument, "addrtype info data too small for revision 0");
                }
                XTAddrtypeInfo mt = Compat.Read<XTAddrtypeInfo>(infoData);
                m.SourceMask = mt.Source;
                m.DestMask = mt.Dest;
                m.CheckSrc = mt.Source != 0;
                m.InvertSrcMatch = mt.InvertSource != 0;
                m.CheckDst = mt.Dest != 0;
                m.InvertDstMatch = mt.InvertDest != 0;
                break;
            }
            case 1:
            {
                if (infoData.Length < 8)
                {
                    return NewAnnotatedError(ErrInvalidArgument, "addrtype info data too small for revision 1");
                }
                XTAddrtypeInfoV1 mt = Compat.Read<XTAddrtypeInfoV1>(infoData);
                if ((mt.Flags & Linux.XT_ADDRTYPE_LIMIT_IFACE_IN) != 0 && (mt.Flags & Linux.XT_ADDRTYPE_LIMIT_IFACE_OUT) != 0)
                {
                    return NewAnnotatedError(ErrInvalidArgument, "both incoming and outgoing interface limitation cannot be selected");
                }
                m.SourceMask = mt.Source;
                m.DestMask = mt.Dest;
                m.CheckSrc = mt.Source != 0;
                m.InvertSrcMatch = (mt.Flags & Linux.XT_ADDRTYPE_INVERT_SOURCE) != 0;
                m.LimitIfaceIn = (mt.Flags & Linux.XT_ADDRTYPE_LIMIT_IFACE_IN) != 0;
                m.CheckDst = mt.Dest != 0;
                m.InvertDstMatch = (mt.Flags & Linux.XT_ADDRTYPE_INVERT_DEST) != 0;
                m.LimitIfaceOut = (mt.Flags & Linux.XT_ADDRTYPE_LIMIT_IFACE_OUT) != 0;
                break;
            }
            default:
                return NewAnnotatedError(SyserrNetstack.ErrNoSuchFile, $"addrtype revision {rev} not supported");
        }
        op = m;
        return null;
    }
}

/// <summary>The xt conntrack match (nftables.compatCTMatch).</summary>
public sealed class CTMatch : Operation
{
    internal uint Revision;
    internal byte[] InfoData = [];
    internal bool CheckState;
    internal bool InvertStateMatch;
    internal ushort StateMask;
    internal bool CheckDirection;
    internal bool InvertDirectionMatch;

    private bool Match(PacketBuffer pkt)
    {
        ConnTrackInfo info = default;
        bool ok = pkt.FillConnTrackInfo(new ConnTrackInfoOpts { FillState = CheckState, UseReplyDir = pkt.IsReplyPacket() }, ref info);
        if (!ok)
        {
            return CheckState && ((StateMask & Linux.XT_CONNTRACK_STATE_INVALID) != 0) != InvertStateMatch;
        }
        if (CheckState)
        {
            ushort statebit = info.State switch
            {
                ConnTrackState.ConnTrackStateNew => (ushort)Linux.XT_CONNTRACK_STATE_NEW,
                ConnTrackState.ConnTrackStateEstablished or ConnTrackState.ConnTrackStateEstablishedReply => (ushort)Linux.XT_CONNTRACK_STATE_ESTABLISHED,
                _ => (ushort)Linux.XT_CONNTRACK_STATE_INVALID,
            };
            if (((StateMask & statebit) != 0) == InvertStateMatch)
            {
                return false;
            }
        }
        if (CheckDirection && (info.Direction == ConnTrackDirection.ConnTrackDirectionOriginal) == InvertDirectionMatch)
        {
            return false;
        }
        return true;
    }

    public override void Evaluate(ref RegisterSet regs, in OpEvalCtx evalCtx) =>
        regs.Verdict = new Verdict(NftConsts.VC(Match(evalCtx.Pkt) ? Linux.NFT_CONTINUE : Linux.NFT_BREAK));

    internal override Operation DeepCopy()
    {
        var c = (CTMatch)MemberwiseClone();
        c.InfoData = InfoData.ToArray();
        return c;
    }

    public override string GetExprName() => OpType.OpTypeMatch.String();

    public override AnnotatedError? Dump(out byte[]? data)
    {
        data = Compat.DumpXt(Linux.NFTA_MATCH_NAME, Compat.MatchConntrack, Linux.NFTA_MATCH_REV, Revision, Linux.NFTA_MATCH_INFO, InfoData);
        return null;
    }

    private AnnotatedError? Init(ushort matchFlags, ushort invertFlags, ushort stateMask)
    {
        const ushort supported = (ushort)(Linux.XT_CONNTRACK_STATE | Linux.XT_CONNTRACK_DIRECTION);
        if ((matchFlags & ~supported) != 0)
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, $"conntrack match flags 0x{matchFlags:x} not supported");
        }
        CheckState = (matchFlags & Linux.XT_CONNTRACK_STATE) != 0;
        InvertStateMatch = (invertFlags & Linux.XT_CONNTRACK_STATE) != 0;
        StateMask = stateMask;
        CheckDirection = (matchFlags & Linux.XT_CONNTRACK_DIRECTION) != 0;
        InvertDirectionMatch = (invertFlags & Linux.XT_CONNTRACK_DIRECTION) != 0;
        return null;
    }

    internal static AnnotatedError? LookupRevision(uint rev, out uint best)
    {
        best = 0;
        if (rev < 1 || rev > 3)
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, $"conntrack revision {rev} not supported");
        }
        best = 3;
        return null;
    }

    internal static AnnotatedError? Parse(uint rev, byte[] infoData, out CTMatch? op)
    {
        op = null;
        var m = new CTMatch { Revision = rev, InfoData = infoData };
        AnnotatedError? err;
        switch (rev)
        {
            case 1:
            {
                if (infoData.Length < 152)
                {
                    return NewAnnotatedError(ErrInvalidArgument, "conntrack info data too small for revision 1");
                }
                XTConntrackMtinfo mt = Compat.Read<XTConntrackMtinfo>(infoData);
                err = m.Init(mt.MatchFlags, mt.InvertFlags, mt.StateMask);
                break;
            }
            case 2:
            {
                if (infoData.Length < 156)
                {
                    return NewAnnotatedError(ErrInvalidArgument, "conntrack info data too small for revision 2");
                }
                XTConntrackMtinfo2 mt = Compat.Read<XTConntrackMtinfo2>(infoData);
                err = m.Init(mt.MatchFlags, mt.InvertFlags, mt.StateMask);
                break;
            }
            case 3:
            {
                if (infoData.Length < 164)
                {
                    return NewAnnotatedError(ErrInvalidArgument, "conntrack info data too small for revision 3");
                }
                XTConntrackMtinfo3 mt = Compat.Read<XTConntrackMtinfo3>(infoData);
                err = m.Init(mt.MatchFlags, mt.InvertFlags, mt.StateMask);
                break;
            }
            default:
                return NewAnnotatedError(SyserrNetstack.ErrNoSuchFile, $"conntrack revision {rev} not supported");
        }
        if (err is not null)
        {
            return err;
        }
        op = m;
        return null;
    }
}

/// <summary>The xt MASQUERADE target (nftables.compatMASQTarget).</summary>
public sealed class MasqTarget : Operation
{
    internal uint Revision;
    internal byte[] InfoData = [];
    internal NetworkProtocolNumber NetProto;
    internal bool HasPortRange;
    internal PortOrIdentRange PortsOrIdents;

    public override void Evaluate(ref RegisterSet regs, in OpEvalCtx evalCtx)
    {
        PacketBuffer pkt = evalCtx.Pkt;
        if (pkt.NetworkProtocolNumber != NetProto)
        {
            return;
        }
        var ports = new PortOrIdentRange(0, 1);
        if (HasPortRange)
        {
            ports = PortsOrIdents;
        }
        else
        {
            switch (pkt.TransportProtocolNumber)
            {
                case Hdr.UDPProtocolNumber:
                    if (pkt.TransportHeader().Slice().Length >= Hdr.UDPMinimumSize)
                    {
                        ports = MasqOp.TargetPortRangeForTCPAndUDP(new UdpView(pkt.TransportHeader().Slice()).SourcePort());
                    }
                    break;
                case Hdr.TCPProtocolNumber:
                    if (pkt.TransportHeader().Slice().Length >= Hdr.TCPMinimumSize)
                    {
                        ports = MasqOp.TargetPortRangeForTCPAndUDP(new TcpView(pkt.TransportHeader().Slice()).SourcePort());
                    }
                    break;
                case Hdr.ICMPv4ProtocolNumber:
                case Hdr.ICMPv6ProtocolNumber:
                    ports = new PortOrIdentRange(0, ushort.MaxValue + 1);
                    break;
            }
        }
        if (!pkt.ConfigureMasquerade(ports, evalCtx.Route, evalCtx.OutNICID, evalCtx.NftState.Stack!, true))
        {
            regs.Verdict.Code = NftConsts.VC(Linux.NF_DROP);
            return;
        }
        regs.Verdict = new Verdict(NftConsts.VC(Linux.NF_ACCEPT));
    }

    internal override AnnotatedError? CheckCompatibility(in OpCompatCtx cCtx)
    {
        Chain chain = cCtx.Chain;
        if (!chain.IsBaseChain())
        {
            return null;
        }
        if (chain.BaseChainInfoValue!.Hook != NFHook.NFPostrouting)
        {
            return NewAnnotatedError(ErrInvalidArgument, "masquerade target expression is only valid in postrouting hook");
        }
        if (chain.BaseChainInfoValue.BcType != BaseChainType.BaseChainTypeNat)
        {
            return NewAnnotatedError(ErrInvalidArgument, "masquerade target expression is only valid in NAT chains");
        }
        return null;
    }

    internal override Operation DeepCopy()
    {
        var c = (MasqTarget)MemberwiseClone();
        c.InfoData = InfoData.ToArray();
        return c;
    }

    public override string GetExprName() => OpType.OpTypeTarget.String();

    public override AnnotatedError? Dump(out byte[]? data)
    {
        data = Compat.DumpXt(Linux.NFTA_TARGET_NAME, Compat.TargetMASQUERADE, Linux.NFTA_TARGET_REV, Revision, Linux.NFTA_TARGET_INFO, InfoData);
        return null;
    }

    private AnnotatedError? Init(NetworkProtocolNumber netProto, uint flags, ushort minProto, ushort maxProto)
    {
        if ((flags & Linux.NF_NAT_RANGE_MAP_IPS) != 0)
        {
            return NewAnnotatedError(ErrInvalidArgument, "masquerade does not support MAP_IPS");
        }
        NetProto = netProto;
        PortsOrIdents = new PortOrIdentRange(0, 1);
        if ((flags & Linux.NF_NAT_RANGE_PROTO_SPECIFIED) != 0)
        {
            ushort minPort = Nlmsg.NetToHostU16(minProto);
            ushort maxPort = Nlmsg.NetToHostU16(maxProto);
            if (minPort > maxPort)
            {
                return NewAnnotatedError(ErrInvalidArgument, $"invalid port range: min ({minPort}) > max ({maxPort})");
            }
            HasPortRange = true;
            PortsOrIdents = new PortOrIdentRange(minPort, (uint)maxPort - minPort + 1);
        }
        return null;
    }

    internal static AnnotatedError? Parse(Table tab, uint rev, byte[] infoData, out MasqTarget? op)
    {
        op = null;
        if (tab.Name != Compat.TableNameNAT)
        {
            return NewAnnotatedError(ErrInvalidArgument, "masquerade only valid in nat table");
        }
        if (rev != 0)
        {
            return NewAnnotatedError(SyserrNetstack.ErrNoSuchFile, $"masquerade revision {rev} not supported");
        }
        var m = new MasqTarget { Revision = rev, InfoData = infoData };
        AnnotatedError? err;
        switch (tab.GetAddressFamily())
        {
            case AddressFamily.IP:
            {
                if (infoData.Length < 20)
                {
                    return NewAnnotatedError(ErrInvalidArgument, "masquerade info too small for IPv4");
                }
                NfNATIPV4MultiRangeCompat mr = Compat.Read<NfNATIPV4MultiRangeCompat>(infoData);
                if (mr.RangeSize != 1)
                {
                    return NewAnnotatedError(ErrInvalidArgument, "masquerade requires rangesize to be 1");
                }
                err = m.Init(Hdr.IPv4ProtocolNumber, mr.RangeIPV4.Flags, mr.RangeIPV4.MinPort, mr.RangeIPV4.MaxPort);
                break;
            }
            case AddressFamily.IP6:
            {
                if (infoData.Length < 40)
                {
                    return NewAnnotatedError(ErrInvalidArgument, "masquerade info too small for IPv6");
                }
                NFNATRange r = Compat.Read<NFNATRange>(infoData);
                err = m.Init(Hdr.IPv6ProtocolNumber, r.Flags, r.MinProto, r.MaxProto);
                break;
            }
            default:
                return NewAnnotatedError(SyserrNetstack.ErrNoSuchFile, $"masquerade target unsupported address family: {tab.GetAddressFamily().String()}");
        }
        if (err is not null)
        {
            return err;
        }
        op = m;
        return null;
    }
}

/// <summary>The xt SNAT and DNAT targets (nftables.compatNATTarget).</summary>
public sealed class NatTarget : Operation
{
    internal string Name = "";
    internal uint Revision;
    internal byte[] InfoData = [];
    internal NetworkProtocolNumber NetProto;
    internal NATType NatType;
    internal Address Address;
    internal PortOrIdentRange PortsOrIdents;
    internal bool ChangePort;
    internal bool ChangeAddress;

    public override void Evaluate(ref RegisterSet regs, in OpEvalCtx evalCtx)
    {
        if (evalCtx.Pkt.NetworkProtocolNumber != NetProto)
        {
            return;
        }
        if (!evalCtx.Pkt.ConfigureNAT(PortsOrIdents, Address, NatType, ChangePort, ChangeAddress))
        {
            regs.Verdict.Code = NftConsts.VC(Linux.NF_DROP);
            return;
        }
        regs.Verdict = new Verdict(NftConsts.VC(Linux.NF_ACCEPT));
    }

    internal override AnnotatedError? CheckCompatibility(in OpCompatCtx cCtx)
    {
        Chain chain = cCtx.Chain;
        if (!chain.IsBaseChain())
        {
            return null;
        }
        NFHook hook = chain.BaseChainInfoValue!.Hook;
        switch (NatType)
        {
            case NATType.SNAT when hook != NFHook.NFPostrouting && hook != NFHook.NFInput:
                return NewAnnotatedError(ErrInvalidArgument, "SNAT target expression only valid in postrouting or input hook");
            case NATType.DNAT when hook != NFHook.NFPrerouting && hook != NFHook.NFOutput:
                return NewAnnotatedError(ErrInvalidArgument, "DNAT target expression only valid in prerouting or output hook");
        }
        if (chain.BaseChainInfoValue.BcType != BaseChainType.BaseChainTypeNat)
        {
            return NewAnnotatedError(ErrInvalidArgument, "NAT target expression only valid in NAT chains");
        }
        return null;
    }

    internal override Operation DeepCopy()
    {
        var c = (NatTarget)MemberwiseClone();
        c.InfoData = InfoData.ToArray();
        return c;
    }

    public override string GetExprName() => OpType.OpTypeTarget.String();

    public override AnnotatedError? Dump(out byte[]? data)
    {
        data = Compat.DumpXt(Linux.NFTA_TARGET_NAME, Name, Linux.NFTA_TARGET_REV, Revision, Linux.NFTA_TARGET_INFO, InfoData);
        return null;
    }

    private AnnotatedError? Init(Table tab, uint flags, ReadOnlySpan<byte> minAddr, ushort minProto, ushort maxProto)
    {
        switch (tab.GetAddressFamily())
        {
            case AddressFamily.IP:
                NetProto = Hdr.IPv4ProtocolNumber;
                break;
            case AddressFamily.IP6:
                NetProto = Hdr.IPv6ProtocolNumber;
                break;
            default:
                return NewAnnotatedError(ErrInvalidArgument, $"NAT target unsupported address family: {tab.GetAddressFamily().String()}");
        }
        NatType = Name == Compat.TargetDNAT ? NATType.DNAT : NATType.SNAT;
        Address = Address.AddrFromSlice(minAddr);
        ChangeAddress = (flags & Linux.NF_NAT_RANGE_MAP_IPS) != 0;
        ChangePort = (flags & Linux.NF_NAT_RANGE_PROTO_SPECIFIED) != 0;
        PortsOrIdents = new PortOrIdentRange(0, 1);
        if (ChangePort)
        {
            ushort minPort = Nlmsg.NetToHostU16(minProto);
            ushort maxPort = Nlmsg.NetToHostU16(maxProto);
            if (minPort > maxPort)
            {
                return NewAnnotatedError(ErrInvalidArgument, $"invalid port range: min ({minPort}) > max ({maxPort})");
            }
            PortsOrIdents = new PortOrIdentRange(minPort, (uint)maxPort - minPort + 1);
        }
        return null;
    }

    internal static AnnotatedError? Parse(string name, Table tab, uint rev, byte[] infoData, out NatTarget? op)
    {
        op = null;
        if (tab.Name != Compat.TableNameNAT)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"{name} target only valid in nat table, not {tab.Name}");
        }
        var t = new NatTarget { Name = name, Revision = rev, InfoData = infoData };
        AnnotatedError? err;
        bool v4 = tab.GetAddressFamily() == AddressFamily.IP;
        switch (rev)
        {
            case 0:
            {
                if (!v4)
                {
                    return NewAnnotatedError(SyserrNetstack.ErrNoSuchFile, "NAT revision 0 is only valid for IPv4");
                }
                if (infoData.Length < 20)
                {
                    return NewAnnotatedError(ErrInvalidArgument, "NAT info too small for revision 0");
                }
                NfNATIPV4MultiRangeCompat mr = Compat.Read<NfNATIPV4MultiRangeCompat>(infoData);
                if (mr.RangeSize != 1)
                {
                    return NewAnnotatedError(ErrInvalidArgument, "NAT requires rangesize to be 1");
                }
                err = t.Init(tab, mr.RangeIPV4.Flags, infoData.AsSpan(8, 4), mr.RangeIPV4.MinPort, mr.RangeIPV4.MaxPort);
                break;
            }
            case 1:
            {
                if (infoData.Length < 40)
                {
                    return NewAnnotatedError(ErrInvalidArgument, "NAT info too small for revision 1");
                }
                NFNATRange r1 = Compat.Read<NFNATRange>(infoData);
                err = t.Init(tab, r1.Flags, infoData.AsSpan(4, v4 ? 4 : 16), r1.MinProto, r1.MaxProto);
                break;
            }
            case 2:
            {
                if (infoData.Length < 44)
                {
                    return NewAnnotatedError(ErrInvalidArgument, "NAT info too small for revision 2");
                }
                NFNATRange2 r2 = Compat.Read<NFNATRange2>(infoData);
                err = t.Init(tab, r2.Flags, infoData.AsSpan(4, v4 ? 4 : 16), r2.MinProto, r2.MaxProto);
                break;
            }
            default:
                return NewAnnotatedError(SyserrNetstack.ErrNoSuchFile, $"NAT revision {rev} not supported");
        }
        if (err is not null)
        {
            return err;
        }
        op = t;
        return null;
    }
}
