// Port of pkg/tcpip/nftables/nft_nat.go, nft_masq.go, nft_fib.go, and
// nft_ct.go.

using System.Buffers.Binary;
using Gvx.Abi;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using Gvx.Tcpip.Stack;
using static Gvx.Syserr;
using Hdr = Gvx.Tcpip.Header.Header;
using IPv4View = Gvx.Tcpip.Header.IPv4;
using IPv6View = Gvx.Tcpip.Header.IPv6;
using NetStack = Gvx.Tcpip.Stack.Stack;
using StackRoute = Gvx.Tcpip.Stack.Route;
using TcpView = Gvx.Tcpip.Header.TCP;
using UdpView = Gvx.Tcpip.Header.UDP;

namespace Gvx.Tcpip.Nftables;

/// <summary>Configures SNAT or DNAT from registers (nftables.natOp).</summary>
public sealed class NatOp : Operation
{
    internal sbyte SregAddrMinIdx;
    internal sbyte SregAddrMaxIdx;
    internal sbyte SregProtoMinIdx;
    internal sbyte SregProtoMaxIdx;
    internal NATType ManipType;
    internal byte Family;
    internal ushort Flags;

    private static AnnotatedError? RegIdxOrDefault(long reg, int len, sbyte defaultIdx, out sbyte idx)
    {
        if (reg == -1)
        {
            idx = defaultIdx;
            return null;
        }
        AnnotatedError? err = Nft.RegNumToIdx((byte)reg, len, out int v);
        idx = err is null ? (sbyte)v : (sbyte)-1;
        return err;
    }

    internal static AnnotatedError? New(byte nt, byte family, long sregAddrMin, long sregAddrMax, long sregProtoMin, long sregProtoMax, ushort flags, out NatOp? op)
    {
        op = null;
        var n = new NatOp { Family = family, Flags = flags, ManipType = NATTypeExtensions.ToNATType(nt) };
        if (n.ManipType == NATType.NATUnknown)
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "Nftables: Invalid NAT type");
        }
        int len = family == Linux.NFPROTO_IPV6 ? Hdr.IPv6AddressSize : Hdr.IPv4AddressSize;
        AnnotatedError? err = RegIdxOrDefault(sregAddrMin, len, -1, out n.SregAddrMinIdx) ??
            RegIdxOrDefault(sregAddrMax, len, n.SregAddrMinIdx, out n.SregAddrMaxIdx) ??
            RegIdxOrDefault(sregProtoMin, Linux.SizeOfNfConntrackManProto, -1, out n.SregProtoMinIdx) ??
            RegIdxOrDefault(sregProtoMax, Linux.SizeOfNfConntrackManProto, n.SregProtoMinIdx, out n.SregProtoMaxIdx);
        if (err is not null)
        {
            return err;
        }
        op = n;
        return null;
    }

    internal override Operation DeepCopy() => (NatOp)MemberwiseClone();

    private void SetupNetmap(PacketBuffer pkt, ref Address minAddr, ref Address maxAddr)
    {
        Span<byte> net = pkt.NetworkHeader().Slice();
        Address manip = default;
        bool v4 = pkt.NetworkProtocolNumber == Hdr.IPv4ProtocolNumber;
        switch (ManipType)
        {
            case NATType.SNAT:
                manip = NetSource(pkt, net);
                break;
            case NATType.DNAT:
                manip = NetDestination(pkt, net);
                break;
        }
        int addrLen = pkt.NetworkProtocolNumber == Hdr.IPv6ProtocolNumber ? Hdr.IPv6AddressSize : Hdr.IPv4AddressSize;
        ReadOnlySpan<byte> m = manip.AsSlice();
        ReadOnlySpan<byte> mn = minAddr.AsSlice();
        ReadOnlySpan<byte> mx = maxAddr.AsSlice();
        Span<byte> result = stackalloc byte[addrLen];
        for (int i = 0; i < addrLen / 4; i++)
        {
            int o = i * 4;
            uint mv = BinaryPrimitives.ReadUInt32BigEndian(m[o..]);
            uint lo = BinaryPrimitives.ReadUInt32BigEndian(mn[o..]);
            uint hi = BinaryPrimitives.ReadUInt32BigEndian(mx[o..]);
            uint netmask = ~(lo ^ hi);
            mv &= ~netmask;
            mv |= lo & netmask;
            BinaryPrimitives.WriteUInt32BigEndian(result[o..], mv);
        }
        _ = v4;
        minAddr = Address.AddrFromSlice(result);
        maxAddr = minAddr;
    }

    /// <summary>pkt.Network().SourceAddress(); Go panics for other protocols.</summary>
    internal static Address NetSource(PacketBuffer pkt, Span<byte> net) => pkt.NetworkProtocolNumber switch
    {
        Hdr.IPv4ProtocolNumber => new IPv4View(net).SourceAddress(),
        Hdr.IPv6ProtocolNumber => new IPv6View(net).SourceAddress(),
        _ => throw new InvalidOperationException($"unknown network protocol number {(uint)pkt.NetworkProtocolNumber}"),
    };

    /// <summary>pkt.Network().DestinationAddress().</summary>
    internal static Address NetDestination(PacketBuffer pkt, Span<byte> net) => pkt.NetworkProtocolNumber switch
    {
        Hdr.IPv4ProtocolNumber => new IPv4View(net).DestinationAddress(),
        Hdr.IPv6ProtocolNumber => new IPv6View(net).DestinationAddress(),
        _ => throw new InvalidOperationException($"unknown network protocol number {(uint)pkt.NetworkProtocolNumber}"),
    };

    public override void Evaluate(ref RegisterSet regs, in OpEvalCtx evalCtx)
    {
        PacketBuffer pkt = evalCtx.Pkt;
        if (Family == Linux.NFPROTO_IPV4 && pkt.NetworkProtocolNumber != Hdr.IPv4ProtocolNumber)
        {
            return;
        }
        if (Family == Linux.NFPROTO_IPV6 && pkt.NetworkProtocolNumber != Hdr.IPv6ProtocolNumber)
        {
            return;
        }
        bool changeAddress = false;
        bool changePort = false;
        Address minAddr = default, maxAddr = default;
        Span<byte> r = regs.Bytes;
        if (SregAddrMinIdx >= 0)
        {
            changeAddress = true;
            int sz = Family == Linux.NFPROTO_IPV6 ? Hdr.IPv6AddressSize : Hdr.IPv4AddressSize;
            minAddr = Address.AddrFromSlice(r.Slice(SregAddrMinIdx, sz));
            maxAddr = Address.AddrFromSlice(r.Slice(SregAddrMaxIdx, sz));
            if ((Flags & Linux.NF_NAT_RANGE_NETMAP) != 0)
            {
                SetupNetmap(pkt, ref minAddr, ref maxAddr);
            }
        }
        uint minProto = 0, maxProto = 0;
        if (SregProtoMinIdx >= 0)
        {
            changePort = true;
            minProto = ((uint)r[SregProtoMinIdx] << 8) | r[SregProtoMinIdx + 1];
            maxProto = ((uint)r[SregProtoMaxIdx] << 8) | r[SregProtoMaxIdx + 1];
        }
        var ports = new PortOrIdentRange((ushort)minProto, maxProto - minProto + 1);
        if (!pkt.ConfigureNAT(ports, minAddr, ManipType, changePort, changeAddress))
        {
            regs.Verdict.Code = NftConsts.VC(Linux.NF_DROP);
            return;
        }
        regs.Verdict.Code = NftConsts.VC(Linux.NF_ACCEPT);
    }

    public override string GetExprName() => OpType.OpTypeNAT.String();

    public override AnnotatedError? Dump(out byte[]? data)
    {
        Log.Warningf($"Nftables: natOp.Dump() is not implemented");
        data = null;
        return null;
    }

    private static readonly NlaPolicy[] s_policy = NftAttrs.Policy(
        (Linux.NFTA_NAT_TYPE, new NlaPolicy((byte)Linux.NLA_U32)),
        (Linux.NFTA_NAT_FAMILY, new NlaPolicy((byte)Linux.NLA_U32)),
        (Linux.NFTA_NAT_REG_ADDR_MIN, new NlaPolicy((byte)Linux.NLA_BE32, NftAttrs.AttrMaxValidator<uint>(255))),
        (Linux.NFTA_NAT_REG_ADDR_MAX, new NlaPolicy((byte)Linux.NLA_BE32, NftAttrs.AttrMaxValidator<uint>(255))),
        (Linux.NFTA_NAT_REG_PROTO_MIN, new NlaPolicy((byte)Linux.NLA_BE32, NftAttrs.AttrMaxValidator<uint>(255))),
        (Linux.NFTA_NAT_REG_PROTO_MAX, new NlaPolicy((byte)Linux.NLA_BE32, NftAttrs.AttrMaxValidator<uint>(255))),
        (Linux.NFTA_NAT_FLAGS, new NlaPolicy((byte)Linux.NLA_BE32, NftAttrs.AttrMaskValidator((uint)Linux.NF_NAT_RANGE_MASK))));

    internal static AnnotatedError? Init(Table tab, ExprInfo exprInfo, out NatOp? op)
    {
        op = null;
        AnnotatedError? err = NftAttrs.NfParseWithOpts(exprInfo.ExprData, new NfParseOpts { Policy = s_policy }, out Dictionary<ushort, BytesView>? attrs);
        if (err is not null)
        {
            return err;
        }
        bool typeOk = NftAttrs.AttrNetToHostU32(Linux.NFTA_NAT_TYPE, attrs!, out uint nt);
        bool addrMinOk = NftAttrs.AttrNetToHostU32(Linux.NFTA_NAT_REG_ADDR_MIN, attrs!, out uint regAddrMin);
        bool protoMinOk = NftAttrs.AttrNetToHostU32(Linux.NFTA_NAT_REG_PROTO_MIN, attrs!, out uint regProtoMin);
        if (!typeOk || !(addrMinOk || protoMinOk))
        {
            return NewAnnotatedError(ErrInvalidArgument, "Nftables: Failed to parse NAT expression data");
        }
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_NAT_FAMILY, attrs!, out uint family))
        {
            return NewAnnotatedError(ErrInvalidArgument, "Nftables: Failed to parse NAT family expression data");
        }
        if (Nft.AFtoNetlinkAF((byte)family, out AddressFamily af) is not null)
        {
            return NewAnnotatedError(ErrInvalidArgument, "Nftables: Failed to convert family to AF");
        }
        AddressFamily tf = tab.GetAddressFamily();
        if (tf != AddressFamily.Inet && tf != af)
        {
            return NewAnnotatedError(ErrInvalidArgument, "Nftables: Failed to parse NAT family expression data");
        }
        NftAttrs.AttrNetToHostU32(Linux.NFTA_NAT_FLAGS, attrs!, out uint flags);
        long sregAddrMin = -1, sregAddrMax = -1;
        if (addrMinOk)
        {
            sregAddrMin = regAddrMin;
            sregAddrMax = NftAttrs.AttrNetToHostU32(Linux.NFTA_NAT_REG_ADDR_MAX, attrs!, out uint regAddrMax) ? regAddrMax : sregAddrMin;
            flags |= Linux.NF_NAT_RANGE_MAP_IPS;
        }
        long sregProtoMin = -1, sregProtoMax = -1;
        if (protoMinOk)
        {
            sregProtoMin = regProtoMin;
            sregProtoMax = NftAttrs.AttrNetToHostU32(Linux.NFTA_NAT_REG_PROTO_MAX, attrs!, out uint regProtoMax) ? regProtoMax : sregProtoMin;
            flags |= Linux.NF_NAT_RANGE_PROTO_SPECIFIED;
        }
        return New((byte)nt, (byte)family, sregAddrMin, sregAddrMax, sregProtoMin, sregProtoMax, (ushort)flags, out op);
    }
}

/// <summary>Masquerades packets (nftables.masqOp).</summary>
public sealed class MasqOp : Operation
{
    internal sbyte SregProtoMinIdx;
    internal sbyte SregProtoMaxIdx;
    internal uint Flags;

    internal static AnnotatedError? New(long sregProtoMin, long sregProtoMax, uint flags, out MasqOp? op)
    {
        op = null;
        var m = new MasqOp { Flags = flags };
        AnnotatedError? err;
        if (sregProtoMin == -1)
        {
            m.SregProtoMinIdx = -1;
        }
        else
        {
            err = Nft.RegNumToIdx((byte)sregProtoMin, Linux.SizeOfNfConntrackManProto, out int v);
            if (err is not null)
            {
                return err;
            }
            m.SregProtoMinIdx = (sbyte)v;
        }
        if (sregProtoMax == -1)
        {
            m.SregProtoMaxIdx = m.SregProtoMinIdx;
        }
        else
        {
            err = Nft.RegNumToIdx((byte)sregProtoMax, Linux.SizeOfNfConntrackManProto, out int v);
            if (err is not null)
            {
                return err;
            }
            m.SregProtoMaxIdx = (sbyte)v;
        }
        op = m;
        return null;
    }

    /// <summary>The default port range for a source port (targetPortRangeForTCPAndUDP).</summary>
    internal static PortOrIdentRange TargetPortRangeForTCPAndUDP(ushort originalSrcPort) => originalSrcPort switch
    {
        < 512 => new PortOrIdentRange(1, 511),
        < 1024 => new PortOrIdentRange(600, 1023),
        _ => new PortOrIdentRange(1024, ushort.MaxValue - 1023),
    };

    public override void Evaluate(ref RegisterSet regs, in OpEvalCtx evalCtx)
    {
        PacketBuffer pkt = evalCtx.Pkt;
        bool changePort = false;
        uint minProto = 0, maxProto = 0;
        if (SregProtoMinIdx >= 0)
        {
            changePort = true;
            Span<byte> r = regs.Bytes;
            minProto = BinaryPrimitives.ReadUInt16BigEndian(r.Slice(SregProtoMinIdx, 2));
            maxProto = BinaryPrimitives.ReadUInt16BigEndian(r.Slice(SregProtoMaxIdx, 2));
        }
        PortOrIdentRange ports = default;
        if (changePort)
        {
            ports = new PortOrIdentRange((ushort)minProto, maxProto - minProto + 1);
        }
        else
        {
            switch (pkt.TransportProtocolNumber)
            {
                case Hdr.UDPProtocolNumber:
                    ports = TargetPortRangeForTCPAndUDP(new UdpView(pkt.TransportHeader().Slice()).SourcePort());
                    break;
                case Hdr.TCPProtocolNumber:
                    ports = TargetPortRangeForTCPAndUDP(new TcpView(pkt.TransportHeader().Slice()).SourcePort());
                    break;
                case Hdr.ICMPv4ProtocolNumber:
                case Hdr.ICMPv6ProtocolNumber:
                    ports = new PortOrIdentRange(0, ushort.MaxValue + 1);
                    break;
            }
            changePort = true;
        }
        if (!pkt.ConfigureMasquerade(ports, evalCtx.Route, evalCtx.OutNICID, evalCtx.NftState.Stack!, changePort))
        {
            regs.Verdict.Code = NftConsts.VC(Linux.NF_DROP);
            return;
        }
        regs.Verdict.Code = NftConsts.VC(Linux.NF_ACCEPT);
    }

    public override string GetExprName() => OpType.OpTypeMasq.String();

    internal override Operation DeepCopy() => (MasqOp)MemberwiseClone();

    public override AnnotatedError? Dump(out byte[]? data)
    {
        var m = new NestedAttr();
        if (Flags != 0)
        {
            // Go converts twice, so the flags go out in host order.
            m.PutAttr(Linux.NFTA_MASQ_FLAGS, Nlmsg.PutU32(Nlmsg.HostToNetU32(Flags)));
        }
        if (SregProtoMinIdx >= 0)
        {
            m.PutAttr(Linux.NFTA_MASQ_REG_PROTO_MIN, Nft.FormatRegIdxForDump(SregProtoMinIdx));
            m.PutAttr(Linux.NFTA_MASQ_REG_PROTO_MAX, Nft.FormatRegIdxForDump(SregProtoMaxIdx));
        }
        data = Nft.Buf(m);
        return null;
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
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "masq expression is only valid in postrouting hook");
        }
        if (chain.BaseChainInfoValue.BcType != BaseChainType.BaseChainTypeNat)
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "masq expression is only valid in NAT chains");
        }
        return null;
    }

    private static readonly NlaPolicy[] s_policy = NftAttrs.Policy(
        (Linux.NFTA_MASQ_FLAGS, new NlaPolicy((byte)Linux.NLA_BE32, NftAttrs.AttrMaskValidator((uint)Linux.NF_NAT_RANGE_MASK))),
        (Linux.NFTA_MASQ_REG_PROTO_MIN, new NlaPolicy((byte)Linux.NLA_BE32, NftAttrs.AttrMaxValidator<uint>(255))),
        (Linux.NFTA_MASQ_REG_PROTO_MAX, new NlaPolicy((byte)Linux.NLA_BE32, NftAttrs.AttrMaxValidator<uint>(255))));

    internal static AnnotatedError? Init(Table tab, ExprInfo exprInfo, out MasqOp? op)
    {
        op = null;
        AnnotatedError? err = NftAttrs.NfParseWithOpts(exprInfo.ExprData, new NfParseOpts { Policy = s_policy }, out Dictionary<ushort, BytesView>? attrs);
        if (err is not null)
        {
            return err;
        }
        NftAttrs.AttrNetToHostU32(Linux.NFTA_MASQ_FLAGS, attrs!, out uint flags);
        long sregProtoMin = -1, sregProtoMax = -1;
        if (NftAttrs.AttrNetToHostU32(Linux.NFTA_MASQ_REG_PROTO_MIN, attrs!, out uint regProtoMin))
        {
            sregProtoMin = regProtoMin;
            sregProtoMax = NftAttrs.AttrNetToHostU32(Linux.NFTA_MASQ_REG_PROTO_MAX, attrs!, out uint regProtoMax) ? regProtoMax : sregProtoMin;
        }
        return New(sregProtoMin, sregProtoMax, flags, out op);
    }
}

/// <summary>Route lookups for packets (nftables.fib).</summary>
public sealed class Fib : Operation
{
    internal int Result;
    internal uint Flags;
    internal int DregIdx;

    private static uint IPv4AddrRouteType(NetStack st, Address addr, NICID nicID, StackRoute? rt)
    {
        if (addr == Hdr.IPv4Any || addr == Hdr.IPv4Broadcast)
        {
            return Linux.RTN_BROADCAST;
        }
        if (Hdr.IsV4MulticastAddress(addr))
        {
            return Linux.RTN_MULTICAST;
        }
        if (st.IsSubnetBroadcast(nicID, Hdr.IPv4ProtocolNumber, addr))
        {
            return Linux.RTN_BROADCAST;
        }
        if (st.CheckLocalAddress(0, Hdr.IPv4ProtocolNumber, addr) != 0)
        {
            return Linux.RTN_LOCAL;
        }
        return rt is not null ? (uint)Linux.RTN_UNICAST : Linux.RTN_UNREACHABLE;
    }

    private static uint IPv6AddrRouteType(NetStack st, Address addr, NICID nicID, StackRoute? rt)
    {
        if (Hdr.IsV6MulticastAddress(addr))
        {
            return Linux.RTN_MULTICAST;
        }
        if (addr == Hdr.IPv6Any)
        {
            return Linux.RTN_UNSPEC;
        }
        if (st.CheckLocalAddress(0, Hdr.IPv6ProtocolNumber, addr) != 0)
        {
            return Linux.RTN_LOCAL;
        }
        return rt is not null ? (uint)Linux.RTN_UNICAST : Linux.RTN_UNREACHABLE;
    }

    internal static uint GetAddrRouteType(NetworkProtocolNumber netProto, NetStack st, Address addr, NICID nicID, StackRoute? rt) => netProto switch
    {
        Hdr.IPv4ProtocolNumber => IPv4AddrRouteType(st, addr, nicID, rt),
        Hdr.IPv6ProtocolNumber => IPv6AddrRouteType(st, addr, nicID, rt),
        _ => Linux.RTN_UNSPEC,
    };

    private void StoreResult(ref RegisterSet regs, NICID nicID, NetStack st)
    {
        Span<byte> r = regs.Bytes;
        if ((Flags & Linux.NFTA_FIB_F_PRESENT) != 0)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(r[DregIdx..], 0);
            if (nicID != 0)
            {
                r[DregIdx] = 1;
            }
            return;
        }
        switch (Result)
        {
            case Linux.NFT_FIB_RESULT_OIF:
                BinaryPrimitives.WriteUInt32LittleEndian(r[DregIdx..], (uint)nicID);
                break;
            case Linux.NFT_FIB_RESULT_OIFNAME:
            {
                Span<byte> dst = r.Slice(DregIdx, Linux.IFNAMSIZ);
                dst.Clear();
                if (nicID != 0)
                {
                    byte[] name = System.Text.Encoding.UTF8.GetBytes(st.FindNICNameFromID(nicID));
                    name.AsSpan(0, Math.Min(name.Length, dst.Length)).CopyTo(dst);
                }
                break;
            }
        }
    }

    internal static bool ValidatePktHeader(PacketBuffer pkt) => pkt.NetworkProtocolNumber switch
    {
        Hdr.IPv4ProtocolNumber => pkt.NetworkHeader().Slice().Length >= Hdr.IPv4MinimumSize,
        Hdr.IPv6ProtocolNumber => pkt.NetworkHeader().Slice().Length >= Hdr.IPv6MinimumSize,
        _ => true,
    };

    internal static bool GetSrcDstAddr(PacketBuffer pkt, out Address src, out Address dst)
    {
        Span<byte> hdr = pkt.NetworkHeader().Slice();
        switch (pkt.NetworkProtocolNumber)
        {
            case Hdr.IPv4ProtocolNumber:
            {
                var h = new IPv4View(hdr);
                src = h.SourceAddress();
                dst = h.DestinationAddress();
                return true;
            }
            case Hdr.IPv6ProtocolNumber:
            {
                var h = new IPv6View(hdr);
                src = h.SourceAddress();
                dst = h.DestinationAddress();
                return true;
            }
        }
        src = default;
        dst = default;
        return false;
    }

    // fibGetOrFindRoute. release reports whether the caller owns the route.
    private static Error? GetOrFindRoute(in OpEvalCtx evalCtx, Address src, Address dst, NetworkProtocolNumber netProto, NICID nicID, bool dAddr, out StackRoute? rt, out bool release)
    {
        release = false;
        if (dAddr && evalCtx.Route is not null)
        {
            rt = evalCtx.Route;
            return null;
        }
        Error? err = evalCtx.NftState.Stack!.FindRoute(nicID, src, dst, netProto, false, out rt);
        if (err is not null)
        {
            rt = null;
            return err;
        }
        release = true;
        return null;
    }

    private void EvaluateOIF(ref RegisterSet regs, in OpEvalCtx evalCtx)
    {
        NFHook hook = evalCtx.Hook;
        PacketBuffer pkt = evalCtx.Pkt;
        NetStack st = evalCtx.NftState.Stack!;
        if (hook is NFHook.NFPrerouting or NFHook.NFInput or NFHook.NFIngress && st.IsLoopbackNIC(pkt.InputNICID))
        {
            StoreResult(ref regs, pkt.InputNICID, st);
            return;
        }
        NICID nicID = 0;
        if ((Flags & Linux.NFTA_FIB_F_OIF) != 0)
        {
            nicID = evalCtx.OutNICID;
        }
        else if ((Flags & Linux.NFTA_FIB_F_IIF) != 0)
        {
            nicID = pkt.InputNICID;
        }
        if (!ValidatePktHeader(pkt) || !GetSrcDstAddr(pkt, out Address srcAddr, out Address dstAddr))
        {
            regs.Verdict = new Verdict(NftConsts.VC(Linux.NFT_BREAK));
            return;
        }
        NetworkProtocolNumber netProto = pkt.NetworkProtocolNumber;
        if (netProto == Hdr.IPv4ProtocolNumber)
        {
            if (srcAddr == Hdr.IPv4Any && (dstAddr == Hdr.IPv4Broadcast || Hdr.IsV4LinkLocalMulticastAddress(dstAddr)))
            {
                StoreResult(ref regs, pkt.NICID, st);
                return;
            }
        }
        else if (netProto == Hdr.IPv6ProtocolNumber && IPv6SkipICMP(pkt, srcAddr, dstAddr))
        {
            StoreResult(ref regs, pkt.InputNICID, st);
            return;
        }
        bool dAddr = (Flags & Linux.NFTA_FIB_F_DADDR) != 0;
        if (!dAddr)
        {
            (srcAddr, dstAddr) = (dstAddr, srcAddr);
        }
        else if (evalCtx.Hook == NFHook.NFForward && (Flags & Linux.NFTA_FIB_F_IIF) != 0)
        {
            Log.Warningf($"fib FORWARD hook with IIF flag is not fully supported.");
        }
        if (netProto == Hdr.IPv4ProtocolNumber &&
            (srcAddr == Hdr.IPv4Broadcast || Hdr.IsV4MulticastAddress(srcAddr) || srcAddr == Hdr.IPv4Any))
        {
            srcAddr = default;
        }
        Address addr = dstAddr;
        Error? err = GetOrFindRoute(in evalCtx, srcAddr, dstAddr, netProto, nicID, dAddr, out StackRoute? rt, out bool release);
        try
        {
            if (err is not null)
            {
                StoreResult(ref regs, 0, st);
                return;
            }
            uint addrType = GetAddrRouteType(netProto, st, addr, nicID, rt);
            if (addrType == Linux.RTN_LOCAL)
            {
                StoreResult(ref regs, 0, st);
                return;
            }
            if (nicID == 0)
            {
                StoreResult(ref regs, rt!.NICID(), st);
            }
            else if (nicID == rt!.OutgoingNIC())
            {
                StoreResult(ref regs, nicID, st);
            }
            else
            {
                StoreResult(ref regs, 0, st);
            }
        }
        finally
        {
            if (release)
            {
                rt!.Release();
            }
        }
    }

    private static bool IPv6SkipICMP(PacketBuffer pkt, Address saddr, Address daddr) =>
        pkt.TransportProtocolNumber == Hdr.ICMPv6ProtocolNumber && saddr == Hdr.IPv6Any &&
        (Hdr.IsV6LinkLocalUnicastAddress(daddr) || Hdr.IsV6LinkLocalMulticastAddress(daddr));

    private void EvaluateAddrType(ref RegisterSet regs, in OpEvalCtx evalCtx)
    {
        PacketBuffer pkt = evalCtx.Pkt;
        if (!ValidatePktHeader(pkt) || !GetSrcDstAddr(pkt, out Address srcAddr, out Address dstAddr))
        {
            regs.Verdict = new Verdict(NftConsts.VC(Linux.NFT_BREAK));
            return;
        }
        bool dAddr = (Flags & Linux.NFTA_FIB_F_DADDR) != 0;
        if (!dAddr)
        {
            (srcAddr, dstAddr) = (dstAddr, srcAddr);
        }
        Address addr = dstAddr;
        NetStack st = evalCtx.NftState.Stack!;
        NetworkProtocolNumber netProto = pkt.NetworkProtocolNumber;
        NICID nicID = 0;
        if ((Flags & Linux.NFTA_FIB_F_IIF) != 0)
        {
            nicID = pkt.InputNICID;
        }
        else if ((Flags & Linux.NFTA_FIB_F_OIF) != 0)
        {
            nicID = evalCtx.OutNICID;
        }
        GetOrFindRoute(in evalCtx, srcAddr, dstAddr, netProto, nicID, dAddr, out StackRoute? rt, out bool release);
        try
        {
            uint addrType = GetAddrRouteType(netProto, st, addr, nicID, rt);
            BinaryPrimitives.WriteUInt32LittleEndian(regs.Bytes[DregIdx..], addrType);
        }
        finally
        {
            if (release)
            {
                rt!.Release();
            }
        }
    }

    public override void Evaluate(ref RegisterSet regs, in OpEvalCtx evalCtx)
    {
        if (Result == Linux.NFT_FIB_RESULT_ADDRTYPE)
        {
            EvaluateAddrType(ref regs, in evalCtx);
        }
        else
        {
            EvaluateOIF(ref regs, in evalCtx);
        }
    }

    public override string GetExprName() => OpType.OpTypeFIB.String();

    public override AnnotatedError? Dump(out byte[]? data)
    {
        var m = new NestedAttr();
        m.PutAttr(Linux.NFTA_FIB_DREG, Nft.FormatRegIdxForDump(DregIdx));
        m.PutAttr(Linux.NFTA_FIB_RESULT, Nlmsg.PutU32((uint)Result));
        m.PutAttr(Linux.NFTA_FIB_FLAGS, Nlmsg.PutU32(Flags));
        data = Nft.Buf(m);
        return null;
    }

    internal override Operation DeepCopy() => new Fib { Result = Result, Flags = Flags, DregIdx = DregIdx };

    internal override AnnotatedError? CheckCompatibility(in OpCompatCtx cCtx)
    {
        Chain? c = cCtx.Chain;
        if (c is null)
        {
            return NewAnnotatedError(ErrInvalidArgument, "cannot validate fib operation on a rule without a chain");
        }
        if (c.BaseChainInfoValue is null)
        {
            return null;
        }
        NFHook hook = c.BaseChainInfoValue.Hook;
        switch (Result)
        {
            case Linux.NFT_FIB_RESULT_OIF:
            case Linux.NFT_FIB_RESULT_OIFNAME:
                return hook is NFHook.NFPrerouting or NFHook.NFInput or NFHook.NFForward
                    ? null
                    : NewAnnotatedError(ErrInvalidArgument, "fib result OIF/OIFNAME only valid in PREROUTING, INPUT, FORWARD");
            case Linux.NFT_FIB_RESULT_ADDRTYPE:
                if ((Flags & Linux.NFTA_FIB_F_IIF) != 0)
                {
                    return hook is NFHook.NFPrerouting or NFHook.NFInput or NFHook.NFForward
                        ? null
                        : NewAnnotatedError(ErrInvalidArgument, "fib result ADDRTYPE with IIF only valid in PREROUTING, INPUT, FORWARD");
                }
                return hook is NFHook.NFInput or NFHook.NFOutput or NFHook.NFForward or NFHook.NFPrerouting or NFHook.NFPostrouting
                    ? null
                    : NewAnnotatedError(ErrInvalidArgument, "fib result ADDRTYPE without IIF/OIF only valid in INPUT, OUTPUT, FORWARD, PREROUTING, POSTROUTING");
        }
        return null;
    }

    internal static AnnotatedError? New(int result, uint flags, byte dreg, out Fib? op)
    {
        op = null;
        if (Nft.IsVerdictRegister(dreg))
        {
            return NewAnnotatedError(ErrInvalidArgument, "fib operation does not support verdict register as destination register");
        }
        if (flags == 0)
        {
            return NewAnnotatedError(ErrInvalidArgument, "fib flags cannot be zero");
        }
        if ((flags & Linux.NFTA_FIB_F_MARK) != 0)
        {
            Log.Warningf($"fib mark flag is not supported for routing lookup in gVisor");
        }
        const uint saddrDaddr = Linux.NFTA_FIB_F_SADDR | Linux.NFTA_FIB_F_DADDR;
        const uint iifOif = Linux.NFTA_FIB_F_IIF | Linux.NFTA_FIB_F_OIF;
        if ((flags & saddrDaddr) == saddrDaddr)
        {
            return NewAnnotatedError(ErrInvalidArgument, "fib flags cannot have both SADDR and DADDR");
        }
        if ((flags & iifOif) == iifOif)
        {
            return NewAnnotatedError(ErrInvalidArgument, "fib flags cannot have both IIF and OIF");
        }
        if ((flags & saddrDaddr) == 0)
        {
            return NewAnnotatedError(ErrInvalidArgument, "fib flags must have at least SADDR or DADDR");
        }
        int resLen;
        switch (result)
        {
            case Linux.NFT_FIB_RESULT_OIF:
                if ((flags & Linux.NFTA_FIB_F_OIF) != 0)
                {
                    return NewAnnotatedError(ErrInvalidArgument, "fib result OIF/OIFNAME cannot be used with OIF flag");
                }
                resLen = 4;
                break;
            case Linux.NFT_FIB_RESULT_OIFNAME:
                if ((flags & Linux.NFTA_FIB_F_OIF) != 0)
                {
                    return NewAnnotatedError(ErrInvalidArgument, "fib result OIF/OIFNAME cannot be used with OIF flag");
                }
                resLen = Linux.IFNAMSIZ;
                break;
            case Linux.NFT_FIB_RESULT_ADDRTYPE:
                resLen = 4;
                break;
            default:
                return NewAnnotatedError(ErrInvalidArgument, $"unknown fib result: {result}");
        }
        if ((flags & Linux.NFTA_FIB_F_PRESENT) != 0)
        {
            if (result != Linux.NFT_FIB_RESULT_OIF)
            {
                return NewAnnotatedError(ErrInvalidArgument, "fib PRESENT flag can only be used with OIF result");
            }
            resLen = 1;
        }
        AnnotatedError? err = Nft.RegNumToIdx(dreg, resLen, out int dregIdx);
        if (err is not null)
        {
            return err;
        }
        op = new Fib { Result = result, Flags = flags, DregIdx = dregIdx };
        return null;
    }

    private const uint FlagsAll = Linux.NFTA_FIB_F_SADDR | Linux.NFTA_FIB_F_DADDR | Linux.NFTA_FIB_F_MARK |
        Linux.NFTA_FIB_F_IIF | Linux.NFTA_FIB_F_OIF | Linux.NFTA_FIB_F_PRESENT;

    private static readonly NlaPolicy[] s_policy = NftAttrs.Policy(
        (Linux.NFTA_FIB_DREG, new NlaPolicy((byte)Linux.NLA_BE32, NftAttrs.AttrMaxValidator<uint>(Linux.NFT_REG32_15))),
        (Linux.NFTA_FIB_RESULT, new NlaPolicy((byte)Linux.NLA_U32)),
        (Linux.NFTA_FIB_FLAGS, new NlaPolicy((byte)Linux.NLA_BE32, NftAttrs.AttrMaskValidator(FlagsAll))));

    internal static AnnotatedError? Init(Table tab, ExprInfo exprInfo, out Operation? op)
    {
        op = null;
        AnnotatedError? err = NftAttrs.NfParseWithOpts(exprInfo.ExprData, new NfParseOpts { Policy = s_policy }, out Dictionary<ushort, BytesView>? attrs);
        if (err is not null)
        {
            return err;
        }
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_FIB_DREG, attrs!, out uint dreg))
        {
            return NewAnnotatedError(ErrInvalidArgument, "failed to parse NFTA_FIB_DREG");
        }
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_FIB_RESULT, attrs!, out uint result))
        {
            return NewAnnotatedError(ErrInvalidArgument, "failed to parse NFTA_FIB_RESULT");
        }
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_FIB_FLAGS, attrs!, out uint flags))
        {
            return NewAnnotatedError(ErrInvalidArgument, "failed to parse NFTA_FIB_FLAGS");
        }
        err = New((int)result, flags, (byte)dreg, out Fib? f);
        op = f;
        return err;
    }
}

/// <summary>Conntrack expression helpers (nft_ct.go).</summary>
internal static class CtOps
{
    internal const int CtLabelsMaxSizeBytes = 16;
    internal const int CtHelperNameLen = 16;

    private static readonly NlaPolicy[] s_policy = NftAttrs.Policy(
        (Linux.NFTA_CT_DREG, new NlaPolicy((byte)Linux.NLA_U32)),
        (Linux.NFTA_CT_KEY, new NlaPolicy((byte)Linux.NLA_BE32, NftAttrs.AttrMaxValidator<uint>(255))),
        (Linux.NFTA_CT_DIRECTION, new NlaPolicy((byte)Linux.NLA_U8)),
        (Linux.NFTA_CT_SREG, new NlaPolicy((byte)Linux.NLA_U32)));

    internal static AnnotatedError? CtKeyToLen(Table tab, uint key, out int len)
    {
        len = -1;
        switch ((int)key)
        {
            case Linux.NFT_CT_DIRECTION:
            case Linux.NFT_CT_L3PROTOCOL:
            case Linux.NFT_CT_PROTOCOL:
                len = 1;
                break;
            case Linux.NFT_CT_STATE:
            case Linux.NFT_CT_STATUS:
            case Linux.NFT_CT_MARK:
            case Linux.NFT_CT_SECMARK:
            case Linux.NFT_CT_EXPIRATION:
                len = 4;
                break;
            case Linux.NFT_CT_LABELS:
                len = CtLabelsMaxSizeBytes;
                break;
            case Linux.NFT_CT_HELPER:
                len = CtHelperNameLen;
                break;
            case Linux.NFT_CT_SRC:
            case Linux.NFT_CT_DST:
                switch (tab.AfFilter!.Family)
                {
                    case AddressFamily.IP:
                        len = 4;
                        break;
                    case AddressFamily.IP6:
                    case AddressFamily.Inet:
                        len = 16;
                        break;
                    default:
                        return NewAnnotatedError(SyserrNetstack.ErrNotSupported, $"ct key {key} is not supported for family {tab.AfFilter.Family.String()}");
                }
                break;
            case Linux.NFT_CT_SRC_IP:
            case Linux.NFT_CT_DST_IP:
                len = 4;
                break;
            case Linux.NFT_CT_SRC_IP6:
            case Linux.NFT_CT_DST_IP6:
                len = 16;
                break;
            case Linux.NFT_CT_PROTO_SRC:
            case Linux.NFT_CT_PROTO_DST:
                len = 2;
                break;
            case Linux.NFT_CT_BYTES:
            case Linux.NFT_CT_PKTS:
            case Linux.NFT_CT_AVGPKT:
            case Linux.NFT_CT_ZONE:
                len = 8;
                break;
            case Linux.NFT_CT_ID:
                len = 4;
                break;
            default:
                return NewAnnotatedError(SyserrNetstack.ErrNotSupported, $"ct key {key} is not supported");
        }
        len = (len + 3) & ~3;
        return null;
    }

    private static AnnotatedError? InitCTGet(Table tab, byte dreg, Dictionary<ushort, BytesView> attrs, out CtGet? op)
    {
        op = null;
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_CT_KEY, attrs, out uint key))
        {
            return NewAnnotatedError(ErrInvalidArgument, "failed to parse NFTA_CT_KEY attribute");
        }
        switch ((int)key)
        {
            case Linux.NFT_CT_STATUS:
            case Linux.NFT_CT_SECMARK:
            case Linux.NFT_CT_EVENTMASK:
            case Linux.NFT_CT_PKTS:
            case Linux.NFT_CT_BYTES:
            case Linux.NFT_CT_AVGPKT:
            case Linux.NFT_CT_ZONE:
                return NewAnnotatedError(SyserrNetstack.ErrNotSupported, $"ct key {key} is not supported");
        }
        bool hasDir = NftAttrs.AttrNetToHostU8(Linux.NFTA_CT_DIRECTION, attrs, out byte dir);
        switch ((int)key)
        {
            case Linux.NFT_CT_DIRECTION:
            case Linux.NFT_CT_STATE:
            case Linux.NFT_CT_STATUS:
            case Linux.NFT_CT_MARK:
            case Linux.NFT_CT_SECMARK:
            case Linux.NFT_CT_EXPIRATION:
            case Linux.NFT_CT_HELPER:
            case Linux.NFT_CT_LABELS:
            case Linux.NFT_CT_ID:
                if (hasDir)
                {
                    return NewAnnotatedError(ErrInvalidArgument, $"direction is not allowed for key {key}");
                }
                break;
            case Linux.NFT_CT_SRC:
            case Linux.NFT_CT_DST:
            case Linux.NFT_CT_SRC_IP:
            case Linux.NFT_CT_DST_IP:
            case Linux.NFT_CT_SRC_IP6:
            case Linux.NFT_CT_DST_IP6:
            case Linux.NFT_CT_PROTO_SRC:
            case Linux.NFT_CT_PROTO_DST:
                if (!hasDir)
                {
                    return NewAnnotatedError(ErrInvalidArgument, $"direction is required for key {key}");
                }
                break;
        }
        if (hasDir)
        {
            if (dir != Linux.IP_CT_DIR_ORIGINAL && dir != Linux.IP_CT_DIR_REPLY)
            {
                return NewAnnotatedError(ErrInvalidArgument, "invalid ct direction");
            }
        }
        else
        {
            dir = Linux.IP_CT_DIR_MAX;
        }
        AnnotatedError? err = CtKeyToLen(tab, key, out int len) ?? Nft.RegNumToIdx(dreg, len, out _);
        if (err is not null)
        {
            return err;
        }
        Nft.RegNumToIdx(dreg, len, out int dregIdx);
        op = new CtGet { Key = key, DregIdx = dregIdx, Dir = dir, Len = len };
        return null;
    }

    internal static AnnotatedError? InitCT(Table tab, ExprInfo exprInfo, out Operation? op)
    {
        op = null;
        AnnotatedError? err = NftAttrs.NfParseWithOpts(exprInfo.ExprData, new NfParseOpts { Policy = s_policy }, out Dictionary<ushort, BytesView>? attrs);
        if (err is not null)
        {
            return err;
        }
        bool dregOk = NftAttrs.AttrNetToHostU32(Linux.NFTA_CT_DREG, attrs!, out uint dreg);
        bool sregOk = NftAttrs.AttrNetToHostU32(Linux.NFTA_CT_SREG, attrs!, out _);
        if (dregOk && sregOk)
        {
            return NewAnnotatedError(ErrInvalidArgument, "ct expression cannot have both DREG and SREG");
        }
        if (dregOk)
        {
            err = InitCTGet(tab, (byte)dreg, attrs!, out CtGet? g);
            op = g;
            return err;
        }
        if (sregOk)
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "ct set operation is not supported");
        }
        return NewAnnotatedError(ErrInvalidArgument, "ct expression must have either DREG or SREG");
    }
}

/// <summary>Loads conntrack data into a register (nftables.ctGet).</summary>
public sealed class CtGet : Operation
{
    internal uint Key;
    internal int DregIdx;
    internal byte Dir;
    internal int Len;

    private ConnTrackInfoOpts InfoOpts(PacketBuffer pkt)
    {
        var opts = new ConnTrackInfoOpts
        {
            UseReplyDir = Dir switch
            {
                Linux.IP_CT_DIR_ORIGINAL => false,
                Linux.IP_CT_DIR_REPLY => true,
                _ => pkt.IsReplyPacket(),
            },
        };
        switch ((int)Key)
        {
            case Linux.NFT_CT_ID:
                opts.FillPseudoID = true;
                break;
            case Linux.NFT_CT_EXPIRATION:
                opts.FillExpiration = true;
                break;
            case Linux.NFT_CT_STATE:
                opts.FillState = true;
                break;
        }
        return opts;
    }

    private static uint CtStateToNFTState(ConnTrackState s) => s switch
    {
        ConnTrackState.ConnTrackStateInvalid => Linux.NF_CT_STATE_INVALID_BIT,
        ConnTrackState.ConnTrackStateEstablished => 1 << 1,
        ConnTrackState.ConnTrackStateEstablishedReply => 1 << 1,
        ConnTrackState.ConnTrackStateNew => 1 << 3,
        _ => 0,
    };

    public override void Evaluate(ref RegisterSet regs, in OpEvalCtx evalCtx)
    {
        PacketBuffer pkt = evalCtx.Pkt;
        ConnTrackInfo info = default;
        bool ok = pkt.FillConnTrackInfo(InfoOpts(pkt), ref info);
        Span<byte> dst = regs.Bytes.Slice(DregIdx, Len);
        if (!ok)
        {
            if (Key == Linux.NFT_CT_STATE)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(dst, Linux.NF_CT_STATE_INVALID_BIT);
                return;
            }
            regs.Verdict = new Verdict(NftConsts.VC(Linux.NFT_BREAK));
            return;
        }
        bool isIPv4 = info.NetProto == Hdr.IPv4ProtocolNumber;
        bool isIPv6 = info.NetProto == Hdr.IPv6ProtocolNumber;
        dst.Clear();
        switch ((int)Key)
        {
            case Linux.NFT_CT_STATE:
                BinaryPrimitives.WriteUInt32LittleEndian(dst, CtStateToNFTState(info.State));
                break;
            case Linux.NFT_CT_DIRECTION:
                dst[0] = (byte)info.Direction;
                break;
            case Linux.NFT_CT_EXPIRATION:
                BinaryPrimitives.WriteUInt32LittleEndian(dst, (uint)info.Expiration.Milliseconds());
                break;
            case Linux.NFT_CT_ID:
                BinaryPrimitives.WriteUInt32LittleEndian(dst, info.PseudoID);
                break;
            case Linux.NFT_CT_L3PROTOCOL:
                dst[0] = info.NetProto switch
                {
                    Hdr.IPv4ProtocolNumber => (byte)Linux.NFPROTO_IPV4,
                    Hdr.IPv6ProtocolNumber => (byte)Linux.NFPROTO_IPV6,
                    _ => (byte)Linux.NFPROTO_UNSPEC,
                };
                break;
            case Linux.NFT_CT_PROTOCOL:
                dst[0] = (byte)info.TransProto;
                break;
            case Linux.NFT_CT_SRC:
                CopyAddr(info.SrcAddr, dst);
                break;
            case Linux.NFT_CT_DST:
                CopyAddr(info.DstAddr, dst);
                break;
            case Linux.NFT_CT_PROTO_SRC:
                BinaryPrimitives.WriteUInt16BigEndian(dst, info.SrcPort);
                break;
            case Linux.NFT_CT_PROTO_DST:
                BinaryPrimitives.WriteUInt16BigEndian(dst, info.DstPort);
                break;
            case Linux.NFT_CT_SRC_IP when isIPv4:
            case Linux.NFT_CT_SRC_IP6 when isIPv6:
                CopyAddr(info.SrcAddr, dst);
                break;
            case Linux.NFT_CT_DST_IP when isIPv4:
            case Linux.NFT_CT_DST_IP6 when isIPv6:
                CopyAddr(info.DstAddr, dst);
                break;
            default:
                regs.Verdict = new Verdict(NftConsts.VC(Linux.NFT_BREAK));
                break;
        }
    }

    private static void CopyAddr(Address a, Span<byte> dst)
    {
        ReadOnlySpan<byte> s = a.AsSlice();
        s[..Math.Min(s.Length, dst.Length)].CopyTo(dst);
    }

    public override string GetExprName() => OpType.OpTypeCT.String();

    internal override Operation DeepCopy() => new CtGet { Key = Key, DregIdx = DregIdx, Dir = Dir, Len = Len };

    public override AnnotatedError? Dump(out byte[]? data)
    {
        var m = new NestedAttr();
        m.PutAttr(Linux.NFTA_CT_KEY, Nlmsg.PutU32(Key));
        m.PutAttr(Linux.NFTA_CT_DREG, Nft.FormatRegIdxForDump(DregIdx));
        if (Dir != Linux.IP_CT_DIR_MAX)
        {
            m.PutAttr(Linux.NFTA_CT_DIRECTION, Nlmsg.PutU8(Dir));
        }
        data = Nft.Buf(m);
        return null;
    }
}
