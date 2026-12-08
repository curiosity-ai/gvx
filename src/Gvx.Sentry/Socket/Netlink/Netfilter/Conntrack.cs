// Port of pkg/sentry/socket/netlink/netfilter/ctnetlink_xplat.go: the
// ctnetlink subsystems (conntrack get, dump, and delete; empty expectation
// dumps) and the routing of NETLINK_NETFILTER subsystems.
//
// The ipset subsystem (ipset_xplat.go) is not ported; its requests fail
// with EOPNOTSUPP.

using Gvx.Abi;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using Gvx.Tcpip;
using Gvx.Tcpip.Nftables;
using Gvx.Tcpip.Stack;
using System.Runtime.CompilerServices;
using H = Gvx.Tcpip.Header.Header;
using NetlinkPkg = Gvx.Sentry.Socket.Netlink.Netlink;
using NetlinkSocket = Gvx.Sentry.Socket.Netlink.Socket;
using NetstackStack = Gvx.Sentry.Socket.Netstack.Stack;
using SyserrNetstack = Gvx.Tcpip.SyserrNetstack;
using SysErr = Gvx.Syserr.Error;
using TcpipStack = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Sentry.Socket.Netlink.Netfilter;

public sealed partial class Protocol
{
    private const byte IpctnlMsgCtNew = 0, IpctnlMsgCtGet = 1, IpctnlMsgCtDelete = 2, IpctnlMsgCtGetCtrZero = 3, IpctnlMsgExpGet = 1;
    private const ushort CtnetlinkNewMsgType = (Linux.NFNL_SUBSYS_CTNETLINK << 8) | IpctnlMsgCtNew;
    private const ushort NlaTypeMask = 0x3fff;
    private const byte ConntrackProtocolICMP = 1, ConntrackProtocolICMP6 = 58;

    private const ushort CtaTupleOrig = 1, CtaTupleReply = 2, CtaStatus = 3, CtaProtoInfo = 4, CtaTimeout = 7, CtaMark = 8;
    private const ushort CtaUse = 11, CtaID = 12, CtaMarkMask = 21;
    private const ushort CtaTupleIP = 1, CtaTupleProto = 2;
    private const ushort CtaIPv4Src = 1, CtaIPv4Dst = 2, CtaIPv6Src = 3, CtaIPv6Dst = 4;
    private const ushort CtaProtoNum = 1, CtaProtoSrcPort = 2, CtaProtoDstPort = 3, CtaProtoICMPID = 4, CtaProtoICMPType = 5;
    private const ushort CtaProtoICMPCode = 6, CtaProtoICMPv6ID = 7, CtaProtoICMPv6Type = 8, CtaProtoICMPv6Code = 9;
    private const ushort CtaProtoInfoTCP = 1, CtaProtoInfoTCPState = 1;
    private const byte AfUnspec = 0, AfInet = 2, AfInet6 = 10;
    private const byte IcmpEchoRequest = 8, IcmpEchoReply = 0, Icmp6EchoRequest = 128, Icmp6EchoReply = 129;

    private static readonly ConditionalWeakTable<TcpipStack, object> s_nftablesHintLogged = [];

    /// <summary>
    /// Handles the subsystems other than nftables; reports false when the
    /// message goes to the nftables code (processXplat).
    /// </summary>
    private bool ProcessXplat(IContext ctx, NetlinkSocket s, Message msg, MessageSet ms, out SysErr? err)
    {
        NetlinkMessageHeader hdr = msg.Header();
        err = null;
        if (PayloadSize(hdr) < Linux.SizeOfNetfilterGenMsg)
        {
            return true;
        }
        switch (hdr.NetFilterSubsysID())
        {
            case Linux.NFNL_SUBSYS_CTNETLINK:
                err = ServeConntrack(((NetstackStack)s.Stack()!).TcpipStack, s, msg, ms);
                return true;
            case Linux.NFNL_SUBSYS_CTNETLINK_EXP:
                err = ProcessExpect(msg, ms);
                return true;
            case Linux.NFNL_SUBSYS_IPSET:
                Log.Debugf($"Netfilter netlink: the ipset subsystem is not ported");
                err = SyserrNetstack.ErrNotSupported;
                return true;
            case Linux.NFNL_SUBSYS_NFTABLES:
            case Linux.NFNL_SUBSYS_NFT_COMPAT:
                if (Nft.IsNFTablesEnabled())
                {
                    return false;
                }
                LogNFTablesDisabledOnce(s);
                break;
        }
        Log.Debugf($"Netfilter netlink: subsystem {hdr.NetFilterSubsysID()} is not supported");
        err = Syserr.ErrInvalidArgument;
        return true;
    }

    /// <summary>
    /// Answers a batch while nftables is off with EOPNOTSUPP, as Linux does
    /// for an absent subsystem; reports false when the batch goes on (rejectBatch).
    /// </summary>
    private static bool RejectBatch(IContext ctx, NetlinkSocket s, NetlinkMessageHeader hdr, ReadOnlyMemory<byte> buf, out SysErr? err)
    {
        err = null;
        if (hdr.Type != Linux.NFNL_MSG_BATCH_BEGIN || Nft.IsNFTablesEnabled())
        {
            return false;
        }
        LogNFTablesDisabledOnce(s);
        var ms = MessageSet.NewMessageSet(s.GetPortID(), hdr.Seq);
        s.DumpErrorRaw(buf.Span[..(int)hdr.Length], ms, (int)SyserrNetstack.ErrNotSupported.ToLinux());
        err = s.SendResponse(ctx, ms);
        return true;
    }

    /// <summary>Warns once per stack that a guest used nftables while it is off (logNFTablesDisabledOnce).</summary>
    private static void LogNFTablesDisabledOnce(NetlinkSocket s)
    {
        if (s.Stack() is not NetstackStack ns)
        {
            return;
        }
        if (s_nftablesHintLogged.TryAdd(ns.TcpipStack, new object()))
        {
            Log.Warningf($"Netfilter netlink: nftables is disabled; use legacy iptables (for example, IPTABLES_MODE=legacy or /usr/local/sbin/.iptables-legacy in docker:dind)");
        }
    }

    /// <summary>Answers IPCTNL_MSG_EXP_GET dumps with an empty table (processExpect).</summary>
    private static SysErr? ProcessExpect(Message msg, MessageSet ms)
    {
        NetlinkMessageHeader hdr = msg.Header();
        if (hdr.NetFilterMsgType().Value != IpctnlMsgExpGet || (hdr.Flags & Linux.NLM_F_DUMP) != Linux.NLM_F_DUMP)
        {
            return Syserr.ErrInvalidArgument;
        }
        ms.Multi = true;
        return null;
    }

    private static SysErr? ServeConntrack(TcpipStack table, NetlinkSocket dumps, Message msg, MessageSet ms)
    {
        NetlinkMessageHeader hdr = msg.Header();
        NetFilterGenMsg gen = default;
        if (!msg.GetData(ref gen, out AttrsView view) || !ParseNlAttrs(view.Bytes, out Dictionary<ushort, ReadOnlyMemory<byte>> attrs))
        {
            return Syserr.ErrInvalidArgument;
        }
        switch (hdr.Type & 0xff)
        {
            case IpctnlMsgCtGet:
            case IpctnlMsgCtGetCtrZero:
                if ((hdr.Flags & Linux.NLM_F_DUMP) == Linux.NLM_F_DUMP)
                {
                    return DumpConntrack(dumps, table, gen.Family, attrs);
                }
                return GetConntrack(table, attrs, ms);
            case IpctnlMsgCtDelete:
                return DeleteConntrack(table, gen.Family, attrs);
        }
        Log.Debugf($"Netfilter netlink: conntrack message {hdr.Type & 0xff} is not supported");
        return SyserrNetstack.ErrNotSupported;
    }

    /// <summary>The attributes of b by type without the flag bits; a later one wins (parseNlAttrs).</summary>
    private static bool ParseNlAttrs(ReadOnlyMemory<byte> b, out Dictionary<ushort, ReadOnlyMemory<byte>> attrs)
    {
        attrs = [];
        var view = new AttrsView(b);
        while (!view.Empty())
        {
            if (!view.ParseFirst(out NetlinkAttrHeader hdr, out ReadOnlyMemory<byte> value, out AttrsView rest))
            {
                return false;
            }
            attrs[(ushort)(hdr.Type & NlaTypeMask)] = value;
            view = rest;
        }
        return true;
    }

    /// <summary>The fields a request names of a tuple (tupleSpec).</summary>
    private sealed class TupleSpec
    {
        public NetworkProtocolNumber NetProto;
        public Address Src, Dst;
        public bool HasSrc, HasDst;
        public byte Protocol;
        public bool HasProtocol;
        public ushort SrcPort, DstPort;
        public bool HasSrcPort, HasDstPort;

        public bool Full() => HasSrc && HasDst && HasProtocol && HasSrcPort && HasDstPort;

        public bool Matches(in ConntrackTuple c) =>
            !((NetProto != 0 && NetProto != c.NetProto) ||
              (HasProtocol && (TransportProtocolNumber)Protocol != c.TransProto) ||
              (HasSrc && Src != c.Src) ||
              (HasDst && Dst != c.Dst) ||
              (HasSrcPort && SrcPort != c.SrcPort) ||
              (HasDstPort && DstPort != c.DstPort));
    }

    private static SysErr? ParseTuple(ReadOnlyMemory<byte> value, bool reply, out TupleSpec t)
    {
        t = new TupleSpec();
        if (!ParseNlAttrs(value, out Dictionary<ushort, ReadOnlyMemory<byte>> outer))
        {
            return Syserr.ErrInvalidArgument;
        }
        if (outer.TryGetValue(CtaTupleIP, out ReadOnlyMemory<byte> ipAttrs))
        {
            if (!ParseNlAttrs(ipAttrs, out Dictionary<ushort, ReadOnlyMemory<byte>> attrs))
            {
                return Syserr.ErrInvalidArgument;
            }
            // Go walks a map; a request with both families keeps whichever
            // came last in that walk. Types go in ascending order here.
            foreach (ushort typ in attrs.Keys.Order())
            {
                ReadOnlySpan<byte> v = attrs[typ].Span;
                switch (typ)
                {
                    case CtaIPv4Src:
                    case CtaIPv4Dst:
                        if (v.Length != H.IPv4AddressSize)
                        {
                            return Syserr.ErrInvalidArgument;
                        }
                        t.NetProto = H.IPv4ProtocolNumber;
                        if (typ == CtaIPv4Src)
                        {
                            (t.Src, t.HasSrc) = (Address.AddrFromSlice(v), true);
                        }
                        else
                        {
                            (t.Dst, t.HasDst) = (Address.AddrFromSlice(v), true);
                        }
                        break;
                    case CtaIPv6Src:
                    case CtaIPv6Dst:
                        if (v.Length != H.IPv6AddressSize)
                        {
                            return Syserr.ErrInvalidArgument;
                        }
                        t.NetProto = H.IPv6ProtocolNumber;
                        if (typ == CtaIPv6Src)
                        {
                            (t.Src, t.HasSrc) = (Address.AddrFromSlice(v), true);
                        }
                        else
                        {
                            (t.Dst, t.HasDst) = (Address.AddrFromSlice(v), true);
                        }
                        break;
                }
            }
        }
        if (outer.TryGetValue(CtaTupleProto, out ReadOnlyMemory<byte> protoAttrs))
        {
            if (!ParseNlAttrs(protoAttrs, out Dictionary<ushort, ReadOnlyMemory<byte>> attrs))
            {
                return Syserr.ErrInvalidArgument;
            }
            if (attrs.TryGetValue(CtaProtoNum, out ReadOnlyMemory<byte> pv) && pv.Length >= 1)
            {
                (t.Protocol, t.HasProtocol) = (pv.Span[0], true);
            }
            bool Port(ushort typ, out ushort port)
            {
                port = 0;
                if (!attrs.TryGetValue(typ, out ReadOnlyMemory<byte> v) || v.Length < 2)
                {
                    return false;
                }
                port = (ushort)((v.Span[0] << 8) | v.Span[1]);
                return true;
            }
            if (t.Protocol is ConntrackProtocolICMP or ConntrackProtocolICMP6)
            {
                ushort typ = t.Protocol == ConntrackProtocolICMP6 ? CtaProtoICMPv6ID : CtaProtoICMPID;
                if (Port(typ, out ushort id))
                {
                    if (reply)
                    {
                        (t.DstPort, t.HasDstPort, t.SrcPort, t.HasSrcPort) = (id, true, 0, true);
                    }
                    else
                    {
                        (t.SrcPort, t.HasSrcPort, t.DstPort, t.HasDstPort) = (id, true, 0, true);
                    }
                }
            }
            else
            {
                t.HasSrcPort = Port(CtaProtoSrcPort, out t.SrcPort);
                t.HasDstPort = Port(CtaProtoDstPort, out t.DstPort);
            }
        }
        return null;
    }

    /// <summary>The selection of a conntrack request (connFilter).</summary>
    private sealed class ConnFilter
    {
        public byte Family;
        public TupleSpec? Orig, Reply;
        public bool HasID, HasMark;
        public uint ID, Mark, MarkMask = 0xffffffff;

        public bool SelectsFamily(NetworkProtocolNumber proto) => Family switch
        {
            AfInet => proto == H.IPv4ProtocolNumber,
            AfInet6 => proto == H.IPv6ProtocolNumber,
            _ => true,
        };

        public bool Matches(ConntrackEntry e)
        {
            if (!SelectsFamily(e.Original.NetProto) || (Orig is not null && !Orig.Matches(e.Original)) || (Reply is not null && !Reply.Matches(e.Reply)))
            {
                return false;
            }
            if (HasMark && (Mark & MarkMask) != (e.Mark & MarkMask))
            {
                return false;
            }
            return !HasID || ID == e.ID;
        }

        public SysErr? FullTuple(out ConntrackTuple tuple)
        {
            tuple = default;
            TupleSpec? spec = Orig ?? Reply;
            if (spec is null || !spec.Full())
            {
                return Syserr.ErrInvalidArgument;
            }
            tuple = new ConntrackTuple
            {
                NetProto = spec.NetProto,
                TransProto = (TransportProtocolNumber)spec.Protocol,
                Src = spec.Src,
                Dst = spec.Dst,
                SrcPort = spec.SrcPort,
                DstPort = spec.DstPort,
            };
            return null;
        }

        public bool AcceptsID(ConntrackEntry e) => !HasID || ID == e.ID;
    }

    private static bool ReadU32(ReadOnlySpan<byte> v, out uint r)
    {
        r = 0;
        if (v.Length < 4)
        {
            return false;
        }
        r = ((uint)v[0] << 24) | ((uint)v[1] << 16) | ((uint)v[2] << 8) | v[3];
        return true;
    }

    private static SysErr? ParseFilter(byte family, Dictionary<ushort, ReadOnlyMemory<byte>> attrs, out ConnFilter f)
    {
        f = new ConnFilter { Family = family };
        if (attrs.TryGetValue(CtaTupleOrig, out ReadOnlyMemory<byte> o))
        {
            if (ParseTuple(o, false, out TupleSpec t) is { } err)
            {
                return err;
            }
            f.Orig = t;
        }
        if (attrs.TryGetValue(CtaTupleReply, out ReadOnlyMemory<byte> r))
        {
            if (ParseTuple(r, true, out TupleSpec t) is { } err)
            {
                return err;
            }
            f.Reply = t;
        }
        if (attrs.TryGetValue(CtaID, out ReadOnlyMemory<byte> idv))
        {
            if (!ReadU32(idv.Span, out f.ID))
            {
                return Syserr.ErrInvalidArgument;
            }
            f.HasID = true;
        }
        if (attrs.TryGetValue(CtaMark, out ReadOnlyMemory<byte> mv))
        {
            if (!ReadU32(mv.Span, out f.Mark))
            {
                return Syserr.ErrInvalidArgument;
            }
            f.HasMark = true;
        }
        if (attrs.TryGetValue(CtaMarkMask, out ReadOnlyMemory<byte> mmv) && !ReadU32(mmv.Span, out f.MarkMask))
        {
            return Syserr.ErrInvalidArgument;
        }
        return null;
    }

    private static SysErr? GetConntrack(TcpipStack table, Dictionary<ushort, ReadOnlyMemory<byte>> attrs, MessageSet ms)
    {
        if (ParseFilter(AfUnspec, attrs, out ConnFilter f) is { } err)
        {
            return err;
        }
        if (f.FullTuple(out ConntrackTuple tuple) is { } terr)
        {
            return terr;
        }
        if (!table.ConntrackLookup(tuple, out ConntrackEntry e) || !f.AcceptsID(e))
        {
            return Syserr.ErrNoFileOrDir;
        }
        PutEntry(ms.AddMessage(new NetlinkMessageHeader { Type = CtnetlinkNewMsgType }), e);
        return null;
    }

    private static SysErr? DeleteConntrack(TcpipStack table, byte family, Dictionary<ushort, ReadOnlyMemory<byte>> attrs)
    {
        if (ParseFilter(family, attrs, out ConnFilter f) is { } err)
        {
            return err;
        }
        foreach (TupleSpec? spec in (TupleSpec?[])[f.Orig, f.Reply])
        {
            if (spec is not null && spec.Full())
            {
                if (f.FullTuple(out ConntrackTuple tuple) is { } terr)
                {
                    return terr;
                }
                return table.ConntrackDeleteTuple(tuple, f.AcceptsID, out _) ? null : Syserr.ErrNoFileOrDir;
            }
        }
        table.ConntrackDelete(f.Matches);
        return null;
    }

    private static SysErr? DumpConntrack(NetlinkSocket dumps, TcpipStack table, byte family, Dictionary<ushort, ReadOnlyMemory<byte>> attrs)
    {
        if (ParseFilter(family, attrs, out ConnFilter f) is { } err)
        {
            return err;
        }
        return dumps.StartDump(new ConntrackDump(table.ConntrackScanner(), f));
    }

    /// <summary>Streams the matching connections, a hash bucket at a time (conntrackDump).</summary>
    private sealed class ConntrackDump(TcpipStack.ConntrackScan scan, ConnFilter filter) : IDumper
    {
        private readonly List<ConntrackEntry> _scanned = [];
        private int _next;
        private readonly List<ConntrackEntry> _scratch = [];
        private bool _scanDone;

        public SysErr? DumpChunk(IContext ctx, MessageSet chunk, int limit, out bool more)
        {
            int size = 0;
            while (true)
            {
                while (_next < _scanned.Count)
                {
                    Message m = chunk.AddMessage(new NetlinkMessageHeader { Type = CtnetlinkNewMsgType });
                    PutEntry(m, _scanned[_next]);
                    size += NetlinkPkg.MessageSize(m);
                    if (size > limit && chunk.Messages.Count > 1)
                    {
                        chunk.Messages.RemoveAt(chunk.Messages.Count - 1);
                        more = true;
                        return null;
                    }
                    _next++;
                    if (size >= limit)
                    {
                        more = true;
                        return null;
                    }
                }
                if (_scanDone)
                {
                    more = false;
                    return null;
                }
                ScanBucket();
            }
        }

        private void ScanBucket()
        {
            _scratch.Clear();
            _scanDone = !scan(_scratch);
            _scanned.Clear();
            _next = 0;
            foreach (ConntrackEntry e in _scratch)
            {
                if (filter.Matches(e))
                {
                    _scanned.Add(e);
                }
            }
        }

        public void DumpDone()
        {
            _scanned.Clear();
            _scratch.Clear();
        }
    }

    private static void PutEntry(Message m, ConntrackEntry e)
    {
        m.Put(new NetFilterGenMsg { Family = FamilyOf(e.Original.NetProto), Version = Linux.NFNETLINK_V0 });
        m.PutNestedAttr(CtaTupleOrig | Linux.NLA_F_NESTED, TupleAttrs(e.Original, false));
        m.PutNestedAttr(CtaTupleReply | Linux.NLA_F_NESTED, TupleAttrs(e.Reply, true));
        m.PutAttr(CtaStatus, Nlmsg.Nlmsg.PutU32(e.Status));
        m.PutAttr(CtaTimeout, Nlmsg.Nlmsg.PutU32((uint)(e.Timeout.Nanoseconds() / 1_000_000_000L)));
        if (e.HasTCPState)
        {
            var tcp = new NestedAttr();
            tcp.PutAttr(CtaProtoInfoTCPState, Nlmsg.Nlmsg.PutU8(e.TCPState));
            var info = new NestedAttr();
            info.PutAttrBytes(CtaProtoInfoTCP | Linux.NLA_F_NESTED, tcp.Span);
            m.PutNestedAttr(CtaProtoInfo | Linux.NLA_F_NESTED, info);
        }
        m.PutAttr(CtaMark, Nlmsg.Nlmsg.PutU32(e.Mark));
        m.PutAttr(CtaID, Nlmsg.Nlmsg.PutU32(e.ID));
        m.PutAttr(CtaUse, Nlmsg.Nlmsg.PutU32(1));
    }

    private static byte FamilyOf(NetworkProtocolNumber proto) => proto == H.IPv6ProtocolNumber ? AfInet6 : AfInet;

    private static NestedAttr TupleAttrs(in ConntrackTuple t, bool reply)
    {
        var ip = new NestedAttr();
        (ushort srcType, ushort dstType) = t.NetProto == H.IPv6ProtocolNumber ? (CtaIPv6Src, CtaIPv6Dst) : (CtaIPv4Src, CtaIPv4Dst);
        ip.PutAttrBytes(srcType, t.Src.AsSlice());
        ip.PutAttrBytes(dstType, t.Dst.AsSlice());

        var proto = new NestedAttr();
        proto.PutAttr(CtaProtoNum, Nlmsg.Nlmsg.PutU8((byte)t.TransProto));
        if (t.TransProto == H.ICMPv4ProtocolNumber || t.TransProto == H.ICMPv6ProtocolNumber)
        {
            bool v6 = t.TransProto == H.ICMPv6ProtocolNumber;
            ushort id = t.SrcPort;
            byte typ = v6 ? Icmp6EchoRequest : IcmpEchoRequest;
            (ushort idType, ushort typeType, ushort codeType) = v6
                ? (CtaProtoICMPv6ID, CtaProtoICMPv6Type, CtaProtoICMPv6Code)
                : (CtaProtoICMPID, CtaProtoICMPType, CtaProtoICMPCode);
            if (reply)
            {
                id = t.DstPort;
                typ = v6 ? Icmp6EchoReply : IcmpEchoReply;
            }
            proto.PutAttr(idType, Nlmsg.Nlmsg.PutU16(id));
            proto.PutAttr(typeType, Nlmsg.Nlmsg.PutU8(typ));
            proto.PutAttr(codeType, Nlmsg.Nlmsg.PutU8(0));
        }
        else
        {
            proto.PutAttr(CtaProtoSrcPort, Nlmsg.Nlmsg.PutU16(t.SrcPort));
            proto.PutAttr(CtaProtoDstPort, Nlmsg.Nlmsg.PutU16(t.DstPort));
        }

        var outAttr = new NestedAttr();
        outAttr.PutAttrBytes(CtaTupleIP | Linux.NLA_F_NESTED, ip.Span);
        outAttr.PutAttrBytes(CtaTupleProto | Linux.NLA_F_NESTED, proto.Span);
        return outAttr;
    }
}
