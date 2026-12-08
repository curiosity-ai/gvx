// Port of pkg/sentry/socket/netlink/route: protocol.go, link_stats_xplat.go,
// neigh_xplat.go, neigh_dump_xplat.go, and rule_xplat.go. The NETLINK_ROUTE
// protocol answers link, address, route, neighbor, and routing rule
// requests over an inet stack.
//
// Go iterates the attribute map of a rule request in random order, so the
// error of a request with several bad attributes can vary. The port checks
// attributes in ascending type order, one of Go's possible orders.

using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Inet;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using Gvx.Tcpip;
using Gvx.Tcpip.Link.Vxlan;
using Gvx.Tcpip.Stack;
using InetRoute = Gvx.Sentry.Inet.Route;
using InetStack = Gvx.Sentry.Inet.IStack;
using KTask = Gvx.Sentry.Kernel.Task;
using NetlinkPkg = Gvx.Sentry.Socket.Netlink.Netlink;
using NetlinkSocket = Gvx.Sentry.Socket.Netlink.Socket;
using NetstackStack = Gvx.Sentry.Socket.Netstack.Stack;
using RouteFlow = Gvx.Sentry.Socket.Netstack.RouteFlow;
using SyserrNetstack = Gvx.Tcpip.SyserrNetstack;
using SysErr = Gvx.Syserr.Error;
using TcpipAddress = Gvx.Tcpip.Address;
using TcpipStackT = Gvx.Tcpip.Stack.Stack;
using VxlanEndpoint = Gvx.Tcpip.Link.Vxlan.Endpoint;

namespace Gvx.Sentry.Socket.Netlink.Route;

/// <summary>The NETLINK_ROUTE protocol (Go: route.Protocol).</summary>
public sealed class Protocol : IRouteProtocol
{
    // The operational class of a message type, in its lower two bits.
    private const int KindGet = 0x2;

    // The number of 64-bit counters in struct rtnl_link_stats64 of Linux 6.8.
    private const int RtnlLinkStats64Fields = 25;

    // Neighbor attributes and constants of include/uapi/linux/neighbour.h.
    private const ushort NdaDst = 1;
    private const ushort NdaLLAddr = 2;
    private const ushort NdaPort = 6;
    private const ushort NdaVNI = 7;
    private const ushort NdaIfindex = 8;
    private const ushort NdaMaster = 9;
    private const int NdmsgSize = 12;
    private const int IfinfoSize = 16;
    private const ushort IflaMaster = 10;
    private const byte AfBridge = 7;
    private const byte RtnUnicast = 1;
    private const ushort NudIncomp = 0x01;
    private const ushort NudReachable = 0x02;
    private const ushort NudStale = 0x04;
    private const ushort NudDelay = 0x08;
    private const ushort NudProbe = 0x10;
    private const ushort NudFailed = 0x20;
    private const ushort NudNoARP = 0x40;
    private const ushort NudPermanent = 0x80;
    private const byte NtfSelf = 0x02;
    private const byte NtfMaster = 0x04;

    // The flags that an FDB entry keeps from its request.
    private const byte NtfFDBKept = 0x10 | 0x80;

    // Routing rule attributes and flags of include/uapi/linux/fib_rules.h.
    private const int FibRuleHdrSize = 12;
    private const ushort FraDst = 1;
    private const ushort FraSrc = 2;
    private const ushort FraIifname = 3;
    private const ushort FraGoto = 4;
    private const ushort FraPriority = 6;
    private const ushort FraFwmark = 10;
    private const ushort FraFlow = 11;
    private const ushort FraTunID = 12;
    private const ushort FraSuppressIfgroup = 13;
    private const ushort FraSuppressPrefixlen = 14;
    private const ushort FraTable = 15;
    private const ushort FraFwmask = 16;
    private const ushort FraOifname = 17;
    private const ushort FraPad = 18;
    private const ushort FraL3mdev = 19;
    private const ushort FraUIDRange = 20;
    private const ushort FraProtocol = 21;
    private const ushort FraIPProto = 22;
    private const ushort FraSportRange = 23;
    private const ushort FraDportRange = 24;
    private const uint FibRuleInvert = 0x2;
    private const uint FibRuleIifDetached = 0x8;
    private const uint FibRuleOifDetached = 0x10;
    private const int IfNameSize = 16;

    // RTAX_MTU, the MTU entry of RTA_METRICS.
    private const ushort RtaxMTU = 2;

    /// <summary>Creates a NETLINK_ROUTE protocol (Go: NewProtocol).</summary>
    public static SysErr? NewProtocol(KTask t, out IProtocol? protocol)
    {
        protocol = new Protocol();
        return null;
    }

    int IProtocol.Protocol() => Linux.NETLINK_ROUTE;

    public bool CanSend() => true;

    // From net/core/rtnetlink.c:rtnetlink_rcv.
    public SysErr? Receive(IContext ctx, NetlinkSocket s, ReadOnlyMemory<byte> buf) => s.ProcessMessages(ctx, buf);

    // ---- links ----

    private SysErr? DumpLinks(InetStack? stack, Message msg, MessageSet ms)
    {
        // RTM_GETLINK dumps may carry ifinfomsg or rtgenmsg; only the family
        // and IFLA_MASTER matter.
        byte family = 0;
        msg.GetData(ref family, out _);
        uint masterFilter = 0;
        InterfaceInfoMessage ifi = default;
        if (msg.GetData(ref ifi, out AttrsView attrs))
        {
            while (!attrs.Empty())
            {
                if (!attrs.ParseFirst(out NetlinkAttrHeader ahdr, out ReadOnlyMemory<byte> value, out AttrsView rest))
                {
                    return Syserr.ErrInvalidArgument;
                }
                attrs = rest;
                if (ahdr.Type == Linux.IFLA_MASTER)
                {
                    if (!new BytesView(value).TryUint32(out masterFilter))
                    {
                        return Syserr.ErrInvalidArgument;
                    }
                }
            }
        }

        // The answer always ends with NLMSG_DONE.
        ms.Multi = true;
        if (stack is null)
        {
            return null;
        }
        Dictionary<int, Interface> ifaces = stack.Interfaces();
        var ids = ifaces.Keys.ToArray();
        Array.Sort(ids);
        foreach (int idx in ids)
        {
            Interface iface = ifaces[idx];
            if (masterFilter != 0 && iface.Master != masterFilter)
            {
                continue;
            }
            if (family == Linux.AF_BRIDGE)
            {
                if (BridgePortFlags(stack, idx, out bool isolated, out bool hairpin))
                {
                    AddBridgePortLinkMessage(ms, idx, iface, isolated, hairpin);
                }
                continue;
            }
            AddNewLinkMessageWithStats(ms, stack, idx, iface);
        }
        return null;
    }

    private SysErr? GetLink(InetStack? stack, Message msg, MessageSet ms)
    {
        if (stack is null)
        {
            return null;
        }
        InterfaceInfoMessage ifi = default;
        if (!msg.GetData(ref ifi, out AttrsView attrs))
        {
            return Syserr.ErrInvalidArgument;
        }
        byte[]? byName = null;
        while (!attrs.Empty())
        {
            if (!attrs.ParseFirst(out NetlinkAttrHeader ahdr, out ReadOnlyMemory<byte> value, out AttrsView rest))
            {
                return Syserr.ErrInvalidArgument;
            }
            attrs = rest;
            if (ahdr.Type == Linux.IFLA_IFNAME)
            {
                if (value.Length < 1)
                {
                    return Syserr.ErrInvalidArgument;
                }
                byName = value.Span[..^1].ToArray();
            }
        }

        foreach (var (idx, i) in stack.Interfaces())
        {
            if (ifi.Index > 0)
            {
                if (idx != ifi.Index)
                {
                    continue;
                }
            }
            else if (byName is not null)
            {
                if (!byName.AsSpan().SequenceEqual(System.Text.Encoding.UTF8.GetBytes(i.Name)))
                {
                    continue;
                }
            }
            else
            {
                // No criteria.
                return Syserr.ErrInvalidArgument;
            }
            if (ifi.Family == Linux.AF_BRIDGE)
            {
                if (!BridgePortFlags(stack, idx, out bool isolated, out bool hairpin))
                {
                    return Syserr.ErrInvalidArgument;
                }
                AddBridgePortLinkMessage(ms, idx, i, isolated, hairpin);
            }
            else
            {
                AddNewLinkMessageWithStats(ms, stack, idx, i);
            }
            return null;
        }
        return Syserr.ErrNoDevice;
    }

    private static SysErr? NewLink(IContext ctx, NetlinkSocket s, Message msg)
    {
        InetStack? stack = s.Stack();
        return stack is null ? Syserr.ErrProtocolNotSupported : stack.SetInterface(ctx, msg);
    }

    private static SysErr? SetLink(IContext ctx, NetlinkSocket s, Message msg)
    {
        InetStack? stack = s.Stack();
        if (stack is null)
        {
            return Syserr.ErrProtocolNotSupported;
        }
        if ((msg.Header().Flags & Linux.NLM_F_CREATE) == Linux.NLM_F_CREATE)
        {
            return Syserr.ErrInvalidArgument;
        }
        return stack.SetInterface(ctx, msg);
    }

    private static SysErr? DelLink(IContext ctx, NetlinkSocket s, Message msg)
    {
        InetStack? stack = s.Stack();
        if (stack is null)
        {
            return Syserr.ErrProtocolNotSupported;
        }
        InterfaceInfoMessage ifinfomsg = default;
        if (!msg.GetData(ref ifinfomsg, out AttrsView attrs))
        {
            return Syserr.ErrInvalidArgument;
        }
        if (ifinfomsg.Index == 0)
        {
            // Search by the interface name.
            if (!attrs.ParseFirst(out NetlinkAttrHeader ahdr, out ReadOnlyMemory<byte> value, out _))
            {
                return Syserr.ErrInvalidArgument;
            }
            if (ahdr.Type != Linux.IFLA_IFNAME)
            {
                return Syserr.ErrInvalidArgument;
            }
            if (value.Length < 1)
            {
                return Syserr.ErrInvalidArgument;
            }
            byte[] ifname = value.Span[..^1].ToArray();
            foreach (var (idx, ifa) in stack.Interfaces())
            {
                if (ifname.AsSpan().SequenceEqual(System.Text.Encoding.UTF8.GetBytes(ifa.Name)))
                {
                    ifinfomsg.Index = idx;
                    break;
                }
            }
            if (ifinfomsg.Index == 0)
            {
                return Syserr.ErrNoDevice;
            }
        }
        return Syserr.FromError(stack.RemoveInterface(ctx, ifinfomsg.Index));
    }

    private static byte LinkOperState(Interface i, byte fallback) =>
        NetstackStack.LinkOperState(i.Kind ?? "", i.Flags, out byte st) ? st : fallback;

    // Whether link messages carry IFLA_ADDRESS and IFLA_BROADCAST for i.
    private static bool HasLinkLayerAddr(Interface i) => !NetstackStack.LinkHasNoLinkLayer(i.Kind ?? "") || (i.Addr?.Length ?? 0) > 0;

    private static bool BridgePortFlags(InetStack? stack, int idx, out bool isolated, out bool hairpin)
    {
        if (stack is not NetstackStack ns)
        {
            isolated = hairpin = false;
            return false;
        }
        return ns.BridgePortFlags(idx, out isolated, out hairpin);
    }

    private static byte BoolU8(bool b) => b ? (byte)1 : (byte)0;

    private static void PutBridgePortAttrs(NestedAttr dst, uint flags, bool isolated, bool hairpin)
    {
        // BR_STATE_DISABLED when the link is down.
        byte state = (flags & Linux.IFF_UP) != 0 ? (byte)Linux.BR_STATE_FORWARDING : (byte)0;
        dst.PutAttr(Linux.IFLA_BRPORT_STATE, state);
        dst.PutAttr(Linux.IFLA_BRPORT_MODE, BoolU8(hairpin));
        dst.PutAttr(Linux.IFLA_BRPORT_ISOLATED, BoolU8(isolated));
    }

    private static byte OperState(Interface i) =>
        LinkOperState(i, (i.Flags & Linux.IFF_RUNNING) != 0 ? (byte)Linux.IF_OPER_UP : (byte)Linux.IF_OPER_DOWN);

    // An AF_BRIDGE RTM_NEWLINK message for a bridge port, as
    // net/bridge/br_netlink.c:br_fill_ifinfo writes it.
    private static void AddBridgePortLinkMessage(MessageSet ms, int idx, Interface i, bool isolated, bool hairpin)
    {
        Message m = ms.AddMessage(new NetlinkMessageHeader { Type = Linux.RTM_NEWLINK });
        m.Put(new InterfaceInfoMessage { Family = Linux.AF_BRIDGE, Type = i.DeviceType, Index = idx, Flags = i.Flags });
        m.PutAttrString(Linux.IFLA_IFNAME, i.Name);
        m.PutAttr(Linux.IFLA_MTU, i.MTU);
        m.PutAttr(Linux.IFLA_OPERSTATE, OperState(i));
        if (HasLinkLayerAddr(i))
        {
            byte[] mac = i.Addr is { Length: > 0 } a ? a : new byte[6];
            m.PutAttrBytes(Linux.IFLA_ADDRESS, mac);
        }
        if (i.Master != 0)
        {
            m.PutAttr(Linux.IFLA_MASTER, i.Master);
        }
        var protInfo = new NestedAttr();
        PutBridgePortAttrs(protInfo, i.Flags, isolated, hairpin);
        m.PutNestedAttr((ushort)(Linux.IFLA_PROTINFO | Linux.NLA_F_NESTED), protInfo);
    }

    private static void PutLinkAddrs(Message m, Interface i)
    {
        if (!HasLinkLayerAddr(i))
        {
            return;
        }
        byte[] mac = new byte[6];
        byte[] brd = mac;
        if (i.Addr is { Length: > 0 } a)
        {
            mac = a;
            brd = new byte[a.Length];
            brd.AsSpan().Fill(0xff);
        }
        m.PutAttrBytes(Linux.IFLA_ADDRESS, mac);
        m.PutAttrBytes(Linux.IFLA_BROADCAST, brd);
    }

    private static void WriteLinkInfo(Message m, int idx, Interface i)
    {
        m.Put(new InterfaceInfoMessage { Family = Linux.AF_UNSPEC, Type = i.DeviceType, Index = idx, Flags = i.Flags });
        m.PutAttrString(Linux.IFLA_IFNAME, i.Name);
        m.PutAttr(Linux.IFLA_MTU, i.MTU);
        m.PutAttr(Linux.IFLA_OPERSTATE, OperState(i));
        PutLinkAddrs(m, i);
        if (i.Master != 0)
        {
            m.PutAttr(Linux.IFLA_MASTER, i.Master);
        }
        if (!string.IsNullOrEmpty(i.Kind))
        {
            var nested = new NestedAttr();
            nested.PutAttrString(Linux.IFLA_INFO_KIND, i.Kind);
            PutLinkInfoData(nested, null, idx, i);
            m.PutNestedAttr(Linux.IFLA_LINKINFO, nested);
        }
    }

    private static void WriteLinkInfoWithStack(Message m, int idx, Interface i, InetStack stack)
    {
        m.Put(new InterfaceInfoMessage { Family = Linux.AF_UNSPEC, Type = i.DeviceType, Index = idx, Flags = i.Flags });
        m.PutAttrString(Linux.IFLA_IFNAME, i.Name);
        m.PutAttr(Linux.IFLA_MTU, i.MTU);
        m.PutAttr(Linux.IFLA_OPERSTATE, OperState(i));
        PutLinkAddrs(m, i);
        if (i.Master != 0)
        {
            m.PutAttr(Linux.IFLA_MASTER, i.Master);
        }
        bool isBridgePort = BridgePortFlags(stack, idx, out bool isolated, out bool hairpin);
        bool hasKind = !string.IsNullOrEmpty(i.Kind);
        if (hasKind || isBridgePort)
        {
            var nested = new NestedAttr();
            if (hasKind)
            {
                nested.PutAttrString(Linux.IFLA_INFO_KIND, i.Kind);
                PutLinkInfoData(nested, stack, idx, i);
            }
            if (isBridgePort)
            {
                nested.PutAttrString(Linux.IFLA_INFO_SLAVE_KIND, "bridge");
                var slaveData = new NestedAttr();
                PutBridgePortAttrs(slaveData, i.Flags, isolated, hairpin);
                // As rtnl_link_slave_info_fill writes it, without NLA_F_NESTED.
                nested.PutAttrBytes(Linux.IFLA_INFO_SLAVE_DATA, slaveData.Span);
            }
            m.PutNestedAttr(Linux.IFLA_LINKINFO, nested);
        }
    }

    // AddNewLinkMessage plus IFLA_STATS64, the counters of the link.
    private static void AddNewLinkMessageWithStats(MessageSet ms, InetStack stack, int idx, Interface i)
    {
        Message m = ms.AddMessage(new NetlinkMessageHeader { Type = Linux.RTM_NEWLINK });
        WriteLinkInfoWithStack(m, idx, i, stack);
        var dev = new StrongBox<StatDev>();
        if (stack.Statistics(dev, i.Name) != Errno.NOERRNO)
        {
            // The link has no counters, as for a link that vanished.
            return;
        }
        m.PutAttrBytes(Linux.IFLA_STATS64, LinkStats64(dev.Value));
    }

    // struct rtnl_link_stats64 for the /proc/net/dev counters of a link.
    private static byte[] LinkStats64(in StatDev dev)
    {
        const int devRxBytes = 0, devRxPackets = 1, devRxErrors = 2, devRxDropped = 3, devRxMulticast = 7;
        const int devTxBytes = 8, devTxPackets = 9, devTxErrors = 10, devTxDropped = 11;
        var b = new byte[8 * RtnlLinkStats64Fields];
        Span<ulong> fields = stackalloc ulong[RtnlLinkStats64Fields];
        fields.Clear();
        fields[0] = dev[devRxPackets];
        fields[1] = dev[devTxPackets];
        fields[2] = dev[devRxBytes];
        fields[3] = dev[devTxBytes];
        fields[4] = dev[devRxErrors];
        fields[5] = dev[devTxErrors];
        fields[6] = dev[devRxDropped];
        fields[7] = dev[devTxDropped];
        fields[8] = dev[devRxMulticast];
        for (int i = 0; i < fields.Length; i++)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(8 * i), fields[i]);
        }
        return b;
    }

    public void AddNewLinkMessage(MessageSet ms, int idx, Interface i)
    {
        Message m = ms.AddMessage(new NetlinkMessageHeader { Type = Linux.RTM_NEWLINK });
        WriteLinkInfo(m, idx, i);
    }

    public void AddDelLinkMessage(MessageSet ms, int idx, Interface i)
    {
        Message m = ms.AddMessage(new NetlinkMessageHeader { Type = Linux.RTM_DELLINK });
        WriteLinkInfo(m, idx, i);
    }

    // IFLA_INFO_DATA for the links whose kind has one. Notifications have no
    // stack and carry the kind only.
    private static void PutLinkInfoData(NestedAttr info, InetStack? st, int idx, Interface i)
    {
        if (i.Kind != "vxlan")
        {
            return;
        }
        if (st is NetstackStack ns)
        {
            ns.VxlanInfoData((NICID)idx, info);
        }
    }

    // ---- addresses ----

    private SysErr? DumpAddrs(NetlinkSocket s, Message msg, MessageSet ms)
    {
        byte family = DumpFamily(msg);
        ms.Multi = true;
        InetStack? stack = s.Stack();
        if (stack is null)
        {
            return null;
        }
        Dictionary<int, InterfaceAddr[]> ifAddrs = stack.InterfaceAddrs();
        Dictionary<int, Interface> interfaces = stack.Interfaces();
        foreach (int id in stack.InterfaceIDs())
        {
            interfaces.TryGetValue(id, out Interface iface);
            if (!ifAddrs.TryGetValue(id, out InterfaceAddr[]? addrs))
            {
                continue;
            }
            foreach (InterfaceAddr a in addrs)
            {
                if (family != Linux.AF_UNSPEC && a.Family != family)
                {
                    continue;
                }
                AddAddrMessage(ms, Linux.RTM_NEWADDR, id, iface, a);
            }
        }
        return null;
    }

    public void AddAddrMessage(MessageSet ms, ushort typ, int idx, Interface i, InterfaceAddr a)
    {
        byte scope = (i.Flags & Linux.IFF_LOOPBACK) != 0 ? (byte)Linux.RT_SCOPE_HOST : (byte)Linux.RT_SCOPE_UNIVERSE;
        Message m = ms.AddMessage(new NetlinkMessageHeader { Type = typ });
        m.Put(new InterfaceAddrMessage { Family = a.Family, PrefixLen = a.PrefixLen, Scope = scope, Index = (uint)idx });
        m.PutAttrBytes(Linux.IFA_LOCAL, a.Addr ?? []);
        m.PutAttrBytes(Linux.IFA_ADDRESS, a.Addr ?? []);
        if (!string.IsNullOrEmpty(i.Name))
        {
            m.PutAttrString(Linux.IFA_LABEL, i.Name);
        }
    }

    // A context under which changes announce the requester's port ID and
    // sequence number, as rtmsg_ifa() and rtnl_notify() do.
    private static IContext WithOrigin(IContext ctx, NetlinkSocket s, Message msg) =>
        Inet.Inet.WithNetlinkOrigin(ctx, new NetlinkOrigin { PortID = s.GetPortID(), Seq = msg.Header().Seq });

    private static SysErr? NewAddr(IContext ctx, NetlinkSocket s, Message msg)
    {
        InetStack? stack = s.Stack();
        if (stack is null)
        {
            return Syserr.ErrProtocolNotSupported;
        }
        InterfaceAddrMessage ifa = default;
        if (!msg.GetData(ref ifa, out AttrsView attrs))
        {
            return Syserr.ErrInvalidArgument;
        }
        while (!attrs.Empty())
        {
            if (!attrs.ParseFirst(out NetlinkAttrHeader ahdr, out ReadOnlyMemory<byte> value, out AttrsView rest))
            {
                return Syserr.ErrInvalidArgument;
            }
            attrs = rest;
            // IFA_LOCAL is the local address; IFA_ADDRESS is ignored.
            switch (ahdr.Type)
            {
                case Linux.IFA_LOCAL:
                {
                    Errno err = stack.AddInterfaceAddr(WithOrigin(ctx, s, msg), (int)ifa.Index, new InterfaceAddr
                    {
                        Family = ifa.Family,
                        PrefixLen = ifa.PrefixLen,
                        Flags = ifa.Flags,
                        Addr = value.ToArray(),
                    });
                    if (err == Errno.EEXIST)
                    {
                        if ((msg.Header().Flags & Linux.NLM_F_EXCL) != 0)
                        {
                            return Syserr.ErrExists;
                        }
                    }
                    else if (err != Errno.NOERRNO)
                    {
                        return Syserr.ErrInvalidArgument;
                    }
                    break;
                }
                case Linux.IFA_ADDRESS:
                case Linux.IFA_BROADCAST:
                    // The standard broadcast address is used by default.
                    break;
                default:
                    Log.Warningf($"Unknown attribute: {ahdr.Type}");
                    return SyserrNetstack.ErrNotSupported;
            }
        }
        return null;
    }

    private static SysErr? DelAddr(IContext ctx, NetlinkSocket s, Message msg)
    {
        InetStack? stack = s.Stack();
        if (stack is null)
        {
            return Syserr.ErrProtocolNotSupported;
        }
        InterfaceAddrMessage ifa = default;
        if (!msg.GetData(ref ifa, out AttrsView attrs))
        {
            return Syserr.ErrInvalidArgument;
        }
        while (!attrs.Empty())
        {
            if (!attrs.ParseFirst(out NetlinkAttrHeader ahdr, out ReadOnlyMemory<byte> value, out AttrsView rest))
            {
                return Syserr.ErrInvalidArgument;
            }
            attrs = rest;
            switch (ahdr.Type)
            {
                case Linux.IFA_LOCAL:
                {
                    Errno err = stack.RemoveInterfaceAddr(WithOrigin(ctx, s, msg), (int)ifa.Index, new InterfaceAddr
                    {
                        Family = ifa.Family,
                        PrefixLen = ifa.PrefixLen,
                        Flags = ifa.Flags,
                        Addr = value.ToArray(),
                    });
                    if (err != Errno.NOERRNO)
                    {
                        return SyserrNetstack.ErrBadLocalAddress;
                    }
                    break;
                }
                case Linux.IFA_ADDRESS:
                    break;
                default:
                    return SyserrNetstack.ErrNotSupported;
            }
        }
        return null;
    }

    // The family a dump is restricted to, or AF_UNSPEC; families without a
    // dedicated handler fall back to AF_UNSPEC (Go: dumpFamily).
    private static byte DumpFamily(Message msg)
    {
        byte family = 0;
        if (!msg.GetData(ref family, out _))
        {
            return Linux.AF_UNSPEC;
        }
        return family is Linux.AF_INET or Linux.AF_INET6 ? family : (byte)Linux.AF_UNSPEC;
    }

    // ---- routes ----

    // The length of the longest common prefix of a and b (Go: commonPrefixLen).
    private static int CommonPrefixLen(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        if (a.Length != b.Length)
        {
            return 0;
        }
        int cpl = 0;
        for (int i = 0; i < a.Length; i++)
        {
            if (a[i] == b[i])
            {
                cpl += 8;
                continue;
            }
            int bits = 8;
            int ab = a[i], bb = b[i];
            while (true)
            {
                ab >>= 1;
                bb >>= 1;
                bits--;
                if (ab == bb)
                {
                    return cpl + bits;
                }
            }
        }
        return cpl;
    }

    // The route by longest prefix match, as rt_fill_info() picks it (Go: fillRoute).
    private static SysErr? FillRoute(InetRoute[] routes, byte family, byte[] addr, out InetRoute route)
    {
        route = default;
        int idx = -1, idxDef = -1, prefix = 0;
        for (int i = 0; i < routes.Length; i++)
        {
            InetRoute r = routes[i];
            if (r.Family != family)
            {
                continue;
            }
            if ((r.GatewayAddr?.Length ?? 0) > 0 && r.DstLen == 0)
            {
                idxDef = i;
                continue;
            }
            int cpl = CommonPrefixLen(addr, r.DstAddr);
            if (cpl < r.DstLen)
            {
                continue;
            }
            cpl = r.DstLen;
            if (cpl > prefix)
            {
                idx = i;
                prefix = cpl;
            }
        }
        if (idx == -1)
        {
            idx = idxDef;
        }
        if (idx == -1)
        {
            return Syserr.ErrNetworkUnreachable;
        }
        route = routes[idx];
        route.DstLen = family == Linux.AF_INET ? (byte)32 : (byte)128;
        route.DstAddr = addr;
        route.Flags |= Linux.RTM_F_CLONED;
        return null;
    }

    // Parses a RouteMessage followed by RTA_DST (Go: parseForDestination).
    private static SysErr? ParseForDestination(Message msg, out byte family, out byte[]? dst)
    {
        family = 0;
        dst = null;
        RouteMessage rtMsg = default;
        if (!msg.GetData(ref rtMsg, out AttrsView attrs))
        {
            return Syserr.ErrInvalidArgument;
        }
        int addrSize;
        switch (rtMsg.Family)
        {
            case Linux.AF_INET:
                addrSize = 4;
                break;
            case Linux.AF_INET6:
                addrSize = 16;
                break;
            default:
                return SyserrNetstack.ErrNotSupported;
        }
        while (!attrs.Empty())
        {
            if (!attrs.ParseFirst(out NetlinkAttrHeader hdr, out ReadOnlyMemory<byte> value, out AttrsView rest))
            {
                break;
            }
            attrs = rest;
            if (hdr.Type == Linux.RTA_DST)
            {
                if (value.Length < addrSize)
                {
                    return Syserr.ErrInvalidArgument;
                }
                family = rtMsg.Family;
                dst = value.Span[..addrSize].ToArray();
                return null;
            }
        }
        return Syserr.ErrInvalidArgument;
    }

    private static SysErr? NewRoute(IContext ctx, NetlinkSocket s, Message msg)
    {
        InetStack? stack = s.Stack();
        if (stack is null)
        {
            return Syserr.ErrProtocolNotSupported;
        }
        if ((msg.Header().Flags & Linux.NLM_F_REQUEST) != Linux.NLM_F_REQUEST)
        {
            return Syserr.ErrProtocolNotSupported;
        }
        return stack.NewRoute(WithOrigin(ctx, s, msg), msg);
    }

    private static SysErr? DeleteRoute(IContext ctx, NetlinkSocket s, Message msg)
    {
        InetStack? stack = s.Stack();
        if (stack is null)
        {
            return SyserrNetstack.ErrNoNet;
        }
        if ((msg.Header().Flags & Linux.NLM_F_REQUEST) != Linux.NLM_F_REQUEST)
        {
            return Syserr.ErrProtocolNotSupported;
        }
        return stack.RemoveRoute(WithOrigin(ctx, s, msg), msg);
    }

    private SysErr? DumpRoutes(NetlinkSocket s, Message msg, MessageSet ms)
    {
        InetStack? stack = s.Stack();
        if (stack is null)
        {
            return null;
        }
        NetlinkMessageHeader hdr = msg.Header();
        InetRoute[] routeTables = stack.RouteTable();
        if ((hdr.Flags & (Linux.NLM_F_DUMP | Linux.NLM_F_ROOT)) != 0)
        {
            ms.Multi = true;
            byte family = DumpFamily(msg);
            if (family != Linux.AF_UNSPEC)
            {
                routeTables = Array.FindAll(routeTables, rt => rt.Family == family);
            }
        }
        else if ((hdr.Flags & Linux.NLM_F_REQUEST) != 0)
        {
            SysErr? err = GetRoute(stack, routeTables, msg, out InetRoute route);
            if (err is not null)
            {
                return err;
            }
            routeTables = [route];
        }
        else
        {
            return SyserrNetstack.ErrNotSupported;
        }

        Dictionary<int, InterfaceAddr[]>? addrs = null;
        foreach (InetRoute rt in routeTables)
        {
            byte[]? prefSrc = null;
            if (rt.OutputInterface != 0 && (!ms.Multi || (rt.Flags & Linux.RTM_F_CLONED) != 0))
            {
                addrs ??= stack.InterfaceAddrs();
                if (addrs.TryGetValue(rt.OutputInterface, out InterfaceAddr[]? list))
                {
                    foreach (InterfaceAddr a in list)
                    {
                        if (a.Family == rt.Family)
                        {
                            prefSrc = a.Addr;
                            break;
                        }
                    }
                }
            }
            AddRouteMessage(ms, Linux.RTM_NEWROUTE, 0, rt, prefSrc);
        }
        return null;
    }

    public void AddRouteMessage(MessageSet ms, ushort typ, ushort nlFlags, InetRoute rt, byte[]? prefSrc)
    {
        Message m = ms.AddMessage(new NetlinkMessageHeader { Type = typ, Flags = nlFlags });
        m.Put(new RouteMessage
        {
            Family = rt.Family,
            DstLen = rt.DstLen,
            SrcLen = rt.SrcLen,
            TOS = rt.TOS,
            Table = CompatTable(rt.Table),
            Protocol = rt.Protocol,
            Scope = rt.Scope,
            Type = rt.Type,
            Flags = rt.Flags,
        });
        if (rt.DstLen > 0)
        {
            m.PutAttrBytes(Linux.RTA_DST, rt.DstAddr ?? []);
        }
        if (rt.SrcLen > 0)
        {
            m.PutAttrBytes(Linux.RTA_SRC, rt.SrcAddr ?? []);
        }
        PutRouteAttrs(m, rt, prefSrc);
    }

    // The rtm_table byte of a table identifier (Go: compatTable).
    private static byte CompatTable(uint table) => table switch
    {
        0 => Linux.RT_TABLE_MAIN,
        > 255 => Linux.RT_TABLE_COMPAT,
        _ => (byte)table,
    };

    // The table byte of a rule header (Go: ruleTableByte).
    private static byte RuleTableByte(uint table) => table > 255 ? (byte)Linux.RT_TABLE_COMPAT : (byte)table;

    private static uint TableOrMain(uint table) => table == 0 ? Linux.RT_TABLE_MAIN : table;

    // The route attributes beyond RTA_DST and RTA_SRC (Go: putRouteAttrs).
    private static void PutRouteAttrs(Message m, InetRoute rt, byte[]? prefSrc)
    {
        m.PutAttr(Linux.RTA_TABLE, TableOrMain(rt.Table));
        if (rt.OutputInterface != 0)
        {
            m.PutAttr(Linux.RTA_OIF, rt.OutputInterface);
        }
        if ((rt.PrefSrc?.Length ?? 0) > 0)
        {
            prefSrc = rt.PrefSrc;
        }
        if ((prefSrc?.Length ?? 0) > 0 && (rt.OutputInterface != 0 || (rt.PrefSrc?.Length ?? 0) > 0))
        {
            m.PutAttrBytes(Linux.RTA_PREFSRC, prefSrc);
        }
        if ((rt.GatewayAddr?.Length ?? 0) > 0)
        {
            m.PutAttrBytes(Linux.RTA_GATEWAY, rt.GatewayAddr);
        }
        if (rt.Priority != 0 || rt.Family == Linux.AF_INET6)
        {
            m.PutAttr(Linux.RTA_PRIORITY, rt.Priority);
        }
        if (rt.MTU != 0)
        {
            var metrics = new NestedAttr();
            metrics.PutAttr(RtaxMTU, rt.MTU);
            m.PutNestedAttr(Linux.RTA_METRICS, metrics);
        }
    }

    // Answers RTM_GETROUTE without the dump flag (Go: getRoute).
    private static SysErr? GetRoute(InetStack st, InetRoute[] routes, Message msg, out InetRoute route)
    {
        route = default;
        if (st is not NetstackStack ns)
        {
            SysErr? perr = ParseForDestination(msg, out byte family, out byte[]? dst);
            if (perr is not null)
            {
                return perr;
            }
            return FillRoute(routes, family, dst!, out route);
        }
        RouteMessage rtMsg = default;
        if (!msg.GetData(ref rtMsg, out AttrsView attrs))
        {
            return Syserr.ErrInvalidArgument;
        }
        int size = 4;
        switch (rtMsg.Family)
        {
            case Linux.AF_INET:
                break;
            case Linux.AF_INET6:
                size = 16;
                break;
            default:
                return SyserrNetstack.ErrNotSupported;
        }
        var flow = new RouteFlow { Family = rtMsg.Family };
        while (!attrs.Empty())
        {
            if (!attrs.ParseFirst(out NetlinkAttrHeader hdr, out ReadOnlyMemory<byte> value, out AttrsView rest))
            {
                break;
            }
            attrs = rest;
            var view = new BytesView(value);
            switch (hdr.Type)
            {
                case Linux.RTA_DST:
                case Linux.RTA_SRC:
                    if (value.Length < size)
                    {
                        return Syserr.ErrInvalidArgument;
                    }
                    if (hdr.Type == Linux.RTA_DST)
                    {
                        flow.Dst = value.Span[..size].ToArray();
                    }
                    else
                    {
                        flow.Src = value.Span[..size].ToArray();
                    }
                    break;
                case Linux.RTA_OIF:
                case Linux.RTA_IIF:
                {
                    if (!view.TryInt32(out int v))
                    {
                        return Syserr.ErrInvalidArgument;
                    }
                    if (hdr.Type == Linux.RTA_OIF)
                    {
                        flow.OutputIfIdx = v;
                    }
                    else
                    {
                        flow.InputIfIdx = v;
                    }
                    break;
                }
                case Linux.RTA_MARK:
                {
                    if (!view.TryUint32(out uint v))
                    {
                        return Syserr.ErrInvalidArgument;
                    }
                    flow.Mark = v;
                    break;
                }
            }
        }
        if (flow.Dst is null)
        {
            return Syserr.ErrInvalidArgument;
        }
        SysErr? err = ns.LookupRoute(flow, out route);
        if (err is not null)
        {
            route = default;
            return err;
        }
        route.DstLen = (byte)(size * 8);
        route.DstAddr = flow.Dst;
        route.Flags |= Linux.RTM_F_CLONED;
        return null;
    }

    // ---- neighbors (neigh_xplat.go) ----

    private struct Ndmsg
    {
        public byte Family;
        public int Ifindex;
        public ushort State;
        public byte Flags;
        public byte Typ;

        public readonly byte[] Bytes()
        {
            var b = new byte[NdmsgSize];
            b[0] = Family;
            BinaryPrimitives.WriteInt32LittleEndian(b.AsSpan(4), Ifindex);
            BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(8), State);
            b[10] = Flags;
            b[11] = Typ;
            return b;
        }
    }

    private static bool IsNeighMessage(ushort typ) => typ is Linux.RTM_NEWNEIGH or Linux.RTM_DELNEIGH or Linux.RTM_GETNEIGH;

    // The header and attributes of a neighbor message; an AF_BRIDGE dump may
    // carry struct ifinfomsg instead (Go: parseNdmsg).
    private static bool ParseNdmsg(Message msg, out Ndmsg nd, out Dictionary<ushort, BytesView>? attrs)
    {
        nd = default;
        attrs = null;
        ReadOnlyMemory<byte> buf = msg.Buffer();
        if (buf.Length < Linux.NetlinkMessageHeaderSize + NdmsgSize)
        {
            return false;
        }
        ReadOnlyMemory<byte> b = buf[Linux.NetlinkMessageHeaderSize..];
        ReadOnlySpan<byte> bs = b.Span;
        nd = new Ndmsg
        {
            Family = bs[0],
            Ifindex = BinaryPrimitives.ReadInt32LittleEndian(bs[4..]),
            State = BinaryPrimitives.ReadUInt16LittleEndian(bs[8..]),
            Flags = bs[10],
            Typ = bs[11],
        };
        int bodyEnd = NdmsgSize;
        if (msg.Header().Type == Linux.RTM_GETNEIGH && nd.Family == AfBridge && !IsShortFDBDump(bs))
        {
            if (bs.Length < IfinfoSize)
            {
                return false;
            }
            nd.State = 0;
            nd.Flags = 0;
            nd.Typ = 0;
            bodyEnd = IfinfoSize;
        }
        bool ok = new AttrsView(b[bodyEnd..]).Parse(out attrs);
        if (attrs is not null && attrs.TryGetValue(IflaMaster, out BytesView v))
        {
            // Both forms name the bridge in IFLA_MASTER.
            attrs[NdaMaster] = v;
        }
        return ok;
    }

    private static bool IsShortFDBDump(ReadOnlySpan<byte> body) => body.Length switch
    {
        NdmsgSize => true,
        NdmsgSize + 8 => BinaryPrimitives.ReadUInt16LittleEndian(body[(NdmsgSize + 2)..]) == IflaMaster,
        _ => false,
    };

    // Answers RTM_NEWNEIGH, RTM_DELNEIGH, and RTM_GETNEIGH (Go: processNeigh).
    private static SysErr? ProcessNeigh(NetlinkSocket s, Message msg, MessageSet ms)
    {
        if (s.Stack() is not NetstackStack st)
        {
            return Syserr.ErrProtocolNotSupported;
        }
        NetlinkMessageHeader hdr = msg.Header();
        if ((hdr.Flags & Linux.NLM_F_REQUEST) == 0)
        {
            return SyserrNetstack.ErrNotSupported;
        }
        if (!ParseNdmsg(msg, out Ndmsg nd, out var attrs))
        {
            return Syserr.ErrInvalidArgument;
        }
        attrs ??= [];
        switch (hdr.Type)
        {
            case Linux.RTM_GETNEIGH:
                if ((hdr.Flags & (Linux.NLM_F_DUMP | Linux.NLM_F_ROOT)) != 0)
                {
                    return DumpNeigh(s, st, nd, attrs);
                }
                return GetNeigh(st, nd, attrs, ms);
            case Linux.RTM_NEWNEIGH:
                return nd.Family == AfBridge ? NewFDB(st, nd, attrs, hdr.Flags) : NewNeigh(st, nd, attrs, hdr.Flags);
            default:
                return nd.Family == AfBridge ? DelFDB(st, nd, attrs) : DelNeigh(st, nd, attrs);
        }
    }

    private static bool NeighProto(byte family, out NetworkProtocolNumber proto, out int size)
    {
        switch (family)
        {
            case Linux.AF_INET:
                proto = Gvx.Tcpip.Network.Ipv4.Ipv4.ProtocolNumber;
                size = 4;
                return true;
            case Linux.AF_INET6:
                proto = Gvx.Tcpip.Network.Ipv6.Ipv6.ProtocolNumber;
                size = 16;
                return true;
        }
        proto = default;
        size = 0;
        return false;
    }

    private readonly record struct NeighKey(NICID Nic, NetworkProtocolNumber Proto, TcpipAddress Addr);

    private static SysErr? ParseNeighKey(NetstackStack st, Ndmsg nd, Dictionary<ushort, BytesView> attrs, out NeighKey key)
    {
        key = default;
        if (!NeighProto(nd.Family, out NetworkProtocolNumber proto, out int size))
        {
            return SyserrNetstack.ErrNotSupported;
        }
        if (!attrs.TryGetValue(NdaDst, out BytesView dst) || dst.Length != size)
        {
            return Syserr.ErrInvalidArgument;
        }
        if (nd.Ifindex <= 0)
        {
            return Syserr.ErrInvalidArgument;
        }
        if (!st.TcpipStack.HasNIC((NICID)nd.Ifindex))
        {
            return Syserr.ErrNoDevice;
        }
        key = new NeighKey((NICID)nd.Ifindex, proto, TcpipAddress.AddrFromSlice(dst.Memory.Span));
        return null;
    }

    private static ushort NudOf(NeighborState s) => s switch
    {
        NeighborState.Incomplete => NudIncomp,
        NeighborState.Reachable => NudReachable,
        NeighborState.Stale => NudStale,
        NeighborState.Delay => NudDelay,
        NeighborState.Probe => NudProbe,
        NeighborState.Static => NudPermanent,
        NeighborState.Unreachable => NudFailed,
        _ => 0,
    };

    private static SysErr? FindNeigh(NetstackStack st, NeighKey k, out NeighborEntry e, out bool found)
    {
        Error? err = st.TcpipStack.NeighborLookup(k.Nic, k.Proto, k.Addr, out e, out found);
        return err is null ? null : SyserrNetstack.TranslateNetstackError(err);
    }

    private static void PutNeigh(MessageSet ms, byte family, NICID nic, NeighborEntry e)
    {
        Message m = ms.AddMessage(new NetlinkMessageHeader { Type = Linux.RTM_NEWNEIGH });
        m.PutBytes(new Ndmsg { Family = family, Ifindex = (int)nic, State = NudOf(e.State), Typ = RtnUnicast }.Bytes());
        m.PutAttrBytes(NdaDst, e.Addr.AsSlice());
        if (e.LinkAddr.Length != 0)
        {
            m.PutAttrBytes(NdaLLAddr, e.LinkAddr.AsSpan());
        }
    }

    // Adds or changes a static neighbor entry (Go: newNeigh).
    private static SysErr? NewNeigh(NetstackStack st, Ndmsg nd, Dictionary<ushort, BytesView> attrs, ushort flags)
    {
        SysErr? err = ParseNeighKey(st, nd, attrs, out NeighKey k);
        if (err is not null)
        {
            return err;
        }
        if ((nd.State & (NudPermanent | NudNoARP)) == 0)
        {
            return SyserrNetstack.ErrNotSupported;
        }
        if (!attrs.TryGetValue(NdaLLAddr, out BytesView mac) || mac.Length != 6)
        {
            return Syserr.ErrInvalidArgument;
        }
        err = FindNeigh(st, k, out _, out bool exists);
        if (err is not null)
        {
            return err;
        }
        if (exists && (flags & Linux.NLM_F_EXCL) != 0)
        {
            return Syserr.ErrExists;
        }
        if (exists && (flags & Linux.NLM_F_REPLACE) == 0)
        {
            return null;
        }
        if (!exists && (flags & Linux.NLM_F_CREATE) == 0)
        {
            return Syserr.ErrNoFileOrDir;
        }
        Error? terr = st.TcpipStack.AddStaticNeighbor(k.Nic, k.Proto, k.Addr, new LinkAddress(mac.Memory.Span));
        return terr is null ? null : SyserrNetstack.TranslateNetstackError(terr);
    }

    private static SysErr? DelNeigh(NetstackStack st, Ndmsg nd, Dictionary<ushort, BytesView> attrs)
    {
        SysErr? err = ParseNeighKey(st, nd, attrs, out NeighKey k);
        if (err is not null)
        {
            return err;
        }
        return st.TcpipStack.RemoveNeighbor(k.Nic, k.Proto, k.Addr) switch
        {
            null => null,
            ErrBadAddress => Syserr.ErrNoFileOrDir,
            var terr => SyserrNetstack.TranslateNetstackError(terr),
        };
    }

    private static SysErr? GetNeigh(NetstackStack st, Ndmsg nd, Dictionary<ushort, BytesView> attrs, MessageSet ms)
    {
        SysErr? err = ParseNeighKey(st, nd, attrs, out NeighKey k);
        if (err is not null)
        {
            return err;
        }
        err = FindNeigh(st, k, out NeighborEntry e, out bool ok);
        if (err is not null)
        {
            return err;
        }
        if (!ok)
        {
            return Syserr.ErrNoFileOrDir;
        }
        PutNeigh(ms, nd.Family, k.Nic, e);
        return null;
    }

    // Lists neighbor entries, or vxlan FDB entries for AF_BRIDGE, in chunks
    // (Go: dumpNeigh).
    private static SysErr? DumpNeigh(NetlinkSocket s, NetstackStack st, Ndmsg nd, Dictionary<ushort, BytesView> attrs)
    {
        var items = new List<Action<MessageSet>>();
        var only = (NICID)nd.Ifindex;
        if (attrs.TryGetValue(NdaIfindex, out BytesView iv) && iv.TryUint32(out uint oidx))
        {
            only = (NICID)oidx;
        }
        NICID master = default;
        if (attrs.TryGetValue(NdaMaster, out BytesView mv) && mv.TryUint32(out uint midx))
        {
            master = (NICID)midx;
        }
        Dictionary<NICID, NICInfo> nics = st.TcpipStack.NICInfo();
        var ids = new List<NICID>(nics.Count);
        foreach (NICID id in nics.Keys)
        {
            if (only != default && only != id)
            {
                continue;
            }
            st.TcpipStack.GetNICCoordinatorID(id, out NICID coordinator);
            if (master != default && coordinator != master)
            {
                continue;
            }
            ids.Add(id);
        }
        ids.Sort((a, b) => a.CompareTo(b));
        foreach (NICID id in ids)
        {
            if (nd.Family == AfBridge)
            {
                if (st.VxlanLink(id) is { } ep)
                {
                    AppendFDBItems(items, id, ep);
                }
                continue;
            }
            foreach (byte family in (ReadOnlySpan<byte>)[Linux.AF_INET, Linux.AF_INET6])
            {
                if (nd.Family != Linux.AF_UNSPEC && nd.Family != family)
                {
                    continue;
                }
                NeighProto(family, out NetworkProtocolNumber proto, out _);
                if (st.TcpipStack.Neighbors(id, proto, out List<NeighborEntry>? entries) is not null || entries is null)
                {
                    // The link has no table for the protocol, as the loopback has none.
                    continue;
                }
                // The addresses are distinct, so any sort gives Go's order.
                NeighborEntry[] sorted = entries.ToArray();
                Array.Sort(sorted, (a, b) => a.Addr.AsSlice().SequenceCompareTo(b.Addr.AsSlice()));
                byte fam = family;
                foreach (NeighborEntry e in sorted)
                {
                    items.Add(ms => PutNeigh(ms, fam, id, e));
                }
            }
        }
        return s.StartDump(new NeighDump(items));
    }

    // The dump of a neighbor table or an FDB (Go: neighDump).
    private sealed class NeighDump(List<Action<MessageSet>> items) : IDumper
    {
        private List<Action<MessageSet>>? _items = items;
        private int _next;

        public SysErr? DumpChunk(IContext ctx, MessageSet chunk, int limit, out bool more)
        {
            int size = 0;
            while (_next < _items!.Count)
            {
                _items[_next](chunk);
                size += NetlinkPkg.MessageSize(chunk.Messages[^1]);
                if (size > limit && chunk.Messages.Count > 1)
                {
                    // The message belongs to the next chunk.
                    chunk.Messages.RemoveAt(chunk.Messages.Count - 1);
                    more = true;
                    return null;
                }
                _items[_next] = null!;
                _next++;
                if (size >= limit)
                {
                    break;
                }
            }
            more = _next < _items.Count;
            return null;
        }

        public void DumpDone() => _items = null;
    }

    private struct FdbRequest
    {
        public VxlanEndpoint Ep;
        public LinkAddress Mac;
        public Remote Remote;
        public ushort State;
        public byte Flags;
    }

    // Reads an FDB request for a vxlan link (Go: parseFDB).
    private static SysErr? ParseFDB(NetstackStack st, Ndmsg nd, Dictionary<ushort, BytesView> attrs, out FdbRequest r)
    {
        r = default;
        if (nd.Ifindex <= 0)
        {
            return Syserr.ErrInvalidArgument;
        }
        var id = (NICID)nd.Ifindex;
        if (!st.TcpipStack.HasNIC(id))
        {
            return Syserr.ErrNoDevice;
        }
        if ((nd.Flags & NtfMaster) != 0 && (nd.Flags & NtfSelf) == 0)
        {
            return SyserrNetstack.ErrNotSupported;
        }
        if (st.VxlanLink(id) is not { } ep)
        {
            return SyserrNetstack.ErrNotSupported;
        }
        r.Ep = ep;
        if (!attrs.TryGetValue(NdaLLAddr, out BytesView mac) || mac.Length != 6)
        {
            return Syserr.ErrInvalidArgument;
        }
        r.Mac = new LinkAddress(mac.Memory.Span);
        Config cfg = ep.Config();
        Remote remote = new() { Port = cfg.Port, VNI = cfg.VNI };
        if (attrs.TryGetValue(NdaDst, out BytesView v))
        {
            if (v.Length != 4 && v.Length != 16)
            {
                // vxlan_nla_get_addr answers EAFNOSUPPORT for a short address.
                return Syserr.ErrAddressFamilyNotSupported;
            }
            remote = remote with { IP = TcpipAddress.AddrFromSlice(v.Memory.Span) };
        }
        if (attrs.TryGetValue(NdaPort, out v))
        {
            if (v.Length != 2)
            {
                return Syserr.ErrInvalidArgument;
            }
            remote = remote with { Port = BinaryPrimitives.ReadUInt16BigEndian(v.Memory.Span) };
        }
        if (attrs.TryGetValue(NdaVNI, out v))
        {
            if (!v.TryUint32(out uint vni))
            {
                return Syserr.ErrInvalidArgument;
            }
            if (vni > Vxlan.MaxVNI)
            {
                return Syserr.ErrRange;
            }
            remote = remote with { VNI = vni };
        }
        if (attrs.TryGetValue(NdaIfindex, out v))
        {
            if (!v.TryUint32(out uint idx))
            {
                return Syserr.ErrInvalidArgument;
            }
            if (idx != 0 && !st.TcpipStack.HasNIC((NICID)idx))
            {
                return Syserr.ErrAddressNotAvailable;
            }
            remote = remote with { Link = (NICID)idx };
        }
        r.Remote = remote;
        r.State = nd.State;
        r.Flags = (byte)((nd.Flags & NtfFDBKept) | NtfSelf);
        return null;
    }

    private static SysErr? NewFDB(NetstackStack st, Ndmsg nd, Dictionary<ushort, BytesView> attrs, ushort flags)
    {
        SysErr? err = ParseFDB(st, nd, attrs, out FdbRequest r);
        if (err is not null)
        {
            return err;
        }
        var mode = new UpdateMode
        {
            Create = (flags & Linux.NLM_F_CREATE) != 0,
            Excl = (flags & Linux.NLM_F_EXCL) != 0,
            Replace = (flags & Linux.NLM_F_REPLACE) != 0,
            Append = (flags & Linux.NLM_F_APPEND) != 0,
        };
        GoError? verr = r.Ep.FDBUpdate(r.Mac, r.State, r.Flags, r.Remote, mode);
        return verr is null ? null : NetstackStack.VxlanSyserr(verr);
    }

    private static SysErr? DelFDB(NetstackStack st, Ndmsg nd, Dictionary<ushort, BytesView> attrs)
    {
        SysErr? err = ParseFDB(st, nd, attrs, out FdbRequest r);
        if (err is not null)
        {
            return err;
        }
        GoError? verr = r.Ep.FDBDelete(r.Mac, r.Remote);
        return verr is null ? null : NetstackStack.VxlanSyserr(verr);
    }

    // One dump item per remote of each FDB entry (Go: appendFDBItems).
    private static void AppendFDBItems(List<Action<MessageSet>> items, NICID id, VxlanEndpoint ep)
    {
        Config cfg = ep.Config();
        foreach (FDBEntry e in ep.FDB())
        {
            Remote[] remotes = e.Remotes.Length == 0 ? [default] : e.Remotes;
            foreach (Remote r in remotes)
            {
                items.Add(ms =>
                {
                    Message m = ms.AddMessage(new NetlinkMessageHeader { Type = Linux.RTM_NEWNEIGH });
                    m.PutBytes(new Ndmsg { Family = AfBridge, Ifindex = (int)id, State = e.State, Flags = (byte)(e.Flags | NtfSelf), Typ = RtnUnicast }.Bytes());
                    m.PutAttrBytes(NdaLLAddr, e.MAC.AsSpan());
                    if (r.IP.Len() != 0 && !r.IP.Unspecified())
                    {
                        m.PutAttrBytes(NdaDst, r.IP.AsSlice());
                    }
                    if (r.IP.Len() != 0 && r.Port != cfg.Port)
                    {
                        Span<byte> port = stackalloc byte[2];
                        BinaryPrimitives.WriteUInt16BigEndian(port, r.Port);
                        m.PutAttrBytes(NdaPort, port);
                    }
                    if (r.IP.Len() != 0 && r.VNI != cfg.VNI)
                    {
                        m.PutAttr(NdaVNI, r.VNI);
                    }
                    if (r.Link != default)
                    {
                        m.PutAttr(NdaIfindex, (uint)r.Link);
                    }
                });
            }
        }
    }

    // ---- routing rules (rule_xplat.go) ----

    private static bool IsRuleMessage(ushort typ) => typ is Linux.RTM_NEWRULE or Linux.RTM_DELRULE or Linux.RTM_GETRULE;

    private SysErr? ProcessXplatMessage(NetlinkSocket s, Message msg, MessageSet ms, ushort typ, out bool handled)
    {
        handled = true;
        if (IsNeighMessage(typ))
        {
            return ProcessNeigh(s, msg, ms);
        }
        if (IsRuleMessage(typ))
        {
            return ProcessRule(s, msg, ms);
        }
        handled = false;
        return null;
    }

    private struct FibRuleHdr
    {
        public byte Family, DstLen, SrcLen, Tos, Table, Action;
        public uint Flags;

        public readonly byte[] Bytes()
        {
            var b = new byte[FibRuleHdrSize];
            b[0] = Family;
            b[1] = DstLen;
            b[2] = SrcLen;
            b[3] = Tos;
            b[4] = Table;
            b[7] = Action;
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(8), Flags);
            return b;
        }
    }

    // The header and, with withAttrs, the attributes of a rule message. A dump
    // request reads only the family (Go: parseRuleMessage).
    private static bool ParseRuleMessage(Message msg, bool withAttrs, out FibRuleHdr h, out Dictionary<ushort, BytesView>? attrs)
    {
        h = default;
        attrs = null;
        ReadOnlyMemory<byte> buf = msg.Buffer();
        if (!withAttrs)
        {
            if (buf.Length <= Linux.NetlinkMessageHeaderSize)
            {
                return false;
            }
            h.Family = buf.Span[Linux.NetlinkMessageHeaderSize];
            return true;
        }
        if (buf.Length < Linux.NetlinkMessageHeaderSize + FibRuleHdrSize)
        {
            return false;
        }
        ReadOnlyMemory<byte> b = buf[Linux.NetlinkMessageHeaderSize..];
        ReadOnlySpan<byte> bs = b.Span;
        h = new FibRuleHdr
        {
            Family = bs[0],
            DstLen = bs[1],
            SrcLen = bs[2],
            Tos = bs[3],
            Table = bs[4],
            Action = bs[7],
            Flags = BinaryPrimitives.ReadUInt32LittleEndian(bs[8..]),
        };
        return new AttrsView(b[FibRuleHdrSize..]).Parse(out attrs);
    }

    private SysErr? ProcessRule(NetlinkSocket s, Message msg, MessageSet ms)
    {
        if (s.Stack() is not NetstackStack ns)
        {
            return SyserrNetstack.ErrNotSupported;
        }
        NetlinkMessageHeader hdr = msg.Header();
        if (!ParseRuleMessage(msg, hdr.Type != Linux.RTM_GETRULE, out FibRuleHdr h, out var attrs))
        {
            return Syserr.ErrInvalidArgument;
        }
        attrs ??= [];
        switch (hdr.Type)
        {
            case Linux.RTM_GETRULE:
                if ((hdr.Flags & (Linux.NLM_F_DUMP | Linux.NLM_F_ROOT)) == 0)
                {
                    return SyserrNetstack.ErrNotSupported;
                }
                ms.Multi = true;
                DumpRules(ns, h.Family, ms);
                return null;
            case Linux.RTM_NEWRULE:
                return NewRule(ns, hdr.Flags, h, attrs);
            default:
                return DeleteRule(ns, h, attrs);
        }
    }

    private static bool RuleProtocol(byte family, out NetworkProtocolNumber proto)
    {
        switch (family)
        {
            case Linux.AF_INET:
                proto = Gvx.Tcpip.Network.Ipv4.Ipv4.ProtocolNumber;
                return true;
            case Linux.AF_INET6:
                proto = Gvx.Tcpip.Network.Ipv6.Ipv6.ProtocolNumber;
                return true;
        }
        proto = default;
        return false;
    }

    private struct RuleAttrs
    {
        public NetworkProtocolNumber Proto;
        public uint? Priority;
        public uint Table;
        public uint? Mark;
        public uint? MarkMask;
        public uint? GotoPrio;
        public int? Suppress;
        public byte? Protocol;
        public string? Iif;
        public string? Oif;
        public TcpipAddress? Src;
        public TcpipAddress? Dst;
        public int AddrBytes;
    }

    // Reads and checks the rule attributes this stack supports (Go: readRuleAttrs).
    private static SysErr? ReadRuleAttrs(FibRuleHdr h, Dictionary<ushort, BytesView> attrs, out RuleAttrs ra)
    {
        ra = default;
        if (!RuleProtocol(h.Family, out NetworkProtocolNumber proto))
        {
            return SyserrNetstack.ErrNotSupported;
        }
        ra.Proto = proto;
        ra.Table = h.Table;
        ra.AddrBytes = h.Family == Linux.AF_INET6 ? 16 : 4;
        var types = attrs.Keys.ToArray();
        Array.Sort(types);
        foreach (ushort typ in types)
        {
            BytesView v = attrs[typ];
            switch (typ)
            {
                case FraUIDRange or FraIPProto or FraSportRange or FraDportRange or FraTunID or FraSuppressIfgroup:
                    return SyserrNetstack.ErrNotSupported;
                case FraL3mdev:
                    if (!v.TryUint8(out byte l3) || l3 != 0)
                    {
                        return SyserrNetstack.ErrNotSupported;
                    }
                    break;
                case FraPriority or FraTable or FraFwmark or FraFwmask or FraGoto or FraSuppressPrefixlen:
                {
                    if (!v.TryUint32(out uint n))
                    {
                        return Syserr.ErrInvalidArgument;
                    }
                    switch (typ)
                    {
                        case FraPriority:
                            ra.Priority = n;
                            break;
                        case FraTable:
                            ra.Table = n;
                            break;
                        case FraFwmark:
                            ra.Mark = n;
                            break;
                        case FraFwmask:
                            ra.MarkMask = n;
                            break;
                        case FraGoto:
                            ra.GotoPrio = n;
                            break;
                        case FraSuppressPrefixlen:
                            if ((int)n < 0)
                            {
                                return Syserr.ErrInvalidArgument;
                            }
                            ra.Suppress = (int)n;
                            break;
                    }
                    break;
                }
                case FraProtocol:
                {
                    if (!v.TryUint8(out byte p))
                    {
                        return Syserr.ErrInvalidArgument;
                    }
                    ra.Protocol = p;
                    break;
                }
                case FraIifname or FraOifname:
                {
                    if (!RuleName(v.Memory.Span, out string? name))
                    {
                        return Syserr.ErrInvalidArgument;
                    }
                    if (typ == FraIifname)
                    {
                        ra.Iif = name;
                    }
                    else
                    {
                        ra.Oif = name;
                    }
                    break;
                }
                case FraSrc or FraDst:
                {
                    if (v.Length != ra.AddrBytes)
                    {
                        return Syserr.ErrInvalidArgument;
                    }
                    TcpipAddress a = TcpipAddress.AddrFromSlice(v.Memory.Span);
                    if (typ == FraSrc)
                    {
                        ra.Src = a;
                    }
                    else
                    {
                        ra.Dst = a;
                    }
                    break;
                }
                case FraFlow or FraPad:
                    break;
            }
        }
        return null;
    }

    // The interface name of FRA_IIFNAME or FRA_OIFNAME (Go: ruleName).
    private static bool RuleName(ReadOnlySpan<byte> v, out string? name)
    {
        name = null;
        if (v.Length == 0 || v.Length > IfNameSize)
        {
            return false;
        }
        int i = v.IndexOf((byte)0);
        if (i < 0)
        {
            return false;
        }
        name = System.Text.Encoding.UTF8.GetString(v[..i]);
        return true;
    }

    // RTM_NEWRULE, as fib_nl_newrule() handles it.
    private static SysErr? NewRule(NetstackStack ns, ushort flags, FibRuleHdr h, Dictionary<ushort, BytesView> attrs)
    {
        SysErr? err = ReadRuleAttrs(h, attrs, out RuleAttrs ra);
        if (err is not null)
        {
            return err;
        }
        var r = new PolicyRule
        {
            Action = (RuleAction)h.Action,
            Table = ra.Table,
            Invert = (h.Flags & FibRuleInvert) != 0,
            SrcLen = h.SrcLen,
            DstLen = h.DstLen,
            TOS = h.Tos,
            SuppressPrefixLen = -1,
            InputName = "",
            OutputName = "",
        };
        r.Priority = ra.Priority ?? ns.TcpipStack.DefaultRulePriority(ra.Proto);
        if (ra.GotoPrio is { } g)
        {
            if (r.Action != RuleAction.RuleActionGoto)
            {
                return Syserr.ErrInvalidArgument;
            }
            r.Goto = g;
        }
        if (ra.Mark is { } mark)
        {
            r.Mark = mark;
            if (mark != 0)
            {
                // A non-zero mark compares every bit unless a mask says otherwise.
                r.MarkMask = 0xffffffff;
            }
        }
        if (ra.MarkMask is { } mask)
        {
            r.MarkMask = mask;
        }
        if (ra.Suppress is { } sup)
        {
            r.SuppressPrefixLen = sup;
        }
        if (ra.Protocol is { } proto)
        {
            r.Protocol = proto;
        }
        if (ra.Iif is { } iif)
        {
            r.InputName = iif;
        }
        if (ra.Oif is { } oif)
        {
            r.OutputName = oif;
        }
        if (ra.Src is { } src)
        {
            r.Src = src;
        }
        if (ra.Dst is { } dst)
        {
            r.Dst = dst;
        }
        return TranslateRuleError(ns.TcpipStack.AddRule(ra.Proto, r, new RuleInsert { Excl = (flags & Linux.NLM_F_EXCL) != 0 }));
    }

    // RTM_DELRULE, as fib_nl_delrule() handles it.
    private static SysErr? DeleteRule(NetstackStack ns, FibRuleHdr h, Dictionary<ushort, BytesView> attrs)
    {
        SysErr? err = ReadRuleAttrs(h, attrs, out RuleAttrs ra);
        if (err is not null)
        {
            return err;
        }
        var m = new RuleMatch
        {
            Action = (RuleAction)h.Action,
            Table = ra.Table,
            HasTable = ra.Table != 0,
            InputName = ra.Iif,
            OutName = ra.Oif,
            Mark = ra.Mark,
            MarkMask = ra.MarkMask,
            Goto = ra.GotoPrio,
            Protocol = ra.Protocol,
            Suppress = ra.Suppress,
            Src = ra.Src,
            Dst = ra.Dst,
            SrcLen = h.SrcLen,
            DstLen = h.DstLen,
            TOS = h.Tos,
        };
        if (ra.Priority is { } prio)
        {
            m.Priority = prio;
            m.HasPrio = true;
        }
        return TranslateRuleError(ns.TcpipStack.DeleteRule(ra.Proto, m, out _));
    }

    private static SysErr? TranslateRuleError(GoError? err)
    {
        if (err is null)
        {
            return null;
        }
        if (ReferenceEquals(err, TcpipStackT.ErrRuleExists))
        {
            return Syserr.ErrExists;
        }
        if (ReferenceEquals(err, TcpipStackT.ErrRuleNotFound))
        {
            return Syserr.ErrNoFileOrDir;
        }
        return Syserr.ErrInvalidArgument;
    }

    // The rules of a family, or of both for AF_UNSPEC, in lookup order.
    private static void DumpRules(NetstackStack ns, byte family, MessageSet ms)
    {
        var names = new HashSet<string>();
        foreach (NICInfo info in ns.TcpipStack.NICInfo().Values)
        {
            names.Add(info.Name);
        }
        foreach (byte fam in (ReadOnlySpan<byte>)[Linux.AF_INET, Linux.AF_INET6])
        {
            if (family != Linux.AF_UNSPEC && family != fam)
            {
                continue;
            }
            RuleProtocol(fam, out NetworkProtocolNumber proto);
            foreach (PolicyRule r in ns.TcpipStack.Rules(proto))
            {
                PutRule(ms, fam, r, names);
            }
        }
    }

    // One RTM_NEWRULE message, in the layout of fib_nl_fill_rule().
    private static void PutRule(MessageSet ms, byte family, PolicyRule r, HashSet<string> nics)
    {
        Message m = ms.AddMessage(new NetlinkMessageHeader { Type = Linux.RTM_NEWRULE, Flags = Linux.NLM_F_MULTI });
        var h = new FibRuleHdr
        {
            Family = family,
            DstLen = r.DstLen,
            SrcLen = r.SrcLen,
            Tos = r.TOS,
            Table = RuleTableByte(r.Table),
            Action = (byte)r.Action,
        };
        if (r.Invert)
        {
            h.Flags |= FibRuleInvert;
        }
        if (!string.IsNullOrEmpty(r.InputName) && !nics.Contains(r.InputName))
        {
            h.Flags |= FibRuleIifDetached;
        }
        if (!string.IsNullOrEmpty(r.OutputName) && !nics.Contains(r.OutputName))
        {
            h.Flags |= FibRuleOifDetached;
        }
        m.PutBytes(h.Bytes());
        m.PutAttr(FraTable, r.Table);
        if (r.SuppressPrefixLen >= 0)
        {
            m.PutAttr(FraSuppressPrefixlen, (uint)r.SuppressPrefixLen);
        }
        if (!string.IsNullOrEmpty(r.InputName))
        {
            m.PutAttrString(FraIifname, r.InputName);
        }
        if (!string.IsNullOrEmpty(r.OutputName))
        {
            m.PutAttrString(FraOifname, r.OutputName);
        }
        m.PutAttr(FraPriority, r.Priority);
        if (r.Mark != 0 || r.MarkMask != 0)
        {
            m.PutAttr(FraFwmark, r.Mark);
            m.PutAttr(FraFwmask, r.MarkMask);
        }
        if (r.Action == RuleAction.RuleActionGoto)
        {
            m.PutAttr(FraGoto, r.Goto);
        }
        if (r.Protocol != 0)
        {
            m.PutAttr(FraProtocol, r.Protocol);
        }
        if (r.SrcLen != 0)
        {
            m.PutAttrBytes(FraSrc, r.Src.AsSlice());
        }
        if (r.DstLen != 0)
        {
            m.PutAttrBytes(FraDst, r.Dst.AsSlice());
        }
    }

    // ---- dispatch ----

    public SysErr? ProcessMessage(IContext ctx, NetlinkSocket s, Message msg, MessageSet ms)
    {
        NetlinkMessageHeader hdr = msg.Header();
        // Every message starts with a one byte family; Linux ignores
        // messages without it.
        byte family = 0;
        if (!msg.GetData(ref family, out _))
        {
            return null;
        }
        // Non-GET types need CAP_NET_ADMIN.
        if ((hdr.Type & 0x3) != KindGet && !s.NetworkNamespace().HasCapability(ctx, Linux.CAP_NET_ADMIN))
        {
            return SyserrNetstack.ErrNotPermittedNet;
        }
        SysErr? xerr = ProcessXplatMessage(s, msg, ms, hdr.Type, out bool handled);
        if (handled)
        {
            return xerr;
        }
        if ((hdr.Type & 0x3) == KindGet && (hdr.Flags & (Linux.NLM_F_DUMP | Linux.NLM_F_ROOT)) != 0)
        {
            // Only the dump variant of these types is supported.
            return hdr.Type switch
            {
                Linux.RTM_GETLINK => DumpLinks(s.Stack(), msg, ms),
                Linux.RTM_GETADDR => DumpAddrs(s, msg, ms),
                Linux.RTM_GETROUTE => DumpRoutes(s, msg, ms),
                _ => SyserrNetstack.ErrNotSupported,
            };
        }
        if ((hdr.Flags & Linux.NLM_F_REQUEST) != 0)
        {
            return hdr.Type switch
            {
                Linux.RTM_NEWLINK => NewLink(ctx, s, msg),
                Linux.RTM_GETLINK => GetLink(s.Stack(), msg, ms),
                Linux.RTM_DELLINK => DelLink(ctx, s, msg),
                Linux.RTM_SETLINK => SetLink(ctx, s, msg),
                Linux.RTM_NEWROUTE => NewRoute(ctx, s, msg),
                Linux.RTM_GETROUTE => DumpRoutes(s, msg, ms),
                Linux.RTM_DELROUTE => DeleteRoute(ctx, s, msg),
                Linux.RTM_GETADDR => DumpAddrs(s, msg, ms),
                Linux.RTM_NEWADDR => NewAddr(ctx, s, msg),
                Linux.RTM_DELADDR => DelAddr(ctx, s, msg),
                _ => SyserrNetstack.ErrNotSupported,
            };
        }
        return SyserrNetstack.ErrNotSupported;
    }
}
