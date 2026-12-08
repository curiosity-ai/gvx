// Port of pkg/sentry/socket/netstack/route_xplat.go: policy-routing aware
// route requests. Go keeps the upstream route code behind useXplatRoutes,
// which is always true; the port has only the xplat path.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Inet;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using H = Gvx.Tcpip.Header.Header;
using InetPkg = Gvx.Sentry.Inet.Inet;
using InetRoute = Gvx.Sentry.Inet.Route;
using StackRouteFlow = Gvx.Tcpip.Stack.RouteFlow;
using SysErr = Gvx.Syserr.Error;
using TcpipRoute = Gvx.Tcpip.Route;
using TcpipStack = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Sentry.Socket.Netstack;

/// <summary>The flow of an RTM_GETROUTE lookup (Go: RouteFlow).</summary>
public struct RouteFlow
{
    public byte Family;
    public byte[]? Dst;
    public byte[]? Src;
    public int OutputIfIdx;
    public int InputIfIdx;
    public uint Mark;
}

public sealed partial class Stack
{
    // RTAX_MTU in RTA_METRICS.
    private const ushort RtaxMTU = 2;

    // The metric Linux gives IPv6 routes a user adds without one.
    private const uint Ipv6UserMetric = 1024;

    // The metric of IPv6 prefix routes, as addrconf_prefix_route uses.
    private const uint Ipv6AddrconfMetric = 256;

    private sealed class RouteRequest
    {
        public TcpipRoute Route = new();
        public byte MsgScope;
        public byte MsgType;
        public byte MsgTable;
        public uint Priority;
        public bool V6;
    }

    private SysErr? ParseRouteRequest(Message msg, out RouteRequest req)
    {
        req = new RouteRequest();
        var rtMsg = default(RouteMessage);
        if (!msg.GetData(ref rtMsg, out AttrsView attrs))
        {
            return Syserr.ErrInvalidArgument;
        }
        int zeroLen;
        switch (rtMsg.Family)
        {
            case Linux.AF_INET:
                zeroLen = 4;
                break;
            case Linux.AF_INET6:
                zeroLen = 16;
                break;
            default:
                return SyserrNetstack.ErrNotSupported;
        }
        req.MsgScope = rtMsg.Scope;
        req.MsgType = rtMsg.Type;
        req.MsgTable = rtMsg.Table;
        req.V6 = rtMsg.Family == Linux.AF_INET6;
        byte[]? dst = null, gateway = null, prefSrc = null;
        uint table = rtMsg.Table;
        uint mtu = 0;
        int oif = 0;
        while (!attrs.Empty())
        {
            if (!attrs.ParseFirst(out NetlinkAttrHeader ahdr, out ReadOnlyMemory<byte> value, out AttrsView rest))
            {
                return Syserr.ErrInvalidArgument;
            }
            attrs = rest;
            switch (ahdr.Type)
            {
                case Linux.RTA_DST:
                    if (value.Length < zeroLen)
                    {
                        return Syserr.ErrInvalidArgument;
                    }
                    dst = value[..zeroLen].ToArray();
                    break;
                case Linux.RTA_OIF:
                {
                    if (!new BytesView(value).TryInt32(out int v))
                    {
                        return Syserr.ErrInvalidArgument;
                    }
                    if (v != 0 && !Interfaces().ContainsKey(v))
                    {
                        return Syserr.ErrNoDevice;
                    }
                    oif = v;
                    break;
                }
                case Linux.RTA_GATEWAY:
                    if (value.Length < zeroLen)
                    {
                        return Syserr.ErrInvalidArgument;
                    }
                    gateway = value[..zeroLen].ToArray();
                    break;
                case Linux.RTA_PRIORITY:
                {
                    if (!new BytesView(value).TryUint32(out uint v))
                    {
                        return Syserr.ErrInvalidArgument;
                    }
                    req.Priority = v;
                    break;
                }
                case Linux.RTA_PREFSRC:
                    if (value.Length < zeroLen)
                    {
                        return Syserr.ErrInvalidArgument;
                    }
                    prefSrc = value[..zeroLen].ToArray();
                    break;
                case Linux.RTA_TABLE:
                {
                    if (!new BytesView(value).TryUint32(out uint v))
                    {
                        return Syserr.ErrInvalidArgument;
                    }
                    table = v;
                    break;
                }
                case Linux.RTA_METRICS:
                case Linux.RTA_METRICS | Linux.NLA_F_NESTED:
                {
                    SysErr? merr = RouteMTU(value, out uint m);
                    if (merr is not null)
                    {
                        return merr;
                    }
                    mtu = m;
                    break;
                }
                case Linux.RTA_MULTIPATH:
                case Linux.RTA_MULTIPATH | Linux.NLA_F_NESTED:
                case Linux.RTA_VIA:
                case Linux.RTA_ENCAP:
                case Linux.RTA_ENCAP | Linux.NLA_F_NESTED:
                case Linux.RTA_ENCAP_TYPE:
                    return SyserrNetstack.ErrNotSupported;
                case Linux.RTA_SRC:
                    break;
                default:
                    Log.Debugf($"Ignoring route attribute {ahdr.Type}");
                    break;
            }
        }
        SysErr? err = RouteDestination(dst, rtMsg.DstLen, zeroLen, out Subnet dest);
        if (err is not null)
        {
            return err;
        }
        if (table == 0)
        {
            table = Tcpip.Tcpip.RouteTableMain;
        }
        uint metric = req.Priority;
        if (req.V6 && metric == 0)
        {
            metric = Ipv6UserMetric;
        }
        req.Route = new TcpipRoute
        {
            Destination = dest,
            Gateway = gateway is null ? default : Address.AddrFromSlice(gateway),
            NIC = (NICID)oif,
            MTU = mtu,
            RouteAttrs = new RouteAttrs
            {
                Table = table,
                Metric = metric,
                Protocol = rtMsg.Protocol,
                Scope = rtMsg.Scope,
                ScopeSet = true,
                Type = (RouteType)rtMsg.Type,
                TOS = rtMsg.TOS,
                Flags = rtMsg.Flags & Linux.RTNH_F_ONLINK,
            },
        };
        if (prefSrc is { Length: > 0 })
        {
            req.Route.SourceHint = Address.AddrFromSlice(prefSrc);
        }
        return null;
    }

    private static SysErr? RouteDestination(byte[]? dst, byte dstLen, int zeroLen, out Subnet subnet)
    {
        subnet = default;
        if (dstLen > zeroLen * 8)
        {
            return Syserr.ErrInvalidArgument;
        }
        Address addr = Address.AddrFromSlice(zeroLen == 4 ? Tcpip.Tcpip.IPv4Zero : Tcpip.Tcpip.IPv6Zero);
        if (dst is not null)
        {
            addr = Address.AddrFromSlice(dst);
        }
        subnet = new AddressWithPrefix(addr, dstLen).Subnet();
        if (zeroLen == H.IPv4AddressSize && !subnet.ID().Equal(addr))
        {
            subnet = default;
            return Syserr.ErrInvalidArgument;
        }
        return null;
    }

    private static SysErr? RouteMTU(ReadOnlyMemory<byte> metrics, out uint mtu)
    {
        var attrs = new AttrsView(metrics);
        mtu = 0;
        while (!attrs.Empty())
        {
            if (!attrs.ParseFirst(out NetlinkAttrHeader ahdr, out ReadOnlyMemory<byte> value, out AttrsView rest))
            {
                return Syserr.ErrInvalidArgument;
            }
            attrs = rest;
            if (ahdr.Type != RtaxMTU)
            {
                continue;
            }
            if (!new BytesView(value).TryUint32(out uint v))
            {
                return Syserr.ErrInvalidArgument;
            }
            mtu = v;
        }
        return null;
    }

    private static SysErr? ValidateNewRoute(RouteRequest req, NICID loopback)
    {
        TcpipRoute rt = req.Route;
        switch (req.MsgType)
        {
            case Linux.RTN_UNICAST:
                break;
            case Linux.RTN_UNSPEC:
                if (!req.V6)
                {
                    return Syserr.ErrInvalidArgument;
                }
                rt.RouteAttrs.Type = RouteType.RouteTypeUnicast;
                break;
            case Linux.RTN_BLACKHOLE:
            case Linux.RTN_UNREACHABLE:
            case Linux.RTN_PROHIBIT:
            case Linux.RTN_THROW:
                if (!req.V6 && (rt.Gateway.BitLen() != 0 || rt.NIC != 0))
                {
                    return Syserr.ErrInvalidArgument;
                }
                rt.NIC = req.V6 ? loopback : 0;
                rt.Gateway = default;
                break;
            case Linux.RTN_NAT:
            case Linux.RTN_XRESOLVE:
            case Linux.RTN_LOCAL:
            case Linux.RTN_BROADCAST:
            case Linux.RTN_ANYCAST:
            case Linux.RTN_MULTICAST:
                return SyserrNetstack.ErrNotSupported;
            default:
                return Syserr.ErrInvalidArgument;
        }
        if (rt.RouteAttrs.RouteType() == RouteType.RouteTypeUnicast && rt.Gateway.BitLen() == 0 && rt.NIC == 0)
        {
            return Syserr.ErrNoDevice;
        }
        return null;
    }

    private NICID LoopbackID()
    {
        NICID id = 0;
        foreach (var (i, nic) in Interfaces())
        {
            if ((nic.Flags & Linux.IFF_LOOPBACK) != 0 && (id == 0 || (NICID)i < id))
            {
                id = (NICID)i;
            }
        }
        return id;
    }

    private static bool MakeInetRouteXplat(TcpipRoute rt, out InetRoute r)
    {
        r = default;
        byte family;
        int bits = rt.Destination.ID().BitLen();
        if (bits == H.IPv4AddressSizeBits)
        {
            family = Linux.AF_INET;
        }
        else if (bits == H.IPv6AddressSizeBits)
        {
            family = Linux.AF_INET6;
        }
        else
        {
            Log.Warningf($"Unknown network protocol in route {rt}");
            return false;
        }
        Address dstAddr = rt.Destination.ID();
        r = new InetRoute
        {
            Family = family,
            DstLen = (byte)rt.Destination.Prefix(),
            TOS = rt.RouteAttrs.TOS,
            Table = rt.RouteAttrs.TableID(),
            Protocol = rt.RouteAttrs.Protocol,
            Scope = rt.RouteAttrs.EffectiveScope(rt.Gateway.BitLen() != 0),
            Type = (byte)rt.RouteAttrs.RouteType(),
            Flags = rt.RouteAttrs.Flags,
            DstAddr = dstAddr.AsSlice().ToArray(),
            OutputInterface = (int)rt.NIC,
            GatewayAddr = rt.Gateway.AsSlice().ToArray(),
            Priority = rt.RouteAttrs.Metric,
            MTU = rt.MTU,
        };
        if (rt.SourceHint.BitLen() != 0)
        {
            r.PrefSrc = rt.SourceHint.AsSlice().ToArray();
        }
        return true;
    }

    private SysErr? RemoveRouteXplat(IContext ctx, Message msg)
    {
        SysErr? err = ParseRouteRequest(msg, out RouteRequest req);
        if (err is not null)
        {
            return err;
        }
        var m = new RouteMatch
        {
            Table = req.Route.RouteAttrs.Table,
            Destination = req.Route.Destination,
            TOS = req.Route.RouteAttrs.TOS,
            Metric = req.Priority,
            Type = (RouteType)req.MsgType,
            Scope = req.MsgScope,
            HasScope = req.MsgScope != Linux.RT_SCOPE_NOWHERE,
            Protocol = req.Route.RouteAttrs.Protocol,
            Gateway = req.Route.Gateway,
            NIC = req.Route.NIC,
            PrefSrc = req.Route.SourceHint,
        };
        if (!TcpipStack.DeleteRoute(m, out TcpipRoute? removed))
        {
            return Syserr.ErrNoProcess;
        }
        SendRouteEvent(ctx, removed!, false, 0);
        return null;
    }

    private SysErr? NewRouteXplat(IContext ctx, Message msg)
    {
        SysErr? err = ParseRouteRequest(msg, out RouteRequest req);
        if (err is not null)
        {
            return err;
        }
        if (ValidateNewRoute(req, LoopbackID()) is { } verr)
        {
            return verr;
        }
        TcpipRoute route = req.Route.Copy();
        if (CheckLinkUp(route.NIC) is { } uerr)
        {
            return uerr;
        }
        if (route.RouteAttrs.RouteType() == RouteType.RouteTypeUnicast && CheckGateway(msg, route) is { } gerr)
        {
            return gerr;
        }
        ushort flags = msg.Header().Flags;
        GoError? insertErr = TcpipStack.InsertRoute(route, new RouteInsert
        {
            Create = (flags & Linux.NLM_F_CREATE) != 0,
            Excl = (flags & Linux.NLM_F_EXCL) != 0,
            Replace = (flags & Linux.NLM_F_REPLACE) != 0,
            Append = (flags & Linux.NLM_F_APPEND) != 0,
        }, out RouteInsertResult res);
        if (insertErr is not null)
        {
            if (insertErr.Is(TcpipStack.ErrRouteExists))
            {
                return Syserr.ErrExists;
            }
            if (insertErr.Is(TcpipStack.ErrRouteNotFound))
            {
                return Syserr.ErrNoFileOrDir;
            }
            return Syserr.ErrInvalidArgument;
        }
        if (res.Replaced)
        {
            SendRouteEvent(ctx, route, true, Linux.NLM_F_REPLACE);
        }
        else if (res.Added)
        {
            SendRouteEvent(ctx, route, true, NewRouteFlags(route, res.SameDestination, flags));
        }
        return null;
    }

    private SysErr? CheckGatewayXplat(Message msg, TcpipRoute route)
    {
        var rtMsg = default(RouteMessage);
        if (!msg.GetData(ref rtMsg, out _))
        {
            return Syserr.ErrInvalidArgument;
        }
        Address gw = route.Gateway;
        if (gw.Unspecified() || H.IsV6LinkLocalUnicastAddress(gw) || (rtMsg.Flags & Linux.RTNH_F_ONLINK) != 0)
        {
            return null;
        }
        List<TcpipRoute> routes = TcpipStack.GetRouteTable();
        foreach (bool ownTable in (ReadOnlySpan<bool>)[true, false])
        {
            foreach (TcpipRoute rt in routes)
            {
                if (ownTable && rt.RouteAttrs.TableID() != route.RouteAttrs.TableID())
                {
                    continue;
                }
                if (!rt.Gateway.Unspecified() || !rt.Destination.Contains(gw))
                {
                    continue;
                }
                if (rt.RouteAttrs.RouteType() != RouteType.RouteTypeUnicast)
                {
                    return Syserr.ErrInvalidArgument;
                }
                if (route.NIC == 0 || rt.NIC == route.NIC)
                {
                    route.NIC = rt.NIC;
                    return null;
                }
            }
        }
        Dictionary<NICID, NICInfo> nics = TcpipStack.NICInfo();
        NICID[] ids = [.. nics.Keys];
        Array.Sort(ids);
        foreach (NICID id in ids)
        {
            if (route.NIC != 0 && id != route.NIC)
            {
                continue;
            }
            foreach (ProtocolAddress a in nics[id].ProtocolAddresses)
            {
                if (a.AddressWithPrefix.Subnet().Contains(gw))
                {
                    route.NIC = id;
                    return null;
                }
            }
        }
        return rtMsg.Family == Linux.AF_INET6 ? Syserr.ErrHostUnreachable : Syserr.ErrNetworkUnreachable;
    }

    private void AddPrefixRoute(IContext ctx, AddressWithPrefix addr, NICID nicID)
    {
        TcpipRoute localRoute = PrefixRoute(addr.Subnet(), nicID);
        bool sameDst = false;
        foreach (TcpipRoute rt in TcpipStack.GetRouteTable())
        {
            if (IsPrefixRoute(rt, localRoute))
            {
                return;
            }
            if (rt.Destination.Equal(localRoute.Destination))
            {
                sameDst = true;
            }
        }
        TcpipStack.AddRoute(localRoute);
        // The kernel adds the route, so its notification carries port 0 and
        // seq 0. fib_magic adds the IPv4 route with NLM_F_APPEND.
        ushort reqFlags = addr.Address.Len() == H.IPv4AddressSize ? (ushort)Linux.NLM_F_APPEND : (ushort)0;
        SendRouteEvent(InetPkg.WithNetlinkOrigin(ctx, default), localRoute, true, NewRouteFlags(localRoute, sameDst, reqFlags));
    }

    private void RemovePrefixRoute(IContext ctx, ProtocolAddress protocolAddress, NICID nicID)
    {
        TcpipRoute localRoute = PrefixRoute(protocolAddress.AddressWithPrefix.Subnet(), nicID);
        var removed = new List<TcpipRoute>();
        TcpipStack.RemoveRoutes(rt =>
        {
            if (!IsPrefixRoute(rt, localRoute))
            {
                return false;
            }
            removed.Add(rt);
            return true;
        });
        foreach (TcpipRoute rt in removed)
        {
            SendRouteEvent(InetPkg.WithNetlinkOrigin(ctx, default), rt, false, 0);
        }
    }

    /// <summary>Looks up the route of a flow, as RTM_GETROUTE does (Go: LookupRoute).</summary>
    public SysErr? LookupRoute(RouteFlow f, out InetRoute r)
    {
        r = default;
        NetworkProtocolNumber proto = f.Family == Linux.AF_INET6 ? H.IPv6ProtocolNumber : H.IPv4ProtocolNumber;
        Address src = f.Src is { Length: > 0 } ? Address.AddrFromSlice(f.Src) : default;
        if (TcpipStack.LookupRoute(new StackRouteFlow { Mark = f.Mark, InputNIC = (NICID)f.InputIfIdx }, (NICID)f.OutputIfIdx, src,
            Address.AddrFromSlice(f.Dst ?? []), proto, out TcpipRoute? rt) is { } err)
        {
            return SyserrNetstack.TranslateNetstackError(err);
        }
        if (!MakeInetRoute(rt!, out r))
        {
            return Syserr.ErrNetworkUnreachable;
        }
        return null;
    }

    private static TcpipRoute PrefixRoute(Subnet subnet, NICID nicID)
    {
        var rt = new TcpipRoute
        {
            Destination = subnet,
            NIC = nicID,
            RouteAttrs = new RouteAttrs
            {
                Protocol = Linux.RTPROT_KERNEL,
                Scope = Linux.RT_SCOPE_LINK,
                ScopeSet = true,
                Type = RouteType.RouteTypeUnicast,
            },
        };
        if (subnet.ID().BitLen() == H.IPv6AddressSizeBits)
        {
            rt.RouteAttrs.Metric = Ipv6AddrconfMetric;
        }
        return rt;
    }

    private static bool IsPrefixRoute(TcpipRoute rt, TcpipRoute want) => rt.RouteAttrs.TableID() == Tcpip.Tcpip.RouteTableMain && rt.Equal(want);
}
