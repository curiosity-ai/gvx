// Port of pkg/sentry/socket/hostinet/netlink.go: reads the host's links,
// addresses, and routes over NETLINK_ROUTE, and sends link, address, and
// route requests to it. NetlinkRIB, ParseNetlinkMessage, and
// ParseNetlinkRouteAttr port the Go syscall package helpers the file uses.

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Marshalling;
using Gvx.Sentry.Inet;
using Gvx.Sentry.Socket.Netlink.Nlmsg;

namespace Gvx.Sentry.Socket.Hostinet;

/// <summary>A netlink message: its header and data (Go: syscall.NetlinkMessage).</summary>
public readonly record struct NetlinkMessage(NetlinkMessageHeader Header, byte[] Data);

/// <summary>A route attribute and its value (Go: syscall.NetlinkRouteAttr).</summary>
public readonly record struct NetlinkRouteAttr(ushort Type, byte[] Value);

/// <summary>Host netlink helpers of package hostinet.</summary>
public static class HostNetlink
{
    private const int AF_NETLINK = 16, NETLINK_ROUTE = 0, SOCK_RAW = 3, SOCK_CLOEXEC = 0x80000;
    private const int SizeofIfInfomsg = 16, SizeofIfAddrmsg = 8, SizeofRtMsg = 12;
    private const int SizeofSockaddrNetlink = 12;

    private static int NlmAlignOf(int l) => (l + 3) & ~3;

    private static int RtaAlignOf(int l) => (l + 3) & ~3;

    /// <summary>Splits b into netlink messages (Go: syscall.ParseNetlinkMessage). Returns EINVAL for a bad header.</summary>
    public static Errno ParseNetlinkMessage(ReadOnlySpan<byte> b, out List<NetlinkMessage> msgs)
    {
        msgs = [];
        while (b.Length >= Linux.NetlinkMessageHeaderSize)
        {
            NetlinkMessageHeader h = MemoryMarshal.Read<NetlinkMessageHeader>(b);
            int l = NlmAlignOf((int)h.Length);
            if ((int)h.Length < Linux.NetlinkMessageHeaderSize || l > b.Length)
            {
                msgs = [];
                return Errno.EINVAL;
            }
            msgs.Add(new NetlinkMessage(h, b[Linux.NetlinkMessageHeaderSize..(int)h.Length].ToArray()));
            b = b[l..];
        }
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Splits the attributes of a link, address, or route message (Go:
    /// syscall.ParseNetlinkRouteAttr). Returns EINVAL for other message
    /// types and for bad attributes.
    /// </summary>
    public static Errno ParseNetlinkRouteAttr(in NetlinkMessage m, out List<NetlinkRouteAttr> attrs)
    {
        attrs = [];
        ReadOnlySpan<byte> b;
        switch (m.Header.Type)
        {
            case Linux.RTM_NEWLINK:
            case Linux.RTM_DELLINK:
                b = m.Data.AsSpan(SizeofIfInfomsg);
                break;
            case Linux.RTM_NEWADDR:
            case Linux.RTM_DELADDR:
                b = m.Data.AsSpan(SizeofIfAddrmsg);
                break;
            case Linux.RTM_NEWROUTE:
            case Linux.RTM_DELROUTE:
                b = m.Data.AsSpan(SizeofRtMsg);
                break;
            default:
                return Errno.EINVAL;
        }
        while (b.Length >= Linux.SizeOfRtAttr)
        {
            RtAttr a = MemoryMarshal.Read<RtAttr>(b);
            if (a.Len < Linux.SizeOfRtAttr || a.Len > b.Length)
            {
                attrs = [];
                return Errno.EINVAL;
            }
            attrs.Add(new NetlinkRouteAttr(a.Type, b[Linux.SizeOfRtAttr..a.Len].ToArray()));
            b = b[RtaAlignOf(a.Len)..];
        }
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Dumps a routing table of the host (Go: syscall.NetlinkRIB): sends a
    /// dump request of type proto for family and returns every reply byte.
    /// </summary>
    public static Errno NetlinkRIB(ushort proto, byte family, out byte[] tab)
    {
        tab = [];
        int s = Posix.Socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
        if (s < 0)
        {
            return HostErrno.FromResult(s);
        }
        try
        {
            Span<byte> sa = stackalloc byte[SizeofSockaddrNetlink];
            sa.Clear();
            BinaryPrimitives.WriteUInt16LittleEndian(sa, AF_NETLINK);
            int r = Posix.BindRaw(s, sa);
            if (r < 0)
            {
                return HostErrno.FromResult(r);
            }
            // NetlinkRouteRequest: a header and an rtgenmsg, 17 bytes.
            Span<byte> wb = stackalloc byte[Linux.NetlinkMessageHeaderSize + 1];
            var hdr = new NetlinkMessageHeader
            {
                Length = (uint)wb.Length,
                Type = proto,
                Flags = (ushort)(Linux.NLM_F_DUMP | Linux.NLM_F_REQUEST),
                Seq = 1,
            };
            MemoryMarshal.Write(wb, in hdr);
            wb[Linux.NetlinkMessageHeaderSize] = family;
            long sr = Posix.Sendto(s, wb, 0, sa);
            if (sr < 0)
            {
                return HostErrno.FromResult(sr);
            }
            Errno err = LocalPortID(s, out uint pid);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            var all = new List<byte>();
            var rb = new byte[Environment.SystemPageSize];
            while (true)
            {
                long nr = Posix.Recvfrom(s, rb, 0, default, out _);
                if (nr < 0)
                {
                    return HostErrno.FromResult(nr);
                }
                if (nr < Linux.NetlinkMessageHeaderSize)
                {
                    return Errno.EINVAL;
                }
                ReadOnlySpan<byte> got = rb.AsSpan(0, (int)nr);
                all.AddRange(got);
                err = ParseNetlinkMessage(got, out List<NetlinkMessage> msgs);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                foreach (NetlinkMessage m in msgs)
                {
                    if (m.Header.Seq != 1 || m.Header.PortID != pid)
                    {
                        return Errno.EINVAL;
                    }
                    if (m.Header.Type == Linux.NLMSG_DONE)
                    {
                        tab = [.. all];
                        return Errno.NOERRNO;
                    }
                    if (m.Header.Type == Linux.NLMSG_ERROR)
                    {
                        return Errno.EINVAL;
                    }
                }
            }
        }
        finally
        {
            Posix.Close(s);
        }
    }

    // The port ID the kernel bound the netlink socket s to.
    private static Errno LocalPortID(int s, out uint pid)
    {
        pid = 0;
        Span<byte> lsa = stackalloc byte[SizeofSockaddrNetlink];
        lsa.Clear();
        int r = Posix.Getsockname(s, lsa, out _);
        if (r < 0)
        {
            return HostErrno.FromResult(r);
        }
        if (BinaryPrimitives.ReadUInt16LittleEndian(lsa) != AF_NETLINK)
        {
            return Errno.EINVAL;
        }
        pid = BinaryPrimitives.ReadUInt32LittleEndian(lsa[4..]);
        return Errno.NOERRNO;
    }

    /// <summary>Reads the host's interfaces (Go: getInterfaces). error is null on success.</summary>
    public static Dictionary<int, Interface>? GetInterfaces(out string? error)
    {
        error = null;
        Errno err = NetlinkRIB(Linux.RTM_GETLINK, 0, out byte[] data);
        if (err == Errno.NOERRNO)
        {
            err = ParseNetlinkMessage(data, out List<NetlinkMessage> msgs);
            if (err == Errno.NOERRNO)
            {
                return InterfacesFromMessages(msgs, out error);
            }
        }
        error = LinuxErr.HostMessage(err);
        return null;
    }

    /// <summary>The interfaces of RTM_NEWLINK messages (the body of Go getInterfaces).</summary>
    public static Dictionary<int, Interface>? InterfacesFromMessages(List<NetlinkMessage> msgs, out string? error)
    {
        error = null;
        var ifs = new Dictionary<int, Interface>(msgs.Count);
        foreach (NetlinkMessage msg in msgs)
        {
            if (msg.Header.Type != Linux.RTM_NEWLINK)
            {
                continue;
            }
            if (msg.Data.Length < SizeofIfInfomsg)
            {
                error = $"RTM_GETLINK returned RTM_NEWLINK message with invalid data length ({msg.Data.Length} bytes, expected at least {SizeofIfInfomsg} bytes)";
                return null;
            }
            InterfaceInfoMessage ifinfo = MemoryMarshal.Read<InterfaceInfoMessage>(msg.Data);
            var inetIF = new Interface { DeviceType = ifinfo.Type, Flags = ifinfo.Flags, Name = "" };
            if (ParseNetlinkRouteAttr(msg, out List<NetlinkRouteAttr> attrs) != Errno.NOERRNO)
            {
                error = $"RTM_GETLINK returned RTM_NEWLINK message with invalid rtattrs: {LinuxErr.HostMessage(Errno.EINVAL)}";
                return null;
            }
            foreach (NetlinkRouteAttr attr in attrs)
            {
                switch (attr.Type)
                {
                    case Linux.IFLA_ADDRESS:
                        inetIF.Addr = attr.Value;
                        break;
                    case Linux.IFLA_IFNAME:
                        inetIF.Name = GoString(attr.Value.AsSpan(0, attr.Value.Length - 1));
                        break;
                }
            }
            ifs[ifinfo.Index] = inetIF;
        }
        return ifs;
    }

    // A Go string of bytes: one char per byte, as other sentry code turns
    // interface names into strings.
    private static string GoString(ReadOnlySpan<byte> b) => System.Text.Encoding.UTF8.GetString(b);

    /// <summary>Reads the host's interface addresses (Go: getInterfaceAddrs). error is null on success.</summary>
    public static Dictionary<int, InterfaceAddr[]>? GetInterfaceAddrs(out string? error)
    {
        error = null;
        Errno err = NetlinkRIB(Linux.RTM_GETADDR, 0, out byte[] data);
        if (err == Errno.NOERRNO)
        {
            err = ParseNetlinkMessage(data, out List<NetlinkMessage> msgs);
            if (err == Errno.NOERRNO)
            {
                return InterfaceAddrsFromMessages(msgs, out error);
            }
        }
        error = LinuxErr.HostMessage(err);
        return null;
    }

    /// <summary>The addresses of RTM_NEWADDR messages (the body of Go getInterfaceAddrs).</summary>
    public static Dictionary<int, InterfaceAddr[]>? InterfaceAddrsFromMessages(List<NetlinkMessage> msgs, out string? error)
    {
        error = null;
        var addrs = new Dictionary<int, List<InterfaceAddr>>(msgs.Count);
        foreach (NetlinkMessage msg in msgs)
        {
            if (msg.Header.Type != Linux.RTM_NEWADDR)
            {
                continue;
            }
            if (msg.Data.Length < SizeofIfAddrmsg)
            {
                error = $"RTM_GETADDR returned RTM_NEWADDR message with invalid data length ({msg.Data.Length} bytes, expected at least {SizeofIfAddrmsg} bytes)";
                return null;
            }
            InterfaceAddrMessage ifaddr = MemoryMarshal.Read<InterfaceAddrMessage>(msg.Data);
            var inetAddr = new InterfaceAddr { Family = ifaddr.Family, PrefixLen = ifaddr.PrefixLen, Flags = ifaddr.Flags };
            if (ParseNetlinkRouteAttr(msg, out List<NetlinkRouteAttr> attrs) != Errno.NOERRNO)
            {
                error = $"RTM_GETADDR returned RTM_NEWADDR message with invalid rtattrs: {LinuxErr.HostMessage(Errno.EINVAL)}";
                return null;
            }
            foreach (NetlinkRouteAttr attr in attrs)
            {
                if (attr.Type == Linux.IFA_ADDRESS)
                {
                    inetAddr.Addr = attr.Value;
                }
            }
            int idx = (int)ifaddr.Index;
            if (!addrs.TryGetValue(idx, out List<InterfaceAddr>? l))
            {
                addrs[idx] = l = [];
            }
            l.Add(inetAddr);
        }
        var result = new Dictionary<int, InterfaceAddr[]>(addrs.Count);
        foreach (var (k, v) in addrs)
        {
            result[k] = [.. v];
        }
        return result;
    }

    /// <summary>Reads the host's routes (Go: getRoutes). error is null on success.</summary>
    public static Route[]? GetRoutes(out string? error)
    {
        error = null;
        Errno err = NetlinkRIB(Linux.RTM_GETROUTE, 0, out byte[] data);
        if (err == Errno.NOERRNO)
        {
            err = ParseNetlinkMessage(data, out List<NetlinkMessage> msgs);
            if (err == Errno.NOERRNO)
            {
                return ExtractRoutes(msgs, out error);
            }
        }
        error = LinuxErr.HostMessage(err);
        return null;
    }

    /// <summary>The routes of RTM_NEWROUTE messages (Go: extractRoutes).</summary>
    public static Route[]? ExtractRoutes(List<NetlinkMessage> routeMsgs, out string? error)
    {
        error = null;
        var routes = new List<Route>();
        foreach (NetlinkMessage routeMsg in routeMsgs)
        {
            if (routeMsg.Header.Type != Linux.RTM_NEWROUTE)
            {
                continue;
            }
            RouteMessage ifRoute = MemoryMarshal.Read<RouteMessage>(routeMsg.Data);
            var inetRoute = new Route
            {
                Family = ifRoute.Family,
                DstLen = ifRoute.DstLen,
                SrcLen = ifRoute.SrcLen,
                TOS = ifRoute.TOS,
                Table = ifRoute.Table,
                Protocol = ifRoute.Protocol,
                Scope = ifRoute.Scope,
                Type = ifRoute.Type,
                Flags = ifRoute.Flags,
            };
            if (ParseNetlinkRouteAttr(routeMsg, out List<NetlinkRouteAttr> attrs) != Errno.NOERRNO)
            {
                error = $"RTM_GETROUTE returned RTM_NEWROUTE message with invalid rtattrs: {LinuxErr.HostMessage(Errno.EINVAL)}";
                return null;
            }
            foreach (NetlinkRouteAttr attr in attrs)
            {
                switch (attr.Type)
                {
                    case Linux.RTA_DST:
                        inetRoute.DstAddr = attr.Value;
                        break;
                    case Linux.RTA_SRC:
                        inetRoute.SrcAddr = attr.Value;
                        break;
                    case Linux.RTA_GATEWAY:
                        inetRoute.GatewayAddr = attr.Value;
                        break;
                    case Linux.RTA_OIF:
                        if (attr.Value.Length != 4)
                        {
                            error = $"RTM_GETROUTE returned RTM_NEWROUTE message with invalid attribute data length ({attr.Value.Length} bytes, expected 4 bytes)";
                            return null;
                        }
                        inetRoute.OutputInterface = BinaryPrimitives.ReadInt32LittleEndian(attr.Value);
                        break;
                }
            }
            routes.Add(inetRoute);
        }
        return [.. routes];
    }

    // Go: doNetlinkRouteRequest. Sends one request with sequence number 1
    // and waits for its acknowledgement.
    internal static Errno DoNetlinkRouteRequest(ReadOnlySpan<byte> b)
    {
        int s = Posix.Socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
        if (s < 0)
        {
            return HostErrno.FromResult(s);
        }
        try
        {
            Span<byte> sa = stackalloc byte[SizeofSockaddrNetlink];
            sa.Clear();
            BinaryPrimitives.WriteUInt16LittleEndian(sa, AF_NETLINK);
            int r = Posix.BindRaw(s, sa);
            if (r < 0)
            {
                return HostErrno.FromResult(r);
            }
            long sr = Posix.Sendto(s, b, 0, sa);
            if (sr < 0)
            {
                return HostErrno.FromResult(sr);
            }
            Errno err = LocalPortID(s, out uint pid);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            var rb = new byte[Environment.SystemPageSize];
            while (true)
            {
                long nr = Posix.Recvfrom(s, rb, 0, default, out _);
                if (nr < 0)
                {
                    return HostErrno.FromResult(nr);
                }
                if (nr < Linux.NetlinkMessageHeaderSize)
                {
                    return Errno.EINVAL;
                }
                err = ParseNetlinkMessage(rb.AsSpan(0, (int)nr), out List<NetlinkMessage> msgs);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                foreach (NetlinkMessage m in msgs)
                {
                    if (m.Header.Seq != 1 || m.Header.PortID != pid)
                    {
                        return Errno.EINVAL;
                    }
                    if (m.Header.Type == Linux.NLMSG_DONE)
                    {
                        return Errno.NOERRNO;
                    }
                    if (m.Header.Type == Linux.NLMSG_ERROR)
                    {
                        if (m.Data.Length < 4)
                        {
                            return GoErr.EOF;
                        }
                        uint errno = BinaryPrimitives.ReadUInt32LittleEndian(m.Data);
                        if (errno == 0)
                        {
                            return Errno.NOERRNO;
                        }
                        return (Errno)(uint)-(int)errno;
                    }
                }
            }
        }
        finally
        {
            Posix.Close(s);
        }
    }

    // Go: removeInterface.
    internal static Errno RemoveInterface(int idx)
    {
        Span<byte> b = stackalloc byte[Linux.NetlinkMessageHeaderSize + SizeofIfInfomsg];
        b.Clear();
        var hdr = new NetlinkMessageHeader
        {
            Length = (uint)b.Length,
            Type = Linux.RTM_DELLINK,
            Flags = (ushort)(Linux.NLM_F_REQUEST | Linux.NLM_F_ACK),
            Seq = 1,
        };
        MemoryMarshal.Write(b, in hdr);
        var info = new InterfaceInfoMessage { Family = Linux.AF_UNSPEC, Index = idx };
        MemoryMarshal.Write(b[Linux.NetlinkMessageHeaderSize..], in info);
        return DoNetlinkRouteRequest(b);
    }

    /// <summary>
    /// Builds the request of doNetlinkInterfaceRequest: a header, an
    /// ifaddrmsg, then IFA_LOCAL and IFA_ADDRESS attributes that both hold
    /// the address.
    /// </summary>
    public static byte[] InterfaceRequest(ushort typ, ushort flags, uint idx, in InterfaceAddr addr)
    {
        // Go: tcpip.AddrFromSlice, then To4 for AF_INET.
        byte[] local = addr.Addr ?? [];
        if (local.Length != 4 && local.Length != 16)
        {
            throw new InvalidOperationException($"invalid address length {local.Length}");
        }
        if (addr.Family == Linux.AF_INET && local.Length == 16)
        {
            // To4 of an address that is not IPv4-mapped is empty.
            local = IsV4Mapped(local) ? local[12..] : [];
        }
        int alen = local.Length;
        var b = new byte[Linux.NetlinkMessageHeaderSize + SizeofIfAddrmsg + 2 * (Linux.SizeOfRtAttr + alen)];
        var hdr = new NetlinkMessageHeader
        {
            Length = (uint)b.Length,
            Type = typ,
            Flags = (ushort)(flags | Linux.NLM_F_REQUEST | Linux.NLM_F_ACK),
            Seq = 1,
        };
        MemoryMarshal.Write(b, in hdr);
        var info = new InterfaceAddrMessage { Family = addr.Family, Index = idx, PrefixLen = addr.PrefixLen, Flags = addr.Flags };
        int off = Linux.NetlinkMessageHeaderSize;
        MemoryMarshal.Write(b.AsSpan(off), in info);
        off += SizeofIfAddrmsg;
        foreach (ushort t in (ReadOnlySpan<ushort>)[Linux.IFA_LOCAL, Linux.IFA_ADDRESS])
        {
            var rt = new RtAttr { Len = (ushort)(Linux.SizeOfRtAttr + alen), Type = t };
            MemoryMarshal.Write(b.AsSpan(off), in rt);
            off += Linux.SizeOfRtAttr;
            local.CopyTo(b, off);
            off += alen;
        }
        return b;
    }

    private static bool IsV4Mapped(ReadOnlySpan<byte> a)
    {
        for (int i = 0; i < 10; i++)
        {
            if (a[i] != 0)
            {
                return false;
            }
        }
        return a[10] == 0xff && a[11] == 0xff;
    }

    // Go: addInterfaceAddr.
    internal static Errno AddInterfaceAddr(int idx, in InterfaceAddr addr) =>
        DoNetlinkRouteRequest(InterfaceRequest(Linux.RTM_NEWADDR, Linux.NLM_F_CREATE, (uint)idx, addr));

    // Go: removeInterfaceAddr.
    internal static Errno RemoveInterfaceAddr(int idx, in InterfaceAddr addr) =>
        DoNetlinkRouteRequest(InterfaceRequest(Linux.RTM_DELADDR, 0, (uint)idx, addr));

    /// <summary>Builds the request of doRouteRequest: msg's payload under a new header of type typ.</summary>
    public static byte[] RouteRequest(ushort typ, Message msg)
    {
        ReadOnlySpan<byte> payload = msg.Buffer().Span[Linux.NetlinkMessageHeaderSize..];
        var b = new byte[Linux.NetlinkMessageHeaderSize + payload.Length];
        var hdr = new NetlinkMessageHeader
        {
            Length = (uint)b.Length,
            Type = typ,
            Flags = (ushort)(msg.Header().Flags | Linux.NLM_F_REQUEST | Linux.NLM_F_ACK),
            Seq = 1,
        };
        MemoryMarshal.Write(b, in hdr);
        payload.CopyTo(b.AsSpan(Linux.NetlinkMessageHeaderSize));
        return b;
    }

    // Go: doRouteRequest.
    internal static Errno DoRouteRequest(ushort typ, Message msg) => DoNetlinkRouteRequest(RouteRequest(typ, msg));
}
