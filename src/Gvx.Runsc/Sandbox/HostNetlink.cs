// A minimal rtnetlink client for runsc/sandbox/network.go. It covers what
// the sandbox network setup reads and changes on the host: Go's
// net.Interfaces and Interface.Addrs (net/interface_linux.go), and the
// vishvananda/netlink calls LinkByName, LinkByIndex, RouteList, NeighList,
// and AddrDel, with their filtering rules.

using System.Buffers.Binary;
using System.Text;
using Gvx.Errors;
using Gvx.Interop;

namespace Gvx.Runsc.Sandbox;

/// <summary>A route netlink socket that runs one request at a time.</summary>
internal sealed class HostNetlink : IDisposable
{
    internal const int AF_NETLINK = 16;
    internal const int NETLINK_ROUTE = 0;

    internal const ushort NLM_F_REQUEST = 0x1;
    internal const ushort NLM_F_MULTI = 0x2;
    internal const ushort NLM_F_ACK = 0x4;
    internal const ushort NLM_F_EXCL = 0x200;
    internal const ushort NLM_F_CREATE = 0x400;
    internal const ushort NLM_F_DUMP = 0x300;

    internal const ushort NLMSG_ERROR = 2;
    internal const ushort NLMSG_DONE = 3;

    internal const ushort RTM_NEWLINK = 16;
    internal const ushort RTM_GETLINK = 18;
    internal const ushort RTM_NEWADDR = 20;
    internal const ushort RTM_DELADDR = 21;
    internal const ushort RTM_GETADDR = 22;
    internal const ushort RTM_NEWROUTE = 24;
    internal const ushort RTM_GETROUTE = 26;
    internal const ushort RTM_NEWNEIGH = 28;
    internal const ushort RTM_GETNEIGH = 30;

    internal const ushort IFLA_ADDRESS = 1;
    internal const ushort IFLA_IFNAME = 3;
    internal const ushort IFLA_MTU = 4;
    internal const ushort IFLA_LINKINFO = 18;
    internal const ushort IFLA_INFO_KIND = 1;
    internal const ushort IFLA_GSO_MAX_SIZE = 41;

    internal const ushort IFA_ADDRESS = 1;
    internal const ushort IFA_LOCAL = 2;

    internal const ushort RTA_DST = 1;
    internal const ushort RTA_OIF = 4;
    internal const ushort RTA_GATEWAY = 5;
    internal const ushort RTA_METRICS = 8;
    internal const ushort RTA_TABLE = 15;
    internal const ushort RTAX_MTU = 2;

    internal const ushort NDA_DST = 1;
    internal const ushort NDA_LLADDR = 2;
    internal const ushort NUD_PERMANENT = 0x80;

    internal const uint RTM_F_CLONED = 0x200;
    internal const byte RT_TABLE_MAIN = 254;

    internal const uint IFF_UP = 0x1;
    internal const uint IFF_BROADCAST = 0x2;
    internal const uint IFF_LOOPBACK = 0x8;
    internal const uint IFF_POINTOPOINT = 0x10;
    internal const uint IFF_RUNNING = 0x40;
    internal const uint IFF_MULTICAST = 0x1000;

    private readonly int _fd;
    private uint _seq;

    private HostNetlink(int fd) => _fd = fd;

    /// <summary>Opens a NETLINK_ROUTE socket bound to an automatic port.</summary>
    public static Errno Open(out HostNetlink? nl) => Open(NETLINK_ROUTE, out nl);

    /// <summary>Opens a netlink socket of the given protocol bound to an automatic port.</summary>
    public static Errno Open(int protocol, out HostNetlink? nl)
    {
        nl = null;
        int fd = Posix.Socket(AF_NETLINK, 3 /* SOCK_RAW */ | Gvx.Abi.Linux.SOCK_CLOEXEC, protocol);
        if (fd < 0)
        {
            return Gvx.Host.HostErrno.FromResult(fd);
        }
        Span<byte> sa = stackalloc byte[12];
        sa.Clear();
        BinaryPrimitives.WriteUInt16LittleEndian(sa, AF_NETLINK);
        int r = Posix.BindRaw(fd, sa);
        if (r < 0)
        {
            Posix.Close(fd);
            return Gvx.Host.HostErrno.FromResult(r);
        }
        nl = new HostNetlink(fd);
        return Errno.NOERRNO;
    }

    public void Dispose() => Posix.Close(_fd);

    /// <summary>
    /// Sends a request and collects the bodies (after the message header) of
    /// the replies of type resType (any type for 0), as vishvananda's
    /// NetlinkRequest.Execute does. A NLMSG_ERROR with a nonzero code fails.
    /// </summary>
    public Errno Execute(ushort type, ushort flags, ReadOnlySpan<byte> body, ushort resType, out List<byte[]> msgs)
    {
        msgs = [];
        uint seq = ++_seq;
        byte[] req = new byte[16 + body.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(req, (uint)req.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(req.AsSpan(4), type);
        BinaryPrimitives.WriteUInt16LittleEndian(req.AsSpan(6), (ushort)(flags | NLM_F_REQUEST));
        BinaryPrimitives.WriteUInt32LittleEndian(req.AsSpan(8), seq);
        body.CopyTo(req.AsSpan(16));
        long w = Posix.Write(_fd, req);
        if (w < 0)
        {
            return Gvx.Host.HostErrno.FromResult(w);
        }
        byte[] buf = new byte[1 << 16];
        while (true)
        {
            long n = Posix.Read(_fd, buf);
            if (n < 0)
            {
                Errno e = Gvx.Host.HostErrno.FromResult(n);
                if (e == Errno.EINTR)
                {
                    continue;
                }
                return e;
            }
            int off = 0;
            while (off + 16 <= n)
            {
                int len = (int)BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(off));
                ushort mtype = BinaryPrimitives.ReadUInt16LittleEndian(buf.AsSpan(off + 4));
                ushort mflags = BinaryPrimitives.ReadUInt16LittleEndian(buf.AsSpan(off + 6));
                uint mseq = BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(off + 8));
                if (len < 16 || off + len > n)
                {
                    return Errno.EINVAL;
                }
                ReadOnlySpan<byte> m = buf.AsSpan(off + 16, len - 16);
                off += Align(len);
                if (mseq != seq)
                {
                    continue;
                }
                if (mtype == NLMSG_DONE || mtype == NLMSG_ERROR)
                {
                    int code = m.Length >= 4 ? BinaryPrimitives.ReadInt32LittleEndian(m) : 0;
                    return code == 0 ? Errno.NOERRNO : (Errno)(uint)(-code);
                }
                if (resType == 0 || mtype == resType)
                {
                    msgs.Add(m.ToArray());
                }
                if ((mflags & NLM_F_MULTI) == 0)
                {
                    return Errno.NOERRNO;
                }
            }
        }
    }

    internal static int Align(int n) => (n + 3) & ~3;

    /// <summary>The attributes in b, in order (Go: ParseRouteAttr).</summary>
    public static List<(ushort Type, byte[] Value)> ParseAttrs(ReadOnlySpan<byte> b)
    {
        var attrs = new List<(ushort, byte[])>();
        while (b.Length >= 4)
        {
            int len = BinaryPrimitives.ReadUInt16LittleEndian(b);
            ushort type = BinaryPrimitives.ReadUInt16LittleEndian(b[2..]);
            if (len < 4 || len > b.Length)
            {
                break;
            }
            attrs.Add(((ushort)(type & 0x3fff), b[4..len].ToArray()));
            int next = Align(len);
            b = next >= b.Length ? default : b[next..];
        }
        return attrs;
    }

    /// <summary>Appends an attribute to a request body.</summary>
    public static void AddAttr(List<byte> body, ushort type, ReadOnlySpan<byte> value)
    {
        int len = 4 + value.Length;
        Span<byte> hdr = stackalloc byte[4];
        BinaryPrimitives.WriteUInt16LittleEndian(hdr, (ushort)len);
        BinaryPrimitives.WriteUInt16LittleEndian(hdr[2..], type);
        body.AddRange(hdr);
        body.AddRange(value);
        for (int i = len; i < Align(len); i++)
        {
            body.Add(0);
        }
    }
}

/// <summary>A network interface (Go: net.Interface, plus the GSO limit of netlink.LinkAttrs).</summary>
internal sealed class HostInterface
{
    public int Index;
    public int MTU;
    public string Name = "";
    public byte[]? HardwareAddr;
    public uint RawFlags;
    public uint GSOMaxSize;

    public bool Up => (RawFlags & HostNetlink.IFF_UP) != 0;

    public bool Loopback => (RawFlags & HostNetlink.IFF_LOOPBACK) != 0;

    public bool Multicast => (RawFlags & HostNetlink.IFF_MULTICAST) != 0;

    /// <summary>Go's %+v of a net.Interface.</summary>
    public string PlusV()
    {
        var flags = new List<string>();
        if ((RawFlags & HostNetlink.IFF_UP) != 0)
        {
            flags.Add("up");
        }
        if ((RawFlags & HostNetlink.IFF_BROADCAST) != 0)
        {
            flags.Add("broadcast");
        }
        if ((RawFlags & HostNetlink.IFF_LOOPBACK) != 0)
        {
            flags.Add("loopback");
        }
        if ((RawFlags & HostNetlink.IFF_POINTOPOINT) != 0)
        {
            flags.Add("pointtopoint");
        }
        if ((RawFlags & HostNetlink.IFF_MULTICAST) != 0)
        {
            flags.Add("multicast");
        }
        if ((RawFlags & HostNetlink.IFF_RUNNING) != 0)
        {
            flags.Add("running");
        }
        string f = flags.Count == 0 ? "0" : string.Join('|', flags);
        return $"{{Index:{Index} MTU:{MTU} Name:{Name} HardwareAddr:{HostNet.MacString(HardwareAddr)} Flags:{f}}}";
    }
}

/// <summary>An interface address (Go: *net.IPNet from Interface.Addrs).</summary>
internal readonly record struct HostIPNet(byte[] IP, byte[] Mask)
{
    /// <summary>The prefix length of the mask (Go: IPMask.Size).</summary>
    public int Prefix
    {
        get
        {
            int n = 0;
            foreach (byte b in Mask)
            {
                n += System.Numerics.BitOperations.PopCount(b);
            }
            return n;
        }
    }

    /// <summary>Whether the address is IPv4 (Go: IP.To4() != nil).</summary>
    public bool Is4 => HostNet.To4(IP) is not null;

    /// <summary>Go's IPNet.String.</summary>
    public override string ToString() => Gvx.Runsc.Boot.Sentryapi.Sentryapi.IPString(HostNet.To4(IP) ?? IP) + "/" + Prefix;
}

/// <summary>A route (the fields of vishvananda's netlink.Route that runsc reads).</summary>
internal sealed class HostRoute
{
    public int LinkIndex;
    public byte[]? DstIP;
    public int DstLen;

    /// <summary>The bit length of the destination mask.</summary>
    public int DstBits;
    public byte[]? Gw;
    public int MTU;
    public byte Table;
    public int Family;
}

/// <summary>The host network calls of runsc/sandbox/network.go.</summary>
internal static class HostNet
{
    private static RunscException Fail(string op, Errno e) => new($"{op}: {e.HostMessage()}");

    private static HostNetlink OpenOrThrow(string op)
    {
        Errno e = HostNetlink.Open(out HostNetlink? nl);
        if (e != Errno.NOERRNO)
        {
            throw Fail(op, e);
        }
        return nl!;
    }

    /// <summary>The interfaces of the current network namespace (Go: net.Interfaces).</summary>
    public static List<HostInterface> Interfaces()
    {
        using HostNetlink nl = OpenOrThrow("route ip+net: netlinkrib");
        Span<byte> body = stackalloc byte[16];
        body.Clear();
        Errno e = nl.Execute(HostNetlink.RTM_GETLINK, HostNetlink.NLM_F_DUMP, body, HostNetlink.RTM_NEWLINK, out List<byte[]> msgs);
        if (e != Errno.NOERRNO)
        {
            throw Fail("route ip+net: netlinkrib", e);
        }
        var list = new List<HostInterface>();
        foreach (byte[] m in msgs)
        {
            list.Add(ParseLink(m));
        }
        return list;
    }

    private static HostInterface ParseLink(byte[] m)
    {
        var ifi = new HostInterface
        {
            Index = BinaryPrimitives.ReadInt32LittleEndian(m.AsSpan(4)),
            RawFlags = BinaryPrimitives.ReadUInt32LittleEndian(m.AsSpan(8)),
        };
        foreach ((ushort type, byte[] value) in HostNetlink.ParseAttrs(m.AsSpan(16)))
        {
            switch (type)
            {
                case HostNetlink.IFLA_ADDRESS:
                    if (value.AsSpan().ContainsAnyExcept((byte)0))
                    {
                        ifi.HardwareAddr = value;
                    }
                    break;
                case HostNetlink.IFLA_IFNAME:
                    ifi.Name = Encoding.UTF8.GetString(value.AsSpan(0, Math.Max(0, value.Length - 1)));
                    break;
                case HostNetlink.IFLA_MTU:
                    ifi.MTU = (int)BinaryPrimitives.ReadUInt32LittleEndian(value);
                    break;
                case HostNetlink.IFLA_GSO_MAX_SIZE:
                    ifi.GSOMaxSize = BinaryPrimitives.ReadUInt32LittleEndian(value);
                    break;
            }
        }
        return ifi;
    }

    /// <summary>The interface named name (Go: net.InterfaceByName and netlink.LinkByName).</summary>
    public static HostInterface InterfaceByName(string name)
    {
        foreach (HostInterface i in Interfaces())
        {
            if (i.Name == name)
            {
                return i;
            }
        }
        throw new RunscException("route ip+net: no such network interface");
    }

    /// <summary>The link with the given name (vishvananda's LinkByName).</summary>
    public static HostInterface LinkByName(string name)
    {
        foreach (HostInterface i in Interfaces())
        {
            if (i.Name == name)
            {
                return i;
            }
        }
        throw new RunscException($"Link not found");
    }

    /// <summary>The addresses of an interface (Go: Interface.Addrs).</summary>
    public static List<HostIPNet> Addrs(HostInterface ifi)
    {
        using HostNetlink nl = OpenOrThrow("route ip+net: netlinkrib");
        Span<byte> body = stackalloc byte[16];
        body.Clear();
        Errno e = nl.Execute(HostNetlink.RTM_GETADDR, HostNetlink.NLM_F_DUMP, body, HostNetlink.RTM_NEWADDR, out List<byte[]> msgs);
        if (e != Errno.NOERRNO)
        {
            throw Fail("route ip+net: netlinkrib", e);
        }
        var addrs = new List<HostIPNet>();
        foreach (byte[] m in msgs)
        {
            byte family = m[0];
            int prefix = m[1];
            int index = (int)BinaryPrimitives.ReadUInt32LittleEndian(m.AsSpan(4));
            if (index != ifi.Index)
            {
                continue;
            }
            List<(ushort Type, byte[] Value)> attrs = HostNetlink.ParseAttrs(m.AsSpan(8));
            bool p2p = attrs.Any(a => a.Type == HostNetlink.IFA_LOCAL);
            foreach ((ushort type, byte[] value) in attrs)
            {
                if (p2p && type == HostNetlink.IFA_ADDRESS)
                {
                    continue;
                }
                if (family == 2 /* AF_INET */)
                {
                    addrs.Add(new HostIPNet(IPv4(value[0], value[1], value[2], value[3]), CIDRMask(prefix, 32)));
                }
                else if (family == 10 /* AF_INET6 */)
                {
                    byte[] ip = new byte[16];
                    value.AsSpan(0, Math.Min(16, value.Length)).CopyTo(ip);
                    addrs.Add(new HostIPNet(ip, CIDRMask(prefix, 128)));
                }
                break;
            }
        }
        return addrs;
    }

    /// <summary>The routes of a link in the main table, IPv4 and IPv6 (vishvananda's RouteList).</summary>
    public static List<HostRoute> RouteList(int linkIndex)
    {
        using HostNetlink nl = OpenOrThrow("netlink");
        Span<byte> body = stackalloc byte[12];
        body.Clear();
        Errno e = nl.Execute(HostNetlink.RTM_GETROUTE, HostNetlink.NLM_F_DUMP, body, HostNetlink.RTM_NEWROUTE, out List<byte[]> msgs);
        if (e != Errno.NOERRNO)
        {
            throw new RunscException(e.HostMessage());
        }
        var routes = new List<HostRoute>();
        foreach (byte[] m in msgs)
        {
            uint flags = BinaryPrimitives.ReadUInt32LittleEndian(m.AsSpan(8));
            if ((flags & HostNetlink.RTM_F_CLONED) != 0 || m[4] != HostNetlink.RT_TABLE_MAIN)
            {
                continue;
            }
            var r = new HostRoute { Family = m[0], DstLen = m[1], Table = m[4] };
            foreach ((ushort type, byte[] value) in HostNetlink.ParseAttrs(m.AsSpan(12)))
            {
                switch (type)
                {
                    case HostNetlink.RTA_GATEWAY:
                        r.Gw = value;
                        break;
                    case HostNetlink.RTA_DST:
                        r.DstIP = value;
                        r.DstBits = 8 * value.Length;
                        break;
                    case HostNetlink.RTA_OIF:
                        r.LinkIndex = (int)BinaryPrimitives.ReadUInt32LittleEndian(value);
                        break;
                    case HostNetlink.RTA_METRICS:
                        foreach ((ushort mt, byte[] mv) in HostNetlink.ParseAttrs(value))
                        {
                            if (mt == HostNetlink.RTAX_MTU)
                            {
                                r.MTU = (int)BinaryPrimitives.ReadUInt32LittleEndian(mv);
                            }
                        }
                        break;
                }
            }
            // Like iproute2, a route without RTA_DST gets the zero
            // address of its family.
            if (r.DstIP is null && r.Family == 2)
            {
                r.DstIP = IPv4(0, 0, 0, 0);
                r.DstBits = 32;
            }
            else if (r.DstIP is null && r.Family == 10)
            {
                r.DstIP = new byte[16];
                r.DstBits = 128;
            }
            if (r.LinkIndex != linkIndex)
            {
                continue;
            }
            routes.Add(r);
        }
        return routes;
    }

    /// <summary>The neighbors of a link, all families (vishvananda's NeighList), as (state, IP, hardware address).</summary>
    public static List<(int State, byte[]? IP, byte[]? HardwareAddr)> NeighList(int linkIndex)
    {
        using HostNetlink nl = OpenOrThrow("netlink");
        Span<byte> body = stackalloc byte[12];
        body.Clear();
        BinaryPrimitives.WriteInt32LittleEndian(body[4..], linkIndex);
        Errno e = nl.Execute(HostNetlink.RTM_GETNEIGH, HostNetlink.NLM_F_DUMP, body, HostNetlink.RTM_NEWNEIGH, out List<byte[]> msgs);
        if (e != Errno.NOERRNO)
        {
            throw new RunscException(e.HostMessage());
        }
        var res = new List<(int, byte[]?, byte[]?)>();
        foreach (byte[] m in msgs)
        {
            int index = BinaryPrimitives.ReadInt32LittleEndian(m.AsSpan(4));
            if (linkIndex != 0 && index != linkIndex)
            {
                continue;
            }
            int state = BinaryPrimitives.ReadUInt16LittleEndian(m.AsSpan(8));
            byte[]? ip = null;
            byte[]? hw = null;
            foreach ((ushort type, byte[] value) in HostNetlink.ParseAttrs(m.AsSpan(12)))
            {
                if (type == HostNetlink.NDA_DST)
                {
                    ip = value;
                }
                else if (type == HostNetlink.NDA_LLADDR && value.Length != 4)
                {
                    // Go treats 4-byte values as tunnel endpoints, and
                    // 16-byte values on tunnel6 links as addresses.
                    hw = value;
                }
            }
            res.Add((state, ip, hw));
        }
        return res;
    }

    /// <summary>Removes an address from a link (vishvananda's ParseAddr and AddrDel).</summary>
    public static void AddrDel(HostInterface link, HostIPNet addr)
    {
        byte[]? ip4 = To4(addr.IP);
        byte[] ip = ip4 ?? addr.IP;
        var body = new List<byte>
        {
            (byte)(ip4 is not null ? 2 : 10),
            (byte)addr.Prefix,
            0,
            0,
        };
        Span<byte> idx = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(idx, link.Index);
        body.AddRange(idx);
        HostNetlink.AddAttr(body, HostNetlink.IFA_LOCAL, ip);
        HostNetlink.AddAttr(body, HostNetlink.IFA_ADDRESS, ip);
        using HostNetlink nl = OpenOrThrow("netlink");
        Errno e = nl.Execute(HostNetlink.RTM_DELADDR, HostNetlink.NLM_F_ACK, body.ToArray(), 0, out _);
        if (e != Errno.NOERRNO)
        {
            throw new RunscException(e.HostMessage());
        }
    }

    /// <summary>A 16-byte IPv4-in-IPv6 address (Go: net.IPv4).</summary>
    public static byte[] IPv4(byte a, byte b, byte c, byte d) => [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d];

    /// <summary>A mask of ones bits out of bits (Go: net.CIDRMask).</summary>
    public static byte[] CIDRMask(int ones, int bits)
    {
        byte[] m = new byte[bits / 8];
        for (int i = 0; i < m.Length; i++)
        {
            int n = Math.Clamp(ones - (i * 8), 0, 8);
            m[i] = (byte)(0xff00 >> n);
        }
        return m;
    }

    /// <summary>The 4-byte form of an IPv4 address, or null (Go: IP.To4).</summary>
    public static byte[]? To4(byte[]? ip)
    {
        if (ip is { Length: 4 })
        {
            return ip;
        }
        if (ip is { Length: 16 } && ip.AsSpan(0, 10).IndexOfAnyExcept((byte)0) < 0 && ip[10] == 0xff && ip[11] == 0xff)
        {
            return ip[12..];
        }
        return null;
    }

    /// <summary>ip masked with mask (Go: IP.Mask); null if the lengths do not match.</summary>
    public static byte[]? Mask(byte[] ip, byte[] mask)
    {
        if (mask.Length == 16 && ip.Length == 4 && mask.AsSpan(0, 12).IndexOfAnyExcept((byte)0xff) < 0)
        {
            mask = mask[12..];
        }
        if (mask.Length == 4 && ip.Length == 16 && To4(ip) is not null)
        {
            ip = ip[12..];
        }
        if (ip.Length != mask.Length)
        {
            return null;
        }
        byte[] o = new byte[ip.Length];
        for (int i = 0; i < ip.Length; i++)
        {
            o[i] = (byte)(ip[i] & mask[i]);
        }
        return o;
    }

    /// <summary>Whether ip is a loopback address (Go: IP.IsLoopback).</summary>
    public static bool IsLoopback(byte[] ip)
    {
        if (To4(ip) is { } ip4)
        {
            return ip4[0] == 127;
        }
        return ip.Length == 16 && ip.AsSpan(0, 15).IndexOfAnyExcept((byte)0) < 0 && ip[15] == 1;
    }

    /// <summary>Go's net.HardwareAddr.String.</summary>
    public static string MacString(byte[]? a) => a is null or { Length: 0 } ? "" : string.Join(':', a.Select(b => b.ToString("x2", System.Globalization.CultureInfo.InvariantCulture)));
}
