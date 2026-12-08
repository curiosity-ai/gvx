// Port of the matchers of pkg/sentry/socket/netfilter: tcp_matcher.go,
// udp_matcher.go, port_range_xplat.go, owner_matcher.go,
// owner_matcher_v1.go, mark_matcher.go, comment_matcher.go,
// multiport_matcher.go, multiport_matcher_v1.go, conntrack_matcher.go,
// addrtype_matcher_xplat.go (which replaces the revision 1 maker of
// addrtype_matcher.go), icmp_matcher_xplat.go, connmark_matcher_xplat.go,
// limit_matcher_xplat.go, statistic_matcher_xplat.go,
// physdev_matcher_xplat.go, and rpfilter_matcher_xplat.go.

using System.Buffers.Binary;
using Gvx.Abi;
using Gvx.Marshalling;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Tcpip;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;
using H = Gvx.Tcpip.Header.Header;
using SysErr = Gvx.Syserr.Error;
using TcpipStack = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Sentry.Socket.Netfilter;

/// <summary>Matches TCP ports and flags (netfilter.TCPMatcher).</summary>
public sealed class TCPMatcher : INfMatcher, IDestinationPortRangeMatcher
{
    internal ushort SourcePortStart, SourcePortEnd, DestinationPortStart, DestinationPortEnd;
    internal byte FlagMask, FlagCompare, InverseFlags;

    public string Name => "tcp";

    public byte Revision => 0;

    /// <summary>The matched destination port range and whether it is inverted (DestinationPortRange).</summary>
    public (ushort Start, ushort End, bool Inverted) DestinationPortRange() =>
        (DestinationPortStart, DestinationPortEnd, (InverseFlags & Linux.XT_TCP_INV_DSTPT) != 0);

    public bool Match(Hook hook, PacketBuffer pkt, string inputInterfaceName, string outputInterfaceName, out bool hotdrop)
    {
        hotdrop = false;
        if (!Netfilter.TransportCheck(pkt, H.TCPProtocolNumber, ref hotdrop))
        {
            return false;
        }
        Span<byte> th = pkt.TransportHeader().Slice();
        if (th.Length < H.TCPMinimumSize)
        {
            hotdrop = true;
            return false;
        }
        var tcp = new TCP(th);
        ushort sPort = tcp.SourcePort();
        bool sPortMatch = sPort < SourcePortStart || SourcePortEnd < sPort;
        sPortMatch = sPortMatch != ((InverseFlags & Linux.XT_TCP_INV_SRCPT) == Linux.XT_TCP_INV_SRCPT);
        if (sPortMatch)
        {
            return false;
        }
        ushort dPort = tcp.DestinationPort();
        bool dPortMatch = dPort < DestinationPortStart || DestinationPortEnd < dPort;
        dPortMatch = dPortMatch != ((InverseFlags & Linux.XT_TCP_INV_DSTPT) == Linux.XT_TCP_INV_DSTPT);
        if (dPortMatch)
        {
            return false;
        }
        return (tcp.Flags().Value & FlagMask) == FlagCompare;
    }
}

/// <summary>Matches UDP ports (netfilter.UDPMatcher).</summary>
public sealed class UDPMatcher : INfMatcher, IDestinationPortRangeMatcher
{
    internal ushort SourcePortStart, SourcePortEnd, DestinationPortStart, DestinationPortEnd;

    public string Name => "udp";

    public byte Revision => 0;

    /// <summary>The matched destination port range; UDP matches are never inverted (DestinationPortRange).</summary>
    public (ushort Start, ushort End, bool Inverted) DestinationPortRange() => (DestinationPortStart, DestinationPortEnd, false);

    public bool Match(Hook hook, PacketBuffer pkt, string inputInterfaceName, string outputInterfaceName, out bool hotdrop)
    {
        hotdrop = false;
        if (!Netfilter.TransportCheck(pkt, H.UDPProtocolNumber, ref hotdrop))
        {
            return false;
        }
        Span<byte> uh = pkt.TransportHeader().Slice();
        if (uh.Length < H.UDPMinimumSize)
        {
            hotdrop = true;
            return false;
        }
        var udp = new UDP(uh);
        ushort sp = udp.SourcePort();
        if (sp < SourcePortStart || SourcePortEnd < sp)
        {
            return false;
        }
        ushort dp = udp.DestinationPort();
        return !(dp < DestinationPortStart || DestinationPortEnd < dp);
    }
}

/// <summary>Matches the owner of locally generated packets, revisions 0 and 1 (OwnerMatcher, OwnerMatcherV1).</summary>
internal sealed class OwnerMatcher(byte revision) : INfMatcher
{
    internal KUID Uid;
    internal KGID Gid;
    internal bool MatchUID, MatchGID, InvertUID, InvertGID;

    public string Name => "owner";

    public byte Revision => revision;

    public bool Match(Hook hook, PacketBuffer pkt, string inputInterfaceName, string outputInterfaceName, out bool hotdrop)
    {
        hotdrop = false;
        if (hook != Hook.Output)
        {
            // Only OUTPUT has an owner.
            hotdrop = true;
            return false;
        }
        if (MatchUID)
        {
            bool matches = pkt.Owner is { } o && o.KUID() == Uid.Value;
            if (matches == InvertUID)
            {
                return false;
            }
        }
        if (MatchGID)
        {
            bool matches = pkt.Owner is { } o && o.KGID() == Gid.Value;
            if (matches == InvertGID)
            {
                return false;
            }
        }
        return true;
    }
}

/// <summary>Matches the packet mark (netfilter.MarkMatcher).</summary>
public sealed class MarkMatcher(uint mark, uint mask, bool invert) : INfMatcher
{
    internal readonly uint MarkValue = mark, Mask = mask;
    internal readonly bool Invert = invert;

    public string Name => "mark";

    public byte Revision => 1;

    public bool Match(Hook hook, PacketBuffer pkt, string inputInterfaceName, string outputInterfaceName, out bool hotdrop)
    {
        hotdrop = false;
        return ((pkt.Mark & Mask) == MarkValue) != Invert;
    }
}

/// <summary>Matches the connection mark (netfilter.ConnmarkMatcher).</summary>
public sealed class ConnmarkMatcher(uint mark, uint mask, bool invert) : INfMatcher
{
    internal readonly uint MarkValue = mark, Mask = mask;
    internal readonly bool Invert = invert;

    public string Name => "connmark";

    public byte Revision => 1;

    public bool Match(Hook hook, PacketBuffer pkt, string inputInterfaceName, string outputInterfaceName, out bool hotdrop)
    {
        hotdrop = false;
        if (!pkt.IsConnTrackConfigured())
        {
            return false;
        }
        return ((pkt.ConnMark() & Mask) == MarkValue) != Invert;
    }
}

/// <summary>A comment, which always matches (netfilter.commentMatcher).</summary>
internal sealed class CommentMatcher(string comment) : INfMatcher
{
    internal readonly string Comment = comment;

    public string Name => "comment";

    public byte Revision => 0;

    public bool Match(Hook hook, PacketBuffer pkt, string inputInterfaceName, string outputInterfaceName, out bool hotdrop)
    {
        hotdrop = false;
        return true;
    }
}

/// <summary>Matches lists of ports, revisions 0 and 1 (multiportMatcher, multiportMatcherV1).</summary>
internal sealed class MultiportMatcher(byte revision) : INfMatcher
{
    internal byte Flags, Count;
    internal ushort[] Ports = [];
    internal byte[] Pflags = [];
    internal bool Invert;

    public string Name => "multiport";

    public byte Revision => revision;

    public bool Match(Hook hook, PacketBuffer pkt, string inputInterfaceName, string outputInterfaceName, out bool hotdrop)
    {
        hotdrop = false;
        if (!Netfilter.ExtractPorts(pkt, out ushort srcPort, out ushort dstPort))
        {
            hotdrop = true;
            return false;
        }
        if (revision == 0)
        {
            for (int i = 0; i < Count; i++)
            {
                if (ExactPortMatch(Flags, srcPort, dstPort, Ports[i]))
                {
                    return true;
                }
            }
            return false;
        }
        int j = 0;
        while (j < Count)
        {
            bool exact = Pflags[j] == 0 || j == Count - 1;
            if (exact)
            {
                if (ExactPortMatch(Flags, srcPort, dstPort, Ports[j]))
                {
                    return !Invert;
                }
                j++;
                continue;
            }
            if (RangedPortMatch(Flags, srcPort, dstPort, Ports[j], Ports[j + 1]))
            {
                return !Invert;
            }
            j += 2;
        }
        return Invert;
    }

    private static bool ExactPortMatch(byte flags, ushort srcPort, ushort dstPort, ushort matchPort) => flags switch
    {
        Linux.XT_MULTIPORT_SOURCE => srcPort == matchPort,
        Linux.XT_MULTIPORT_DESTINATION => dstPort == matchPort,
        Linux.XT_MULTIPORT_EITHER => srcPort == matchPort || dstPort == matchPort,
        _ => false,
    };

    private static bool RangedPortMatch(byte flags, ushort srcPort, ushort dstPort, ushort begPort, ushort endPort)
    {
        ushort minPort = Math.Min(begPort, endPort), maxPort = Math.Max(begPort, endPort);
        bool srcPortMatch = srcPort >= minPort && srcPort <= maxPort;
        bool dstPortMatch = dstPort >= minPort && dstPort <= maxPort;
        return flags switch
        {
            Linux.XT_MULTIPORT_SOURCE => srcPortMatch,
            Linux.XT_MULTIPORT_DESTINATION => dstPortMatch,
            Linux.XT_MULTIPORT_EITHER => srcPortMatch || dstPortMatch,
            _ => false,
        };
    }
}

/// <summary>Matches the conntrack state, revisions 1 to 3 (netfilter.conntrackMatcher).</summary>
internal sealed class ConntrackMatcher(byte revision) : INfMatcher
{
    internal ushort MatchFlags, InvertFlags, StateMask;
    internal byte[] Raw = [];

    public string Name => "conntrack";

    public byte Revision => revision;

    public bool Match(Hook hook, PacketBuffer pkt, string inputInterfaceName, string outputInterfaceName, out bool hotdrop)
    {
        hotdrop = false;
        if ((MatchFlags & Netfilter.SupportedMatchFlags) == 0)
        {
            return true;
        }
        bool matched = (PacketCtStateBits(pkt) & StateMask) != 0;
        if ((InvertFlags & Netfilter.SupportedMatchFlags) != 0)
        {
            matched = !matched;
        }
        return matched;
    }

    private static bool IsICMPErrorPacket(PacketBuffer pkt)
    {
        Span<byte> th = pkt.TransportHeader().Slice();
        switch (pkt.TransportProtocolNumber)
        {
            case H.ICMPv4ProtocolNumber:
                if (th.Length >= H.ICMPv4MinimumSize)
                {
                    switch ((ICMPv4Type)th[0])
                    {
                        case ICMPv4Type.ICMPv4DstUnreachable:
                        case ICMPv4Type.ICMPv4TimeExceeded:
                        case ICMPv4Type.ICMPv4ParamProblem:
                            return true;
                    }
                }
                break;
            case H.ICMPv6ProtocolNumber:
                if (th.Length >= H.ICMPv6MinimumSize)
                {
                    switch ((ICMPv6Type)th[0])
                    {
                        case ICMPv6Type.ICMPv6DstUnreachable:
                        case ICMPv6Type.ICMPv6PacketTooBig:
                        case ICMPv6Type.ICMPv6TimeExceeded:
                        case ICMPv6Type.ICMPv6ParamProblem:
                            return true;
                    }
                }
                break;
        }
        return false;
    }

    private static ushort PacketCtStateBits(PacketBuffer pkt)
    {
        if (!pkt.IsConnTrackConfigured())
        {
            return Linux.XT_CONNTRACK_STATE_INVALID;
        }
        ushort bits;
        if (IsICMPErrorPacket(pkt))
        {
            bits = Linux.XT_CONNTRACK_STATE_RELATED;
        }
        else
        {
            ConnTrackInfo info = default;
            pkt.FillConnTrackInfo(new ConnTrackInfoOpts { FillState = true, UseReplyDir = pkt.IsReplyPacket() }, ref info);
            switch (info.State)
            {
                case ConnTrackState.ConnTrackStateNew:
                    bits = Linux.XT_CONNTRACK_STATE_NEW;
                    break;
                case ConnTrackState.ConnTrackStateEstablished:
                case ConnTrackState.ConnTrackStateEstablishedReply:
                    bits = Linux.XT_CONNTRACK_STATE_ESTABLISHED;
                    break;
                default:
                    return Linux.XT_CONNTRACK_STATE_INVALID;
            }
        }
        if (pkt.IsNATApplied(NATType.DNAT))
        {
            bits |= Linux.XT_CONNTRACK_STATE_DNAT;
        }
        if (pkt.IsNATApplied(NATType.SNAT))
        {
            bits |= Linux.XT_CONNTRACK_STATE_SNAT;
        }
        return bits;
    }
}

/// <summary>The NIC queries of the addrtype match (netfilter.addrResolver).</summary>
internal interface IAddrResolver
{
    NICID NicIDByName(string name);

    bool NicIsLoopback(NICID id);

    bool AddressAssigned(NICID nicID, NetworkProtocolNumber proto, Address addr);

    bool SubnetBroadcast(NICID nicID, NetworkProtocolNumber proto, Address addr);
}

/// <summary>Answers addrtype queries from a stack (netfilter.stackResolver).</summary>
internal sealed class StackResolver(TcpipStack stk) : IAddrResolver
{
    public NICID NicIDByName(string name) => name == "" ? (NICID)0 : stk.NICIDByName(name);

    public bool NicIsLoopback(NICID id) => stk.NICIsLoopback(id);

    public bool AddressAssigned(NICID nicID, NetworkProtocolNumber proto, Address addr) => stk.AddressAssignedOnNIC(nicID, proto, addr);

    public bool SubnetBroadcast(NICID nicID, NetworkProtocolNumber proto, Address addr) => stk.IsSubnetBroadcast(nicID, proto, addr);
}

/// <summary>Answers addrtype queries before a stack is bound (netfilter.unboundResolver).</summary>
internal sealed class UnboundResolver : IAddrResolver
{
    public static readonly UnboundResolver Instance = new();

    public NICID NicIDByName(string name) => 0;

    public bool NicIsLoopback(NICID id) => false;

    public bool AddressAssigned(NICID nicID, NetworkProtocolNumber proto, Address addr) => false;

    public bool SubnetBroadcast(NICID nicID, NetworkProtocolNumber proto, Address addr) => false;
}

/// <summary>Matches address types, revisions 0 and 1 (netfilter.AddrtypeMatcher).</summary>
public sealed class AddrtypeMatcher : INfMatcher, IStackBinder
{
    internal byte Rev;
    internal ushort Source, Dest;
    internal bool InvertSource, InvertDest, LimitIfaceIn, LimitIfaceOut;
    internal TcpipStack? Stk;
    internal IAddrResolver? Resolver;

    public string Name => "addrtype";

    public byte Revision => Rev;

    SysErr? IStackBinder.BindStack(TcpipStack stk)
    {
        Stk = stk;
        Resolver = new StackResolver(stk);
        return null;
    }

    public bool Match(Hook hook, PacketBuffer pkt, string inputInterfaceName, string outputInterfaceName, out bool hotdrop)
    {
        hotdrop = false;
        if (!Netfilter.PacketAddresses(pkt, out Address src, out Address dst))
        {
            hotdrop = true;
            return false;
        }
        IAddrResolver r = Resolver ?? UnboundResolver.Instance;
        NICID nicID = 0;
        if (LimitIfaceIn)
        {
            nicID = r.NicIDByName(inputInterfaceName);
        }
        else if (LimitIfaceOut)
        {
            nicID = r.NicIDByName(outputInterfaceName);
        }
        NetworkProtocolNumber proto = pkt.NetworkProtocolNumber;
        if (Source != 0)
        {
            bool matches = (Source & ClassifyAddress(r, proto, src, nicID)) != 0;
            if (matches == InvertSource)
            {
                return false;
            }
        }
        if (Dest != 0)
        {
            bool matches = (Dest & ClassifyAddress(r, proto, dst, nicID)) != 0;
            if (matches == InvertDest)
            {
                return false;
            }
        }
        return true;
    }

    internal static ushort ClassifyAddress(IAddrResolver r, NetworkProtocolNumber proto, Address addr, NICID nicID) => proto switch
    {
        H.IPv4ProtocolNumber => ClassifyIPv4(r, addr, nicID),
        H.IPv6ProtocolNumber => ClassifyIPv6(r, addr, nicID),
        _ => Linux.XT_ADDRTYPE_UNSPEC,
    };

    private static ushort ClassifyIPv4(IAddrResolver r, Address addr, NICID nicID)
    {
        if (addr.AsSlice()[0] == 0 || addr == H.IPv4Broadcast)
        {
            return Linux.XT_ADDRTYPE_BROADCAST;
        }
        if (H.IsV4MulticastAddress(addr))
        {
            return Linux.XT_ADDRTYPE_MULTICAST;
        }
        if (H.IsV4LoopbackAddress(addr))
        {
            return (ushort)(nicID == 0 || r.NicIsLoopback(nicID) ? Linux.XT_ADDRTYPE_LOCAL : Linux.XT_ADDRTYPE_UNICAST);
        }
        if (r.SubnetBroadcast(nicID, H.IPv4ProtocolNumber, addr))
        {
            return Linux.XT_ADDRTYPE_BROADCAST;
        }
        if (r.AddressAssigned(nicID, H.IPv4ProtocolNumber, addr))
        {
            return Linux.XT_ADDRTYPE_LOCAL;
        }
        return Linux.XT_ADDRTYPE_UNICAST;
    }

    private static ushort ClassifyIPv6(IAddrResolver r, Address addr, NICID nicID)
    {
        if (addr == H.IPv6Any)
        {
            return Linux.XT_ADDRTYPE_UNSPEC;
        }
        if (H.IsV6MulticastAddress(addr))
        {
            return Linux.XT_ADDRTYPE_MULTICAST;
        }
        if (H.IsV6LoopbackAddress(addr))
        {
            return (ushort)(nicID == 0 || r.NicIsLoopback(nicID) ? Linux.XT_ADDRTYPE_LOCAL : Linux.XT_ADDRTYPE_UNICAST);
        }
        if (r.AddressAssigned(nicID, H.IPv6ProtocolNumber, addr))
        {
            return Linux.XT_ADDRTYPE_LOCAL;
        }
        return Linux.XT_ADDRTYPE_UNICAST;
    }
}

/// <summary>Matches ICMP or ICMPv6 types and codes (netfilter.ICMPMatcher).</summary>
public sealed class ICMPMatcher : INfMatcher
{
    internal bool Ipv6;
    internal byte IcmpType, CodeMin, CodeMax, Invflags;

    public string Name => Ipv6 ? "icmp6" : "icmp";

    public byte Revision => 0;

    public bool Match(Hook hook, PacketBuffer pkt, string inputInterfaceName, string outputInterfaceName, out bool hotdrop)
    {
        hotdrop = false;
        switch (pkt.NetworkProtocolNumber)
        {
            case H.IPv4ProtocolNumber:
            {
                if (Ipv6)
                {
                    return false;
                }
                var nh = new IPv4(pkt.NetworkHeader().Slice());
                if (nh.TransportProtocol() != H.ICMPv4ProtocolNumber || nh.FragmentOffset() != 0)
                {
                    return false;
                }
                break;
            }
            case H.IPv6ProtocolNumber:
                if (!Ipv6 || pkt.TransportProtocolNumber != H.ICMPv6ProtocolNumber)
                {
                    return false;
                }
                break;
            default:
                return false;
        }
        if (!Netfilter.TransportPrefix(pkt, Netfilter.IcmpHeaderSize, out Span<byte> icmp))
        {
            hotdrop = true;
            return false;
        }
        return MatchTypeCode(icmp[0], icmp[1]);
    }

    internal bool MatchTypeCode(byte typ, byte code)
    {
        bool invert = (Invflags & Netfilter.IcmpInvert) != 0;
        if (!Ipv6 && IcmpType == Netfilter.IcmpAnyType)
        {
            return !invert;
        }
        bool inRange = typ == IcmpType && code >= CodeMin && code <= CodeMax;
        return inRange != invert;
    }
}

/// <summary>A token bucket of packets, as xt_limit (netfilter.LimitMatcher).</summary>
public sealed class LimitMatcher : INfMatcher, IStackBinder
{
    internal byte[] Raw = [];
    internal uint CreditCap, Cost;
    private Func<long>? _clock;
    private readonly System.Threading.Lock _mu = new();
    private long _prev;
    internal uint Credit;

    public string Name => "limit";

    public byte Revision => 0;

    SysErr? IStackBinder.BindStack(TcpipStack stk)
    {
        IClock clock = stk.Clock();
        MonotonicTime epoch = clock.NowMonotonic();
        _clock = () => clock.NowMonotonic().Sub(epoch).Nanoseconds();
        return null;
    }

    public bool Match(Hook hook, PacketBuffer pkt, string inputInterfaceName, string outputInterfaceName, out bool hotdrop)
    {
        hotdrop = false;
        lock (_mu)
        {
            long now = _clock!() / (1_000_000_000L / Netfilter.LimitHZ);
            long elapsed = Math.Max(now - _prev, 0);
            _prev = now;
            ulong credit = Math.Min(Credit + (ulong)elapsed * Netfilter.LimitCreditsPerTick, CreditCap);
            if (credit < Cost)
            {
                Credit = (uint)credit;
                return false;
            }
            Credit = (uint)(credit - Cost);
            return true;
        }
    }
}

/// <summary>Matches a random share or every nth packet (netfilter.StatisticMatcher).</summary>
public sealed class StatisticMatcher : INfMatcher
{
    internal ushort Mode, Flags;
    internal readonly uint[] Union = new uint[Netfilter.StatisticUnionLen];
    internal uint Counter;

    public string Name => "statistic";

    public byte Revision => 0;

    public bool Match(Hook hook, PacketBuffer pkt, string inputInterfaceName, string outputInterfaceName, out bool hotdrop)
    {
        hotdrop = false;
        bool invert = (Flags & Netfilter.StatisticFlagInvert) != 0;
        switch (Mode)
        {
            case Netfilter.StatisticModeRandom:
            {
                bool hit = ((uint)Random.Shared.NextInt64(0, 1L << 32) & Netfilter.StatisticRandomMask) < Union[0];
                return hit != invert;
            }
            case Netfilter.StatisticModeNth:
            {
                uint every = Union[0];
                while (true)
                {
                    uint old = Volatile.Read(ref Counter);
                    uint next = old == every ? 0 : old + 1;
                    if (Interlocked.CompareExchange(ref Counter, next, old) == old)
                    {
                        return (old == every) != invert;
                    }
                }
            }
            default:
                hotdrop = true;
                return false;
        }
    }
}

/// <summary>Matches the bridge ports of a bridged packet (netfilter.PhysdevMatcher).</summary>
public sealed class PhysdevMatcher : INfMatcher, IHookChecker
{
    internal readonly byte[] InDev = new byte[Linux.IFNAMSIZ], InMask = new byte[Linux.IFNAMSIZ];
    internal readonly byte[] OutDev = new byte[Linux.IFNAMSIZ], OutMask = new byte[Linux.IFNAMSIZ];
    internal byte Invert, Bitmask;

    public string Name => "physdev";

    public byte Revision => 0;

    SysErr? IHookChecker.CheckHooks(uint hookMask)
    {
        bool needsBridged = (Bitmask & (Netfilter.PhysdevOpOut | Netfilter.PhysdevOpIsOut)) != 0 &&
            ((Bitmask & Netfilter.PhysdevOpBridged) == 0 || (Invert & Netfilter.PhysdevOpBridged) != 0);
        if (needsBridged && (hookMask & (1u << Linux.NF_INET_LOCAL_OUT)) != 0)
        {
            Log.Debugf($"netfilter: physdev: --physdev-out and --physdev-is-out need bridged traffic in the OUTPUT chain");
            return Syserr.ErrInvalidArgument;
        }
        return null;
    }

    private bool NotInverted(byte op) => (Invert & op) == 0;

    public bool Match(Hook hook, PacketBuffer pkt, string inputInterfaceName, string outputInterfaceName, out bool hotdrop)
    {
        hotdrop = false;
        if (!pkt.Bridged)
        {
            foreach (byte op in (ReadOnlySpan<byte>)[Netfilter.PhysdevOpBridged, Netfilter.PhysdevOpIsIn, Netfilter.PhysdevOpIsOut, Netfilter.PhysdevOpIn, Netfilter.PhysdevOpOut])
            {
                if ((Bitmask & op) != 0 && NotInverted(op))
                {
                    return false;
                }
            }
            return true;
        }
        string inDev = pkt.BridgedFrom ?? "", outDev = pkt.BridgedTo ?? "";
        bool hasOut = outDev != "";
        if ((Bitmask & Netfilter.PhysdevOpBridged) != 0 && hasOut != NotInverted(Netfilter.PhysdevOpBridged))
        {
            return false;
        }
        if ((Bitmask & Netfilter.PhysdevOpIsIn) != 0 && !NotInverted(Netfilter.PhysdevOpIsIn))
        {
            return false;
        }
        if ((Bitmask & Netfilter.PhysdevOpIsOut) != 0 && hasOut != NotInverted(Netfilter.PhysdevOpIsOut))
        {
            return false;
        }
        if ((Bitmask & Netfilter.PhysdevOpIn) != 0 && NameEqual(inDev, InDev, InMask) != NotInverted(Netfilter.PhysdevOpIn))
        {
            return false;
        }
        if ((Bitmask & Netfilter.PhysdevOpOut) == 0)
        {
            return true;
        }
        if (!hasOut)
        {
            return false;
        }
        return NameEqual(outDev, OutDev, OutMask) == NotInverted(Netfilter.PhysdevOpOut);
    }

    private static bool NameEqual(string name, byte[] want, byte[] mask)
    {
        Span<byte> padded = stackalloc byte[Linux.IFNAMSIZ];
        padded.Clear();
        int n = Math.Min(name.Length, Linux.IFNAMSIZ - 1);
        for (int i = 0; i < n; i++)
        {
            padded[i] = (byte)name[i];
        }
        byte diff = 0;
        for (int i = 0; i < padded.Length; i++)
        {
            diff |= (byte)((padded[i] ^ want[i]) & mask[i]);
        }
        return diff == 0;
    }
}

/// <summary>Checks the reverse path of a packet (netfilter.RPFilterMatcher).</summary>
public sealed class RPFilterMatcher(byte flags) : INfMatcher, IStackBinder
{
    internal readonly byte Flags = flags;
    internal TcpipStack? Stk;

    public string Name => "rpfilter";

    public byte Revision => 0;

    SysErr? IStackBinder.BindStack(TcpipStack stk)
    {
        Stk = stk;
        return null;
    }

    public bool Match(Hook hook, PacketBuffer pkt, string inputInterfaceName, string outputInterfaceName, out bool hotdrop)
    {
        hotdrop = false;
        if (!Netfilter.PacketAddresses(pkt, out Address src, out Address dst))
        {
            hotdrop = true;
            return false;
        }
        bool invert = (Flags & Netfilter.RPFilterInvert) != 0;
        if (Stk is null)
        {
            return invert;
        }
        NICID inNIC = pkt.InputNICID;
        if (inNIC == 0)
        {
            inNIC = Stk.NICIDByName(inputInterfaceName);
        }
        if (inNIC == 0 || Stk.NICIsLoopback(inNIC))
        {
            return !invert;
        }
        if (src.BitLen() != 0 && src.Unspecified() && (dst == H.IPv4Broadcast || H.IsV4MulticastAddress(dst)))
        {
            return !invert;
        }
        uint mark = (Flags & Netfilter.RPFilterValidMark) != 0 ? pkt.Mark : 0;
        ReversePathMode mode = (Flags & Netfilter.RPFilterLoose) != 0 ? ReversePathMode.ReversePathLoose : ReversePathMode.ReversePathStrict;
        bool valid = Stk.ReversePathValid(inNIC, src, dst, mark, pkt.NetworkProtocolNumber, mode, (Flags & Netfilter.RPFilterAcceptLocal) != 0);
        return valid != invert;
    }
}

public static partial class Netfilter
{
    internal const ushort SupportedMatchFlags = Linux.XT_CONNTRACK_STATE | Linux.XT_CONNTRACK_STATE_ALIAS;

    internal const int IcmpInfoSize = 4;
    internal const byte IcmpInvert = 1;
    internal const byte IcmpAnyType = 0xFF;
    internal const int IcmpHeaderSize = 8;

    internal const int LimitInfoSize = 40;
    private const uint LimitScale = 10000;
    internal const long LimitHZ = 1000;
    internal const ulong LimitCreditsPerTick = 32;
    private const int LimitOffAvg = 0, LimitOffBurst = 4, LimitOffCreditCap = 20, LimitOffCost = 24;

    internal const ushort StatisticModeRandom = 0, StatisticModeNth = 1, StatisticFlagInvert = 1;
    internal const int StatisticInfoSize = 24;
    internal const uint StatisticRandomMask = 0x7FFFFFFF;
    internal const int StatisticUnionLen = 3;
    private const int StatisticOffMode = 0, StatisticOffFlags = 2, StatisticOffUnion = 4, StatisticUnionCount = 2;

    internal const int PhysdevNameLen = Linux.IFNAMSIZ;
    internal const int PhysdevInfoSize = 4 * PhysdevNameLen + 2;
    internal const byte PhysdevOpIn = 0x01, PhysdevOpOut = 0x02, PhysdevOpBridged = 0x04, PhysdevOpIsIn = 0x08, PhysdevOpIsOut = 0x10, PhysdevOpMask = 0x1f;
    private const int PhysdevOffInDev = 0, PhysdevOffInMask = PhysdevNameLen, PhysdevOffOutDev = 2 * PhysdevNameLen;
    private const int PhysdevOffOutMask = 3 * PhysdevNameLen, PhysdevOffInvert = 4 * PhysdevNameLen, PhysdevOffBitmask = PhysdevOffInvert + 1;

    internal const byte RPFilterLoose = 0x1, RPFilterValidMark = 0x2, RPFilterAcceptLocal = 0x4, RPFilterInvert = 0x8;
    private const byte RPFilterFlagMask = RPFilterLoose | RPFilterValidMark | RPFilterAcceptLocal | RPFilterInvert;

    private const ushort AddrtypeIPv6Unsupported = Linux.XT_ADDRTYPE_BLACKHOLE | Linux.XT_ADDRTYPE_BROADCAST |
        Linux.XT_ADDRTYPE_PROHIBIT | Linux.XT_ADDRTYPE_THROW | Linux.XT_ADDRTYPE_NAT | Linux.XT_ADDRTYPE_XRESOLVE;

    /// <summary>
    /// Checks the network header for the TCP and UDP matchers: the transport
    /// protocol must match, and IPv4 fragments never match (offset 1 hot-drops).
    /// </summary>
    internal static bool TransportCheck(PacketBuffer pkt, TransportProtocolNumber want, ref bool hotdrop)
    {
        switch (pkt.NetworkProtocolNumber)
        {
            case H.IPv4ProtocolNumber:
            {
                var nh = new IPv4(pkt.NetworkHeader().Slice());
                if (nh.TransportProtocol() != want)
                {
                    return false;
                }
                ushort frag = nh.FragmentOffset();
                if (frag != 0)
                {
                    hotdrop = frag == 1;
                    return false;
                }
                return true;
            }
            case H.IPv6ProtocolNumber:
                // As Linux, no IPv6 fragment check.
                return pkt.TransportProtocolNumber == want;
            default:
                return false;
        }
    }

    /// <summary>The ports of a TCP or UDP packet (extractPorts).</summary>
    internal static bool ExtractPorts(PacketBuffer pkt, out ushort src, out ushort dst)
    {
        src = dst = 0;
        Span<byte> th = pkt.TransportHeader().Slice();
        TransportProtocolNumber prot;
        switch (pkt.NetworkProtocolNumber)
        {
            case H.IPv4ProtocolNumber:
                prot = new IPv4(pkt.NetworkHeader().Slice()).TransportProtocol();
                break;
            case H.IPv6ProtocolNumber:
                prot = pkt.TransportProtocolNumber;
                break;
            default:
                return false;
        }
        switch (prot)
        {
            case H.TCPProtocolNumber:
                if (th.Length < H.TCPMinimumSize)
                {
                    return false;
                }
                break;
            case H.UDPProtocolNumber:
                if (th.Length < H.UDPMinimumSize)
                {
                    return false;
                }
                break;
            default:
                return false;
        }
        // TCP and UDP both start with the source and destination ports.
        src = BinaryPrimitives.ReadUInt16BigEndian(th);
        dst = BinaryPrimitives.ReadUInt16BigEndian(th[2..]);
        return true;
    }

    /// <summary>The source and destination addresses of an IP packet (packetAddresses).</summary>
    internal static bool PacketAddresses(PacketBuffer pkt, out Address src, out Address dst)
    {
        src = dst = default;
        Span<byte> nh = pkt.NetworkHeader().Slice();
        switch (pkt.NetworkProtocolNumber)
        {
            case H.IPv4ProtocolNumber:
                if (nh.Length < H.IPv4MinimumSize)
                {
                    return false;
                }
                src = Address.AddrFrom4Slice(nh.Slice(12, 4));
                dst = Address.AddrFrom4Slice(nh.Slice(16, 4));
                return true;
            case H.IPv6ProtocolNumber:
                if (nh.Length < H.IPv6MinimumSize)
                {
                    return false;
                }
                src = Address.AddrFrom16Slice(nh.Slice(8, 16));
                dst = Address.AddrFrom16Slice(nh.Slice(24, 16));
                return true;
            default:
                return false;
        }
    }

    /// <summary>The first n transport bytes, from the parsed header or the payload (transportPrefix).</summary>
    internal static bool TransportPrefix(PacketBuffer pkt, int n, out Span<byte> b)
    {
        Span<byte> h = pkt.TransportHeader().Slice();
        if (h.Length > 0)
        {
            b = h;
            return h.Length >= n;
        }
        return pkt.Data().PullUp(n, out b);
    }

    private static void RegisterMatchers()
    {
        // Files in Go's init order; addrtype_matcher_xplat.go replaces the
        // revision 1 maker of addrtype_matcher.go.
        RegisterMatchMaker(new AddrtypeMarshaler(0));
        s_matchMakers[new MatchKey("addrtype", 1)] = new AddrtypeMarshaler(1);
        RegisterMatchMaker(new CommentMarshaler());
        RegisterMatchMaker(new ConnmarkMarshaler());
        RegisterMatchMaker(new ConntrackMarshaler(1));
        RegisterMatchMaker(new ConntrackMarshaler(2));
        RegisterMatchMaker(new ConntrackMarshaler(3));
        RegisterMatchMaker(new IcmpMarshaler(false));
        RegisterMatchMaker(new IcmpMarshaler(true));
        RegisterMatchMaker(new LimitMarshaler());
        RegisterMatchMaker(new MarkMarshaler());
        RegisterMatchMaker(new MultiportMarshaler(0));
        RegisterMatchMaker(new MultiportMarshaler(1));
        RegisterMatchMaker(new OwnerMarshaler(0));
        RegisterMatchMaker(new OwnerMarshaler(1));
        RegisterMatchMaker(new PhysdevMarshaler());
        RegisterRecentMatchers();
        RegisterMatchMaker(new RPFilterMarshaler());
        RegisterSetMatchers();
        RegisterMatchMaker(new StatisticMarshaler());
        RegisterMatchMaker(new TcpMarshaler());
        RegisterMatchMaker(new UdpMarshaler());
    }

    private sealed class TcpMarshaler : IMatchMaker
    {
        public string Name => "tcp";

        public byte Revision => 0;

        public byte[] Marshal(INfMatcher mr)
        {
            var m = (TCPMatcher)mr;
            var x = new XTTCP
            {
                SourcePortStart = m.SourcePortStart,
                SourcePortEnd = m.SourcePortEnd,
                DestinationPortStart = m.DestinationPortStart,
                DestinationPortEnd = m.DestinationPortEnd,
                FlagMask = m.FlagMask,
                FlagCompare = m.FlagCompare,
                InverseFlags = m.InverseFlags,
            };
            return MarshalEntryMatch("tcp", Marshaller.AsBytes(ref x));
        }

        public IMatcher? Unmarshal(IIDMapper mapper, TcpipStack? stk, ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out string? err)
        {
            if (buf.Length < Linux.SizeOfXTTCP)
            {
                err = $"buf has insufficient size for TCP match: {buf.Length}";
                return null;
            }
            Marshaller.UnmarshalBytes(out XTTCP md, buf);
            if (md.Option != 0 || md.InverseFlags > 2)
            {
                err = "unsupported TCP matcher flags set";
                return null;
            }
            if (filter.Protocol != H.TCPProtocolNumber)
            {
                err = $"TCP matching is only valid for protocol {(uint)H.TCPProtocolNumber}";
                return null;
            }
            err = null;
            return new TCPMatcher
            {
                SourcePortStart = md.SourcePortStart,
                SourcePortEnd = md.SourcePortEnd,
                DestinationPortStart = md.DestinationPortStart,
                DestinationPortEnd = md.DestinationPortEnd,
                FlagMask = md.FlagMask,
                FlagCompare = md.FlagCompare,
                InverseFlags = md.InverseFlags,
            };
        }
    }

    private sealed class UdpMarshaler : IMatchMaker
    {
        public string Name => "udp";

        public byte Revision => 0;

        public byte[] Marshal(INfMatcher mr)
        {
            var m = (UDPMatcher)mr;
            var x = new XTUDP
            {
                SourcePortStart = m.SourcePortStart,
                SourcePortEnd = m.SourcePortEnd,
                DestinationPortStart = m.DestinationPortStart,
                DestinationPortEnd = m.DestinationPortEnd,
            };
            return MarshalEntryMatch("udp", Marshaller.AsBytes(ref x));
        }

        public IMatcher? Unmarshal(IIDMapper mapper, TcpipStack? stk, ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out string? err)
        {
            if (buf.Length < Linux.SizeOfXTUDP)
            {
                err = $"buf has insufficient size for UDP match: {buf.Length}";
                return null;
            }
            Marshaller.UnmarshalBytes(out XTUDP md, buf);
            if (md.InverseFlags != 0)
            {
                err = "unsupported UDP matcher inverse flags set";
                return null;
            }
            if (filter.Protocol != H.UDPProtocolNumber)
            {
                err = $"UDP matching is only valid for protocol {(uint)H.UDPProtocolNumber}";
                return null;
            }
            err = null;
            return new UDPMatcher
            {
                SourcePortStart = md.SourcePortStart,
                SourcePortEnd = md.SourcePortEnd,
                DestinationPortStart = md.DestinationPortStart,
                DestinationPortEnd = md.DestinationPortEnd,
            };
        }
    }

    private sealed class OwnerMarshaler(byte rev) : IMatchMaker
    {
        public string Name => "owner";

        public byte Revision => rev;

        public byte[] Marshal(INfMatcher mr)
        {
            var m = (OwnerMatcher)mr;
            if (rev == 0)
            {
                var info = new IPTOwnerInfo { UID = m.Uid.Value, GID = m.Gid.Value };
                if (m.MatchUID)
                {
                    info.Match = Linux.XT_OWNER_UID;
                    if (m.InvertUID)
                    {
                        info.Invert = Linux.XT_OWNER_UID;
                    }
                }
                if (m.MatchGID)
                {
                    info.Match |= Linux.XT_OWNER_GID;
                    if (m.InvertGID)
                    {
                        info.Invert |= Linux.XT_OWNER_GID;
                    }
                }
                return MarshalEntryMatch("owner", Marshaller.AsBytes(ref info));
            }
            var oi = new XTOwnerMatchInfo { UIDMin = m.Uid.Value, UIDMax = m.Uid.Value, GIDMin = m.Gid.Value, GIDMax = m.Gid.Value };
            if (m.MatchUID)
            {
                oi.Match |= Linux.XT_OWNER_UID;
            }
            if (m.MatchGID)
            {
                oi.Match |= Linux.XT_OWNER_GID;
            }
            if (m.InvertUID)
            {
                oi.Invert |= Linux.XT_OWNER_UID;
            }
            if (m.InvertGID)
            {
                oi.Invert |= Linux.XT_OWNER_GID;
            }
            return MarshalEntryMatch("owner", Marshaller.AsBytes(ref oi));
        }

        public IMatcher? Unmarshal(IIDMapper mapper, TcpipStack? stk, ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out string? err)
        {
            err = null;
            if (rev == 0)
            {
                if (buf.Length < Linux.SizeOfIPTOwnerInfo)
                {
                    err = $"buf has insufficient size for owner match: {buf.Length}";
                    return null;
                }
                Marshaller.UnmarshalBytes(out IPTOwnerInfo md, buf);
                var owner = new OwnerMatcher(0)
                {
                    Uid = mapper.MapToKUID(new UID(md.UID)),
                    Gid = mapper.MapToKGID(new GID(md.GID)),
                };
                if ((md.Match & Linux.XT_OWNER_UID) != 0)
                {
                    owner.MatchUID = true;
                    owner.InvertUID = (md.Invert & Linux.XT_OWNER_UID) != 0;
                }
                if ((md.Match & Linux.XT_OWNER_GID) != 0)
                {
                    owner.MatchGID = true;
                    owner.InvertGID = (md.Invert & Linux.XT_OWNER_GID) != 0;
                }
                return owner;
            }
            if (buf.Length < Linux.SizeOfXTOwnerMatchInfo)
            {
                err = $"buf has insufficient size for owner match: {buf.Length}";
                return null;
            }
            Marshaller.UnmarshalBytes(out XTOwnerMatchInfo oi, buf);
            return new OwnerMatcher(1)
            {
                Uid = mapper.MapToKUID(new UID(oi.UIDMin)),
                Gid = mapper.MapToKGID(new GID(oi.GIDMin)),
                MatchUID = (oi.Match & Linux.XT_OWNER_UID) != 0,
                MatchGID = (oi.Match & Linux.XT_OWNER_GID) != 0,
                InvertUID = (oi.Invert & Linux.XT_OWNER_UID) != 0,
                InvertGID = (oi.Invert & Linux.XT_OWNER_GID) != 0,
            };
        }
    }

    private sealed class MarkMarshaler : IMatchMaker
    {
        public string Name => "mark";

        public byte Revision => 1;

        public byte[] Marshal(INfMatcher mr)
        {
            var m = (MarkMatcher)mr;
            var info = new XTMarkMtinfo1 { Mark = m.MarkValue, Mask = m.Mask, Invert = m.Invert ? (byte)1 : (byte)0 };
            return MarshalEntryMatch("mark", Marshaller.AsBytes(ref info));
        }

        public IMatcher? Unmarshal(IIDMapper mapper, TcpipStack? stk, ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out string? err)
        {
            if (buf.Length < Linux.SizeOfXTMarkMtinfo1)
            {
                err = $"buf has insufficient size for mark match: {buf.Length}";
                return null;
            }
            Marshaller.UnmarshalBytes(out XTMarkMtinfo1 info, buf);
            err = null;
            return new MarkMatcher(info.Mark, info.Mask, info.Invert != 0);
        }
    }

    private sealed class ConnmarkMarshaler : IMatchMaker
    {
        public string Name => "connmark";

        public byte Revision => 1;

        public byte[] Marshal(INfMatcher mr)
        {
            var m = (ConnmarkMatcher)mr;
            var info = new XTMarkMtinfo1 { Mark = m.MarkValue, Mask = m.Mask, Invert = m.Invert ? (byte)1 : (byte)0 };
            return MarshalEntryMatch("connmark", Marshaller.AsBytes(ref info));
        }

        public IMatcher? Unmarshal(IIDMapper mapper, TcpipStack? stk, ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out string? err)
        {
            int want = AlignUp8(Linux.SizeOfXTMarkMtinfo1);
            if (buf.Length != want)
            {
                err = $"connmark: buf has size {buf.Length}, want {want}";
                return null;
            }
            Marshaller.UnmarshalBytes(out XTMarkMtinfo1 info, buf);
            err = null;
            return new ConnmarkMatcher(info.Mark, info.Mask, info.Invert != 0);
        }
    }

    private sealed class CommentMarshaler : IMatchMaker
    {
        public string Name => "comment";

        public byte Revision => 0;

        public byte[] Marshal(INfMatcher mr)
        {
            var m = (CommentMatcher)mr;
            Span<byte> buf = stackalloc byte[Linux.SizeOfXTCommentInfo];
            buf.Clear();
            CopyName(buf, m.Comment);
            return MarshalEntryMatch("comment", buf);
        }

        public IMatcher? Unmarshal(IIDMapper mapper, TcpipStack? stk, ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out string? err)
        {
            if (buf.Length < Linux.SizeOfXTCommentInfo)
            {
                err = $"buf has insufficient size for comment match: {buf.Length}";
                return null;
            }
            err = null;
            return new CommentMatcher(CString(buf[..Linux.SizeOfXTCommentInfo]));
        }
    }

    private sealed class MultiportMarshaler(byte rev) : IMatchMaker
    {
        public string Name => "multiport";

        public byte Revision => rev;

        public byte[] Marshal(INfMatcher mr)
        {
            var m = (MultiportMatcher)mr;
            byte count = (byte)Math.Min(m.Ports.Length, Linux.XT_MULTI_PORTS);
            if (rev == 0)
            {
                var x = new XTMultiport { Flags = m.Flags, Count = count };
                for (int i = 0; i < count; i++)
                {
                    x.Ports[i] = m.Ports[i];
                }
                return MarshalEntryMatch("multiport", Marshaller.AsBytes(ref x));
            }
            var x1 = new XTMultiportV1 { Flags = m.Flags, Count = count, Invert = m.Invert ? (byte)1 : (byte)0 };
            for (int i = 0; i < count; i++)
            {
                x1.Ports[i] = m.Ports[i];
                x1.Pflags[i] = m.Pflags[i];
            }
            return MarshalEntryMatch("multiport", Marshaller.AsBytes(ref x1));
        }

        public IMatcher? Unmarshal(IIDMapper mapper, TcpipStack? stk, ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out string? err)
        {
            string pfx = rev == 0 ? "multiport.0" : "multiport.1";
            int size = rev == 0 ? Linux.SizeOfXTMultiport : Linux.SizeOfXTMultiportV1;
            if (buf.Length < size)
            {
                err = $"{pfx}: insufficient data, got {buf.Length}, want: >= {size}";
                return null;
            }
            byte flags, count, invert = 0;
            ushort[] ports;
            byte[] pflags;
            if (rev == 0)
            {
                Marshaller.UnmarshalBytes(out XTMultiport md, buf);
                flags = md.Flags;
                count = md.Count;
                if (count == 0 || count > Linux.XT_MULTI_PORTS)
                {
                    err = $"{pfx}: invalid port count, got {count}, want: [1, {Linux.XT_MULTI_PORTS}]";
                    return null;
                }
                ports = ((ReadOnlySpan<ushort>)md.Ports)[..count].ToArray();
                pflags = [];
            }
            else
            {
                Marshaller.UnmarshalBytes(out XTMultiportV1 md, buf);
                flags = md.Flags;
                count = md.Count;
                invert = md.Invert;
                if (count == 0 || count > Linux.XT_MULTI_PORTS)
                {
                    err = $"{pfx}: invalid port count, got {count}, want: [1, {Linux.XT_MULTI_PORTS}]";
                    return null;
                }
                ports = ((ReadOnlySpan<ushort>)md.Ports)[..count].ToArray();
                pflags = ((ReadOnlySpan<byte>)md.Pflags)[..count].ToArray();
            }
            err = null;
            return new MultiportMatcher(rev) { Flags = flags, Count = count, Ports = ports, Pflags = pflags, Invert = invert != 0 };
        }
    }

    private sealed class ConntrackMarshaler(byte rev) : IMatchMaker
    {
        public string Name => "conntrack";

        public byte Revision => rev;

        public byte[] Marshal(INfMatcher mr) => MarshalEntryMatch("conntrack", ((ConntrackMatcher)mr).Raw);

        public IMatcher? Unmarshal(IIDMapper mapper, TcpipStack? stk, ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out string? err)
        {
            var m = new ConntrackMatcher(rev);
            int size;
            switch (rev)
            {
                case 1:
                {
                    size = Marshaller.SizeBytes<XTConntrackMtinfo>();
                    if (buf.Length < size)
                    {
                        err = $"conntrack rev1: buf too small: {buf.Length}";
                        return null;
                    }
                    Marshaller.UnmarshalBytes(out XTConntrackMtinfo mt, buf);
                    (m.MatchFlags, m.InvertFlags, m.StateMask) = (mt.MatchFlags, mt.InvertFlags, mt.StateMask);
                    break;
                }
                case 2:
                {
                    size = Marshaller.SizeBytes<XTConntrackMtinfo2>();
                    if (buf.Length < size)
                    {
                        err = $"conntrack rev2: buf too small: {buf.Length}";
                        return null;
                    }
                    Marshaller.UnmarshalBytes(out XTConntrackMtinfo2 mt, buf);
                    (m.MatchFlags, m.InvertFlags, m.StateMask) = (mt.MatchFlags, mt.InvertFlags, mt.StateMask);
                    break;
                }
                case 3:
                {
                    size = Marshaller.SizeBytes<XTConntrackMtinfo3>();
                    if (buf.Length < size)
                    {
                        err = $"conntrack rev3: buf too small: {buf.Length}";
                        return null;
                    }
                    Marshaller.UnmarshalBytes(out XTConntrackMtinfo3 mt, buf);
                    (m.MatchFlags, m.InvertFlags, m.StateMask) = (mt.MatchFlags, mt.InvertFlags, mt.StateMask);
                    break;
                }
                default:
                    err = $"conntrack: unsupported revision {rev}";
                    return null;
            }
            if ((m.MatchFlags & ~SupportedMatchFlags) != 0)
            {
                err = $"conntrack rev{rev}: unsupported match flags 0x{m.MatchFlags:x} (only --ctstate is supported)";
                return null;
            }
            m.Raw = buf[..size].ToArray();
            err = null;
            return m;
        }
    }

    private sealed class AddrtypeMarshaler(byte rev) : IMatchMaker
    {
        public string Name => "addrtype";

        public byte Revision => rev;

        public byte[] Marshal(INfMatcher mr)
        {
            var am = (AddrtypeMatcher)mr;
            byte[] buf;
            if (am.Rev == 0)
            {
                var info = new XTAddrtypeInfo { Source = am.Source, Dest = am.Dest, InvertSource = am.InvertSource ? 1u : 0, InvertDest = am.InvertDest ? 1u : 0 };
                buf = MarshalEntryMatch("addrtype", Marshaller.AsBytes(ref info));
            }
            else
            {
                var info = new XTAddrtypeInfoV1 { Source = am.Source, Dest = am.Dest };
                if (am.InvertSource)
                {
                    info.Flags |= Linux.XT_ADDRTYPE_INVERT_SOURCE;
                }
                if (am.InvertDest)
                {
                    info.Flags |= Linux.XT_ADDRTYPE_INVERT_DEST;
                }
                if (am.LimitIfaceIn)
                {
                    info.Flags |= Linux.XT_ADDRTYPE_LIMIT_IFACE_IN;
                }
                if (am.LimitIfaceOut)
                {
                    info.Flags |= Linux.XT_ADDRTYPE_LIMIT_IFACE_OUT;
                }
                buf = MarshalEntryMatch("addrtype", Marshaller.AsBytes(ref info));
            }
            buf[RevisionOffset] = am.Rev;
            return buf;
        }

        public IMatcher? Unmarshal(IIDMapper mapper, TcpipStack? stk, ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out string? err)
        {
            bool ipv6 = filter.NetworkProtocol() == H.IPv6ProtocolNumber;
            var am = new AddrtypeMatcher { Rev = rev, Stk = stk };
            if (stk is not null)
            {
                am.Resolver = new StackResolver(stk);
            }
            switch (rev)
            {
                case 0:
                {
                    int want = AlignUp8(Marshaller.SizeBytes<XTAddrtypeInfo>());
                    if (buf.Length != want)
                    {
                        err = $"addrtype rev0: buf has size {buf.Length}, want {want}";
                        return null;
                    }
                    if (ipv6)
                    {
                        err = "addrtype rev0: IPv6 is not supported";
                        return null;
                    }
                    Marshaller.UnmarshalBytes(out XTAddrtypeInfo info, buf);
                    (am.Source, am.Dest) = (info.Source, info.Dest);
                    (am.InvertSource, am.InvertDest) = (info.InvertSource != 0, info.InvertDest != 0);
                    break;
                }
                case 1:
                {
                    int want = AlignUp8(Linux.SizeOfXTAddrtypeInfoV1);
                    if (buf.Length != want)
                    {
                        err = $"addrtype rev1: buf has size {buf.Length}, want {want}";
                        return null;
                    }
                    Marshaller.UnmarshalBytes(out XTAddrtypeInfoV1 info, buf);
                    if ((info.Flags & Linux.XT_ADDRTYPE_LIMIT_IFACE_IN) != 0 && (info.Flags & Linux.XT_ADDRTYPE_LIMIT_IFACE_OUT) != 0)
                    {
                        err = "addrtype rev1: both interface limits are set";
                        return null;
                    }
                    if (ipv6 && ((info.Source | info.Dest) & AddrtypeIPv6Unsupported) != 0)
                    {
                        err = $"addrtype rev1: type mask 0x{info.Source:x}/0x{info.Dest:x} is not valid for IPv6";
                        return null;
                    }
                    (am.Source, am.Dest) = (info.Source, info.Dest);
                    am.InvertSource = (info.Flags & Linux.XT_ADDRTYPE_INVERT_SOURCE) != 0;
                    am.InvertDest = (info.Flags & Linux.XT_ADDRTYPE_INVERT_DEST) != 0;
                    am.LimitIfaceIn = (info.Flags & Linux.XT_ADDRTYPE_LIMIT_IFACE_IN) != 0;
                    am.LimitIfaceOut = (info.Flags & Linux.XT_ADDRTYPE_LIMIT_IFACE_OUT) != 0;
                    break;
                }
                default:
                    err = $"addrtype: unknown revision {rev}";
                    return null;
            }
            err = null;
            return am;
        }
    }

    private sealed class IcmpMarshaler(bool ipv6) : IMatchMaker
    {
        public string Name => ipv6 ? "icmp6" : "icmp";

        public byte Revision => 0;

        public byte[] Marshal(INfMatcher mr)
        {
            var im = (ICMPMatcher)mr;
            return MarshalEntryMatch(Name, [im.IcmpType, im.CodeMin, im.CodeMax, im.Invflags]);
        }

        public IMatcher? Unmarshal(IIDMapper mapper, TcpipStack? stk, ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out string? err)
        {
            int want = AlignUp8(IcmpInfoSize);
            if (buf.Length != want)
            {
                err = $"{Name}: buf has size {buf.Length}, want {want}";
                return null;
            }
            NetworkProtocolNumber wantNetwork = ipv6 ? H.IPv6ProtocolNumber : H.IPv4ProtocolNumber;
            TransportProtocolNumber wantProto = ipv6 ? H.ICMPv6ProtocolNumber : H.ICMPv4ProtocolNumber;
            if (filter.NetworkProtocol() != wantNetwork)
            {
                err = $"{Name}: match is only valid for network protocol {(uint)wantNetwork}";
                return null;
            }
            if (!filter.CheckProtocol || filter.Protocol != wantProto)
            {
                err = $"{Name}: match is only valid for protocol {(uint)wantProto}";
                return null;
            }
            var im = new ICMPMatcher { Ipv6 = ipv6, IcmpType = buf[0], CodeMin = buf[1], CodeMax = buf[2], Invflags = buf[3] };
            if ((im.Invflags & ~IcmpInvert) != 0)
            {
                err = $"{Name}: invalid invflags 0x{im.Invflags:x}";
                return null;
            }
            err = null;
            return im;
        }
    }

    private static uint LimitUserToCredits(uint user)
    {
        if (user > 0xFFFFFFFF / (uint)(LimitHZ * (long)LimitCreditsPerTick))
        {
            return (user / LimitScale) * (uint)LimitHZ * (uint)LimitCreditsPerTick;
        }
        return (user * (uint)LimitHZ * (uint)LimitCreditsPerTick) / LimitScale;
    }

    private sealed class LimitMarshaler : IMatchMaker
    {
        public string Name => "limit";

        public byte Revision => 0;

        public byte[] Marshal(INfMatcher mr) => MarshalEntryMatch("limit", ((LimitMatcher)mr).Raw);

        public IMatcher? Unmarshal(IIDMapper mapper, TcpipStack? stk, ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out string? err)
        {
            if (buf.Length != LimitInfoSize)
            {
                err = $"limit: buf has size {buf.Length}, want {LimitInfoSize}";
                return null;
            }
            uint avg = BinaryPrimitives.ReadUInt32LittleEndian(buf[LimitOffAvg..]);
            uint burst = BinaryPrimitives.ReadUInt32LittleEndian(buf[LimitOffBurst..]);
            if (burst == 0 || LimitUserToCredits(avg * burst) < LimitUserToCredits(avg))
            {
                err = $"limit: overflow, try lower: {avg}/{burst}";
                return null;
            }
            var m = new LimitMatcher
            {
                Raw = buf.ToArray(),
                Credit = LimitUserToCredits(avg * burst),
                CreditCap = BinaryPrimitives.ReadUInt32LittleEndian(buf[LimitOffCreditCap..]),
                Cost = BinaryPrimitives.ReadUInt32LittleEndian(buf[LimitOffCost..]),
            };
            if (m.Cost == 0)
            {
                m.CreditCap = m.Credit;
                m.Cost = LimitUserToCredits(avg);
            }
            err = null;
            return m;
        }
    }

    private sealed class StatisticMarshaler : IMatchMaker
    {
        public string Name => "statistic";

        public byte Revision => 0;

        public byte[] Marshal(INfMatcher mr)
        {
            var sm = (StatisticMatcher)mr;
            Span<byte> data = stackalloc byte[StatisticInfoSize];
            data.Clear();
            BinaryPrimitives.WriteUInt16LittleEndian(data[StatisticOffMode..], sm.Mode);
            BinaryPrimitives.WriteUInt16LittleEndian(data[StatisticOffFlags..], sm.Flags);
            for (int i = 0; i < sm.Union.Length; i++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(data[(StatisticOffUnion + (4 * i))..], sm.Union[i]);
            }
            byte[] buf = MarshalEntryMatch("statistic", data);
            buf[RevisionOffset] = 0;
            return buf;
        }

        public IMatcher? Unmarshal(IIDMapper mapper, TcpipStack? stk, ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out string? err)
        {
            int want = AlignUp8(StatisticInfoSize);
            if (buf.Length != want)
            {
                err = $"statistic: buf has size {buf.Length}, want {want}";
                return null;
            }
            var sm = new StatisticMatcher
            {
                Mode = BinaryPrimitives.ReadUInt16LittleEndian(buf[StatisticOffMode..]),
                Flags = BinaryPrimitives.ReadUInt16LittleEndian(buf[StatisticOffFlags..]),
            };
            if (sm.Mode > StatisticModeNth)
            {
                err = $"statistic: invalid mode {sm.Mode}";
                return null;
            }
            if ((sm.Flags & ~StatisticFlagInvert) != 0)
            {
                err = $"statistic: invalid flags 0x{sm.Flags:x}";
                return null;
            }
            for (int i = 0; i < sm.Union.Length; i++)
            {
                sm.Union[i] = BinaryPrimitives.ReadUInt32LittleEndian(buf[(StatisticOffUnion + (4 * i))..]);
            }
            sm.Counter = sm.Union[StatisticUnionCount];
            err = null;
            return sm;
        }
    }

    private sealed class PhysdevMarshaler : IMatchMaker
    {
        public string Name => "physdev";

        public byte Revision => 0;

        public byte[] Marshal(INfMatcher mr)
        {
            var pm = (PhysdevMatcher)mr;
            Span<byte> data = stackalloc byte[PhysdevInfoSize];
            pm.InDev.CopyTo(data[PhysdevOffInDev..]);
            pm.InMask.CopyTo(data[PhysdevOffInMask..]);
            pm.OutDev.CopyTo(data[PhysdevOffOutDev..]);
            pm.OutMask.CopyTo(data[PhysdevOffOutMask..]);
            data[PhysdevOffInvert] = pm.Invert;
            data[PhysdevOffBitmask] = pm.Bitmask;
            return MarshalEntryMatch("physdev", data);
        }

        public IMatcher? Unmarshal(IIDMapper mapper, TcpipStack? stk, ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out string? err)
        {
            int want = AlignUp8(PhysdevInfoSize);
            if (buf.Length != want)
            {
                err = $"physdev: buf has size {buf.Length}, want {want}";
                return null;
            }
            var pm = new PhysdevMatcher { Invert = buf[PhysdevOffInvert], Bitmask = buf[PhysdevOffBitmask] };
            buf.Slice(PhysdevOffInDev, PhysdevNameLen).CopyTo(pm.InDev);
            buf.Slice(PhysdevOffInMask, PhysdevNameLen).CopyTo(pm.InMask);
            buf.Slice(PhysdevOffOutDev, PhysdevNameLen).CopyTo(pm.OutDev);
            buf.Slice(PhysdevOffOutMask, PhysdevNameLen).CopyTo(pm.OutMask);
            if (pm.Bitmask == 0 || (pm.Bitmask & ~PhysdevOpMask) != 0)
            {
                err = $"physdev: invalid bitmask 0x{pm.Bitmask:x}";
                return null;
            }
            if ((pm.Bitmask & PhysdevOpIn) != 0 && CheckPhysdevName("physdev-in", pm.InDev) is { } e1)
            {
                err = e1;
                return null;
            }
            if ((pm.Bitmask & PhysdevOpOut) != 0 && CheckPhysdevName("physdev-out", pm.OutDev) is { } e2)
            {
                err = e2;
                return null;
            }
            err = null;
            return pm;
        }

        private static string? CheckPhysdevName(string option, byte[] name)
        {
            if (name[0] == 0)
            {
                return $"physdev: {option} has an empty name";
            }
            if (Array.IndexOf(name, (byte)0) < 0)
            {
                return $"physdev: {option} name is too long";
            }
            return null;
        }
    }

    private sealed class RPFilterMarshaler : IMatchMaker
    {
        public string Name => "rpfilter";

        public byte Revision => 0;

        public byte[] Marshal(INfMatcher mr) => MarshalEntryMatch("rpfilter", [((RPFilterMatcher)mr).Flags]);

        public IMatcher? Unmarshal(IIDMapper mapper, TcpipStack? stk, ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out string? err)
        {
            int want = AlignUp8(1);
            if (buf.Length != want)
            {
                err = $"rpfilter: buf has size {buf.Length}, want {want}";
                return null;
            }
            if ((buf[0] & ~RPFilterFlagMask) != 0)
            {
                err = $"rpfilter: unknown flags 0x{buf[0]:x}";
                return null;
            }
            err = null;
            return new RPFilterMatcher(buf[0]);
        }
    }

    /// <summary>
    /// Checks the hooks that reach each rule with a hook-limited matcher, such
    /// as physdev (checkMatcherHooks).
    /// </summary>
    internal static SysErr? CheckMatcherHooks(in Table table, bool ipv6)
    {
        Rule[] rules = table.Rules ?? [];
        bool needed = false;
        foreach (Rule rule in rules)
        {
            foreach (IMatcher m in rule.Matchers ?? [])
            {
                if (m is IHookChecker)
                {
                    needed = true;
                }
            }
        }
        if (!needed)
        {
            return null;
        }
        var masks = new uint[rules.Length];
        for (int hook = 0; hook < (int)Hook.NumHooks; hook++)
        {
            if ((table.ValidHooks() & (1u << hook)) != 0)
            {
                MarkHookMask(table, table.BuiltinChains[hook], 1u << hook, masks, new bool[rules.Length], ipv6);
            }
        }
        for (int ruleIdx = 0; ruleIdx < rules.Length; ruleIdx++)
        {
            foreach (IMatcher m in rules[ruleIdx].Matchers ?? [])
            {
                if (m is IHookChecker hc && hc.CheckHooks(masks[ruleIdx]) is { } err)
                {
                    return err;
                }
            }
        }
        return null;
    }

    private static void MarkHookMask(in Table table, int ruleIdx, uint bit, uint[] masks, bool[] visited, bool ipv6)
    {
        Rule[] rules = table.Rules!;
        while (ruleIdx >= 0 && ruleIdx < rules.Length && !visited[ruleIdx])
        {
            visited[ruleIdx] = true;
            masks[ruleIdx] |= bit;
            Rule rule = rules[ruleIdx];
            if (AsJumpTarget(rule.Target) is { } jump)
            {
                MarkHookMask(table, jump.RuleNum, bit, masks, visited, ipv6);
            }
            if (IsUnconditionalFinalRule(rule, ipv6))
            {
                return;
            }
            ruleIdx++;
        }
    }
}
