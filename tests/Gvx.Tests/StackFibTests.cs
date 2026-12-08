// Differential tests for the policy routing and NIC settings of
// pkg/tcpip/stack: rules, InsertRoute, DeleteRoute, LookupRoute,
// FindRouteFlow, ReversePathValid, NICInfo, MTU, names, link addresses, and
// coordinators. The scenarios mirror oracle/golden_stack_fib.go.

using System.Globalization;
using Gvx.Errors;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;
using static Gvx.Tests.TcpipGolden;
using StackRoute = Gvx.Tcpip.Stack.Route;
using TcpipRoute = Gvx.Tcpip.Route;

namespace Gvx.Tests;

public class StackFibTests
{
    private static Address A16(params (int I, byte V)[] set)
    {
        var b = new byte[16];
        foreach ((int i, byte v) in set)
        {
            b[i] = v;
        }
        return Address.AddrFrom16Slice(b);
    }

    private static readonly Address[] Fib4Addrs =
    [
        Address.AddrFrom4(10, 0, 0, 1), Address.AddrFrom4(10, 0, 0, 2), Address.AddrFrom4(10, 0, 1, 1),
        Address.AddrFrom4(192, 168, 1, 5), Address.AddrFrom4(10, 0, 0, 0), Address.AddrFrom4(8, 8, 8, 8),
        default, Address.AddrFrom4(224, 0, 0, 1), Address.AddrFrom4(255, 255, 255, 255), Address.AddrFrom4(172, 16, 0, 1),
        Address.AddrFrom4(10, 1, 2, 3), Address.AddrFrom4(127, 0, 0, 1),
    ];

    private static readonly Address[] Fib6Addrs =
    [
        A16((0, 0x20), (1, 0x01), (2, 0x0d), (3, 0xb8), (15, 1)), A16((0, 0x20), (1, 0x01), (2, 0x0d), (3, 0xb8), (15, 2)),
        A16((0, 0x20), (1, 0x01), (2, 0x0d), (3, 0xb8), (5, 1), (15, 1)), A16((0, 0xfe), (1, 0x80), (15, 1)),
        A16(), A16((0, 0x20), (1, 0x01), (2, 0x0d), (3, 0xb8), (15, 9)),
        default, A16((0, 0xff), (1, 0x02), (15, 1)), A16((0, 0x20), (1, 0x01), (2, 0x0d), (3, 0xb8)),
        A16((0, 0x20), (1, 0x01), (2, 0x0d), (3, 0xb9), (15, 1)), A16((0, 0x20), (1, 0x01), (2, 0x0d), (3, 0xb8), (5, 2), (15, 3)),
        A16((15, 1)),
    ];

    private static readonly string[] FibNames = ["", "n1", "n2", "n3", "zz"];

    private static Address[] Addrs(bool v6) => v6 ? Fib6Addrs : Fib4Addrs;

    private static NetworkProtocolNumber Proto(bool v6) => v6 ? Header.IPv6ProtocolNumber : Header.IPv4ProtocolNumber;

    private static string ErrName(Error? e) => e is null ? "nil" : e.GetType().Name;

    private static string Fa(Address a) => a.Len() == 0 ? "-" : a.ToString();

    private static string I(long v) => v.ToString(CultureInfo.InvariantCulture);

    private static string RuleStr(in PolicyRule r) =>
        $"p{I(r.Priority)}:a{I((byte)r.Action)}:t{I(r.Table)}:g{I(r.Goto)}:i{B(r.Invert)}:s{Fa(r.Src)}/{I(r.SrcLen)}:d{Fa(r.Dst)}/{I(r.DstLen)}" +
        $":in{r.InputName}:out{r.OutputName}:m{I(r.Mark)}/{I(r.MarkMask)}:sp{I(r.SuppressPrefixLen)}:pr{I(r.Protocol)}:tos{I(r.TOS)}:f{I(r.Flags)}";

    private static string Rules(Stack s, bool v6) => string.Join(",", s.Rules(Proto(v6)).Select(r => RuleStr(r)));

    private static string RouteStr(TcpipRoute rt) =>
        $"{rt.Destination}|g{Fa(rt.Gateway)}|n{I((int)rt.NIC)}|t{I(rt.RouteAttrs.Table)}|m{I(rt.RouteAttrs.Metric)}|ty{I((byte)rt.RouteAttrs.Type)}" +
        $"|p{I(rt.RouteAttrs.Protocol)}|sc{I(rt.RouteAttrs.Scope)}/{B(rt.RouteAttrs.ScopeSet)}|tos{I(rt.RouteAttrs.TOS)}|f{I(rt.RouteAttrs.Flags)}" +
        $"|src{Fa(rt.SourceHint)}|mtu{I(rt.MTU)}";

    private static string Table(Stack s)
    {
        List<TcpipRoute> t = s.GetRouteTable();
        return t.Count == 0 ? "-" : string.Join(",", t.Select(RouteStr));
    }

    private static string CoreRoute(StackRoute r)
    {
        RouteInfo f = r.Fields();
        return $"{r.LocalAddress()}>{r.RemoteAddress()}/{r.NextHop()}/{I((int)r.OutgoingNIC())}/{I((int)r.NICID())}/{I((byte)f.Loop)}/{B(r.IsOutboundBroadcast())}";
    }

    private static string Info(NICID id, NICInfo n)
    {
        string addrs = string.Join(",", n.ProtocolAddresses.Select(pa => $"{I((uint)pa.Protocol)}:{pa.AddressWithPrefix}"));
        return $"{I((int)id)}:{n.Name}:{n.LinkAddress}:[{addrs}]:{B(n.Flags.Up)}/{B(n.Flags.Running)}/{B(n.Flags.Promiscuous)}/{B(n.Flags.Loopback)}/{B(n.Flags.Multicast)}" +
            $":{I(n.MTU)}:{I((ushort)n.ARPHardwareType)}:{I(n.Forwarding.Count)}:{I(n.MulticastForwarding.Count)}:{I((int)n.Primary)}:{n.Kind}:{I(n.NetworkStats.Count)}";
    }

    private static string GoErr(GoError? e) => e is null ? "nil" : e.Message;

    private static string? Opt(string s) => s == "x" ? null : s;

    [Fact]
    public void Golden()
    {
        Stack s = null!;
        Replay("stack", "fib.txt", 10000, new()
        {
            ["fstack"] = f =>
            {
                s?.Destroy();
                s = Stack.New(new Options
                {
                    NetworkProtocols = [_ => new TnProtocol(Header.IPv4ProtocolNumber), _ => new TnProtocol(Header.IPv6ProtocolNumber)],
                    HandleLocal = Bool(f[1]),
                    Clock = ManualClock.NewManualClock(),
                    RandSource = new SplitMixSource(7),
                    SecureRNG = new MemoryStream(Unhex(f[2])),
                });
                return I(s.Seed());
            },
            ["fnic"] = f =>
            {
                var id = (NICID)L(f[1]);
                var l = new ChanLink(new LinkAddress([2, 0, 0, 0, 0, (byte)id]), Bool(f[2]) ? LinkEndpointCapabilities.CapabilityLoopback : 0);
                return ErrName(s.CreateNICWithOptions(id, l, new NICOptions
                {
                    Name = $"n{I((int)id)}",
                    Disabled = Bool(f[3]),
                    MinMTU = (uint)L(f[4]),
                    MaxMTU = (uint)L(f[5]),
                    Multicast = Bool(f[6]),
                    Kind = f[7] == "-" ? "" : f[7],
                }));
            },
            ["faddr"] = f =>
            {
                bool v6 = Bool(f[1]);
                return ErrName(s.AddProtocolAddress((NICID)L(f[2]), new ProtocolAddress
                {
                    Protocol = Proto(v6),
                    AddressWithPrefix = new AddressWithPrefix(Addrs(v6)[L(f[3])], (int)L(f[4])),
                }, default));
            },
            ["frule"] = f =>
            {
                bool v6 = Bool(f[1]);
                Address[] addrs = Addrs(v6);
                var pr = new PolicyRule
                {
                    Priority = (uint)L(f[2]),
                    Action = (RuleAction)L(f[3]),
                    Table = (uint)L(f[4]),
                    Goto = (uint)L(f[5]),
                    Invert = Bool(f[6]),
                    Src = addrs[L(f[7])],
                    SrcLen = (byte)L(f[8]),
                    Dst = addrs[L(f[9])],
                    DstLen = (byte)L(f[10]),
                    InputName = FibNames[L(f[11])],
                    OutputName = FibNames[L(f[12])],
                    Mark = (uint)L(f[13]),
                    MarkMask = (uint)L(f[14]),
                    SuppressPrefixLen = (int)L(f[15]),
                    Protocol = (byte)L(f[16]),
                    TOS = (byte)L(f[17]),
                    Flags = (uint)L(f[19]),
                };
                GoError? err = s.AddRule(Proto(v6), pr, new RuleInsert { Excl = Bool(f[18]) });
                return $"{GoErr(err)} ; {Rules(s, v6)}";
            },
            ["fdelrule"] = f =>
            {
                bool v6 = Bool(f[1]);
                Address[] addrs = Addrs(v6);
                var m = new RuleMatch
                {
                    Action = (RuleAction)L(f[2]),
                    HasTable = Bool(f[3]),
                    Table = (uint)L(f[4]),
                    HasPrio = Bool(f[5]),
                    Priority = (uint)L(f[6]),
                    InputName = Opt(f[7]) is { } inS ? FibNames[L(inS)] : null,
                    OutName = Opt(f[8]) is { } outS ? FibNames[L(outS)] : null,
                    Mark = Opt(f[9]) is { } mark ? (uint)L(mark) : null,
                    MarkMask = Opt(f[10]) is { } mask ? (uint)L(mask) : null,
                    Goto = Opt(f[11]) is { } go ? (uint)L(go) : null,
                    Protocol = Opt(f[12]) is { } proto ? (byte)L(proto) : null,
                    Suppress = Opt(f[13]) is { } sup ? (int)L(sup) : null,
                    Src = Opt(f[14]) is { } src ? addrs[L(src)] : null,
                    Dst = Opt(f[15]) is { } dst ? addrs[L(dst)] : null,
                    SrcLen = (byte)L(f[16]),
                    DstLen = (byte)L(f[17]),
                    TOS = (byte)L(f[18]),
                };
                GoError? err = s.DeleteRule(Proto(v6), m, out PolicyRule removed);
                string res = err is null ? "nil " + RuleStr(removed) : err.Message;
                return $"{res} ; {Rules(s, v6)}";
            },
            ["froute"] = f =>
            {
                bool v6 = Bool(f[1]);
                Address[] addrs = Addrs(v6);
                var nic = (NICID)L(f[5]);
                var rt = new TcpipRoute
                {
                    Destination = new AddressWithPrefix(addrs[L(f[2])], (int)L(f[3])).Subnet(),
                    Gateway = addrs[L(f[4])],
                    NIC = nic,
                    SourceHint = addrs[L(f[14])],
                    MTU = (uint)L(f[15]),
                };
                rt.RouteAttrs.Table = (uint)L(f[6]);
                rt.RouteAttrs.Metric = (uint)L(f[7]);
                rt.RouteAttrs.Type = (RouteType)L(f[8]);
                rt.RouteAttrs.Protocol = (byte)L(f[9]);
                rt.RouteAttrs.ScopeSet = Bool(f[10]);
                rt.RouteAttrs.Scope = (byte)L(f[11]);
                rt.RouteAttrs.TOS = (byte)L(f[12]);
                rt.RouteAttrs.Flags = (uint)L(f[13]);
                var mode = new RouteInsert { Create = Bool(f[16]), Excl = Bool(f[17]), Replace = Bool(f[18]), Append = Bool(f[19]) };
                GoError? err = s.InsertRoute(rt, mode, out RouteInsertResult res);
                return $"{B(res.Added)}/{B(res.Replaced)}/{B(res.SameDestination)} {GoErr(err)} ; {Table(s)}";
            },
            ["fdelroute"] = f =>
            {
                bool v6 = Bool(f[1]);
                Address[] addrs = Addrs(v6);
                var m = new RouteMatch
                {
                    Destination = new AddressWithPrefix(addrs[L(f[2])], (int)L(f[3])).Subnet(),
                    Table = (uint)L(f[4]),
                    TOS = (byte)L(f[5]),
                    Metric = (uint)L(f[6]),
                    Type = (RouteType)L(f[7]),
                    HasScope = Bool(f[8]),
                    Scope = (byte)L(f[9]),
                    Protocol = (byte)L(f[10]),
                    Gateway = addrs[L(f[11])],
                    NIC = (NICID)L(f[12]),
                    PrefSrc = addrs[L(f[13])],
                };
                string res = s.DeleteRoute(m, out TcpipRoute? removed) ? "true " + RouteStr(removed!) : "false";
                return $"{res} ; {Table(s)}";
            },
            ["flookup"] = f =>
            {
                bool v6 = Bool(f[1]);
                Address[] addrs = Addrs(v6);
                var flow = new RouteFlow { Mark = (uint)L(f[2]), InputNIC = (NICID)L(f[3]), Source = addrs[L(f[4])] };
                Error? err = s.LookupRoute(flow, (NICID)L(f[5]), addrs[L(f[6])], addrs[L(f[7])], Proto(v6), out TcpipRoute? rt);
                return err is null ? RouteStr(rt!) : ErrName(err);
            },
            ["ffind"] = f =>
            {
                bool v6 = Bool(f[1]);
                Address[] addrs = Addrs(v6);
                var flow = new RouteFlow { Mark = (uint)L(f[2]), InputNIC = (NICID)L(f[3]), Source = addrs[L(f[4])] };
                Error? err = s.FindRouteFlow(flow, (NICID)L(f[5]), addrs[L(f[6])], addrs[L(f[7])], Proto(v6), false, out StackRoute? rt);
                if (err is not null)
                {
                    return ErrName(err);
                }
                string res = CoreRoute(rt!);
                rt!.Release();
                return res;
            },
            ["frpf"] = f =>
            {
                bool v6 = Bool(f[1]);
                Address[] addrs = Addrs(v6);
                bool ok = s.ReversePathValid((NICID)L(f[2]), addrs[L(f[3])], addrs[L(f[4])], (uint)L(f[5]), Proto(v6), (ReversePathMode)L(f[6]), Bool(f[7]));
                return $"{B(ok)} {I(s.DefaultRulePriority(Proto(v6)))}";
            },
            ["fup"] = f =>
            {
                var id = (NICID)L(f[1]);
                Error? err = Bool(f[2]) ? s.EnableNIC(id) : s.DisableNIC(id);
                return $"{ErrName(err)} {B(s.CheckNIC(id))}";
            },
            ["fname"] = f => ErrName(s.SetNICName((NICID)L(f[1]), FibNames[L(f[2])])),
            ["fmtu"] = f =>
            {
                var id = (NICID)L(f[1]);
                var mtu = (uint)L(f[2]);
                Error? verr = s.ValidateNICMTU(id, mtu);
                return $"{ErrName(verr)} {ErrName(s.SetNICMTU(id, mtu))}";
            },
            ["flink"] = f => ErrName(s.SetNICAddress((NICID)L(f[1]), new LinkAddress([2, 0, 0, 0, 1, (byte)L(f[2])]))),
            ["finfo"] = f =>
            {
                Dictionary<NICID, NICInfo> info = s.NICInfo();
                string all = string.Join(" ", info.OrderBy(kv => (int)kv.Key).Select(kv => Info(kv.Key, kv.Value)));
                var one = (NICID)L(f[1]);
                string single = s.SingleNICInfo(one, out NICInfo n) ? Info(one, n) : "none";
                return $"{all} ; {single}";
            },
            ["fcoord"] = f =>
            {
                var id = (NICID)L(f[1]);
                var mid = (NICID)L(f[2]);
                Error? verr = s.ValidateNICCoordinator(id, mid, out _);
                Error? terr = s.ValidateCoordinatorTarget(mid, out _);
                Error? err = s.SetNICCoordinator(id, mid);
                Error? cerr = s.ClearNICCoordinator(id, out _);
                bool ok = s.GetNICCoordinatorID(id, out NICID cid);
                return $"{ErrName(verr)} {ErrName(terr)} {ErrName(err)} {ErrName(cerr)} {I((int)cid)} {B(ok)} {B(s.IsCoordinatorNIC(mid))}";
            },
        });
        s?.Destroy();
    }

    private sealed class CoordLink(LinkAddress addr) : ILinkEndpoint, ICoordinatorNIC
    {
        private readonly ChanLink _inner = new(addr, 0);
        public readonly List<string> Log = [];

        public Error? AddNIC(INetworkInterface n)
        {
            Log.Add($"add {I((int)n.ID())}");
            return n.ID() == (NICID)9 ? ErrNoBufferSpace.Instance : null;
        }

        public Error? DelNIC(INetworkInterface n)
        {
            Log.Add($"del {I((int)n.ID())}");
            return null;
        }

        public void NICAddressChanged(INetworkInterface n) => Log.Add($"addr {I((int)n.ID())} {n.LinkAddress()}");

        public uint MTU() => _inner.MTU();

        public void SetMTU(uint mtu) => _inner.SetMTU(mtu);

        public ushort MaxHeaderLength() => 0;

        public LinkAddress LinkAddress() => _inner.LinkAddress();

        public void SetLinkAddress(LinkAddress a) => _inner.SetLinkAddress(a);

        public LinkEndpointCapabilities Capabilities() => 0;

        public void Attach(INetworkDispatcher? d) => _inner.Attach(d);

        public bool IsAttached() => _inner.IsAttached();

        public void Wait()
        {
        }

        public ARPHardwareType ARPHardwareType() => Gvx.Tcpip.Header.ARPHardwareType.ARPHardwareNone;

        public void AddHeader(PacketBuffer pkt)
        {
        }

        public bool ParseHeader(PacketBuffer pkt) => true;

        public void Close()
        {
        }

        public void SetOnCloseAction(Action? action)
        {
        }

        public Error? WritePackets(PacketBufferList pkts, out long n) => _inner.WritePackets(pkts, out n);
    }

    /// <summary>
    /// The Go oracle cannot implement CoordinatorNIC (it takes the unexported
    /// *nic), so the success paths are checked here against the Go source.
    /// </summary>
    [Fact]
    public void CoordinatorSuccessPaths()
    {
        Stack s = Stack.New(new Options { NetworkProtocols = [_ => new TnProtocol(Header.IPv4ProtocolNumber)] });
        var coord = new CoordLink(new LinkAddress([2, 0, 0, 0, 0, 5]));
        Assert.Null(s.CreateNIC((NICID)5, coord));
        Assert.Null(s.CreateNIC((NICID)1, new ChanLink(new LinkAddress([2, 0, 0, 0, 0, 1]), 0)));
        Assert.Null(s.CreateNIC((NICID)2, new ChanLink(new LinkAddress([2, 0, 0, 0, 0, 2]), 0)));
        Assert.Null(s.CreateNIC((NICID)9, new ChanLink(new LinkAddress([2, 0, 0, 0, 0, 9]), 0)));

        Assert.True(s.IsCoordinatorNIC((NICID)5));
        Assert.Null(s.ValidateCoordinatorTarget((NICID)5, out bool isBridge));
        Assert.False(isBridge);
        Assert.IsType<ErrNoSuchFile>(s.SetNICCoordinator((NICID)5, (NICID)1));

        Assert.Null(s.EnsureNICCoordinator((NICID)1, (NICID)5, out bool changed));
        Assert.True(changed);
        Assert.Null(s.EnsureNICCoordinator((NICID)1, (NICID)5, out changed));
        Assert.False(changed);
        Assert.True(s.GetNICCoordinatorID((NICID)1, out NICID cid));
        Assert.Equal((NICID)5, cid);
        Assert.True(s.SingleNICInfo((NICID)1, out NICInfo info));
        Assert.Equal((NICID)5, info.Primary);

        Assert.IsType<ErrNoBufferSpace>(s.SetNICCoordinator((NICID)9, (NICID)5));
        Assert.False(s.GetNICCoordinatorID((NICID)9, out _));

        Assert.Null(s.SetNICAddress((NICID)1, new LinkAddress([2, 0, 0, 0, 1, 1])));

        Assert.Null(s.ClearNICCoordinator((NICID)1, out changed));
        Assert.True(changed);
        Assert.Null(s.ClearNICCoordinator((NICID)1, out changed));
        Assert.False(changed);

        Assert.Null(s.SetNICCoordinator((NICID)2, (NICID)5));
        Assert.Null(s.RemoveNIC((NICID)2));
        Assert.Equal(["add 1", "add 9", "addr 1 02:00:00:00:01:01", "del 1", "add 2", "del 2"], coord.Log);
        s.Destroy();
    }

    [Fact]
    public void LookupRouteAllocatesOnlyTheResult()
    {
        Stack s = Stack.New(new Options { NetworkProtocols = [_ => new TnProtocol(Header.IPv4ProtocolNumber)] });
        Assert.Null(s.CreateNIC((NICID)1, new ChanLink(new LinkAddress([2, 0, 0, 0, 0, 1]), 0)));
        for (int i = 0; i < 16; i++)
        {
            s.AddRoute(new TcpipRoute { Destination = new AddressWithPrefix(Address.AddrFrom4(10, (byte)i, 0, 0), 16).Subnet(), NIC = (NICID)1 });
        }
        Assert.Null(s.AddRule(Header.IPv4ProtocolNumber, new PolicyRule { Priority = 100, Action = RuleAction.RuleActionNop, SuppressPrefixLen = -1 }, default));
        Address dst = Address.AddrFrom4(10, 15, 1, 1);
        bool ok = false;
        for (int i = 0; i < 100; i++)
        {
            ok = s.ReversePathValid((NICID)1, dst, default, 0, Header.IPv4ProtocolNumber, ReversePathMode.ReversePathStrict, false);
        }
        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 1000; i++)
        {
            ok &= s.ReversePathValid((NICID)1, dst, default, 0, Header.IPv4ProtocolNumber, ReversePathMode.ReversePathStrict, false);
        }
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.True(ok);
        Assert.Equal(0, allocated);
        s.Destroy();
    }
}
