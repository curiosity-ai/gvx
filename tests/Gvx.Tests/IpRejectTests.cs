// Replays tests/golden/ipreject/reject.txt from oracle/golden_ipreject.go:
// the iptables REJECT target on the input, forward, and output hooks of a
// two-NIC IPv4 or IPv6 stack, with ICMP errors and TCP resets.

using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Network.Ipv4;
using Gvx.Tcpip.Network.Ipv6;
using Gvx.Tcpip.Stack;
using static Gvx.Tests.TcpipGolden;
using H = Gvx.Tcpip.Header.Header;
using Ip6Options = Gvx.Tcpip.Network.Ipv6.Options;
using StackRoute = Gvx.Tcpip.Stack.Route;
using TcpipRoute = Gvx.Tcpip.Route;

namespace Gvx.Tests;

public class IpRejectTests
{
    private static Address A6(string s) => Address.AddrFrom16(System.Net.IPAddress.Parse(s).GetAddressBytes());

    private static readonly Address[] Addrs4 =
    [
        Address.AddrFrom4(10, 0, 0, 1), Address.AddrFrom4(192, 168, 1, 1), Address.AddrFrom4(10, 0, 0, 2), Address.AddrFrom4(192, 168, 1, 9),
        Address.AddrFrom4(224, 0, 0, 1), Address.AddrFrom4(10, 0, 0, 255), Address.AddrFrom4(0, 0, 0, 0), Address.AddrFrom4(255, 255, 255, 255),
        Address.AddrFrom4(8, 8, 8, 8),
    ];

    private static readonly Address[] Addrs6 =
    [
        A6("2001:db8:1::1"), A6("2001:db8:2::1"), A6("2001:db8:1::2"), A6("2001:db8:2::9"), A6("ff02::1"), A6("::ffff:10.0.0.2"),
        A6("::"), A6("ff0e::101"), A6("2001:db8:9::9"),
    ];

    private static string ErrName(Error? e) => e is null ? "nil" : e.GetType().Name;

    private static IPHeaderFilter Filter(NetworkProtocolNumber p) => p == H.IPv6ProtocolNumber ? IPHeaderFilter.EmptyFilter6() : IPHeaderFilter.EmptyFilter4();

    private static Table RejectTable(Hook hook, NetworkProtocolNumber netProto, ITarget reject, bool checkTCP)
    {
        var rules = new List<Rule>();
        HookIndexes chains = HookIndexes.Of(IPTables.HookUnset, 0, 0, 0, IPTables.HookUnset);
        HookIndexes underflows = chains;
        foreach (Hook h in new[] { Hook.Input, Hook.Forward, Hook.Output })
        {
            chains[(int)h] = rules.Count;
            if (h == hook)
            {
                IPHeaderFilter f = Filter(netProto);
                if (checkTCP)
                {
                    f.Protocol = H.TCPProtocolNumber;
                    f.CheckProtocol = true;
                }
                rules.Add(new Rule { Filter = f, Target = reject });
            }
            underflows[(int)h] = rules.Count;
            rules.Add(new Rule { Filter = Filter(netProto), Target = new AcceptTarget(netProto) });
        }
        rules.Add(new Rule { Filter = Filter(netProto), Target = new ErrorTarget(netProto) });
        return new Table { Rules = [.. rules], BuiltinChains = chains, Underflows = underflows };
    }

    private sealed class World
    {
        public Stack S = null!;
        public ManualClock Clock = null!;
        public ChanLink[] Links = [];
        public Address[] Addrs = [];
        public NetworkProtocolNumber Proto;

        public string Flush()
        {
            var log = new List<string>();
            for (int i = 0; i < Links.Length; i++)
            {
                foreach (string o in Links[i].Written)
                {
                    log.Add($"out{i + 1}:{o}");
                }
                Links[i].Written.Clear();
            }
            log.Sort(StringComparer.Ordinal);
            return log.Count == 0 ? "-" : string.Join(",", log);
        }
    }

    [Fact]
    public void Golden()
    {
        var w = new World();
        Replay("ipreject", "reject.txt", 3000, new()
        {
            ["rjstack"] = f =>
            {
                w.S?.Destroy();
                ulong sc = (ulong)L(f[1]);
                bool v6 = Bool(f[2]);
                var hook = (Hook)L(f[3]);
                long rejectWith = L(f[4]);
                w.Clock = ManualClock.NewManualClock();
                w.S = Stack.New(new Gvx.Tcpip.Stack.Options
                {
                    NetworkProtocols = [Ipv4.NewProtocol, Ipv6.NewProtocolWithOptions(new Ip6Options())],
                    Clock = w.Clock,
                    HandleLocal = Bool(f[7]),
                    RandSource = new SplitMixSource(sc),
                    SecureRNG = new IpTestReader(sc + 1000),
                });
                w.Links =
                [
                    new ChanLink(new LinkAddress([2, 0, 0, 0, 0, 1]), LinkEndpointCapabilities.CapabilityNone),
                    new ChanLink(new LinkAddress([2, 0, 0, 0, 0, 2]), LinkEndpointCapabilities.CapabilityNone),
                ];
                for (int i = 0; i < w.Links.Length; i++)
                {
                    Assert.Null(w.S.CreateNIC((NICID)(i + 1), w.Links[i]));
                }
                (w.Addrs, w.Proto, int plen) = v6 ? (Addrs6, H.IPv6ProtocolNumber, 64) : (Addrs4, H.IPv4ProtocolNumber, 24);
                for (int i = 0; i < 2; i++)
                {
                    Assert.Null(w.S.AddProtocolAddress((NICID)(i + 1), new ProtocolAddress { Protocol = w.Proto, AddressWithPrefix = new AddressWithPrefix(w.Addrs[i], plen) }, default));
                }
                w.S.SetRouteTable(
                [
                    new TcpipRoute { Destination = new AddressWithPrefix(w.Addrs[0], plen).Subnet(), NIC = (NICID)1 },
                    new TcpipRoute { Destination = new AddressWithPrefix(w.Addrs[1], plen).Subnet(), NIC = (NICID)2 },
                ]);
                if (Bool(f[6]))
                {
                    for (int nic = 1; nic <= 2; nic++)
                    {
                        Assert.Null(w.S.SetNICForwarding((NICID)nic, w.Proto, true, out _));
                    }
                }
                INetworkProtocol p = w.S.NetworkProtocolInstance(w.Proto)!;
                ITarget target = v6
                    ? new RejectIPv6Target((IRejectIPv6WithHandler)p, (RejectIPv6WithICMPType)rejectWith)
                    : new RejectIPv4Target((IRejectIPv4WithHandler)p, (RejectIPv4WithICMPType)rejectWith);
                w.S.IPTables().ReplaceTable(TableID.FilterID, RejectTable(hook, w.Proto, target, Bool(f[5])), v6);
                return w.Flush();
            },
            ["rjin"] = f =>
            {
                PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(Unhex(f[2])) });
                pkt.PktType = (PacketType)L(f[1]);
                w.Links[0].Disp!.DeliverNetworkPacket(w.Proto, pkt);
                pkt.DecRef();
                w.Clock.RunImmediatelyScheduledJobs();
                return w.Flush();
            },
            ["rjout"] = f =>
            {
                byte[] b = Unhex(f[1]);
                Address dst = w.Proto == H.IPv4ProtocolNumber ? Address.AddrFrom4(b.AsSpan(16, 4)) : Address.AddrFrom16(b.AsSpan(24, 16));
                string res = "noroute";
                if (w.S.FindRoute(0, default, dst, w.Proto, false, out StackRoute? rt) is null)
                {
                    PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { ReserveHeaderBytes = rt!.MaxHeaderLength(), Payload = Gvx.Buffer.MakeWithData(b) });
                    res = ErrName(rt.WriteHeaderIncludedPacket(pkt));
                    pkt.DecRef();
                    rt.Release();
                }
                w.Clock.RunImmediatelyScheduledJobs();
                return res + " " + w.Flush();
            },
        });
        w.S?.Destroy();
    }
}
