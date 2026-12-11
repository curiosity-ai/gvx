// Differential tests for pkg/tcpip/network/ipv4, replaying
// tests/golden/ipv4/ipv4.txt from oracle/golden_ipv4.go.

using System.Buffers.Binary;
using System.Globalization;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Network.Ipv4;
using Gvx.Tcpip.Ports;
using Gvx.Tcpip.Stack;
using Gvx.Time;
using static Gvx.Tests.TcpipGolden;
using H = Gvx.Tcpip.Header.Header;
using Ip4Stats = Gvx.Tcpip.Network.Ipv4.Stats;
using StackRoute = Gvx.Tcpip.Stack.Route;
using TcpipRoute = Gvx.Tcpip.Route;

namespace Gvx.Tests;

public class Ipv4Tests
{
    private static readonly Address[] Ip4Addrs =
    [
        Address.AddrFrom4(10, 0, 0, 1), Address.AddrFrom4(10, 0, 0, 2), Address.AddrFrom4(10, 0, 0, 255),
        Address.AddrFrom4(192, 168, 1, 1), Address.AddrFrom4(192, 168, 1, 7), Address.AddrFrom4(127, 0, 0, 1),
        Address.AddrFrom4(0, 0, 0, 0), Address.AddrFrom4(255, 255, 255, 255), Address.AddrFrom4(224, 0, 0, 1),
        Address.AddrFrom4(224, 0, 1, 5), Address.AddrFrom4(8, 8, 8, 8), Address.AddrFrom4(0, 1, 2, 3),
        Address.AddrFrom4(192, 168, 1, 255), Address.AddrFrom4(10, 0, 0, 254), Address.AddrFrom4(224, 0, 0, 2),
    ];

    private static string ErrName(Error? e) => e is null ? "nil" : e.GetType().Name;

    private static Address ParseAddr(string s) => Address.AddrFrom4(s.Split('.').Select(x => byte.Parse(x, CultureInfo.InvariantCulture)).ToArray().AsSpan());

    private sealed class World
    {
        public Stack S = null!;
        public ManualClock Clock = null!;
        public List<string> Log = [];
        public ChanLink[] Links = [];
        public IpTestMcastDisp MDisp = null!;
        public string? PendingLog;

        public void Settle()
        {
            Clock.RunImmediatelyScheduledJobs();
            for (int i = 0; i < Links.Length; i++)
            {
                foreach (string o in Links[i].Written)
                {
                    Log.Add($"out{i + 1}:{o}");
                }
                Links[i].Written.Clear();
            }
            Log.Sort(StringComparer.Ordinal);
            PendingLog = Log.Count > 0 ? string.Join(",", Log) : null;
            Log.Clear();
        }
    }

    [Fact]
    public void Golden()
    {
        var w = new World();
        var nft = new IpNftGolden();
        TcpipGolden.Handler Op(Func<string[], string> f) => fields =>
        {
            if (w.PendingLog is not null)
            {
                return "<log Go did not print: " + w.PendingLog + ">";
            }
            string res = f(fields);
            if (fields[0] != "4stack" && fields[0] != "4stats")
            {
                w.Settle();
            }
            return res;
        };

        Replay("ipv4", "ipv4.txt", 4000, new()
        {
            ["4stack"] = Op(f =>
            {
                w.S?.Destroy();
                ulong sc = (ulong)L(f[1]);
                w.Clock = ManualClock.NewManualClock();
                w.Log = [];
                w.MDisp = new IpTestMcastDisp(w.Log);
                List<string> log = w.Log;
                w.S = Stack.New(new Gvx.Tcpip.Stack.Options
                {
                    NetworkProtocols = [Ipv4.NewProtocolWithOptions(new Gvx.Tcpip.Network.Ipv4.Options { IGMP = new IGMPOptions { Enabled = Bool(f[2]) } })],
                    TransportProtocols = [_ => new IpTestTransport(log)],
                    Clock = w.Clock,
                    HandleLocal = Bool(f[3]),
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
                if (Bool(f[4]))
                {
                    Assert.Null(w.S.AddProtocolAddress((NICID)1, new ProtocolAddress { Protocol = H.IPv4ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(Ip4Addrs[0], 24) }, default));
                }
                if (Bool(f[5]))
                {
                    Assert.Null(w.S.AddProtocolAddress((NICID)2, new ProtocolAddress { Protocol = H.IPv4ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(Ip4Addrs[3], 24) }, default));
                }
                w.S.SetRouteTable(
                [
                    new TcpipRoute { Destination = new AddressWithPrefix(Ip4Addrs[0], 24).Subnet(), NIC = (NICID)1 },
                    new TcpipRoute { Destination = new AddressWithPrefix(Ip4Addrs[3], 24).Subnet(), NIC = (NICID)2 },
                    new TcpipRoute { Destination = new AddressWithPrefix(Address.AddrFrom4(0, 0, 0, 0), 0).Subnet(), Gateway = Ip4Addrs[13], NIC = (NICID)1 },
                ]);
                Assert.Null(w.S.RegisterTransportEndpoint([H.IPv4ProtocolNumber], IpTestTransport.Proto, new TransportEndpointID(80, default, 0, default),
                    new IpTestEndpoint("e80", log), default(Flags), 0));
                if (Bool(f[6]))
                {
                    Assert.Null(w.S.RegisterRawTransportEndpoint(H.IPv4ProtocolNumber, IpTestTransport.Proto, new IpTestRaw("r253", log)));
                }
                return "ok";
            }),
            ["4nftinit"] = f => nft.Init(w.S, w.Clock, f),
            ["4nft"] = f => nft.Chain(f),
            ["4in"] = Op(f =>
            {
                PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(Unhex(f[3])) });
                pkt.PktType = (PacketType)L(f[2]);
                w.Links[L(f[1]) - 1].Disp!.DeliverNetworkPacket(H.IPv4ProtocolNumber, pkt);
                pkt.DecRef();
                return "ok";
            }),
            ["4frag"] = Op(f =>
            {
                if (f[2] != "-")
                {
                    foreach (string h in f[2].Split(','))
                    {
                        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(Unhex(h)) });
                        w.Links[L(f[1]) - 1].Disp!.DeliverNetworkPacket(H.IPv4ProtocolNumber, pkt);
                        pkt.DecRef();
                    }
                }
                return "ok";
            }),
            ["4write"] = Op(f =>
            {
                int li = (int)L(f[2]);
                Address local = li != 6 ? Ip4Addrs[li] : default;
                return Write(w, Ip4Addrs[L(f[1])], local, (int)L(f[3]), (byte)L(f[4]), (byte)L(f[5]), Bool(f[6]), (ushort)L(f[7]), Bool(f[8]));
            }),
            ["4hdr"] = Op(f =>
            {
                Error? err = w.S.FindRoute(0, default, Ip4Addrs[L(f[1])], H.IPv4ProtocolNumber, false, out StackRoute? rt);
                if (err is not null)
                {
                    return ErrName(err);
                }
                PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { ReserveHeaderBytes = rt!.MaxHeaderLength(), Payload = Gvx.Buffer.MakeWithData(Unhex(f[2])) });
                Error? werr = rt.WriteHeaderIncludedPacket(pkt);
                pkt.DecRef();
                rt.Release();
                return ErrName(werr);
            }),
            ["4advance"] = Op(f =>
            {
                w.Clock.Advance(new Duration(L(f[1])));
                return "ok";
            }),
            ["4group"] = Op(f =>
            {
                var nic = (NICID)L(f[1]);
                Address ga = ParseAddr(f[2]);
                return ErrName(Bool(f[3]) ? w.S.JoinGroup(H.IPv4ProtocolNumber, nic, ga) : w.S.LeaveGroup(H.IPv4ProtocolNumber, nic, ga));
            }),
            ["4igmpver"] = Op(f =>
            {
                Assert.Null(w.S.GetNetworkEndpoint((NICID)L(f[1]), H.IPv4ProtocolNumber, out INetworkEndpoint? ep));
                return ((long)((IIGMPEndpoint)ep!).SetIGMPVersion((IGMPVersion)L(f[2]))).ToString(CultureInfo.InvariantCulture);
            }),
            ["4noop"] = Op(_ => "ok"),
            ["4fwd"] = Op(f =>
            {
                Error? err = w.S.SetNICForwarding((NICID)L(f[1]), H.IPv4ProtocolNumber, Bool(f[2]), out bool prev);
                return $"{B(prev)} {ErrName(err)}";
            }),
            ["4mfwd"] = Op(f =>
            {
                Error? err = w.S.SetNICMulticastForwarding((NICID)L(f[1]), H.IPv4ProtocolNumber, Bool(f[2]), out bool prev);
                return $"{B(prev)} {ErrName(err)}";
            }),
            ["4mcast"] = Op(f =>
            {
                if (Bool(f[2]))
                {
                    Error? err = w.S.EnableMulticastForwardingForProtocol(H.IPv4ProtocolNumber, Bool(f[1]) ? w.MDisp : null, out bool was);
                    return $"{B(was)} {ErrName(err)}";
                }
                return ErrName(w.S.DisableMulticastForwardingForProtocol(H.IPv4ProtocolNumber));
            }),
            ["4mroute"] = Op(f =>
            {
                var key = new UnicastSourceAndMulticastDestination(ParseAddr(f[1]), ParseAddr(f[2]));
                if (L(f[6]) < 2)
                {
                    return ErrName(w.S.AddMulticastRoute(H.IPv4ProtocolNumber, key, new MulticastRoute
                    {
                        ExpectedInputInterface = (NICID)L(f[3]),
                        OutgoingInterfaces = [new MulticastRouteOutgoingInterface((NICID)L(f[4]), (byte)L(f[5]))],
                    }));
                }
                Error? err = w.S.MulticastRouteLastUsedTime(H.IPv4ProtocolNumber, key, out MonotonicTime t);
                string res = $"{t.Sub(default).Nanoseconds()} {ErrName(err)}";
                if (Bool(f[7]))
                {
                    res += " " + ErrName(w.S.RemoveMulticastRoute(H.IPv4ProtocolNumber, key));
                }
                return res;
            }),
            ["4addr"] = Op(f =>
            {
                var nic = (NICID)L(f[1]);
                Address a = Ip4Addrs[L(f[2])];
                return ErrName(Bool(f[3])
                    ? w.S.AddProtocolAddress(nic, new ProtocolAddress { Protocol = H.IPv4ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(a, 24) }, default)
                    : w.S.RemoveAddress(nic, a));
            }),
            ["4up"] = Op(f => ErrName(Bool(f[2]) ? w.S.EnableNIC((NICID)L(f[1])) : w.S.DisableNIC((NICID)L(f[1])))),
            ["4mtu"] = Op(f =>
            {
                w.Links[L(f[1]) - 1].SetMTU((uint)L(f[2]));
                return "ok";
            }),
            ["4icmplimit"] = Op(f =>
            {
                w.S.SetICMPLimit(double.Parse(f[1], CultureInfo.InvariantCulture));
                w.S.SetICMPBurst(L(f[2]));
                return "ok";
            }),
            ["4opt"] = Op(f =>
            {
                var nic = (NICID)L(f[1]);
                switch (f[2])
                {
                    case "martian":
                        Assert.Null(w.S.GetNetworkEndpoint(nic, H.IPv4ProtocolNumber, out INetworkEndpoint? ep));
                        ep!.GetType().GetMethod("SetAllowMartianLoopback")!.Invoke(ep, [Bool(f[3])]);
                        break;
                    case "extloop":
                        Assert.Equal(f[4], ErrName(w.S.SetNetworkProtocolOption(H.IPv4ProtocolNumber, new AllowExternalLoopbackTrafficOption { Value = Bool(f[3]) })));
                        break;
                    default:
                        Assert.Equal(f[4], ErrName(w.S.SetNetworkProtocolOption(H.IPv4ProtocolNumber, new DefaultTTLOption { Value = (byte)L(f[3]) })));
                        break;
                }
                return "ok";
            }),
            ["4log"] = _ =>
            {
                string? s = w.PendingLog;
                w.PendingLog = null;
                return s ?? "<no log>";
            },
            ["4stats"] = Op(_ =>
            {
                var st = new List<string>();
                for (int nic = 1; nic <= 2; nic++)
                {
                    Assert.Null(w.S.GetNetworkEndpoint((NICID)nic, H.IPv4ProtocolNumber, out INetworkEndpoint? ep));
                    st.Add(IpTestStats.Values(ep!.Stats()));
                }
                Gvx.Tcpip.Stats gs = w.S.Stats();
                st.Add(IpTestStats.Values(gs.IP));
                st.Add(IpTestStats.Values(gs.ICMP.V4));
                st.Add(IpTestStats.Values(gs.IGMP));
                return string.Join(" ", st);
            }),
        });
        w.S?.Destroy();
    }

    private static string Write(World w, Address dst, Address local, int size, byte ttl, byte tos, bool df, ushort exp, bool mloop)
    {
        Error? err = w.S.FindRoute(0, local, dst, H.IPv4ProtocolNumber, mloop, out StackRoute? rt);
        if (err is not null)
        {
            return ErrName(err);
        }
        byte[] data = new byte[size];
        for (int i = 0; i < size; i++)
        {
            data[i] = (byte)i;
        }
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { ReserveHeaderBytes = rt!.MaxHeaderLength() + 4, Payload = Gvx.Buffer.MakeWithData(data) });
        Span<byte> th = pkt.TransportHeader().Push(4);
        BinaryPrimitives.WriteUInt16BigEndian(th, 4000);
        BinaryPrimitives.WriteUInt16BigEndian(th[2..], 80);
        pkt.TransportProtocolNumber = IpTestTransport.Proto;
        Error? werr = rt.WritePacket(new NetworkHeaderParams { Protocol = IpTestTransport.Proto, TTL = ttl, TOS = tos, DF = df, ExperimentOptionValue = exp }, pkt);
        pkt.DecRef();
        string res = $"{ErrName(werr)} {rt.LocalAddress()}>{rt.RemoteAddress()}";
        rt.Release();
        return res;
    }
}
