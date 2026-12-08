// Differential tests for pkg/tcpip/network/arp and the duplicate address
// detection of network/internal/ip, replaying tests/golden/arp/arp.txt from
// oracle/golden_arp.go.

using System.Buffers.Binary;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Header;

using Gvx.Tcpip.Stack;
using Gvx.Time;
using static Gvx.Tests.TcpipGolden;
using ArpPkg = Gvx.Tcpip.Network.Arp.Arp;
using ArpStatsT = Gvx.Tcpip.Network.Arp.Stats;
using StackRoute = Gvx.Tcpip.Stack.Route;
using TcpipRoute = Gvx.Tcpip.Route;

namespace Gvx.Tests;

public class ArpTests
{
    private static readonly Address[] ArpAddrs =
    [
        Address.AddrFrom4(10, 0, 0, 1), Address.AddrFrom4(10, 0, 0, 2), Address.AddrFrom4(10, 0, 0, 3),
        Address.AddrFrom4(10, 0, 0, 254), Address.AddrFrom4(192, 168, 1, 1), Address.AddrFrom4(192, 168, 1, 7),
        Address.AddrFrom4(0, 0, 0, 0), Address.AddrFrom4(255, 255, 255, 255), Address.AddrFrom4(224, 0, 0, 5),
        Address.AddrFrom4(8, 8, 8, 8), Address.AddrFrom4(10, 0, 0, 9),
    ];

    private static string ErrName(Error? e) => e is null ? "nil" : e.GetType().Name;

    private static long Ns(MonotonicTime t) => t.Sub(default).Nanoseconds();

    private static string NeighString(NeighborEntry e) => $"{e.Addr}/{e.LinkAddr}/{e.State.String()}/{Ns(e.UpdatedAt)}";

    private static string Counters(in ARPStats a) =>
        $"{a.PacketsReceived.Value()}/{a.DisabledPacketsReceived.Value()}/{a.MalformedPacketsReceived.Value()}/{a.RequestsReceived.Value()}" +
        $"/{a.RequestsReceivedUnknownTargetAddress.Value()}/{a.OutgoingRequestInterfaceHasNoLocalAddressErrors.Value()}" +
        $"/{a.OutgoingRequestBadLocalAddressErrors.Value()}/{a.OutgoingRequestsDropped.Value()}/{a.OutgoingRequestsSent.Value()}" +
        $"/{a.RepliesReceived.Value()}/{a.OutgoingRepliesDropped.Value()}/{a.OutgoingRepliesSent.Value()}";

    private static string DadResult(DADResult r) => r switch
    {
        DADSucceeded => "ok",
        DADError e => "err:" + ErrName(e.Err),
        DADAborted => "aborted",
        DADDupAddrDetected d => "dup:" + d.HolderLinkAddress,
        _ => "?",
    };

    private sealed class NudLog : INUDDispatcher
    {
        public readonly Lock Mu = new();
        public readonly List<string> Log = [];

        public void Line(string s)
        {
            lock (Mu)
            {
                Log.Add(s);
            }
        }

        private void Add(string kind, NICID nic, NeighborEntry e) =>
            Line($"{kind}:{(int)nic}:{e.Addr}:{e.LinkAddr}:{e.State.String()}:{Ns(e.UpdatedAt)}");

        public void OnNeighborAdded(NICID nicID, NeighborEntry entry) => Add("add", nicID, entry);

        public void OnNeighborChanged(NICID nicID, NeighborEntry entry) => Add("chg", nicID, entry);

        public void OnNeighborRemoved(NICID nicID, NeighborEntry entry) => Add("rm", nicID, entry);
    }

    private sealed class World
    {
        public Stack S = null!;
        public ManualClock Clock = null!;
        public NudLog Disp = null!;
        public ChanLink[] Links = [];
        public string? PendingLog;
        public string? PendingEntries;

        public void Settle()
        {
            Clock.RunImmediatelyScheduledJobs();
            List<string> log;
            lock (Disp.Mu)
            {
                for (int i = 0; i < Links.Length; i++)
                {
                    foreach (string o in Links[i].Written)
                    {
                        Disp.Log.Add($"out{i + 1}:{o}");
                    }
                    Links[i].Written.Clear();
                }
                log = [.. Disp.Log];
                Disp.Log.Clear();
            }
            log.Sort(StringComparer.Ordinal);
            PendingLog = log.Count > 0 ? string.Join(",", log) : null;
            var es = new List<string>();
            for (int nic = 1; nic <= 2; nic++)
            {
                Error? err = S.Neighbors((NICID)nic, Header.IPv4ProtocolNumber, out List<NeighborEntry>? entries);
                if (err is not null)
                {
                    es.Add($"{nic}:{ErrName(err)}");
                }
                foreach (NeighborEntry e in entries ?? [])
                {
                    es.Add($"{nic}:{NeighString(e)}");
                }
            }
            es.Sort(StringComparer.Ordinal);
            PendingEntries = string.Join(",", es);
        }
    }

    [Fact]
    public void Golden()
    {
        var w = new World();
        TcpipGolden.Handler Op(Func<string[], string> f) => fields =>
        {
            if (w.PendingLog is not null)
            {
                return "<log Go did not print: " + w.PendingLog + ">";
            }
            string res = f(fields);
            if (fields[0] != "astack" && fields[0] != "astats")
            {
                w.Settle();
            }
            return res;
        };

        Replay("arp", "arp.txt", 9000, new()
        {
            ["astack"] = Op(f =>
            {
                w.S?.Destroy();
                w.Clock = ManualClock.NewManualClock();
                w.Disp = new NudLog();
                var dad = new DADConfigurations { DupAddrDetectTransmits = (byte)L(f[2]), RetransmitTimer = new Duration(L(f[3])) };
                w.S = Stack.New(new Options
                {
                    NetworkProtocols =
                    [
                        ArpPkg.NewProtocolWithOptions(new Gvx.Tcpip.Network.Arp.Options { DADConfigs = dad }),
                        _ => new TnProtocol(Header.IPv4ProtocolNumber, noRes: true),
                    ],
                    TransportProtocols = [_ => new TtProtocol()],
                    Clock = w.Clock,
                    RandSource = new SplitMixSource((ulong)L(f[1])),
                    SecureRNG = new MemoryStream(new byte[64]),
                    NUDDisp = w.Disp,
                });
                w.Links =
                [
                    new ChanLink(new LinkAddress([2, 0, 0, 0, 0, 1]), LinkEndpointCapabilities.CapabilityResolutionRequired),
                    new ChanLink(new LinkAddress([2, 0, 0, 0, 0, 2]), LinkEndpointCapabilities.CapabilityResolutionRequired),
                ];
                for (int i = 0; i < w.Links.Length; i++)
                {
                    Assert.Null(w.S.CreateNIC((NICID)(i + 1), w.Links[i]));
                }
                if (Bool(f[4]))
                {
                    Assert.Null(w.S.AddProtocolAddress((NICID)1, new ProtocolAddress { Protocol = Header.IPv4ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(ArpAddrs[0], 24) }, default));
                }
                if (Bool(f[5]))
                {
                    Assert.Null(w.S.AddProtocolAddress((NICID)2, new ProtocolAddress { Protocol = Header.IPv4ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(ArpAddrs[4], 24) }, default));
                }
                w.S.SetRouteTable(
                [
                    new TcpipRoute { Destination = new AddressWithPrefix(ArpAddrs[0], 24).Subnet(), NIC = (NICID)1 },
                    new TcpipRoute { Destination = new AddressWithPrefix(ArpAddrs[4], 24).Subnet(), NIC = (NICID)2 },
                    new TcpipRoute { Destination = new AddressWithPrefix(Address.AddrFrom4(0, 0, 0, 0), 0).Subnet(), Gateway = ArpAddrs[3], NIC = (NICID)1 },
                ]);
                return "ok";
            }),
            ["arpin"] = Op(f =>
            {
                ChanLink l = w.Links[L(f[1]) - 1];
                PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(Unhex(f[3])) });
                pkt.PktType = (PacketType)L(f[2]);
                l.Disp!.DeliverNetworkPacket(ArpPkg.ProtocolNumber, pkt);
                pkt.DecRef();
                return "ok";
            }),
            ["awrite"] = Op(f =>
            {
                Error? err = w.S.FindRoute(0, default, ArpAddrs[L(f[1])], Header.IPv4ProtocolNumber, false, out StackRoute? rt);
                if (err is not null)
                {
                    return ErrName(err);
                }
                PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions
                {
                    ReserveHeaderBytes = TestNet.TnHdrLen + TestNet.TtHdrLen,
                    Payload = Gvx.Buffer.MakeWithData([(byte)L(f[2])]),
                });
                Span<byte> th = pkt.TransportHeader().Push(TestNet.TtHdrLen);
                BinaryPrimitives.WriteUInt16BigEndian(th, 4000);
                BinaryPrimitives.WriteUInt16BigEndian(th[2..], 80);
                Error? werr = rt!.WritePacket(new NetworkHeaderParams { Protocol = TestNet.TtProto, TTL = 64 }, pkt);
                pkt.DecRef();
                string res = $"{ErrName(werr)} {rt.RemoteLinkAddress()}";
                rt.Release();
                return res;
            }),
            ["aget"] = Op(f =>
            {
                Address a = ArpAddrs[L(f[2])];
                return ErrName(w.S.GetLinkAddress((NICID)L(f[1]), a, ArpAddrs[L(f[3])], Header.IPv4ProtocolNumber,
                    res => w.Disp.Line($"res:{a}:{res.LinkAddress}:{ErrName(res.Err)}")));
            }),
            ["adad"] = Op(f =>
            {
                Address a = ArpAddrs[L(f[3])];
                string id = f[4];
                Error? err = w.S.CheckDuplicateAddress((NICID)L(f[1]), (NetworkProtocolNumber)L(f[2]), a,
                    res => w.Disp.Line($"dad:{id}:{a}:{DadResult(res)}"), out DADCheckAddressDisposition d);
                return $"{(long)d} {ErrName(err)}";
            }),
            ["adadcfg"] = Op(f =>
            {
                var c = new DADConfigurations { DupAddrDetectTransmits = (byte)L(f[2]), RetransmitTimer = new Duration(L(f[3])) };
                Error? err = w.S.GetNetworkEndpoint((NICID)L(f[1]), ArpPkg.ProtocolNumber, out INetworkEndpoint? ep);
                if (err is null)
                {
                    ((IDuplicateAddressDetector)ep!).SetDADConfigurations(c);
                }
                return ErrName(err);
            }),
            ["aadvance"] = Op(f =>
            {
                w.Clock.Advance(new Duration(L(f[1])));
                return "ok";
            }),
            ["aproto"] = Op(f => ErrName(w.S.SetNICNetworkProtocolEnabled((NICID)L(f[1]), ArpPkg.ProtocolNumber, Bool(f[2])))),
            ["aup"] = Op(f => ErrName(Bool(f[2]) ? w.S.EnableNIC((NICID)L(f[1])) : w.S.DisableNIC((NICID)L(f[1])))),
            ["aaddr"] = Op(f =>
            {
                var nic = (NICID)L(f[1]);
                Address a = ArpAddrs[L(f[2])];
                return ErrName(Bool(f[3])
                    ? w.S.AddProtocolAddress(nic, new ProtocolAddress { Protocol = Header.IPv4ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(a, 24) }, default)
                    : w.S.RemoveAddress(nic, a));
            }),
            ["alog"] = _ =>
            {
                string? s = w.PendingLog;
                w.PendingLog = null;
                return s ?? "<no log>";
            },
            ["aentries"] = _ => w.PendingEntries ?? "<no entries>",
            ["astats"] = Op(_ =>
            {
                var st = new List<string>();
                for (int nic = 1; nic <= 2; nic++)
                {
                    Assert.Null(w.S.GetNetworkEndpoint((NICID)nic, ArpPkg.ProtocolNumber, out INetworkEndpoint? ep));
                    st.Add(Counters(((ArpStatsT)ep!.Stats()).ARP));
                }
                st.Add(Counters(w.S.Stats().ARP));
                return string.Join(" ", st);
            }),
        });
        w.S?.Destroy();
    }
}
