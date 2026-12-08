// Differential tests for the neighbor cache, NUD timers, link resolution, and
// packets pending resolution, replaying tests/golden/stack/neigh.txt from
// oracle/golden_stack_neigh.go.

using System.Buffers.Binary;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Stack;
using Gvx.Time;
using static Gvx.Tests.TcpipGolden;
using StackRoute = Gvx.Tcpip.Stack.Route;
using TcpipRoute = Gvx.Tcpip.Route;

namespace Gvx.Tests;

public class StackNeighborTests
{
    private static readonly Address[] NeighAddrs =
    [
        Address.AddrFrom4(10, 0, 0, 2), Address.AddrFrom4(10, 0, 0, 3), Address.AddrFrom4(10, 0, 0, 4),
        Address.AddrFrom4(10, 0, 0, 254), Address.AddrFrom4(8, 8, 8, 8), Address.AddrFrom4(255, 255, 255, 255),
        Address.AddrFrom4(10, 0, 0, 255), Address.AddrFrom4(224, 0, 0, 5),
    ];

    private static readonly LinkAddress[] NeighLinks = [default, new([2, 0, 0, 0, 0, 0xa]), new([2, 0, 0, 0, 0, 0xb])];

    private static string ErrName(Error? e) => e is null ? "nil" : e.GetType().Name;

    private static long Ns(MonotonicTime t) => t.Sub(default).Nanoseconds();

    private static string NeighString(NeighborEntry e) => $"{e.Addr}/{e.LinkAddr}/{e.State.String()}/{Ns(e.UpdatedAt)}";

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
        public ChanLink Link = null!;
        public TnEndpoint Ep = null!;
        public NetworkProtocolNumber Num;
        public string? PendingLog;
        public string? PendingEntries;

        /// <summary>Runs immediate timers, then captures the sorted log and the entries Go prints after each op.</summary>
        public void Settle()
        {
            Clock.RunImmediatelyScheduledJobs();
            List<string> log;
            lock (Disp.Mu)
            {
                foreach (string o in Link.Written)
                {
                    Disp.Log.Add("out:" + o);
                }
                Link.Written.Clear();
                log = [.. Disp.Log];
                Disp.Log.Clear();
            }
            log.Sort(StringComparer.Ordinal);
            PendingLog = log.Count > 0 ? string.Join(",", log) : null;
            Error? err = S.Neighbors((NICID)1, Num, out List<NeighborEntry>? entries);
            List<string> es = entries?.Select(NeighString).ToList() ?? [];
            es.Sort(StringComparer.Ordinal);
            PendingEntries = $"{ErrName(err)} {string.Join(",", es)}";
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
            if (fields[0] != "nstack" && fields[0] != "nstats")
            {
                w.Settle();
            }
            return res;
        };

        Replay("stack", "neigh.txt", 9000, new()
        {
            ["nstack"] = Op(f =>
            {
                w.S?.Destroy();
                w.Num = (NetworkProtocolNumber)L(f[1]);
                w.Clock = ManualClock.NewManualClock();
                w.Disp = new NudLog();
                NudLog disp = w.Disp;
                var np = new TnProtocol(w.Num, disp.Line);
                w.S = Stack.New(new Options
                {
                    NetworkProtocols = [_ => np],
                    TransportProtocols = [_ => new TtProtocol()],
                    Clock = w.Clock,
                    RandSource = new SplitMixSource((ulong)L(f[2])),
                    SecureRNG = new MemoryStream(new byte[64]),
                    NUDDisp = disp,
                });
                w.Link = new ChanLink(new LinkAddress([2, 0, 0, 0, 0, 1]), LinkEndpointCapabilities.CapabilityResolutionRequired);
                Assert.Null(w.S.CreateNIC((NICID)1, w.Link));
                Assert.Null(w.S.AddProtocolAddress((NICID)1, new ProtocolAddress { Protocol = w.Num, AddressWithPrefix = new AddressWithPrefix(Address.AddrFrom4(10, 0, 0, 1), 24) }, default));
                w.S.SetRouteTable(
                [
                    new TcpipRoute { Destination = new AddressWithPrefix(Address.AddrFrom4(10, 0, 0, 0), 24).Subnet(), NIC = (NICID)1 },
                    new TcpipRoute { Destination = new AddressWithPrefix(Address.AddrFrom4(0, 0, 0, 0), 0).Subnet(), Gateway = NeighAddrs[3], NIC = (NICID)1 },
                ]);
                w.Ep = np.Eps[0];
                return "ok";
            }),
            ["nwrite"] = Op(f =>
            {
                Error? err = w.S.FindRoute(0, default, NeighAddrs[L(f[1])], w.Num, false, out StackRoute? rt);
                if (err is not null)
                {
                    return ErrName(err);
                }
                PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions
                {
                    ReserveHeaderBytes = TestNet.TnHdrLen + TestNet.TtHdrLen,
                    Payload = Gvx.Buffer.MakeWithData(Unhex(f[2])),
                });
                Span<byte> th = pkt.TransportHeader().Push(TestNet.TtHdrLen);
                BinaryPrimitives.WriteUInt16BigEndian(th, 4000);
                BinaryPrimitives.WriteUInt16BigEndian(th[2..], 80);
                Error? werr = rt!.WritePacket(new NetworkHeaderParams { Protocol = TestNet.TtProto, TTL = 64 }, pkt);
                pkt.DecRef();
                string res = $"{ErrName(werr)} {B(rt.IsResolutionRequired())} {rt.RemoteLinkAddress()}";
                rt.Release();
                return res;
            }),
            ["nget"] = Op(f =>
            {
                Address a = NeighAddrs[L(f[1])];
                return ErrName(w.S.GetLinkAddress((NICID)1, a, default, w.Num, res => w.Disp.Line($"res:{a}:{res.LinkAddress}:{ErrName(res.Err)}")));
            }),
            ["nprobe"] = Op(f => ErrName(w.Ep.Nic.HandleNeighborProbe(w.Num, NeighAddrs[L(f[1])], NeighLinks[L(f[2])]))),
            ["nconfirm"] = Op(f => ErrName(w.Ep.Nic.HandleNeighborConfirmation(w.Num, NeighAddrs[L(f[1])], NeighLinks[L(f[2])],
                new ReachabilityConfirmationFlags { Solicited = Bool(f[3]), Override = Bool(f[4]), IsRouter = Bool(f[5]) }))),
            ["nstatic"] = Op(f => ErrName(w.S.AddStaticNeighbor((NICID)1, w.Num, NeighAddrs[L(f[1])], NeighLinks[L(f[2])]))),
            ["nremove"] = Op(f => ErrName(w.S.RemoveNeighbor((NICID)1, w.Num, NeighAddrs[L(f[1])]))),
            ["nclear"] = Op(_ => ErrName(w.S.ClearNeighbors((NICID)1, w.Num))),
            ["nadvance"] = Op(f =>
            {
                w.Clock.Advance(new Duration(L(f[1])));
                return "ok";
            }),
            ["nreach"] = Op(f =>
            {
                Error? err = w.S.FindRoute(0, default, NeighAddrs[L(f[1])], w.Num, false, out StackRoute? rt);
                if (err is null)
                {
                    rt!.ConfirmReachable();
                    rt.Release();
                }
                return ErrName(err);
            }),
            ["ncfg"] = Op(f =>
            {
                Error? err = w.S.NUDConfigurations((NICID)1, w.Num, out NUDConfigurations c);
                if (err is null)
                {
                    c.MaxMulticastProbes = (uint)L(f[1]);
                    c.MaxUnicastProbes = (uint)L(f[2]);
                    c.RetransmitTimer = new Duration(L(f[3]));
                    err = w.S.SetNUDConfigurations((NICID)1, w.Num, c);
                }
                Error? gerr = w.S.SetNeighborGCThresholds(w.Num, new NeighborGCThresholds { Thresh1 = 1, Thresh2 = (int)L(f[4]), Thresh3 = (int)L(f[5]) });
                return $"{ErrName(err)} {ErrName(gerr)}";
            }),
            ["nlog"] = _ =>
            {
                string? s = w.PendingLog;
                w.PendingLog = null;
                return s ?? "<no log>";
            },
            ["nentries"] = _ => w.PendingEntries ?? "<no entries>",
            ["nstats"] = Op(_ =>
            {
                Stats st = w.S.Stats();
                return $"{st.IP.OutgoingPacketErrors.Value()} {st.NICs.Neighbor.UnreachableEntryLookups.Value()} {st.NICs.Neighbor.DroppedConfirmationForNoninitiatedNeighbor.Value()} {st.NICs.Neighbor.DroppedInvalidLinkAddressConfirmations.Value()}";
            }),
        });
    }
}
