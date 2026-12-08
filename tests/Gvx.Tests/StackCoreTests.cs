// Differential tests for the pkg/tcpip/stack core: NICs, addresses, the route
// table, FindRoute, the transport demuxer, and delivery. The test protocols and
// link endpoint mirror those of oracle/golden_stack_core.go.

using System.Buffers.Binary;
using Gvx.Errors;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Ports;
using Gvx.Tcpip.Stack;
using Gvx.Waiter;
using static Gvx.Tests.TcpipGolden;
using StackRoute = Gvx.Tcpip.Stack.Route;
using TcpipRoute = Gvx.Tcpip.Route;

namespace Gvx.Tests;

public class StackCoreTests
{
    private static readonly Address[] CoreAddrs =
    [
        Address.AddrFrom4(10, 0, 0, 1), Address.AddrFrom4(10, 0, 0, 2), Address.AddrFrom4(10, 0, 1, 1),
        Address.AddrFrom4(192, 168, 1, 5), Address.AddrFrom4(127, 0, 0, 1), Address.AddrFrom4(10, 0, 0, 255),
        default, Address.AddrFrom4(224, 0, 0, 1), Address.AddrFrom4(255, 255, 255, 255), Address.AddrFrom4(8, 8, 8, 8),
    ];

    private static string ErrName(Error? e) => e is null ? "nil" : e.GetType().Name;

    private static string RouteString(StackRoute r)
    {
        RouteInfo f = r.Fields();
        return $"{r.LocalAddress()}>{r.RemoteAddress()}/{r.NextHop()}/{(int)r.OutgoingNIC()}/{(int)r.NICID()}/{(byte)f.Loop}/{B(r.IsOutboundBroadcast())}";
    }

    private sealed class World
    {
        public Stack S = null!;
        public TtProtocol Tp = null!;
        public readonly List<string> Log = [];
        public readonly Dictionary<NICID, ChanLink> Links = [];
        public readonly Dictionary<long, TtEndpoint> Eps = [];
        public readonly Dictionary<long, (TransportEndpointID Id, Flags Flags, NICID Dev)> Regs = [];

        public bool Pending() => Log.Count > 0 || Links.Values.Any(l => l.Written.Count > 0);
    }

    [Fact]
    public void Golden()
    {
        var w = new World();
        TcpipGolden.Handler Op(Func<string[], string> f) => fields => w.Pending() ? "<output Go did not produce>" : f(fields);

        Replay("stack", "core.txt", 4000, new()
        {
            ["stack"] = Op(f =>
            {
                w.S?.Destroy();
                w.Links.Clear();
                w.Eps.Clear();
                w.Regs.Clear();
                w.Tp = new TtProtocol();
                TtProtocol tp = w.Tp;
                w.S = Stack.New(new Options
                {
                    NetworkProtocols = [_ => new TnProtocol()],
                    TransportProtocols = [_ => tp],
                    HandleLocal = Bool(f[1]),
                    Clock = ManualClock.NewManualClock(),
                    RandSource = new SplitMixSource(7),
                    SecureRNG = new MemoryStream(Unhex(f[2])),
                });
                return w.S.Seed().ToString(System.Globalization.CultureInfo.InvariantCulture);
            }),
            ["nic"] = Op(f =>
            {
                var id = (NICID)L(f[1]);
                var l = new ChanLink(new LinkAddress([2, 0, 0, 0, 0, (byte)id]), Bool(f[2]) ? LinkEndpointCapabilities.CapabilityLoopback : 0);
                Error? err = w.S.CreateNICWithOptions(id, l, new NICOptions { Name = $"n{(int)id}", Disabled = Bool(f[3]) });
                if (err is null)
                {
                    w.Links[id] = l;
                }
                return ErrName(err);
            }),
            ["addaddr"] = Op(f => ErrName(w.S.AddProtocolAddress((NICID)L(f[1]),
                new ProtocolAddress { Protocol = TestNet.TnProto, AddressWithPrefix = new AddressWithPrefix(CoreAddrs[L(f[2])], (int)L(f[3])) },
                new AddressProperties { PEB = (PrimaryEndpointBehavior)L(f[4]) }))),
            ["rmaddr"] = Op(f => ErrName(w.S.RemoveAddress((NICID)L(f[1]), CoreAddrs[L(f[2])]))),
            ["routes"] = Op(f =>
            {
                var table = new List<TcpipRoute>();
                if (f[1] != "-")
                {
                    foreach (string spec in f[1].Split(','))
                    {
                        long[] p = spec.Split('.').Select(L).ToArray();
                        var rt = new TcpipRoute
                        {
                            Destination = new AddressWithPrefix(CoreAddrs[p[0]], (int)p[1]).Subnet(),
                            Gateway = CoreAddrs[p[2]],
                            NIC = (NICID)p[3],
                        };
                        rt.RouteAttrs.Metric = (uint)p[4];
                        rt.RouteAttrs.Type = (RouteType)p[5];
                        table.Add(rt);
                    }
                }
                w.S.SetRouteTable(table);
                return string.Join(";", w.S.GetRouteTable().Select(r => r.ToString()));
            }),
            ["route"] = Op(f =>
            {
                Error? err = w.S.FindRoute((NICID)L(f[1]), CoreAddrs[L(f[2])], CoreAddrs[L(f[3])], TestNet.TnProto, Bool(f[4]), out StackRoute? rt);
                if (err is not null)
                {
                    return ErrName(err);
                }
                string res = RouteString(rt!);
                byte[] payload = Unhex(f[5]);
                PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions
                {
                    ReserveHeaderBytes = TestNet.TnHdrLen + TestNet.TtHdrLen,
                    Payload = Gvx.Buffer.MakeWithData(payload),
                });
                Span<byte> th = pkt.TransportHeader().Push(TestNet.TtHdrLen);
                BinaryPrimitives.WriteUInt16BigEndian(th, 4000);
                BinaryPrimitives.WriteUInt16BigEndian(th[2..], (ushort)L(f[6]));
                Error? werr = rt!.WritePacket(new NetworkHeaderParams { Protocol = TestNet.TtProto, TTL = 64 }, pkt);
                pkt.DecRef();
                rt.Release();
                return res + " " + ErrName(werr);
            }),
            ["reg"] = Op(f =>
            {
                long n = L(f[1]);
                var id = new TransportEndpointID((ushort)L(f[2]), CoreAddrs[L(f[3])], (ushort)L(f[4]), CoreAddrs[L(f[5])]);
                var fl = new Flags { MostRecent = Bool(f[6]), LoadBalanced = Bool(f[7]) };
                var dev = (NICID)L(f[8]);
                var ep = new TtEndpoint($"e{n}", w.Log);
                Error? err = w.S.RegisterTransportEndpoint([TestNet.TnProto], TestNet.TtProto, id, ep, fl, dev);
                if (err is null)
                {
                    w.Eps[n] = ep;
                    w.Regs[n] = (id, fl, dev);
                }
                return ErrName(err);
            }),
            ["unreg"] = Op(f =>
            {
                long n = L(f[1]);
                (TransportEndpointID id, Flags fl, NICID dev) = w.Regs[n];
                w.S.UnregisterTransportEndpoint([TestNet.TnProto], TestNet.TtProto, id, w.Eps[n], fl, dev);
                w.Regs.Remove(n);
                return "ok";
            }),
            ["inject"] = Op(f =>
            {
                var id = (NICID)L(f[1]);
                PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(Unhex(f[2])) });
                pkt.NICID = id;
                w.Links[id].Disp?.DeliverNetworkPacket(TestNet.TnProto, pkt);
                pkt.DecRef();
                return w.Tp.Unknown.ToString(System.Globalization.CultureInfo.InvariantCulture);
            }),
            ["nicop"] = Op(f =>
            {
                var id = (NICID)L(f[1]);
                Error? err = L(f[2]) switch
                {
                    0 => w.S.EnableNIC(id),
                    1 => w.S.DisableNIC(id),
                    2 => w.S.SetSpoofing(id, Bool(f[3])),
                    _ => w.S.SetPromiscuousMode(id, true),
                };
                return $"{ErrName(err)} {B(w.S.CheckNIC(id))}";
            }),
            ["query"] = Op(f =>
            {
                var id = (NICID)L(f[1]);
                Address a = CoreAddrs[L(f[2])];
                Error? err = w.S.GetMainNICAddress(id, TestNet.TnProto, out AddressWithPrefix main);
                string prim = string.Join(",", w.S.PrimaryAddresses(id).Select(x => x.AddressWithPrefix.ToString()));
                List<string> perm = w.S.AllAddresses().TryGetValue(id, out List<ProtocolAddress>? pa)
                    ? pa.Select(x => x.AddressWithPrefix.ToString()).ToList()
                    : [];
                perm.Sort(StringComparer.Ordinal);
                return $"{ErrName(err)} {main} {prim} {string.Join(",", perm)} {(int)w.S.CheckLocalAddress(id, TestNet.TnProto, a)} {B(w.S.IsSubnetBroadcast(0, TestNet.TnProto, a))}";
            }),
            ["out"] = f =>
            {
                ChanLink l = w.Links[(NICID)L(f[1])];
                string s = string.Join(",", l.Written);
                l.Written.Clear();
                return s;
            },
            ["rx"] = _ =>
            {
                string s = string.Join(",", w.Log);
                w.Log.Clear();
                return s;
            },
            ["stats"] = Op(_ =>
            {
                NICStats st = w.S.Stats().NICs;
                return $"{st.Rx.Packets.Value()} {st.Rx.Bytes.Value()} {st.Tx.Packets.Value()} {st.Tx.Bytes.Value()} {st.DisabledRx.Packets.Value()} {st.MalformedL4RcvdPackets.Value()}";
            }),
        });
    }
}

public class StackCoreAllocationTests
{
    private sealed class Count : ITransportEndpoint
    {
        public long N;

        public void HandlePacket(TransportEndpointID id, PacketBuffer pkt) => N++;

        public void HandleError(ITransportError err, PacketBuffer pkt)
        {
        }

        public void Abort()
        {
        }

        public void Wait()
        {
        }
    }

    [Fact]
    public void DeliverAndLookupDoNotAllocate()
    {
        Stack s = Stack.New(new Options
        {
            NetworkProtocols = [_ => new TnProtocol()],
            TransportProtocols = [_ => new TtProtocol()],
            Clock = ManualClock.NewManualClock(),
            RandSource = new SplitMixSource(7),
            SecureRNG = new MemoryStream(new byte[64]),
        });
        var link = new ChanLink(new LinkAddress([2, 0, 0, 0, 0, 1]), 0);
        Assert.Null(s.CreateNIC((NICID)1, link));
        Assert.Null(s.AddProtocolAddress((NICID)1, new ProtocolAddress { Protocol = TestNet.TnProto, AddressWithPrefix = new AddressWithPrefix(Address.AddrFrom4(10, 0, 1, 1), 24) }, default));
        var target = new Count();
        var id = new TransportEndpointID(80, Address.AddrFrom4(10, 0, 1, 1), 4000, Address.AddrFrom4(192, 168, 1, 5));
        Assert.Null(s.RegisterTransportEndpoint([TestNet.TnProto], TestNet.TtProto, id, target, default, 0));
        byte[] frame = new byte[TestNet.TnHdrLen + TestNet.TtHdrLen + 8];
        frame[0] = 10;
        frame[2] = 1;
        frame[3] = 1;
        frame[4] = 192;
        frame[5] = 168;
        frame[6] = 1;
        frame[7] = 5;
        frame[8] = (byte)TestNet.TtProto;
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(10), 4000);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(12), 80);

        void Cycle()
        {
            PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(frame) });
            pkt.NICID = (NICID)1;
            link.Disp!.DeliverNetworkPacket(TestNet.TnProto, pkt);
            pkt.DecRef();
            _ = s.FindTransportEndpoint(TestNet.TnProto, TestNet.TtProto, id, (NICID)1);
        }

        for (int i = 0; i < 100; i++)
        {
            Cycle();
        }
        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 1000; i++)
        {
            Cycle();
        }
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.Equal(0, allocated);
        Assert.Equal(1100, target.N);
        s.Destroy();
    }
}
