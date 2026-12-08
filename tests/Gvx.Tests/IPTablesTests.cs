// Differential tests for pkg/tcpip/stack iptables, NAT, and conntrack. They
// replay tests/golden/iptables/check.txt from oracle/golden_iptables.go: the
// same table text, the same packets, and the same hook order.

using System.Globalization;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using Gvx.Time;
using static Gvx.Tests.TcpipGolden;
using StackRoute = Gvx.Tcpip.Stack.Route;

namespace Gvx.Tests;

public class IPTablesTests
{
    [Fact]
    public void Golden()
    {
        IptTest.World? w = null;
        Replay("iptables", "check.txt", 4000, new()
        {
            ["world"] = f =>
            {
                w?.Destroy();
                w = new IptTest.World(ulong.Parse(f[1], CultureInfo.InvariantCulture));
                return w.S.Seed().ToString(CultureInfo.InvariantCulture);
            },
            ["table"] = f =>
            {
                bool v6 = Bool(f[1]);
                var id = (TableID)L(f[2]);
                bool force = Bool(f[3]);
                Table t = IptTest.ParseTable(f[4], v6, w!.Log);
                IPTables it = w.S.IPTables();
                if (force)
                {
                    it.ForceReplaceTable(id, t, v6);
                }
                else
                {
                    it.ReplaceTable(id, t, v6);
                }
                Table got = it.GetTable(id, v6);
                return $"{B(it.Modified())} {got.ValidHooks()} {got.Rules!.Length}";
            },
            ["pkt"] = f => RunPacket(w!, f),
            ["advance"] = f =>
            {
                w!.Clock.Advance(new Duration(L(f[1])));
                return w.S.ConntrackCount().ToString(CultureInfo.InvariantCulture);
            },
            ["entries"] = f =>
            {
                List<ConntrackEntry> es = w!.S.ConntrackEntries();
                string list = es.Count == 0 ? "-" : string.Join(" ", es.Select(IptTest.EntryStr));
                return $"{w.S.ConntrackCount()} {list}";
            },
            ["timeout"] = f =>
            {
                var t = (ConntrackTimeout)L(f[1]);
                w!.S.SetConntrackTimeout(t, new Duration(L(f[2])));
                return w.S.ConntrackTimeout(t).Nanoseconds().ToString(CultureInfo.InvariantCulture);
            },
            ["limit"] = f =>
            {
                long max = L(f[1]);
                w!.S.SetConntrackLimit(max < 0 ? null : ConntrackLimit.NewConntrackLimit((uint)max));
                return w.S.ConntrackCount().ToString(CultureInfo.InvariantCulture);
            },
            ["lookup"] = f =>
            {
                bool del = Bool(f[1]);
                string[] p = f[2].Split('.');
                var t = new ConntrackTuple
                {
                    NetProto = (NetworkProtocolNumber)L(p[0]),
                    TransProto = (TransportProtocolNumber)L(p[1]),
                    Src = Addr(p[2]),
                    Dst = Addr(p[3]),
                    SrcPort = (ushort)L(p[4]),
                    DstPort = (ushort)L(p[5]),
                };
                ConntrackEntry e;
                bool found = del ? w!.S.ConntrackDeleteTuple(t, null, out e) : w!.S.ConntrackLookup(t, out e);
                return $"{B(found)} {IptTest.EntryStr(e)}";
            },
            ["deleteall"] = f =>
            {
                var p = (TransportProtocolNumber)L(f[1]);
                return w!.S.ConntrackDelete(e => e.Original.TransProto == p).ToString(CultureInfo.InvariantCulture);
            },
            ["origdst"] = f =>
            {
                var id = new TransportEndpointID((ushort)L(f[2]), Addr(f[1]), (ushort)L(f[4]), Addr(f[3]));
                Error? err = w!.S.IPTables().OriginalDst(id, IptTest.Proto(Bool(f[5])), (TransportProtocolNumber)L(f[6]), out Address addr, out ushort port);
                return $"{(err is null ? "nil" : err.GetType().Name)} {IptTest.AddrHex(addr)} {port}";
            },
        });
        w?.Destroy();
    }

    private static string RunPacket(IptTest.World w, string[] f)
    {
        string path = f[1];
        int inNIC = (int)L(f[2]), outNIC = (int)L(f[3]), route = (int)L(f[4]);
        bool v6 = Bool(f[5]);
        int nhl = (int)L(f[6]), thl = (int)L(f[7]);
        bool rx = Bool(f[8]), gso = Bool(f[9]);
        byte[] b = Unhex(f[10]);

        IPTables it = w.S.IPTables();
        PacketBuffer pkt = IptTest.MakePacket(b, v6, nhl, thl);
        try
        {
            pkt.RXChecksumValidated = rx;
            if (gso)
            {
                pkt.GSOOptions = new GSO { Type = GSOType.GSOTCPv4, NeedsCsum = true };
            }
            StackRoute? r = route != 0 ? w.Routes[$"{B(v6)}{route}"] : null;
            string inName = $"eth{inNIC - 1}", outName = $"eth{outNIC - 1}";
            w.Log.Clear();
            var res = new List<string>();
            bool ok = true;
            void Step(string name, Func<bool> fn)
            {
                if (!ok)
                {
                    return;
                }
                ok = fn();
                res.Add($"{name}:{B(ok)}:{IptTest.Info(pkt)}");
            }
            switch (path)
            {
                case "in":
                    Step("P", () => it.CheckPrerouting(pkt, w.AddressEP(inNIC, v6), inName));
                    Step("I", () => it.CheckInput(pkt, inName));
                    break;
                case "fwd":
                    Step("P", () => it.CheckPrerouting(pkt, w.AddressEP(inNIC, v6), inName));
                    Step("F", () => it.CheckForward(pkt, inName, outName));
                    Step("O", () => it.CheckPostrouting(pkt, r, w.AddressEP(outNIC, v6), outName));
                    break;
                default:
                    Step("L", () => it.CheckOutput(pkt, r, outName));
                    Step("O", () => it.CheckPostrouting(pkt, r, w.AddressEP(outNIC, v6), outName));
                    break;
            }
            View v = pkt.ToView();
            string outHex = Hx(v.AsSlice());
            v.Release();
            string logs = w.Log.Count == 0 ? "-" : string.Join(",", w.Log);
            return string.Join(" ", res) + " " + outHex + " " + logs;
        }
        finally
        {
            pkt.DecRef();
        }
    }

    [Fact]
    public void AcceptAllAllocatesNothing()
    {
        var b = IptTest.BenchSetup.AcceptAll();
        PacketBuffer pkt = IptTest.MakePacket(b.Bytes, false, b.Nhl, b.Thl);
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                b.Restore(pkt);
                if (!b.RunInOn(pkt))
                {
                    throw new InvalidOperationException("dropped");
                }
            }
        });
        pkt.DecRef();
        b.W.Destroy();
        Assert.Equal(0, bytes);
    }

    [Fact]
    public void NATForwardAllocatesNothing()
    {
        var b = IptTest.BenchSetup.Nat();
        PacketBuffer pkt = IptTest.MakePacket(b.Bytes, false, b.Nhl, b.Thl);
        bool ok = true;
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                b.Restore(pkt);
                ok &= b.RunFwdOn(pkt);
            }
        });
        // The packet was DNATed and masqueraded.
        View v = pkt.ToView();
        string hex = Hx(v.AsSlice());
        v.Release();
        pkt.DecRef();
        b.W.Destroy();
        Assert.True(ok);
        Assert.Equal(0, bytes);
        Assert.Contains("c0a801010a000003", hex, StringComparison.Ordinal);
    }

    [Fact]
    public void DefaultTablesSkipHooks()
    {
        var w = new IptTest.World(3);
        IPTables it = w.S.IPTables();
        Table t = it.GetTable(TableID.NATID, true);
        it.ReplaceTable(TableID.NATID, t, true);
        Assert.False(it.Modified());
        (byte[] p, int nhl, int thl) = IptTest.BuildV4(Gvx.Tcpip.Header.Header.UDPProtocolNumber, IptTest.V4Remotes[0], IptTest.V4Locals[0], 1, 2, default, 0, 0, 3);
        PacketBuffer pkt = IptTest.MakePacket(p, false, nhl, thl);
        Assert.True(it.CheckPrerouting(pkt, null, "eth0"));
        Assert.False(pkt.IsConnTrackConfigured());
        Assert.Equal(0, w.S.ConntrackCount());
        pkt.DecRef();
        it.ForceReplaceTable(TableID.NATID, t, true);
        Assert.True(it.Modified());
        w.Destroy();
    }
}
