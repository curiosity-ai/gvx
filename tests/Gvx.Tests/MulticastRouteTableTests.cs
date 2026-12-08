// Differential tests for pkg/tcpip/network/internal/multicast, replaying
// tests/golden/multicast/routetable.txt from oracle/multicastshadow.

using Gvx.Errors;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Network.Internal.Multicast;
using Gvx.Tcpip.Stack;
using Gvx.Time;
using static Gvx.Tests.TcpipGolden;

namespace Gvx.Tests;

public class MulticastRouteTableTests
{
    private static readonly UnicastSourceAndMulticastDestination[] Keys =
    [
        new(Address.AddrFrom4(10, 0, 0, 1), Address.AddrFrom4(224, 0, 1, 1)),
        new(Address.AddrFrom4(10, 0, 0, 2), Address.AddrFrom4(224, 0, 1, 1)),
        new(Address.AddrFrom4(10, 0, 0, 1), Address.AddrFrom4(239, 1, 2, 3)),
    ];

    private static string RouteString(InstalledRoute r)
    {
        string outs = string.Join(",", r.MulticastRoute.OutgoingInterfaces.Select(o => $"{(int)o.ID}:{o.MinTTL}"));
        return $"{(int)r.MulticastRoute.ExpectedInputInterface}[{outs}]@{r.LastUsedTimestamp().Sub(default).Nanoseconds()}";
    }

    private static string GoErr(GoError? e) => e is null ? "<nil>" : e.Message;

    [Fact]
    public void Golden()
    {
        RouteTable table = null!;
        ManualClock clock = null!;
        var installed = new Dictionary<long, InstalledRoute>();
        Replay("multicast", "routetable.txt", 4000, new()
        {
            ["mnew"] = f =>
            {
                table?.Close();
                clock = ManualClock.NewManualClock();
                table = new RouteTable();
                installed.Clear();
                Config cfg = Bool(f[2]) ? RouteTable.DefaultConfig(clock) : default;
                cfg.MaxPendingQueueSize = (byte)L(f[1]);
                GoError? err = table.Init(cfg);
                GoError? e2 = table.Init(cfg);
                return $"{GoErr(err)} {GoErr(e2)}";
            },
            ["mget"] = f =>
            {
                PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData([(byte)L(f[2]), (byte)L(f[1])]) });
                bool ok = table.GetRouteOrInsertPending(Keys[L(f[1])], pkt, out GetRouteResult res);
                pkt.DecRef();
                string s = $"{B(ok)} {res.GetRouteResultState}";
                if (res.InstalledRoute is not null)
                {
                    s += " " + RouteString(res.InstalledRoute);
                }
                return s;
            },
            ["madd"] = f =>
            {
                long ki = L(f[1]);
                MulticastRouteOutgoingInterface[] outs = f[3] == "-"
                    ? []
                    : [.. f[3].Split(',').Select(p => p.Split('.')).Select(p => new MulticastRouteOutgoingInterface((NICID)L(p[0]), (byte)L(p[1])))];
                InstalledRoute route = table.NewInstalledRoute(new MulticastRoute { ExpectedInputInterface = (NICID)L(f[2]), OutgoingInterfaces = outs });
                installed[ki] = route;
                List<PacketBuffer>? pkts = table.AddInstalledRoute(Keys[ki], route);
                var ps = new List<string>();
                foreach (PacketBuffer p in pkts ?? [])
                {
                    ps.Add(Hx(p.Data().AsRange().ToSlice()));
                    p.DecRef();
                }
                return $"{RouteString(route)} ; {string.Join(",", ps)}";
            },
            ["mremove"] = f => B(table.RemoveInstalledRoute(Keys[L(f[1])])),
            ["mlast"] = f =>
            {
                bool ok = table.GetLastUsedTimestamp(Keys[L(f[1])], out MonotonicTime t);
                return $"{t.Sub(default).Nanoseconds()} {B(ok)}";
            },
            ["madvance"] = f =>
            {
                clock.Advance(new Duration(L(f[1])));
                long back = L(f[3]);
                if (back < 0)
                {
                    return "ok";
                }
                InstalledRoute route = installed[L(f[2])];
                route.SetLastUsedTimestamp(clock.NowMonotonic().Add(new Duration(-back)));
                return RouteString(route);
            },
            ["mremoveall"] = _ =>
            {
                table.RemoveAllInstalledRoutes();
                return "ok";
            },
            ["mnop"] = _ => "ok",
        });
        table?.Close();
    }
}
