using System.Reflection;
using Gvx.Errors;
using Gvx.Tcpip;
using Gvx.Time;
using static Gvx.Tests.TcpipGolden;
using SeqSize = Gvx.Tcpip.Seqnum.Size;
using SeqValue = Gvx.Tcpip.Seqnum.Value;

namespace Gvx.Tests;

/// <summary>Replays tests/golden/tcpip/{address,misc,stats}.txt produced by pkg/tcpip.</summary>
public sealed class TcpipGoldenTests
{
    private static Subnet MustSubnet(string a, string m)
    {
        GoError? err = Subnet.NewSubnet(Addr(a), AddressMask.MaskFromBytes(Unhex(m)), out Subnet s);
        Assert.Null(err);
        return s;
    }

    [Fact]
    public void Address()
    {
        Replay("address.txt", 2000, new()
        {
            ["addr"] = f =>
            {
                Address a = Addr(f[1]);
                return $"{Q(a.ToString())} {a.BitLen()} {B(a.Unspecified())} {Hx(a.To4().AsSlice())} {Q(a.WithPrefix().ToString())}";
            },
            ["match"] = f =>
            {
                Address a = Addr(f[1]), b = Addr(f[2]);
                return $"{a.MatchingPrefix(b)} {B(a.Equal(b))}";
            },
            ["mask"] = f =>
            {
                AddressMask m = AddressMask.MaskFromBytes(Unhex(f[1]));
                return $"{Q(m.ToString())} {m.Prefix()} {m.BitLen()} {m.Len()}";
            },
            ["subnet"] = f =>
            {
                GoError? err = Subnet.NewSubnet(Addr(f[1]), AddressMask.MaskFromBytes(Unhex(f[2])), out Subnet s);
                if (err is not null)
                {
                    return $"err {Q(err.Message)}";
                }
                (int ones, int zeros) = s.Bits();
                return $"ok {Q(s.ToString())} {Q(s.ID().ToString())} {ones} {zeros} {s.Prefix()} {Q(s.Mask().ToString())} {Q(s.Broadcast().ToString())}";
            },
            ["contains"] = f =>
            {
                Subnet s = MustSubnet(f[1], f[2]);
                Address x = Addr(f[3]);
                return $"{B(s.Contains(x))} {B(s.IsBroadcast(x))}";
            },
            ["awp"] = f =>
            {
                var awp = new AddressWithPrefix(Addr(f[1]), (int)L(f[2]));
                return $"{Q(awp.ToString())} {Q(awp.Subnet().ToString())}";
            },
            ["mac"] = f =>
            {
                GoError? err = LinkAddress.ParseMACAddress(Ascii(Unhex(f[1])), out LinkAddress a);
                return err is not null ? $"err {Q(err.Message)}" : $"ok {Q(a.ToString())}";
            },
            ["link"] = f => Q(new LinkAddress(Unhex(f[1])).ToString()),
            ["route"] = f =>
            {
                var r = new Route { Destination = MustSubnet(f[1], f[2]), Gateway = Addr(f[3]), NIC = (NICID)L(f[4]) };
                return Q(r.ToString());
            },
            ["rattr"] = f =>
            {
                var a = new RouteAttrs { Table = (uint)L(f[1]), Scope = (byte)L(f[2]), ScopeSet = Bool(f[3]), Type = (RouteType)L(f[4]) };
                bool gw = Bool(f[5]);
                return $"{a.TableID()} {a.EffectiveScope(gw)} {(long)a.RouteType()} {B(a.RouteType().IsReject())}";
            },
        });
    }

    [Fact]
    public void Misc()
    {
        var filter = new ICMPv6Filter();
        Replay("misc.txt", 700, new()
        {
            ["dur"] = f => new Duration(L(f[1])).ToString(),
            ["mono"] = f =>
            {
                MonotonicTime a = MonotonicTime.FromNanoseconds(L(f[1])), b = MonotonicTime.FromNanoseconds(L(f[2]));
                var d = new Duration(L(f[3]));
                return $"{B(a.Before(b))} {B(a.After(b))} {a.Add(d)} {a.Sub(b).Nanoseconds()} {a.Milliseconds()} {MonotonicTime.MonotonicTimeInfinite()}";
            },
            ["seq"] = f =>
            {
                var a = (SeqValue)(uint)U(f[1]);
                var b = (SeqValue)(uint)U(f[2]);
                var c = (SeqValue)(uint)U(f[3]);
                var s = (SeqSize)(uint)U(f[4]);
                SeqValue u = a;
                Gvx.Tcpip.Seqnum.ValueExtensions.UpdateForward(ref u, s);
                return $"{B(a.LessThan(b))} {B(a.LessThanEq(b))} {B(a.InRange(b, c))} {B(a.InWindow(b, s))} {a.Add(s)} {a.Size(b)} {u}";
            },
            ["err"] = f =>
            {
                Type t = typeof(Error).Assembly.GetType("Gvx.Tcpip." + f[1], throwOnError: true)!;
                var e = (Error)t.GetField("Instance", BindingFlags.Public | BindingFlags.Static)!.GetValue(null)!;
                return $"{Q(e.ToString())} {B(e.IgnoreStats())}";
            },
            ["errno"] = f => Tcpip.Tcpip.TranslateErrno((Errno)L(f[1])).GetType().Name,
            ["icmp6filter"] = f =>
            {
                int t = (int)L(f[2]);
                filter.DenyType[t / 32] = Convert.ToUInt32(f[1], 16);
                return B(filter.ShouldDeny((byte)t));
            },
        });
    }

    private static void Walk(List<string> lines, string prefix, Type t)
    {
        foreach (FieldInfo fi in t.GetFields(BindingFlags.Public | BindingFlags.Instance).OrderBy(x => x.MetadataToken))
        {
            string p = prefix + "." + fi.Name;
            Type ft = fi.FieldType;
            if (ft == typeof(StatCounter))
            {
                lines.Add($"{p} counter");
            }
            else if (ft == typeof(IntegralStatCounterMap))
            {
                lines.Add($"{p} map");
            }
            else if (ft.Namespace == "Gvx.Tcpip" && !ft.IsEnum)
            {
                lines.Add($"{p} struct");
                Walk(lines, p, ft);
            }
            else
            {
                lines.Add($"{p} other {ft}");
            }
        }
    }

    [Fact]
    public void StatsFieldTreeMatchesGo()
    {
        var lines = new List<string>();
        Walk(lines, "Stats", typeof(Stats));
        Walk(lines, "TransportEndpointStats", typeof(TransportEndpointStats));
        Assert.Equal(Golden.Lines("tcpip", "stats.txt"), lines);
    }

    private static int CountNulls(object o)
    {
        int nulls = 0;
        foreach (FieldInfo fi in o.GetType().GetFields(BindingFlags.Public | BindingFlags.Instance))
        {
            object? v = fi.GetValue(o);
            if (v is null)
            {
                nulls++;
            }
            else if (v is not StatCounter && v is not IntegralStatCounterMap && fi.FieldType.Namespace == "Gvx.Tcpip")
            {
                nulls += CountNulls(v);
            }
        }
        return nulls;
    }

    [Fact]
    public void FillInAllocatesEveryCounter()
    {
        Stats s = default;
        Assert.True(CountNulls(s) > 100);
        Stats filled = s.FillIn();
        Assert.Equal(0, CountNulls(filled));
        Assert.Equal(0, CountNulls(new TransportEndpointStats()));
    }

    [Fact]
    public void TransportEndpointStatsCloneAddsValues()
    {
        var src = new TransportEndpointStats();
        src.PacketsReceived.IncrementBy(3);
        src.ReceiveErrors.ChecksumErrors.Increment();
        var dst = new TransportEndpointStats();
        dst.PacketsReceived.Increment();
        src.Clone(dst);
        Assert.Equal(4UL, dst.PacketsReceived.Value());
        Assert.Equal(1UL, dst.ReceiveErrors.ChecksumErrors.Value());
    }
}
