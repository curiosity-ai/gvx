// Differential tests for math/rand.Rand (Gvx.MathRand.GoRand) and the NUD
// configuration and state of pkg/tcpip/stack, replaying tests/golden/stack/nud.txt.

using Gvx.MathRand;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Stack;
using Gvx.Time;
using static Gvx.Tests.TcpipGolden;

namespace Gvx.Tests;

/// <summary>The splitMixSource of oracle/golden_stack_nud.go.</summary>
internal sealed class SplitMixSource(ulong s) : ISource
{
    private ulong _s = s;

    public void Seed(long seed) => _s = (ulong)seed;

    public long Int63()
    {
        _s += 0x9e3779b97f4a7c15;
        ulong z = _s;
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9;
        z = (z ^ (z >> 27)) * 0x94d049bb133111eb;
        return (long)((z ^ (z >> 31)) >> 1);
    }
}

public class StackNudTests
{
    private static string Cfg(NUDConfigurations c) =>
        $"{c.BaseReachableTime.Nanoseconds()}/{B(c.LearnBaseReachableTime)}/{GoG(c.MinRandomFactor, true)}/{GoG(c.MaxRandomFactor, true)}/"
        + $"{c.RetransmitTimer.Nanoseconds()}/{B(c.LearnRetransmitTimer)}/{c.DelayFirstProbeTime.Nanoseconds()}/{c.MaxMulticastProbes}/"
        + $"{c.MaxUnicastProbes}/{c.MaxAnycastDelayTime.Nanoseconds()}/{c.MaxReachabilityConfirmations}";

    private static float F(string s) => float.Parse(s, System.Globalization.CultureInfo.InvariantCulture);

    private static NUDConfigurations ParseCfg(string spec)
    {
        string[] p = spec.Split('/');
        return new NUDConfigurations
        {
            BaseReachableTime = new Duration(L(p[0])),
            LearnBaseReachableTime = Bool(p[1]),
            MinRandomFactor = F(p[2]),
            MaxRandomFactor = F(p[3]),
            RetransmitTimer = new Duration(L(p[4])),
            LearnRetransmitTimer = Bool(p[5]),
            DelayFirstProbeTime = new Duration(L(p[6])),
            MaxMulticastProbes = (uint)L(p[7]),
            MaxUnicastProbes = (uint)L(p[8]),
            MaxAnycastDelayTime = new Duration(L(p[9])),
            MaxReachabilityConfirmations = (uint)L(p[10]),
        };
    }

    [Fact]
    public void Golden()
    {
        Replay("stack", "nud.txt", 250, new()
        {
            ["nuddefault"] = _ => Cfg(NUDConfigurations.DefaultNUDConfigurations()),
            ["nudreset"] = f =>
            {
                NUDConfigurations c = ParseCfg(f[1]);
                c.ResetInvalidFields();
                return Cfg(c);
            },
            ["nudstate"] = f =>
            {
                ManualClock clock = ManualClock.NewManualClock();
                NUDConfigurations c = NUDConfigurations.DefaultNUDConfigurations();
                NUDState s = NUDState.NewNUDState(c, clock, new GoRand(new SplitMixSource((ulong)L(f[1]))));
                var outs = new List<string>();
                foreach (string op in f[2].Split(','))
                {
                    string[] p = op.Split(':');
                    if (p[0] == "adv")
                    {
                        clock.Advance(new Duration(L(p[1])));
                    }
                    else if (p[0] == "cfg")
                    {
                        c.BaseReachableTime = new Duration(L(p[1]));
                        c.MinRandomFactor = F(p[2]);
                        c.MaxRandomFactor = F(p[3]);
                        s.SetConfig(c);
                    }
                    outs.Add(s.ReachableTime().Nanoseconds().ToString(System.Globalization.CultureInfo.InvariantCulture));
                }
                return string.Join(",", outs);
            },
        }, skip: ["rand"]);
    }

    [Fact]
    public void GoRandMatchesMathRand()
    {
        int count = 0;
        foreach (string line in Gvx.Tests.Golden.Lines("stack", "nud.txt"))
        {
            if (!line.StartsWith("rand ", StringComparison.Ordinal))
            {
                continue;
            }
            int sep = line.IndexOf(" => ", StringComparison.Ordinal);
            var g = new GoRand(new SplitMixSource((ulong)L(line[5..sep])));
            var got = new List<string>();
            foreach (string item in line[(sep + 4)..].Split(','))
            {
                string[] p = item.Split(':');
                got.Add(p[0] switch
                {
                    "f32" => "f32:" + GoG(g.Float32(), true),
                    "f64" => "f64:" + GoG(g.Float64(), false),
                    "i63n" => $"i63n:{p[1]}:{g.Int63n(L(p[1]))}",
                    "intn" => $"intn:{p[1]}:{g.Intn(L(p[1]))}",
                    "u32" => $"u32:{g.Uint32()}",
                    "u64" => $"u64:{g.Uint64()}",
                    "perm" => $"perm:{p[1]}:{string.Join(".", g.Perm(L(p[1])))}",
                    "shuf" => $"shuf:{p[1]}:{Shuffled(g, L(p[1]))}",
                    _ => throw new FormatException(item),
                });
            }
            Assert.Equal(line[(sep + 4)..], string.Join(",", got));
            count++;
        }
        Assert.True(count >= 50);
    }

    private static string Shuffled(GoRand g, long n)
    {
        var a = new long[n];
        for (int i = 0; i < n; i++)
        {
            a[i] = i;
        }
        g.Shuffle(n, (i, j) => (a[i], a[j]) = (a[j], a[i]));
        return string.Join(".", a);
    }
}
