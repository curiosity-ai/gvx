// Replays tests/golden/cpubandwidth/budget.txt (oracle/golden_cpubandwidth.go):
// random scenarios that drive the CPU budget of
// pkg/sentry/kernel/cpu_bandwidth_xplat.go on a fake clock.

using System.Globalization;
using System.Text;
using Gvx.Sentry.Kernel;

namespace Gvx.Tests;

public sealed class CpuBandwidthGoldenTests
{
    /// <summary>The fake clock of the oracle: due timers fire in deadline order, the earliest armed first.</summary>
    internal sealed class FakeClock : BandwidthClock
    {
        private sealed class Timer(long at, Action f)
        {
            public readonly long At = at;
            public readonly Action F = f;
            public bool Stopped;
        }

        private readonly List<Timer> _timers = [];
        public long NowNS = 1000;

        public override long Now() => NowNS;

        public override Action After(long d, Action f)
        {
            var t = new Timer(NowNS + d, f);
            _timers.Add(t);
            return () => t.Stopped = true;
        }

        public void Advance(long d)
        {
            long target = NowNS + d;
            while (true)
            {
                Timer? next = null;
                foreach (var t in _timers)
                {
                    if (!t.Stopped && t.At <= target && (next is null || t.At < next.At))
                    {
                        next = t;
                    }
                }
                if (next is null)
                {
                    break;
                }
                NowNS = Math.Max(NowNS, next.At);
                next.Stopped = true;
                next.F();
            }
            NowNS = target;
            _timers.RemoveAll(t => t.Stopped);
        }

        public string Pending()
        {
            var sb = new StringBuilder("[");
            bool first = true;
            foreach (var t in _timers)
            {
                if (!t.Stopped)
                {
                    sb.Append(first ? "" : " ").Append((t.At - NowNS).ToString(CultureInfo.InvariantCulture));
                    first = false;
                }
            }
            return sb.Append(']').ToString();
        }
    }

    private static readonly int[] s_parents = [-1, 0, 0, 1];

    private static string B(bool v) => v ? "true" : "false";

    private static void Dump(List<string> output, FakeClock clk, CpuBandwidthCounters c, CPUBandwidth[] nodes)
    {
        for (int i = 0; i < nodes.Length; i++)
        {
            var b = nodes[i];
            var s = b.Stats();
            var (np, nt, tns) = b.RawCountersForTest;
            output.Add(string.Create(CultureInfo.InvariantCulture,
                $" n{i} q={b.QuotaNSForTest} p={b.PeriodNSForTest} thr={B(b.ThrottledFlagForTest)} rem={b.RemainingNSForTest} end={b.PeriodEndForTest - clk.NowNS} ch={B(b.ChargedForTest)} np={np} nt={nt} tns={tns} chain={B(b.Throttled())} st={s.Periods}/{s.Throttled}/{s.ThrottledTime}"));
        }
        output.Add(string.Create(CultureInfo.InvariantCulture,
            $" k limited={c.Limited.Load()} throttled={c.Throttled.Load()} gen={c.Generation.Load()} timers={clk.Pending()}"));
    }

    /// <summary>
    /// The charges of the CPU clock ticker allocate nothing: a tick of eight
    /// tasks in a limited cgroup and its limited parent, and a refill.
    /// </summary>
    [Fact]
    public void ChargeAllocatesNothing()
    {
        var clk = new FakeClock();
        var counters = new CpuBandwidthCounters();
        var parent = new CPUBandwidth(null, clk);
        var child = new CPUBandwidth(parent, clk);
        parent.SetLimitsWith(counters, 400_000_000, 100_000_000);
        child.SetLimitsWith(counters, 200_000_000, 100_000_000);
        var runs = new List<BandwidthRun>(64);
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                clk.NowNS += 10_000_000;
                runs.Clear();
                for (int j = 0; j < 8; j++)
                {
                    CPUBandwidth.AppendBandwidthRuns(runs, child, clk.NowNS - 10_000_000, 1_000_000);
                }
                CPUBandwidth.ChargeBandwidthRuns(clk.NowNS, runs);
            }
        });
        Assert.Equal(0, bytes);
        Assert.False(child.Throttled());
    }

    [Fact]
    public void BudgetMatchesGo()
    {
        string[] golden = Golden.Lines("cpubandwidth", "budget.txt");
        var output = new List<string>();
        FakeClock? clk = null;
        CpuBandwidthCounters? counters = null;
        CPUBandwidth[] nodes = [];
        var runs = new List<BandwidthRun>();
        static long L(string s) => long.Parse(s, CultureInfo.InvariantCulture);
        for (int li = 0; li < golden.Length; li++)
        {
            string line = golden[li];
            if (line.StartsWith(' '))
            {
                continue;
            }
            output.Add(line);
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "#":
                {
                    clk = new FakeClock();
                    counters = new CpuBandwidthCounters();
                    // The node count is the number of state lines after the first operation.
                    int n = 0;
                    for (int j = li + 2; j < golden.Length && golden[j].StartsWith(" n", StringComparison.Ordinal); j++)
                    {
                        n++;
                    }
                    nodes = new CPUBandwidth[n];
                    for (int i = 0; i < n; i++)
                    {
                        nodes[i] = new CPUBandwidth(s_parents[i] >= 0 ? nodes[s_parents[i]] : null, clk);
                    }
                    continue;
                }
                case "limit":
                    nodes[int.Parse(f[1], CultureInfo.InvariantCulture)].SetLimitsWith(counters, L(f[2]), L(f[3]));
                    break;
                case "charge":
                    runs.Clear();
                    for (int j = 1; j < f.Length; j++)
                    {
                        string[] r = f[j].Split(':');
                        CPUBandwidth.AppendBandwidthRuns(runs, nodes[int.Parse(r[0], CultureInfo.InvariantCulture)], clk!.NowNS + L(r[1]), L(r[2]));
                    }
                    CPUBandwidth.ChargeBandwidthRuns(clk!.NowNS, runs);
                    break;
                case "advance":
                    clk!.Advance(L(f[1]));
                    break;
                case "query":
                {
                    int i = int.Parse(f[1], CultureInfo.InvariantCulture);
                    bool lim = nodes[i].Limit(out long q, out long p);
                    output[^1] = string.Create(CultureInfo.InvariantCulture, $"query {i} = {q} {p} {B(lim)}");
                    break;
                }
                case "unlimit":
                    foreach (var b in nodes)
                    {
                        b.SetLimitsWith(counters, -1, 100_000_000);
                    }
                    break;
                default:
                    throw new InvalidOperationException($"unknown op {line}");
            }
            Dump(output, clk!, counters!, nodes);
        }
        GoldenAssert.Lines(golden, output);
    }
}
