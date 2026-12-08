using BenchmarkDotNet.Attributes;
using Gvx.Sentry.Time;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_sentrytime_test.go. Each op runs 1024 times per
// invocation, as in Go.

[Config(typeof(PortConfig))]
public class SentryTimeBench
{
    private const int Ops = 1024;

    [Benchmark(Description = "SentryTime/ComputeTime")]
    public long ComputeTime()
    {
        var p = new Parameters(1000, 5_000_000_000, 2_400_000_000);
        long acc = 0;
        for (long i = 0; i < Ops; i++)
        {
            p.ComputeTime(1000 + (i * 977_123), out long v);
            acc += v;
        }
        return acc;
    }

    [Benchmark(Description = "SentryTime/ErrorAdjust")]
    public long ErrorAdjust()
    {
        var prev = new Parameters(1000, 5_000_000_000, 2_400_000_000);
        long acc = 0;
        for (long i = 0; i < Ops; i++)
        {
            var nw = new Parameters(prev.BaseCycles + 2_400_000_000 + i, prev.BaseRef + 1_000_000_000 + (i * 1000), 2_400_000_000 + (ulong)i);
            if (TimeMath.ErrorAdjust(prev, nw, nw.BaseCycles, out Parameters adj, out long e) is not null)
            {
                throw new InvalidOperationException();
            }
            acc += (long)adj.Frequency + e;
        }
        return acc;
    }
}
