using BenchmarkDotNet.Attributes;
using Gvx.Segment;

namespace Gvx.Benchmarks;

// Twin of oracle/bench_segment_test.go: the unwaste_set.go parameters
// (uint64 keys, minDegree 10, gap tracking) with idMap-style values.

internal readonly struct SegBenchFns : ISetFunctions<ulong, ulong>
{
    public static ulong MinKey => 0;

    public static ulong MaxKey => ulong.MaxValue;

    public static bool TrackGaps => true;

    public static int MinDegree => 10;

    public static void ClearValue(ref ulong value) => value = 0;

    public static bool Merge(Range<ulong> r1, ulong v1, Range<ulong> r2, ulong v2, out ulong merged)
    {
        merged = v1;
        return v1 + r1.Length() == v2;
    }

    public static void Split(Range<ulong> r, ulong v, ulong split, out ulong v1, out ulong v2)
    {
        v1 = v;
        v2 = v + (split - r.Start);
    }
}

[Config(typeof(PortConfig))]
public class SegmentBench
{
    private ulong[] _keys = [];
    private readonly SegmentSet<ulong, ulong, SegBenchFns> _insert = new();
    private readonly SegmentSet<ulong, ulong, SegBenchFns> _find = new();

    [GlobalSetup]
    public void Setup()
    {
        // Same LCG as segBenchKeys.
        _keys = new ulong[1000];
        ulong x = 12345;
        for (int i = 0; i < _keys.Length; i++)
        {
            x = (x * 6364136223846793005) + 1442695040888963407;
            _keys[i] = (x >> 33) % 100000 * 16;
        }
        foreach (ulong k in _keys)
        {
            _find.TryInsertRange(new Range<ulong>(k, k + 8), k * 3);
        }
    }

    [Benchmark(Description = "Segment/Insert")]
    public long Insert()
    {
        foreach (ulong k in _keys)
        {
            _insert.TryInsertRange(new Range<ulong>(k, k + 8), k * 3);
        }
        long n = _insert.CountSegments();
        _insert.RemoveAll();
        return n;
    }

    [Benchmark(Description = "Segment/Find")]
    public ulong Find()
    {
        ulong sum = 0;
        foreach (ulong k in _keys)
        {
            var (seg, gap) = _find.Find(k + 4);
            sum += seg.Ok ? seg.Value : gap.End;
        }
        return sum;
    }
}
