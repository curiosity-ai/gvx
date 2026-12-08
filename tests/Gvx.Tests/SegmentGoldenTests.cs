using System.Globalization;
using System.Numerics;
using Gvx.Segment;

namespace Gvx.Tests;

/// <summary>Set functions matching segGapFunctions in oracle/golden_segment.go.</summary>
internal readonly struct GapTestFns : ISetFunctions<ulong, ulong>
{
    public static ulong MinKey => 0;

    public static ulong MaxKey => ulong.MaxValue;

    public static bool TrackGaps => true;

    // unwaste_set.go, the Go instantiation behind the golden data, uses 10.
    public static int MinDegree => 10;

    public static void ClearValue(ref ulong value) => value = 0;

    public static bool Merge(Range<ulong> r1, ulong v1, Range<ulong> r2, ulong v2, out ulong merged)
    {
        merged = v1 + r1.Length() == v2 ? v1 : 0;
        return v1 + r1.Length() == v2;
    }

    public static void Split(Range<ulong> r, ulong v, ulong split, out ulong v1, out ulong v2)
    {
        v1 = v;
        v2 = v + (split - r.Start);
    }
}

/// <summary>Set functions matching segNoFunctions in oracle/golden_segment.go.</summary>
internal readonly struct NoGapTestFns : ISetFunctions<uint, uint>
{
    public static uint MinKey => 0;

    public static uint MaxKey => uint.MaxValue;

    public static void ClearValue(ref uint value)
    {
    }

    public static bool Merge(Range<uint> r1, uint v1, Range<uint> r2, uint v2, out uint merged)
    {
        merged = v1 + r1.Length() == v2 ? v1 : 0;
        return v1 + r1.Length() == v2;
    }

    public static void Split(Range<uint> r, uint v, uint split, out uint v1, out uint v2)
    {
        v1 = v;
        v2 = v + (split - r.Start);
    }
}

/// <summary>Replays tests/golden/segment against <see cref="SegmentSet{TKey, TValue, TFunctions}"/>.</summary>
public sealed class SegmentGoldenTests
{
    [Fact]
    public void GapTrackingSetMatchesGo() => Replay<ulong, GapTestFns>("gap.txt");

    [Fact]
    public void PlainSetMatchesGo() => Replay<uint, NoGapTestFns>("nogap.txt");

    private static void Replay<TKey, TFns>(string file)
        where TKey : unmanaged, IBinaryInteger<TKey>, IUnsignedNumber<TKey>
        where TFns : ISetFunctions<TKey, TKey>
    {
        SegmentSet<TKey, TKey, TFns>? set = null;
        var dump = new List<string>();
        int ops = 0;

        void CheckDump()
        {
            if (dump.Count == 0)
            {
                return;
            }
            string want = string.Join("\n", dump);
            string got = set!.ToString().TrimEnd('\n');
            if (want != "| " + got.Replace("\n", "\n| ", StringComparison.Ordinal))
            {
                Assert.Fail($"dump after op {ops}\nwant\n{want}\ngot\n{got}");
            }
            dump.Clear();
        }

        foreach (string line in Golden.Lines("segment", file))
        {
            if (line.StartsWith("| ", StringComparison.Ordinal))
            {
                dump.Add(line);
                continue;
            }
            CheckDump();
            if (line == "new")
            {
                set = new SegmentSet<TKey, TKey, TFns>();
                continue;
            }
            int arrow = line.IndexOf(" => ", StringComparison.Ordinal);
            string[] head = line[..arrow].Split(' ', StringSplitOptions.RemoveEmptyEntries);
            TKey[] a = [.. head.Skip(1).Select(s => TKey.CreateTruncating(ulong.Parse(s, CultureInfo.InvariantCulture)))];
            string got;
            try
            {
                got = Apply(set!, head[0], a);
            }
            catch (InvalidOperationException e)
            {
                got = "panic " + e.Message;
            }
            string want = line[(arrow + 4)..];
            if (want != got)
            {
                Assert.Fail($"{line[..arrow]}\nwant {want}\n got {got}");
            }
            ops++;
        }
        CheckDump();
        Assert.True(ops > 4000);
    }

    private static string Apply<TKey, TFns>(SegmentSet<TKey, TKey, TFns> s, string op, TKey[] a)
        where TKey : unmanaged, IBinaryInteger<TKey>, IUnsignedNumber<TKey>
        where TFns : ISetFunctions<TKey, TKey>
    {
        Range<TKey> Rg(int i) => new(a[i], a[i + 1]);
        static string Seg(SegmentSet<TKey, TKey, TFns>.Iterator seg) => seg.Ok ? $"{seg.Range}={seg.Value}" : "none";
        static string Gap(SegmentSet<TKey, TKey, TFns>.GapIterator gap) => gap.Ok ? gap.Range.ToString() : "none";
        static string B(bool b) => b ? "true" : "false";
        switch (op)
        {
            case "ins":
                return Seg(s.InsertRange(Rg(0), a[2]));
            case "insnm":
                return Seg(s.InsertWithoutMergingRange(Rg(0), a[2]));
            case "tryins":
                return Seg(s.TryInsertRange(Rg(0), a[2]));
            case "trynm":
                return Seg(s.TryInsertWithoutMergingRange(Rg(0), a[2]));
            case "insgap":
            {
                var gap = s.FindGap(a[0]);
                return gap.Ok ? Seg(s.Insert(gap, Rg(1), a[3])) : "nogap";
            }
            case "rm":
                return Gap(s.RemoveRange(Rg(0)));
            case "rmfull":
                return Gap(s.RemoveFullRange(Rg(0)));
            case "rmseg":
            {
                var seg = s.FindSegment(a[0]);
                return seg.Ok ? Gap(s.Remove(seg)) : "noseg";
            }
            case "iso":
            {
                var seg = s.FindSegment(a[0]);
                return seg.Ok ? Seg(s.Isolate(seg, Rg(1))) : "noseg";
            }
            case "split":
            {
                var seg = s.FindSegment(a[0]);
                if (!seg.Ok)
                {
                    return "noseg";
                }
                var (l, r) = s.Split(seg, a[1]);
                return Seg(l) + " " + Seg(r);
            }
            case "mergeall":
                s.MergeAll();
                return "ok";
            case "mergein":
                s.MergeInsideRange(Rg(0));
                return "ok";
            case "mergeout":
                s.MergeOutsideRange(Rg(0));
                return "ok";
            case "merge2":
            {
                var seg = s.FindSegment(a[0]);
                return seg.Ok && seg.NextSegment().Ok ? Seg(s.Merge(seg, seg.NextSegment())) : "noseg";
            }
            case "mutate":
            {
                var seen = new List<string>();
                TKey d = a[2];
                s.MutateRange(Rg(0), seg =>
                {
                    seen.Add(seg.Range.ToString());
                    seg.ValueRef += d;
                    return seg.Value % TKey.CreateTruncating(7) != TKey.Zero;
                });
                return string.Join(";", seen);
            }
            case "visit":
            {
                var seen = new List<string>();
                s.VisitRange(Rg(0), seg =>
                {
                    seen.Add(Seg(seg));
                    return seen.Count < 5;
                });
                return string.Join(";", seen);
            }
            case "find":
            {
                var (seg, gap) = s.Find(a[0]);
                return Seg(seg) + " " + Gap(gap);
            }
            case "bounds":
                return Seg(s.LowerBoundSegment(a[0])) + " " + Seg(s.UpperBoundSegment(a[0])) + " " +
                    Gap(s.LowerBoundGap(a[0])) + " " + Gap(s.UpperBoundGap(a[0]));
            case "nonempty":
            {
                var seg = s.FindSegment(a[0]);
                if (!seg.Ok)
                {
                    return "noseg";
                }
                var (ps, pg) = seg.PrevNonEmpty();
                var (ns, ng) = seg.NextNonEmpty();
                return $"{Seg(ps)} {Gap(pg)} {Seg(ns)} {Gap(ng)}";
            }
            case "span":
                return $"{s.Span()} {s.SpanRange(Rg(0))} {B(s.IsEmptyRange(Rg(0)))}";
            case "setstart":
            {
                var seg = s.FindSegment(a[0]);
                if (!seg.Ok)
                {
                    return "noseg";
                }
                seg.SetStart(a[1]);
                return Seg(seg);
            }
            case "setend":
            {
                var seg = s.FindSegment(a[0]);
                if (!seg.Ok)
                {
                    return "noseg";
                }
                seg.SetEnd(a[1]);
                return Seg(seg);
            }
            case "large":
            {
                if (!TFns.TrackGaps)
                {
                    try
                    {
                        s.FirstLargeEnoughGap(a[1]);
                        return "ok";
                    }
                    catch (InvalidOperationException e)
                    {
                        return "panic " + e.Message;
                    }
                }
                string parts = $"{Gap(s.FirstLargeEnoughGap(a[1]))} {Gap(s.LastLargeEnoughGap(a[1]))} {Gap(s.LowerBoundLargeEnoughGap(a[0], a[1]))} {Gap(s.UpperBoundLargeEnoughGap(a[0], a[1]))}";
                var chain = new List<string>();
                for (var gap = s.FirstLargeEnoughGap(a[1]); gap.Ok && chain.Count < 6; gap = gap.NextLargeEnoughGap(a[1]))
                {
                    chain.Add(Gap(gap));
                }
                for (var gap = s.LastLargeEnoughGap(a[1]); gap.Ok && chain.Count < 12; gap = gap.PrevLargeEnoughGap(a[1]))
                {
                    chain.Add(Gap(gap));
                }
                return parts + " | " + string.Join(";", chain);
            }
            case "move":
            {
                var s2 = new SegmentSet<TKey, TKey, TFns>();
                s2.MoveFrom(s);
                bool empty = s.IsEmpty();
                s.MoveFrom(s2);
                return $"{B(empty)} {B(s2.IsEmpty())}";
            }
            case "export":
            {
                var fs = s.ExportSlice();
                var s2 = new SegmentSet<TKey, TKey, TFns>();
                s2.ImportSlice(fs);
                return $"{s.CountSegments()} {string.Join(",", fs.Select(f => $"{f.Start}-{f.End}={f.Value}"))}";
            }
            case "clear":
                s.RemoveAll();
                return "ok";
        }
        throw new InvalidDataException("unknown op " + op);
    }

    [Fact]
    public void InsertFindMergeDoNotAllocateOncePopulated()
    {
        var s = new SegmentSet<ulong, ulong, GapTestFns>();
        for (ulong i = 0; i < 1000; i++)
        {
            s.InsertRange(new Range<ulong>(i * 10, (i * 10) + 5), i * 1000);
        }
        long bytes = Alloc.Min(() =>
        {
            for (ulong i = 0; i < 1000; i++)
            {
                var seg = s.FindSegment((i * 10) + 2);
                // Extending into the gap merges with the contiguous mapping,
                // so no node is added; shrinking restores the segment.
                var merged = s.Insert(seg.NextGap(), new Range<ulong>((i * 10) + 5, (i * 10) + 6), (i * 1000) + 5);
                merged.SetEnd((i * 10) + 5);
            }
        });
        Assert.Equal(0, bytes);
        Assert.Equal(1000, s.CountSegments());
    }
}
