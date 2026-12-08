// Port of the segment set instantiations of pkg/sentry/pgalloc
// (unwaste_set.go, unfree_set.go, memacct_set.go, evictable_range_set.go)
// plus evictable_range.go and the set functions at the end of pgalloc.go.

using System.Globalization;
using Gvx.Segment;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Usage;

namespace Gvx.Sentry.Pgalloc;

/// <summary>A range of offsets in an evictable memory user (Go: pgalloc.EvictableRange).</summary>
public record struct EvictableRange(ulong Start, ulong End)
{
    public readonly bool WellFormed() => Start <= End;

    public readonly ulong Length() => End - Start;

    public readonly bool Contains(ulong x) => Start <= x && x < End;

    public readonly bool Overlaps(EvictableRange r2) => Start < r2.End && r2.Start < End;

    public readonly bool IsSupersetOf(EvictableRange r2) => Start <= r2.Start && End >= r2.End;

    public readonly EvictableRange Intersect(EvictableRange r2)
    {
        EvictableRange r = this;
        if (r.Start < r2.Start)
        {
            r.Start = r2.Start;
        }
        if (r.End > r2.End)
        {
            r.End = r2.End;
        }
        if (r.End < r.Start)
        {
            r.End = r.Start;
        }
        return r;
    }

    public readonly bool CanSplitAt(ulong x) => Contains(x) && Start < x;

    public override readonly string ToString() => $"{{{Start} {End}}}";

    public static implicit operator Range<ulong>(EvictableRange r) => new(r.Start, r.End);

    public static implicit operator EvictableRange(Range<ulong> r) => new(r.Start, r.End);
}

/// <summary>The value of unwaste sets (Go: unwasteInfo).</summary>
public readonly record struct UnwasteInfo
{
    public override string ToString() => "{}";
}

/// <summary>The value of unfree sets (Go: unfreeInfo).</summary>
public record struct UnfreeInfo(ulong Refs)
{
    public override readonly string ToString() => $"{{{Refs}}}";
}

/// <summary>The value of the memory accounting set (Go: memAcctInfo).</summary>
public record struct MemAcctInfo(MemoryKind Kind, uint MemCgID, bool KnownCommitted, bool WasteOrReleasing, ulong CommitSeq)
{
    public override readonly string ToString() =>
        string.Create(CultureInfo.InvariantCulture, $"{{{(long)Kind} {MemCgID} {(KnownCommitted ? "true" : "false")} {(WasteOrReleasing ? "true" : "false")} {CommitSeq}}}");
}

/// <summary>Set parameters of unwasteSet (minDegree 10, gaps tracked).</summary>
public readonly struct UnwasteSetFunctions : ISetFunctions<ulong, UnwasteInfo>
{
    public static ulong MinKey => 0;

    public static ulong MaxKey => ulong.MaxValue;

    public static int MinDegree => 10;

    public static bool TrackGaps => true;

    public static void ClearValue(ref UnwasteInfo value)
    {
    }

    public static bool Merge(Range<ulong> r1, UnwasteInfo v1, Range<ulong> r2, UnwasteInfo v2, out UnwasteInfo merged)
    {
        merged = v1;
        return true;
    }

    public static void Split(Range<ulong> r, UnwasteInfo v, ulong split, out UnwasteInfo v1, out UnwasteInfo v2) => (v1, v2) = (v, v);

    public static string FormatRange(Range<ulong> r) => ((FileRange)r).ToString();
}

/// <summary>Set parameters of unfreeSet (minDegree 10, gaps tracked).</summary>
public readonly struct UnfreeSetFunctions : ISetFunctions<ulong, UnfreeInfo>
{
    public static ulong MinKey => 0;

    public static ulong MaxKey => ulong.MaxValue;

    public static int MinDegree => 10;

    public static bool TrackGaps => true;

    public static void ClearValue(ref UnfreeInfo value)
    {
    }

    public static bool Merge(Range<ulong> r1, UnfreeInfo v1, Range<ulong> r2, UnfreeInfo v2, out UnfreeInfo merged)
    {
        merged = v1;
        return v1 == v2;
    }

    public static void Split(Range<ulong> r, UnfreeInfo v, ulong split, out UnfreeInfo v1, out UnfreeInfo v2) => (v1, v2) = (v, v);

    public static string FormatRange(Range<ulong> r) => ((FileRange)r).ToString();
}

/// <summary>Set parameters of memAcctSet (minDegree 10, no gap tracking).</summary>
public readonly struct MemAcctSetFunctions : ISetFunctions<ulong, MemAcctInfo>
{
    public static ulong MinKey => 0;

    public static ulong MaxKey => ulong.MaxValue;

    public static int MinDegree => 10;

    public static void ClearValue(ref MemAcctInfo value)
    {
    }

    public static bool Merge(Range<ulong> r1, MemAcctInfo v1, Range<ulong> r2, MemAcctInfo v2, out MemAcctInfo merged)
    {
        merged = v1;
        return v1 == v2;
    }

    public static void Split(Range<ulong> r, MemAcctInfo v, ulong split, out MemAcctInfo v1, out MemAcctInfo v2) => (v1, v2) = (v, v);

    public static string FormatRange(Range<ulong> r) => ((FileRange)r).ToString();
}

/// <summary>The value of evictable range sets (Go: evictableRangeSetValue).</summary>
public readonly record struct EvictableRangeSetValue
{
    public override string ToString() => "{}";
}

/// <summary>Set parameters of evictableRangeSet (minDegree 3).</summary>
public readonly struct EvictableRangeSetFunctions : ISetFunctions<ulong, EvictableRangeSetValue>
{
    public static ulong MinKey => 0;

    public static ulong MaxKey => ulong.MaxValue;

    public static void ClearValue(ref EvictableRangeSetValue value)
    {
    }

    public static bool Merge(Range<ulong> r1, EvictableRangeSetValue v1, Range<ulong> r2, EvictableRangeSetValue v2, out EvictableRangeSetValue merged)
    {
        merged = default;
        return true;
    }

    public static void Split(Range<ulong> r, EvictableRangeSetValue v, ulong split, out EvictableRangeSetValue v1, out EvictableRangeSetValue v2) =>
        (v1, v2) = (default, default);

    public static string FormatRange(Range<ulong> r) => ((EvictableRange)r).ToString();
}
