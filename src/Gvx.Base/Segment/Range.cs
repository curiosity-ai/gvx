// Port of the range template of pkg/segment (instantiated in Go as, for
// example, pkg/sentry/memmap/file_range.go and
// pkg/sentry/kernel/auth/id_map_range.go).

using System.Numerics;

namespace Gvx.Segment;

/// <summary>A half-open range [Start, End) of unsigned keys.</summary>
public struct Range<TKey> : IEquatable<Range<TKey>>
    where TKey : unmanaged, IBinaryInteger<TKey>, IUnsignedNumber<TKey>
{
    public TKey Start;
    public TKey End;

    public Range(TKey start, TKey end)
    {
        Start = start;
        End = end;
    }

    /// <summary>Reports whether Start is at most End.</summary>
    public readonly bool WellFormed() => Start <= End;

    /// <summary>Returns End - Start, wrapping if the range is malformed, as Go does.</summary>
    public readonly TKey Length() => End - Start;

    /// <summary>Reports whether x is in the range.</summary>
    public readonly bool Contains(TKey x) => Start <= x && x < End;

    /// <summary>Reports whether the ranges share a key.</summary>
    public readonly bool Overlaps(Range<TKey> r2) => Start < r2.End && r2.Start < End;

    /// <summary>Reports whether r2 lies inside this range.</summary>
    public readonly bool IsSupersetOf(Range<TKey> r2) => Start <= r2.Start && End >= r2.End;

    /// <summary>Returns the overlap of the ranges; empty at the larger start if none.</summary>
    public readonly Range<TKey> Intersect(Range<TKey> r2)
    {
        Range<TKey> r = this;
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

    /// <summary>Reports whether splitting at x leaves two non-empty ranges.</summary>
    public readonly bool CanSplitAt(TKey x) => Contains(x) && Start < x;

    public readonly bool Equals(Range<TKey> other) => Start == other.Start && End == other.End;

    public override readonly bool Equals(object? obj) => obj is Range<TKey> r && Equals(r);

    public override readonly int GetHashCode() => HashCode.Combine(Start, End);

    public static bool operator ==(Range<TKey> a, Range<TKey> b) => a.Equals(b);

    public static bool operator !=(Range<TKey> a, Range<TKey> b) => !a.Equals(b);

    /// <summary>Formats the range as Go's %v prints a struct without a String method.</summary>
    public override readonly string ToString() => $"{{{Start} {End}}}";
}
