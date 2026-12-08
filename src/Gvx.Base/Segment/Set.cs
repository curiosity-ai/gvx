// Port of the segment set template of pkg/segment (gVisor's set.go), which
// Go instantiates per use, for example as
// pkg/sentry/kernel/auth/id_map_set.go and pkg/sentry/memmap/mapping_set_impl.go.
// This one generic class replaces every instantiation; TFunctions supplies
// the per-use parameters, including trackGaps.

using System.Numerics;
using System.Runtime.CompilerServices;
using System.Text;

namespace Gvx.Segment;

/// <summary>The parameters of a segment set (Go: the template's Functions type plus trackGaps).</summary>
public interface ISetFunctions<TKey, TValue>
    where TKey : unmanaged, IBinaryInteger<TKey>, IUnsignedNumber<TKey>
{
    /// <summary>The smallest key.</summary>
    static abstract TKey MinKey { get; }

    /// <summary>The largest key (exclusive end of the last gap).</summary>
    static abstract TKey MaxKey { get; }

    /// <summary>
    /// The minimum degree of a B-tree node, between 3 and
    /// <see cref="SegmentSet{TKey, TValue, TFunctions}.MaxSupportedMinDegree"/>.
    /// Go instantiations use 3, 8, or 10.
    /// </summary>
    static virtual int MinDegree => 3;

    /// <summary>Whether the set tracks the largest gap per node, enabling the LargeEnoughGap queries.</summary>
    static virtual bool TrackGaps => false;

    /// <summary>Releases resources held by a value that leaves the set.</summary>
    static abstract void ClearValue(ref TValue value);

    /// <summary>Merges adjacent segments r1 and r2 if possible.</summary>
    static abstract bool Merge(Range<TKey> r1, TValue v1, Range<TKey> r2, TValue v2, out TValue merged);

    /// <summary>Splits the value of r at split into the values of the two halves.</summary>
    static abstract void Split(Range<TKey> r, TValue v, TKey split, out TValue v1, out TValue v2);

    /// <summary>Formats a key range as Go's %v does for this instantiation.</summary>
    static virtual string FormatRange(Range<TKey> r) => r.ToString();

    /// <summary>Formats a value as Go's %v does for this instantiation.</summary>
    static virtual string FormatValue(TValue v) => v?.ToString() ?? "<nil>";
}

/// <summary>Visits segments; return false to stop (Go: func(seg Iterator) bool).</summary>
public interface ISegmentVisitor<TKey, TValue, TFunctions>
    where TKey : unmanaged, IBinaryInteger<TKey>, IUnsignedNumber<TKey>
    where TFunctions : ISetFunctions<TKey, TValue>
{
    bool Visit(SegmentSet<TKey, TValue, TFunctions>.Iterator seg);
}

/// <summary>
/// A B-tree of non-overlapping key ranges with values (Go: segment Set).
/// Not thread-safe. Iterators stay valid until the next mutation.
/// </summary>
public class SegmentSet<TKey, TValue, TFunctions>
    where TKey : unmanaged, IBinaryInteger<TKey>, IUnsignedNumber<TKey>
    where TFunctions : ISetFunctions<TKey, TValue>
{
    /// <summary>The largest supported minimum degree. Node storage is sized for it.</summary>
    public const int MaxSupportedMinDegree = 10;

    private const int Capacity = 2 * MaxSupportedMinDegree;

    // minDegree is the minimum degree of an internal node; maxDegree is twice that.
    private static readonly int MinDegree = CheckDegree(TFunctions.MinDegree);
    private static readonly int MaxDegree = 2 * MinDegree;

    private static int CheckDegree(int d) => d is >= 3 and <= MaxSupportedMinDegree
        ? d
        : throw new InvalidOperationException($"segment set minimum degree {d} is outside [3, {MaxSupportedMinDegree}]");

    private readonly Node _root = new();

    [InlineArray(Capacity - 1)]
    internal struct KeyArray
    {
        private Range<TKey> _e0;
    }

    [InlineArray(Capacity - 1)]
    internal struct ValueArray
    {
        private TValue _e0;
    }

    [InlineArray(Capacity)]
    internal struct ChildArray
    {
        private Node? _e0;
    }

    /// <summary>A B-tree node. A leaf has no children.</summary>
    internal sealed class Node
    {
        public int NrSegments;
        public Node? Parent;
        public int ParentIndex;
        public bool HasChildren;
        public TKey MaxGap;
        public KeyArray Keys;
        public ValueArray Values;
        public ChildArray Children;

        public void Reset()
        {
            NrSegments = 0;
            Parent = null;
            ParentIndex = 0;
            HasChildren = false;
            MaxGap = default;
            Keys = default;
            Values = default;
            Children = default;
        }
    }

    /// <summary>Points to a segment, or is terminal (Go: Iterator).</summary>
    public readonly struct Iterator : IEquatable<Iterator>
    {
        internal readonly Node? N;
        internal readonly int I;

        internal Iterator(Node? n, int i)
        {
            N = n;
            I = i;
        }

        /// <summary>Reports whether the iterator points to a segment.</summary>
        public bool Ok => N is not null;

        public Range<TKey> Range => N!.Keys[I];

        public TKey Start => N!.Keys[I].Start;

        public TKey End => N!.Keys[I].End;

        /// <summary>Sets the range without checking it against its neighbors.</summary>
        public void SetRangeUnchecked(Range<TKey> r) => N!.Keys[I] = r;

        /// <summary>Sets the range; throws if it is empty or overlaps a neighbor, where Go panics.</summary>
        public void SetRange(Range<TKey> r)
        {
            if (r.Length() <= TKey.Zero)
            {
                throw new InvalidOperationException($"invalid segment range {TFunctions.FormatRange(r)}");
            }
            if (PrevSegment() is { Ok: true } prev && r.Start < prev.End)
            {
                throw new InvalidOperationException($"new segment range {TFunctions.FormatRange(r)} overlaps segment range {TFunctions.FormatRange(prev.Range)}");
            }
            if (NextSegment() is { Ok: true } next && r.End > next.Start)
            {
                throw new InvalidOperationException($"new segment range {TFunctions.FormatRange(r)} overlaps segment range {TFunctions.FormatRange(next.Range)}");
            }
            SetRangeUnchecked(r);
        }

        public void SetStartUnchecked(TKey start) => N!.Keys[I].Start = start;

        public void SetStart(TKey start)
        {
            if (start >= End)
            {
                throw new InvalidOperationException($"new start {start} would invalidate segment range {TFunctions.FormatRange(Range)}");
            }
            if (PrevSegment() is { Ok: true } prev && start < prev.End)
            {
                throw new InvalidOperationException($"new start {start} would cause segment range {TFunctions.FormatRange(Range)} to overlap segment range {TFunctions.FormatRange(prev.Range)}");
            }
            SetStartUnchecked(start);
        }

        public void SetEndUnchecked(TKey end) => N!.Keys[I].End = end;

        public void SetEnd(TKey end)
        {
            if (end <= Start)
            {
                throw new InvalidOperationException($"new end {end} would invalidate segment range {TFunctions.FormatRange(Range)}");
            }
            if (NextSegment() is { Ok: true } next && end > next.Start)
            {
                throw new InvalidOperationException($"new end {end} would cause segment range {TFunctions.FormatRange(Range)} to overlap segment range {TFunctions.FormatRange(next.Range)}");
            }
            SetEndUnchecked(end);
        }

        public TValue Value => N!.Values[I];

        /// <summary>Returns a reference to the value (Go: ValuePtr).</summary>
        public ref TValue ValueRef => ref N!.Values[I];

        public void SetValue(TValue val) => N!.Values[I] = val;

        public Iterator PrevSegment()
        {
            Node n = N!;
            if (n.HasChildren)
            {
                return LastSegment(n.Children[I]!);
            }
            if (I > 0)
            {
                return new Iterator(n, I - 1);
            }
            return n.Parent is null ? default : SegmentBeforePosition(n.Parent, n.ParentIndex);
        }

        public Iterator NextSegment()
        {
            Node n = N!;
            if (n.HasChildren)
            {
                return FirstSegment(n.Children[I + 1]!);
            }
            if (I < n.NrSegments - 1)
            {
                return new Iterator(n, I + 1);
            }
            return n.Parent is null ? default : SegmentAfterPosition(n.Parent, n.ParentIndex);
        }

        public GapIterator PrevGap()
        {
            Node n = N!;
            return n.HasChildren ? LastSegment(n.Children[I]!).NextGap() : new GapIterator(n, I);
        }

        public GapIterator NextGap()
        {
            Node n = N!;
            return n.HasChildren ? FirstSegment(n.Children[I + 1]!).PrevGap() : new GapIterator(n, I + 1);
        }

        /// <summary>Returns the adjacent previous segment, or else the gap before this one.</summary>
        public (Iterator Seg, GapIterator Gap) PrevNonEmpty()
        {
            Iterator prev = PrevSegment();
            return prev.Ok && prev.End == Start ? (prev, default) : (default, PrevGap());
        }

        /// <summary>Returns the adjacent next segment, or else the gap after this one.</summary>
        public (Iterator Seg, GapIterator Gap) NextNonEmpty()
        {
            Iterator next = NextSegment();
            return next.Ok && next.Start == End ? (next, default) : (default, NextGap());
        }

        public bool Equals(Iterator other) => ReferenceEquals(N, other.N) && I == other.I;

        public override bool Equals(object? obj) => obj is Iterator o && Equals(o);

        public override int GetHashCode() => HashCode.Combine(N, I);

        public static bool operator ==(Iterator a, Iterator b) => a.Equals(b);

        public static bool operator !=(Iterator a, Iterator b) => !a.Equals(b);
    }

    /// <summary>Points to a gap between segments, or is terminal (Go: GapIterator).</summary>
    public readonly struct GapIterator : IEquatable<GapIterator>
    {
        internal readonly Node? N;
        internal readonly int I;

        internal GapIterator(Node? n, int i)
        {
            N = n;
            I = i;
        }

        public bool Ok => N is not null;

        public Range<TKey> Range => new(Start, End);

        public TKey Start => PrevSegment() is { Ok: true } ps ? ps.End : TFunctions.MinKey;

        public TKey End => NextSegment() is { Ok: true } ns ? ns.Start : TFunctions.MaxKey;

        public bool IsEmpty => Range.Length() == TKey.Zero;

        public Iterator PrevSegment() => SegmentBeforePosition(N!, I);

        public Iterator NextSegment() => SegmentAfterPosition(N!, I);

        public GapIterator PrevGap()
        {
            Iterator seg = PrevSegment();
            return seg.Ok ? seg.PrevGap() : default;
        }

        public GapIterator NextGap()
        {
            Iterator seg = NextSegment();
            return seg.Ok ? seg.NextGap() : default;
        }

        /// <summary>Returns the next gap of at least minSize. Requires TrackGaps.</summary>
        public GapIterator NextLargeEnoughGap(TKey minSize)
        {
            RequireTrackGaps();
            if (N is not null && N.HasChildren && I == N.NrSegments)
            {
                return new GapIterator(NextSegment().N, 0).NextLargeEnoughGapHelper(minSize);
            }
            return NextLargeEnoughGapHelper(minSize);
        }

        private GapIterator NextLargeEnoughGapHelper(TKey minSize)
        {
            Node? n = N;
            int i = I;
            while (true)
            {
                while (n is not null && (n.MaxGap < minSize || (!n.HasChildren && i == n.NrSegments)))
                {
                    (n, i) = (n!.Parent, n!.ParentIndex);
                }
                if (n is null)
                {
                    return default;
                }
                i++;
                while (i <= n.NrSegments)
                {
                    if (n.HasChildren)
                    {
                        GapIterator g = SearchFirstLargeEnoughGap(n.Children[i]!, minSize);
                        if (g.Ok)
                        {
                            return g;
                        }
                    }
                    else if (new GapIterator(n, i).Range.Length() >= minSize)
                    {
                        return new GapIterator(n, i);
                    }
                    i++;
                }
                (n, i) = (n!.Parent, n!.ParentIndex);
                if (n is not null && i == n.NrSegments)
                {
                    (n, i) = (n!.Parent, n!.ParentIndex);
                }
            }
        }

        /// <summary>Returns the previous gap of at least minSize. Requires TrackGaps.</summary>
        public GapIterator PrevLargeEnoughGap(TKey minSize)
        {
            RequireTrackGaps();
            if (N is not null && N.HasChildren && I == 0)
            {
                Node prev = PrevSegment().N!;
                return new GapIterator(prev, prev.NrSegments).PrevLargeEnoughGapHelper(minSize);
            }
            return PrevLargeEnoughGapHelper(minSize);
        }

        private GapIterator PrevLargeEnoughGapHelper(TKey minSize)
        {
            Node? n = N;
            int i = I;
            while (true)
            {
                while (n is not null && (n.MaxGap < minSize || (!n.HasChildren && i == 0)))
                {
                    (n, i) = (n!.Parent, n!.ParentIndex);
                }
                if (n is null)
                {
                    return default;
                }
                i--;
                while (i >= 0)
                {
                    if (n.HasChildren)
                    {
                        GapIterator g = SearchLastLargeEnoughGap(n.Children[i]!, minSize);
                        if (g.Ok)
                        {
                            return g;
                        }
                    }
                    else if (new GapIterator(n, i).Range.Length() >= minSize)
                    {
                        return new GapIterator(n, i);
                    }
                    i--;
                }
                (n, i) = (n!.Parent, n!.ParentIndex);
                if (n is not null && i == 0)
                {
                    (n, i) = (n!.Parent, n!.ParentIndex);
                }
            }
        }

        public bool Equals(GapIterator other) => ReferenceEquals(N, other.N) && I == other.I;

        public override bool Equals(object? obj) => obj is GapIterator o && Equals(o);

        public override int GetHashCode() => HashCode.Combine(N, I);

        public static bool operator ==(GapIterator a, GapIterator b) => a.Equals(b);

        public static bool operator !=(GapIterator a, GapIterator b) => !a.Equals(b);
    }

    /// <summary>A segment in flat form, for export and import (Go: FlatSegment).</summary>
    public readonly record struct FlatSegment(TKey Start, TKey End, TValue Value);

    private static void RequireTrackGaps()
    {
        if (!TFunctions.TrackGaps)
        {
            throw new InvalidOperationException("set is not tracking gaps");
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static InvalidOperationException Panic(string message) => new(message);

    private static string Fr(Range<TKey> r) => TFunctions.FormatRange(r);

    /// <summary>Reports whether the set has no segments.</summary>
    public bool IsEmpty() => _root.NrSegments == 0;

    /// <summary>Reports whether no segment overlaps r.</summary>
    public bool IsEmptyRange(Range<TKey> r)
    {
        if (r.Length() == TKey.Zero)
        {
            return true;
        }
        (_, GapIterator gap) = Find(r.Start);
        return gap.Ok && r.End <= gap.End;
    }

    /// <summary>Returns the total length of all segments.</summary>
    public TKey Span()
    {
        TKey sz = TKey.Zero;
        for (Iterator seg = FirstSegment(); seg.Ok; seg = seg.NextSegment())
        {
            sz += seg.Range.Length();
        }
        return sz;
    }

    /// <summary>Returns the length of the parts of segments inside r.</summary>
    public TKey SpanRange(Range<TKey> r)
    {
        if (r.Length() == TKey.Zero)
        {
            return TKey.Zero;
        }
        TKey sz = TKey.Zero;
        for (Iterator seg = LowerBoundSegment(r.Start); seg.Ok && seg.Start < r.End; seg = seg.NextSegment())
        {
            sz += seg.Range.Intersect(r).Length();
        }
        return sz;
    }

    public Iterator FirstSegment() => _root.NrSegments == 0 ? default : FirstSegment(_root);

    public Iterator LastSegment() => _root.NrSegments == 0 ? default : LastSegment(_root);

    public GapIterator FirstGap()
    {
        Node n = _root;
        while (n.HasChildren)
        {
            n = n.Children[0]!;
        }
        return new GapIterator(n, 0);
    }

    public GapIterator LastGap()
    {
        Node n = _root;
        while (n.HasChildren)
        {
            n = n.Children[n.NrSegments]!;
        }
        return new GapIterator(n, n.NrSegments);
    }

    /// <summary>Returns the segment or gap containing key; exactly one is Ok.</summary>
    public (Iterator Seg, GapIterator Gap) Find(TKey key)
    {
        Node n = _root;
        while (true)
        {
            int lower = 0, upper = n.NrSegments;
            while (lower < upper)
            {
                int i = lower + ((upper - lower) / 2);
                Range<TKey> r = n.Keys[i];
                if (key < r.End)
                {
                    if (key >= r.Start)
                    {
                        return (new Iterator(n, i), default);
                    }
                    upper = i;
                }
                else
                {
                    lower = i + 1;
                }
            }
            if (!n.HasChildren)
            {
                return (default, new GapIterator(n, lower));
            }
            n = n.Children[lower]!;
        }
    }

    public Iterator FindSegment(TKey key) => Find(key).Seg;

    public Iterator LowerBoundSegment(TKey min)
    {
        (Iterator seg, GapIterator gap) = Find(min);
        return seg.Ok ? seg : gap.NextSegment();
    }

    public Iterator UpperBoundSegment(TKey max)
    {
        (Iterator seg, GapIterator gap) = Find(max);
        return seg.Ok ? seg : gap.PrevSegment();
    }

    public GapIterator FindGap(TKey key) => Find(key).Gap;

    public GapIterator LowerBoundGap(TKey min)
    {
        (Iterator seg, GapIterator gap) = Find(min);
        return gap.Ok ? gap : seg.NextGap();
    }

    public GapIterator UpperBoundGap(TKey max)
    {
        (Iterator seg, GapIterator gap) = Find(max);
        return gap.Ok ? gap : seg.PrevGap();
    }

    public GapIterator FirstLargeEnoughGap(TKey minSize)
    {
        RequireTrackGaps();
        GapIterator gap = FirstGap();
        return gap.Range.Length() >= minSize ? gap : gap.NextLargeEnoughGap(minSize);
    }

    public GapIterator LastLargeEnoughGap(TKey minSize)
    {
        RequireTrackGaps();
        GapIterator gap = LastGap();
        return gap.Range.Length() >= minSize ? gap : gap.PrevLargeEnoughGap(minSize);
    }

    public GapIterator LowerBoundLargeEnoughGap(TKey min, TKey minSize)
    {
        RequireTrackGaps();
        GapIterator gap = LowerBoundGap(min);
        return gap.Range.Length() >= minSize ? gap : gap.NextLargeEnoughGap(minSize);
    }

    public GapIterator UpperBoundLargeEnoughGap(TKey max, TKey minSize)
    {
        RequireTrackGaps();
        GapIterator gap = UpperBoundGap(max);
        return gap.Range.Length() >= minSize ? gap : gap.PrevLargeEnoughGap(minSize);
    }

    /// <summary>
    /// Inserts r into gap, merging with neighbors where TFunctions.Merge
    /// allows. Throws if r is empty or overlaps a neighbor, where Go panics.
    /// </summary>
    public Iterator Insert(GapIterator gap, Range<TKey> r, TValue val)
    {
        if (r.Length() <= TKey.Zero)
        {
            throw Panic($"invalid segment range {Fr(r)}");
        }
        Iterator prev = gap.PrevSegment(), next = gap.NextSegment();
        if (prev.Ok && prev.End > r.Start)
        {
            throw Panic($"new segment {Fr(r)} overlaps predecessor {Fr(prev.Range)}");
        }
        if (next.Ok && next.Start < r.End)
        {
            throw Panic($"new segment {Fr(r)} overlaps successor {Fr(next.Range)}");
        }
        if (prev.Ok && prev.End == r.Start && TFunctions.Merge(prev.Range, prev.Value, r, val, out TValue mval))
        {
            bool shrinkMaxGap = TFunctions.TrackGaps && gap.Range.Length() == gap.N!.MaxGap;
            prev.SetEndUnchecked(r.End);
            prev.SetValue(mval);
            if (shrinkMaxGap)
            {
                UpdateMaxGapLeaf(gap.N!);
            }
            if (next.Ok && next.Start == r.End)
            {
                val = mval;
                if (TFunctions.Merge(prev.Range, val, next.Range, next.Value, out TValue mval2))
                {
                    prev.SetEndUnchecked(next.End);
                    prev.SetValue(mval2);
                    return Remove(next).PrevSegment();
                }
            }
            return prev;
        }
        if (next.Ok && next.Start == r.End && TFunctions.Merge(r, val, next.Range, next.Value, out TValue nval))
        {
            bool shrinkMaxGap = TFunctions.TrackGaps && gap.Range.Length() == gap.N!.MaxGap;
            next.SetStartUnchecked(r.Start);
            next.SetValue(nval);
            if (shrinkMaxGap)
            {
                UpdateMaxGapLeaf(gap.N!);
            }
            return next;
        }
        return InsertWithoutMergingUnchecked(gap, r, val);
    }

    public Iterator InsertWithoutMerging(GapIterator gap, Range<TKey> r, TValue val)
    {
        if (r.Length() <= TKey.Zero)
        {
            throw Panic($"invalid segment range {Fr(r)}");
        }
        Range<TKey> gr = gap.Range;
        if (!gr.IsSupersetOf(r))
        {
            throw Panic($"cannot insert segment range {Fr(r)} into gap range {Fr(gr)}");
        }
        return InsertWithoutMergingUnchecked(gap, r, val);
    }

    public Iterator InsertWithoutMergingUnchecked(GapIterator gap, Range<TKey> r, TValue val)
    {
        gap = RebalanceBeforeInsert(gap.N!, gap);
        Node n = gap.N!;
        bool splitMaxGap = TFunctions.TrackGaps && (n.NrSegments == 0 || gap.Range.Length() == n.MaxGap);
        for (int j = n.NrSegments; j > gap.I; j--)
        {
            n.Keys[j] = n.Keys[j - 1];
            n.Values[j] = n.Values[j - 1];
        }
        n.Keys[gap.I] = r;
        n.Values[gap.I] = val;
        n.NrSegments++;
        if (splitMaxGap)
        {
            UpdateMaxGapLeaf(n);
        }
        return new Iterator(n, gap.I);
    }

    private (Iterator Seg, GapIterator Gap) FindForInsert(Range<TKey> r)
    {
        if (r.Length() <= TKey.Zero)
        {
            throw Panic($"invalid segment range {Fr(r)}");
        }
        return Find(r.Start);
    }

    public Iterator InsertRange(Range<TKey> r, TValue val)
    {
        (Iterator seg, GapIterator gap) = FindForInsert(r);
        if (seg.Ok)
        {
            throw Panic($"new segment {Fr(r)} overlaps existing segment {Fr(seg.Range)}");
        }
        if (gap.End < r.End)
        {
            throw Panic($"new segment {Fr(r)} overlaps existing segment {Fr(gap.NextSegment().Range)}");
        }
        return Insert(gap, r, val);
    }

    public Iterator InsertWithoutMergingRange(Range<TKey> r, TValue val)
    {
        (Iterator seg, GapIterator gap) = FindForInsert(r);
        if (seg.Ok)
        {
            throw Panic($"new segment {Fr(r)} overlaps existing segment {Fr(seg.Range)}");
        }
        if (gap.End < r.End)
        {
            throw Panic($"new segment {Fr(r)} overlaps existing segment {Fr(gap.NextSegment().Range)}");
        }
        return InsertWithoutMerging(gap, r, val);
    }

    public Iterator TryInsertRange(Range<TKey> r, TValue val)
    {
        (Iterator seg, GapIterator gap) = FindForInsert(r);
        return seg.Ok || gap.End < r.End ? default : Insert(gap, r, val);
    }

    public Iterator TryInsertWithoutMergingRange(Range<TKey> r, TValue val)
    {
        (Iterator seg, GapIterator gap) = FindForInsert(r);
        return seg.Ok || gap.End < r.End ? default : InsertWithoutMerging(gap, r, val);
    }

    /// <summary>Removes seg and returns the gap it leaves.</summary>
    public GapIterator Remove(Iterator seg)
    {
        Node n = seg.N!;
        if (n.HasChildren)
        {
            // Replace the internal segment with its predecessor, a leaf segment.
            Iterator victim = seg.PrevSegment();
            seg.SetRangeUnchecked(victim.Range);
            seg.SetValue(victim.Value);
            Node nextAdjacent = seg.NextSegment().N!;
            if (TFunctions.TrackGaps)
            {
                UpdateMaxGapLeaf(nextAdjacent);
            }
            return Remove(victim).NextGap();
        }
        for (int j = seg.I; j < n.NrSegments - 1; j++)
        {
            n.Keys[j] = n.Keys[j + 1];
            n.Values[j] = n.Values[j + 1];
        }
        TFunctions.ClearValue(ref n.Values[n.NrSegments - 1]);
        n.NrSegments--;
        if (TFunctions.TrackGaps)
        {
            UpdateMaxGapLeaf(n);
        }
        return RebalanceAfterRemove(n, new GapIterator(n, seg.I));
    }

    /// <summary>Removes every segment.</summary>
    public void RemoveAll() => _root.Reset();

    public GapIterator RemoveRange(Range<TKey> r) => RemoveRangeWith(r, null);

    public GapIterator RemoveFullRange(Range<TKey> r) => RemoveFullRangeWith(r, null);

    /// <summary>Removes every part of a segment inside r, calling f on each first.</summary>
    public GapIterator RemoveRangeWith(Range<TKey> r, Action<Iterator>? f)
    {
        (Iterator seg, GapIterator gap) = Find(r.Start);
        if (seg.Ok)
        {
            seg = Isolate(seg, r);
            f?.Invoke(seg);
            gap = Remove(seg);
        }
        for (seg = gap.NextSegment(); seg.Ok && seg.Start < r.End; seg = gap.NextSegment())
        {
            seg = SplitAfter(seg, r.End);
            f?.Invoke(seg);
            gap = Remove(seg);
        }
        return gap;
    }

    /// <summary>Like RemoveRangeWith, but r must be fully covered by segments.</summary>
    public GapIterator RemoveFullRangeWith(Range<TKey> r, Action<Iterator>? f)
    {
        Iterator seg = FindSegment(r.Start);
        if (!seg.Ok)
        {
            throw Panic($"missing segment at {r.Start}");
        }
        seg = SplitBefore(seg, r.Start);
        while (true)
        {
            seg = SplitAfter(seg, r.End);
            f?.Invoke(seg);
            TKey end = seg.End;
            GapIterator gap = Remove(seg);
            if (r.End <= end)
            {
                return gap;
            }
            seg = gap.NextSegment();
            if (!seg.Ok || seg.Start != end)
            {
                throw Panic($"missing segment at {end}");
            }
        }
    }

    /// <summary>Moves every segment of s2 into this empty set and empties s2.</summary>
    public void MoveFrom(SegmentSet<TKey, TValue, TFunctions> s2)
    {
        Node r = _root, r2 = s2._root;
        r.NrSegments = r2.NrSegments;
        r.Parent = r2.Parent;
        r.ParentIndex = r2.ParentIndex;
        r.HasChildren = r2.HasChildren;
        r.MaxGap = r2.MaxGap;
        r.Keys = r2.Keys;
        r.Values = r2.Values;
        r.Children = r2.Children;
        for (int i = 0; i < MaxDegree; i++)
        {
            Node? child = r.Children[i];
            if (child is null)
            {
                break;
            }
            child.Parent = r;
        }
        s2.RemoveAll();
    }

    /// <summary>Merges neighboring segments if TFunctions allows. Throws if they are not neighbors.</summary>
    public Iterator Merge(Iterator first, Iterator second)
    {
        if (first.NextSegment() != second)
        {
            throw Panic($"attempt to merge non-neighboring segments {Fr(first.Range)}, {Fr(second.Range)}");
        }
        return MergeUnchecked(first, second);
    }

    public Iterator MergeUnchecked(Iterator first, Iterator second)
    {
        if (first.End == second.Start && TFunctions.Merge(first.Range, first.Value, second.Range, second.Value, out TValue mval))
        {
            first.SetEndUnchecked(second.End);
            first.SetValue(mval);
            return Remove(second).PrevSegment();
        }
        return default;
    }

    public Iterator MergePrev(Iterator seg)
    {
        Iterator prev = seg.PrevSegment();
        if (prev.Ok && MergeUnchecked(prev, seg) is { Ok: true } m)
        {
            seg = m;
        }
        return seg;
    }

    public Iterator MergeNext(Iterator seg)
    {
        Iterator next = seg.NextSegment();
        if (next.Ok && MergeUnchecked(seg, next) is { Ok: true } m)
        {
            seg = m;
        }
        return seg;
    }

    public Iterator Unisolate(Iterator seg) => MergeNext(MergePrev(seg));

    public void MergeAll()
    {
        Iterator seg = FirstSegment();
        if (!seg.Ok)
        {
            return;
        }
        Iterator next = seg.NextSegment();
        while (next.Ok)
        {
            if (MergeUnchecked(seg, next) is { Ok: true } m)
            {
                (seg, next) = (m, m.NextSegment());
            }
            else
            {
                (seg, next) = (next, next.NextSegment());
            }
        }
    }

    public void MergeInsideRange(Range<TKey> r)
    {
        Iterator seg = LowerBoundSegment(r.Start);
        if (!seg.Ok)
        {
            return;
        }
        Iterator next = seg.NextSegment();
        while (next.Ok && next.Start < r.End)
        {
            if (MergeUnchecked(seg, next) is { Ok: true } m)
            {
                (seg, next) = (m, m.NextSegment());
            }
            else
            {
                (seg, next) = (next, next.NextSegment());
            }
        }
    }

    public void MergeOutsideRange(Range<TKey> r)
    {
        Iterator first = FindSegment(r.Start);
        if (first.Ok && first.PrevSegment() is { Ok: true } prev)
        {
            Merge(prev, first);
        }
        Iterator last = FindSegment(r.End - TKey.One);
        if (last.Ok && last.NextSegment() is { Ok: true } next)
        {
            Merge(last, next);
        }
    }

    /// <summary>Splits seg at split. Throws if the split would leave an empty half.</summary>
    public (Iterator First, Iterator Second) Split(Iterator seg, TKey split)
    {
        if (!seg.Range.CanSplitAt(split))
        {
            throw Panic($"can't split {Fr(seg.Range)} at {split}");
        }
        return SplitUnchecked(seg, split);
    }

    public (Iterator First, Iterator Second) SplitUnchecked(Iterator seg, TKey split)
    {
        TFunctions.Split(seg.Range, seg.Value, split, out TValue val1, out TValue val2);
        TKey end2 = seg.End;
        seg.SetEndUnchecked(split);
        seg.SetValue(val1);
        Iterator seg2 = InsertWithoutMergingUnchecked(seg.NextGap(), new Range<TKey>(split, end2), val2);
        return (seg2.PrevSegment(), seg2);
    }

    public Iterator SplitBefore(Iterator seg, TKey start) =>
        seg.Range.CanSplitAt(start) ? SplitUnchecked(seg, start).Second : seg;

    public Iterator SplitAfter(Iterator seg, TKey end) =>
        seg.Range.CanSplitAt(end) ? SplitUnchecked(seg, end).First : seg;

    public Iterator Isolate(Iterator seg, Range<TKey> r)
    {
        if (seg.Range.CanSplitAt(r.Start))
        {
            seg = SplitUnchecked(seg, r.Start).Second;
        }
        if (seg.Range.CanSplitAt(r.End))
        {
            seg = SplitUnchecked(seg, r.End).First;
        }
        return seg;
    }

    public Iterator LowerBoundSegmentSplitBefore(TKey min)
    {
        (Iterator seg, GapIterator gap) = Find(min);
        return seg.Ok ? SplitBefore(seg, min) : gap.NextSegment();
    }

    public Iterator UpperBoundSegmentSplitAfter(TKey max)
    {
        (Iterator seg, GapIterator gap) = Find(max);
        return seg.Ok ? SplitAfter(seg, max) : gap.PrevSegment();
    }

    /// <summary>Visits segments overlapping r in order until the visitor returns false.</summary>
    public void VisitRange<TVisitor>(Range<TKey> r, ref TVisitor v)
        where TVisitor : ISegmentVisitor<TKey, TValue, TFunctions>, allows ref struct
    {
        for (Iterator seg = LowerBoundSegment(r.Start); seg.Ok && seg.Start < r.End; seg = seg.NextSegment())
        {
            if (!v.Visit(seg))
            {
                return;
            }
        }
    }

    /// <summary>Delegate form of <see cref="VisitRange{TVisitor}"/> for cold callers.</summary>
    public void VisitRange(Range<TKey> r, Func<Iterator, bool> f)
    {
        for (Iterator seg = LowerBoundSegment(r.Start); seg.Ok && seg.Start < r.End; seg = seg.NextSegment())
        {
            if (!f(seg))
            {
                return;
            }
        }
    }

    /// <summary>Struct visitor form of <see cref="VisitFullRange(Range{TKey}, Func{Iterator, bool})"/>.</summary>
    public void VisitFullRange<TVisitor>(Range<TKey> r, ref TVisitor v)
        where TVisitor : ISegmentVisitor<TKey, TValue, TFunctions>, allows ref struct
    {
        TKey pos = r.Start;
        Iterator seg = FindSegment(r.Start);
        while (true)
        {
            if (!seg.Ok)
            {
                ThrowMissingSegment(pos);
            }
            if (!v.Visit(seg))
            {
                return;
            }
            pos = seg.End;
            if (r.End <= pos)
            {
                return;
            }
            seg = seg.NextNonEmpty().Seg;
        }
    }

    /// <summary>Struct visitor form of <see cref="MutateRange(Range{TKey}, Func{Iterator, bool})"/>.</summary>
    public void MutateRange<TVisitor>(Range<TKey> r, ref TVisitor v)
        where TVisitor : ISegmentVisitor<TKey, TValue, TFunctions>, allows ref struct
    {
        Iterator seg = LowerBoundSegmentSplitBefore(r.Start);
        while (seg.Ok && seg.Start < r.End)
        {
            seg = SplitAfter(seg, r.End);
            bool cont = v.Visit(seg);
            seg = MergePrev(seg);
            if (!cont)
            {
                MergeNext(seg);
                return;
            }
            seg = seg.NextSegment();
        }
        if (seg.Ok)
        {
            MergePrev(seg);
        }
    }

    /// <summary>Struct visitor form of <see cref="MutateFullRange(Range{TKey}, Func{Iterator, bool})"/>.</summary>
    public void MutateFullRange<TVisitor>(Range<TKey> r, ref TVisitor v)
        where TVisitor : ISegmentVisitor<TKey, TValue, TFunctions>, allows ref struct
    {
        Iterator seg = FindSegment(r.Start);
        if (!seg.Ok)
        {
            ThrowMissingSegment(r.Start);
        }
        seg = SplitBefore(seg, r.Start);
        while (true)
        {
            seg = SplitAfter(seg, r.End);
            bool cont = v.Visit(seg);
            TKey end = seg.End;
            seg = MergePrev(seg);
            if (!cont || r.End <= end)
            {
                MergeNext(seg);
                return;
            }
            seg = seg.NextSegment();
            if (!seg.Ok || seg.Start != end)
            {
                ThrowMissingSegment(end);
            }
        }
    }

    [System.Diagnostics.CodeAnalysis.DoesNotReturn]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowMissingSegment(TKey at) => throw Panic($"missing segment at {at}");

    /// <summary>Like VisitRange, but r must be fully covered by segments.</summary>
    public void VisitFullRange(Range<TKey> r, Func<Iterator, bool> f)
    {
        TKey pos = r.Start;
        Iterator seg = FindSegment(r.Start);
        while (true)
        {
            if (!seg.Ok)
            {
                throw Panic($"missing segment at {pos}");
            }
            if (!f(seg))
            {
                return;
            }
            pos = seg.End;
            if (r.End <= pos)
            {
                return;
            }
            seg = seg.NextNonEmpty().Seg;
        }
    }

    /// <summary>
    /// Calls f on segments overlapping r, split at r's bounds, and merges
    /// them afterwards. f may change values; return false to stop.
    /// </summary>
    public void MutateRange(Range<TKey> r, Func<Iterator, bool> f)
    {
        Iterator seg = LowerBoundSegmentSplitBefore(r.Start);
        while (seg.Ok && seg.Start < r.End)
        {
            seg = SplitAfter(seg, r.End);
            bool cont = f(seg);
            seg = MergePrev(seg);
            if (!cont)
            {
                MergeNext(seg);
                return;
            }
            seg = seg.NextSegment();
        }
        if (seg.Ok)
        {
            MergePrev(seg);
        }
    }

    /// <summary>Like MutateRange, but r must be fully covered by segments.</summary>
    public void MutateFullRange(Range<TKey> r, Func<Iterator, bool> f)
    {
        Iterator seg = FindSegment(r.Start);
        if (!seg.Ok)
        {
            throw Panic($"missing segment at {r.Start}");
        }
        seg = SplitBefore(seg, r.Start);
        while (true)
        {
            seg = SplitAfter(seg, r.End);
            bool cont = f(seg);
            TKey end = seg.End;
            seg = MergePrev(seg);
            if (!cont || r.End <= end)
            {
                MergeNext(seg);
                return;
            }
            seg = seg.NextSegment();
            if (!seg.Ok || seg.Start != end)
            {
                throw Panic($"missing segment at {end}");
            }
        }
    }

    private static Iterator FirstSegment(Node n)
    {
        while (n.HasChildren)
        {
            n = n.Children[0]!;
        }
        return new Iterator(n, 0);
    }

    private static Iterator LastSegment(Node n)
    {
        while (n.HasChildren)
        {
            n = n.Children[n.NrSegments]!;
        }
        return new Iterator(n, n.NrSegments - 1);
    }

    private static Node? PrevSibling(Node n) =>
        n.Parent is null || n.ParentIndex == 0 ? null : n.Parent.Children[n.ParentIndex - 1];

    private static Node? NextSibling(Node n) =>
        n.Parent is null || n.ParentIndex == n.Parent.NrSegments ? null : n.Parent.Children[n.ParentIndex + 1];

    private static Iterator SegmentBeforePosition(Node n, int i)
    {
        while (i == 0)
        {
            if (n.Parent is null)
            {
                return default;
            }
            (n, i) = (n!.Parent, n!.ParentIndex);
        }
        return new Iterator(n, i - 1);
    }

    private static Iterator SegmentAfterPosition(Node n, int i)
    {
        while (i == n.NrSegments)
        {
            if (n.Parent is null)
            {
                return default;
            }
            (n, i) = (n!.Parent, n!.ParentIndex);
        }
        return new Iterator(n, i);
    }

    private static void ClearValues(ref ValueArray values, int from)
    {
        for (int i = from; i < MaxDegree - 1; i++)
        {
            TFunctions.ClearValue(ref values[i]);
        }
    }

    /// <summary>
    /// Splits n if it is full, so that a segment can be inserted at gap.
    /// Returns the gap's position after the split.
    /// </summary>
    private static GapIterator RebalanceBeforeInsert(Node n, GapIterator gap)
    {
        if (n.NrSegments < MaxDegree - 1)
        {
            return gap;
        }
        if (n.Parent is not null)
        {
            gap = RebalanceBeforeInsert(n.Parent, gap);
        }
        if (n.Parent is null)
        {
            // n is the root: move its halves into two new children.
            var left = new Node { NrSegments = MinDegree - 1, Parent = n, ParentIndex = 0, HasChildren = n.HasChildren };
            var right = new Node { NrSegments = MinDegree - 1, Parent = n, ParentIndex = 1, HasChildren = n.HasChildren };
            for (int i = 0; i < MinDegree - 1; i++)
            {
                left.Keys[i] = n.Keys[i];
                left.Values[i] = n.Values[i];
                right.Keys[i] = n.Keys[MinDegree + i];
                right.Values[i] = n.Values[MinDegree + i];
            }
            n.Keys[0] = n.Keys[MinDegree - 1];
            n.Values[0] = n.Values[MinDegree - 1];
            ClearValues(ref n.Values, 1);
            if (n.HasChildren)
            {
                for (int i = 0; i < MinDegree; i++)
                {
                    left.Children[i] = n.Children[i];
                    right.Children[i] = n.Children[MinDegree + i];
                }
                for (int i = 2; i < MaxDegree; i++)
                {
                    n.Children[i] = null;
                }
                for (int i = 0; i < MinDegree; i++)
                {
                    left.Children[i]!.Parent = left;
                    left.Children[i]!.ParentIndex = i;
                    right.Children[i]!.Parent = right;
                    right.Children[i]!.ParentIndex = i;
                }
            }
            n.NrSegments = 1;
            n.HasChildren = true;
            n.Children[0] = left;
            n.Children[1] = right;
            if (TFunctions.TrackGaps)
            {
                UpdateMaxGapLocal(left);
                UpdateMaxGapLocal(right);
            }
            if (gap.N != n)
            {
                return gap;
            }
            return gap.I < MinDegree ? new GapIterator(left, gap.I) : new GapIterator(right, gap.I - MinDegree);
        }

        // n has a parent with room: move n's median up and its upper half into a new sibling.
        Node p = n.Parent;
        for (int j = p.NrSegments; j > n.ParentIndex; j--)
        {
            p.Keys[j] = p.Keys[j - 1];
            p.Values[j] = p.Values[j - 1];
        }
        p.Keys[n.ParentIndex] = n.Keys[MinDegree - 1];
        p.Values[n.ParentIndex] = n.Values[MinDegree - 1];
        for (int j = p.NrSegments + 1; j > n.ParentIndex + 1; j--)
        {
            p.Children[j] = p.Children[j - 1];
        }
        for (int i = n.ParentIndex + 2; i < p.NrSegments + 2; i++)
        {
            p.Children[i]!.ParentIndex = i;
        }
        var sibling = new Node { NrSegments = MinDegree - 1, Parent = p, ParentIndex = n.ParentIndex + 1, HasChildren = n.HasChildren };
        p.Children[n.ParentIndex + 1] = sibling;
        p.NrSegments++;
        for (int i = 0; i < MinDegree - 1; i++)
        {
            sibling.Keys[i] = n.Keys[MinDegree + i];
            sibling.Values[i] = n.Values[MinDegree + i];
        }
        ClearValues(ref n.Values, MinDegree - 1);
        if (n.HasChildren)
        {
            for (int i = 0; i < MinDegree; i++)
            {
                sibling.Children[i] = n.Children[MinDegree + i];
                n.Children[MinDegree + i] = null;
            }
            for (int i = 0; i < MinDegree; i++)
            {
                sibling.Children[i]!.Parent = sibling;
                sibling.Children[i]!.ParentIndex = i;
            }
        }
        n.NrSegments = MinDegree - 1;
        if (TFunctions.TrackGaps)
        {
            UpdateMaxGapLocal(n);
            UpdateMaxGapLocal(sibling);
        }
        if (gap.N != n || gap.I < MinDegree)
        {
            return gap;
        }
        return new GapIterator(sibling, gap.I - MinDegree);
    }

    /// <summary>
    /// Restores the minimum fill of n after a removal by rotating from a
    /// sibling or merging with one, walking up as needed. Returns the gap's
    /// position afterwards.
    /// </summary>
    private static GapIterator RebalanceAfterRemove(Node n, GapIterator gap)
    {
        while (true)
        {
            if (n.NrSegments >= MinDegree - 1 || n.Parent is null)
            {
                return gap;
            }
            Node p = n.Parent;
            if (PrevSibling(n) is { } ps && ps.NrSegments >= MinDegree)
            {
                // Rotate right through the parent.
                for (int j = n.NrSegments; j > 0; j--)
                {
                    n.Keys[j] = n.Keys[j - 1];
                    n.Values[j] = n.Values[j - 1];
                }
                n.Keys[0] = p.Keys[n.ParentIndex - 1];
                n.Values[0] = p.Values[n.ParentIndex - 1];
                p.Keys[n.ParentIndex - 1] = ps.Keys[ps.NrSegments - 1];
                p.Values[n.ParentIndex - 1] = ps.Values[ps.NrSegments - 1];
                TFunctions.ClearValue(ref ps.Values[ps.NrSegments - 1]);
                if (n.HasChildren)
                {
                    for (int j = n.NrSegments + 1; j > 0; j--)
                    {
                        n.Children[j] = n.Children[j - 1];
                    }
                    n.Children[0] = ps.Children[ps.NrSegments];
                    ps.Children[ps.NrSegments] = null;
                    n.Children[0]!.Parent = n;
                    n.Children[0]!.ParentIndex = 0;
                    for (int i = 1; i < n.NrSegments + 2; i++)
                    {
                        n.Children[i]!.ParentIndex = i;
                    }
                }
                n.NrSegments++;
                ps.NrSegments--;
                if (TFunctions.TrackGaps)
                {
                    UpdateMaxGapLocal(n);
                    UpdateMaxGapLocal(ps);
                }
                if (gap.N == ps && gap.I == ps.NrSegments)
                {
                    return new GapIterator(n, 0);
                }
                return gap.N == n ? new GapIterator(n, gap.I + 1) : gap;
            }
            if (NextSibling(n) is { } ns && ns.NrSegments >= MinDegree)
            {
                // Rotate left through the parent.
                n.Keys[n.NrSegments] = p.Keys[n.ParentIndex];
                n.Values[n.NrSegments] = p.Values[n.ParentIndex];
                p.Keys[n.ParentIndex] = ns.Keys[0];
                p.Values[n.ParentIndex] = ns.Values[0];
                for (int j = 0; j < ns.NrSegments - 1; j++)
                {
                    ns.Keys[j] = ns.Keys[j + 1];
                    ns.Values[j] = ns.Values[j + 1];
                }
                TFunctions.ClearValue(ref ns.Values[ns.NrSegments - 1]);
                if (n.HasChildren)
                {
                    n.Children[n.NrSegments + 1] = ns.Children[0];
                    for (int j = 0; j < ns.NrSegments; j++)
                    {
                        ns.Children[j] = ns.Children[j + 1];
                    }
                    ns.Children[ns.NrSegments] = null;
                    n.Children[n.NrSegments + 1]!.Parent = n;
                    n.Children[n.NrSegments + 1]!.ParentIndex = n.NrSegments + 1;
                    for (int i = 0; i < ns.NrSegments; i++)
                    {
                        ns.Children[i]!.ParentIndex = i;
                    }
                }
                n.NrSegments++;
                ns.NrSegments--;
                if (TFunctions.TrackGaps)
                {
                    UpdateMaxGapLocal(n);
                    UpdateMaxGapLocal(ns);
                }
                if (gap.N == ns)
                {
                    return gap.I == 0 ? new GapIterator(n, n.NrSegments) : new GapIterator(ns, gap.I - 1);
                }
                return gap;
            }
            if (p.NrSegments == 1)
            {
                // Merge both children of a one-segment parent into it.
                Node left = p.Children[0]!, right = p.Children[1]!;
                p.NrSegments = left.NrSegments + right.NrSegments + 1;
                p.HasChildren = left.HasChildren;
                p.Keys[left.NrSegments] = p.Keys[0];
                p.Values[left.NrSegments] = p.Values[0];
                for (int i = 0; i < left.NrSegments; i++)
                {
                    p.Keys[i] = left.Keys[i];
                    p.Values[i] = left.Values[i];
                }
                for (int i = 0; i < right.NrSegments; i++)
                {
                    p.Keys[left.NrSegments + 1 + i] = right.Keys[i];
                    p.Values[left.NrSegments + 1 + i] = right.Values[i];
                }
                if (left.HasChildren)
                {
                    for (int i = 0; i < left.NrSegments + 1; i++)
                    {
                        p.Children[i] = left.Children[i];
                    }
                    for (int i = 0; i < right.NrSegments + 1; i++)
                    {
                        p.Children[left.NrSegments + 1 + i] = right.Children[i];
                    }
                    for (int i = 0; i < p.NrSegments + 1; i++)
                    {
                        p.Children[i]!.Parent = p;
                        p.Children[i]!.ParentIndex = i;
                    }
                }
                else
                {
                    p.Children[0] = null;
                    p.Children[1] = null;
                }
                if (gap.N == left)
                {
                    return new GapIterator(p, gap.I);
                }
                if (gap.N == right)
                {
                    return new GapIterator(p, gap.I + left.NrSegments + 1);
                }
                return gap;
            }
            // Merge n with a sibling and the separating parent segment.
            Node l, rt;
            if (n.ParentIndex > 0)
            {
                l = PrevSibling(n)!;
                rt = n;
            }
            else
            {
                l = n;
                rt = NextSibling(n)!;
            }
            if (gap.N == rt)
            {
                gap = new GapIterator(l, gap.I + l.NrSegments + 1);
            }
            l.Keys[l.NrSegments] = p.Keys[l.ParentIndex];
            l.Values[l.NrSegments] = p.Values[l.ParentIndex];
            for (int i = 0; i < rt.NrSegments; i++)
            {
                l.Keys[l.NrSegments + 1 + i] = rt.Keys[i];
                l.Values[l.NrSegments + 1 + i] = rt.Values[i];
            }
            if (l.HasChildren)
            {
                for (int i = 0; i < rt.NrSegments + 1; i++)
                {
                    l.Children[l.NrSegments + 1 + i] = rt.Children[i];
                }
                for (int i = l.NrSegments + 1; i < l.NrSegments + rt.NrSegments + 2; i++)
                {
                    l.Children[i]!.Parent = l;
                    l.Children[i]!.ParentIndex = i;
                }
            }
            l.NrSegments += rt.NrSegments + 1;
            for (int j = l.ParentIndex; j < p.NrSegments - 1; j++)
            {
                p.Keys[j] = p.Keys[j + 1];
                p.Values[j] = p.Values[j + 1];
            }
            TFunctions.ClearValue(ref p.Values[p.NrSegments - 1]);
            for (int j = l.ParentIndex + 1; j < p.NrSegments; j++)
            {
                p.Children[j] = p.Children[j + 1];
            }
            for (int i = 0; i < p.NrSegments; i++)
            {
                p.Children[i]!.ParentIndex = i;
            }
            p.Children[p.NrSegments] = null;
            p.NrSegments--;
            if (TFunctions.TrackGaps)
            {
                UpdateMaxGapLocal(l);
            }
            n = p;
        }
    }

    private static void UpdateMaxGapLeaf(Node n)
    {
        if (n.HasChildren)
        {
            throw Panic($"updateMaxGapLeaf should always be called on leaf node: {NodeString(n)}");
        }
        TKey max = CalculateMaxGapLeaf(n);
        if (max == n.MaxGap)
        {
            return;
        }
        TKey oldMax = n.MaxGap;
        n.MaxGap = max;
        if (max > oldMax)
        {
            for (Node? p = n.Parent; p is not null; p = p.Parent)
            {
                if (p.MaxGap >= max)
                {
                    break;
                }
                p.MaxGap = max;
            }
            return;
        }
        for (Node? p = n.Parent; p is not null; p = p.Parent)
        {
            if (p.MaxGap > oldMax)
            {
                break;
            }
            TKey parentNewMax = CalculateMaxGapInternal(p);
            if (p.MaxGap == parentNewMax)
            {
                break;
            }
            p.MaxGap = parentNewMax;
        }
    }

    private static void UpdateMaxGapLocal(Node n) =>
        n.MaxGap = n.HasChildren ? CalculateMaxGapInternal(n) : CalculateMaxGapLeaf(n);

    private static TKey CalculateMaxGapLeaf(Node n)
    {
        TKey max = new GapIterator(n, 0).Range.Length();
        for (int i = 1; i <= n.NrSegments; i++)
        {
            TKey current = new GapIterator(n, i).Range.Length();
            if (current > max)
            {
                max = current;
            }
        }
        return max;
    }

    private static TKey CalculateMaxGapInternal(Node n)
    {
        TKey max = n.Children[0]!.MaxGap;
        for (int i = 1; i <= n.NrSegments; i++)
        {
            TKey current = n.Children[i]!.MaxGap;
            if (current > max)
            {
                max = current;
            }
        }
        return max;
    }

    private static GapIterator SearchFirstLargeEnoughGap(Node n, TKey minSize)
    {
        if (n.MaxGap < minSize)
        {
            return default;
        }
        for (int i = 0; i <= n.NrSegments; i++)
        {
            if (n.HasChildren)
            {
                GapIterator g = SearchFirstLargeEnoughGap(n.Children[i]!, minSize);
                if (g.Ok)
                {
                    return g;
                }
            }
            else if (new GapIterator(n, i).Range.Length() >= minSize)
            {
                return new GapIterator(n, i);
            }
        }
        throw Panic($"invalid maxGap in {NodeString(n)}");
    }

    private static GapIterator SearchLastLargeEnoughGap(Node n, TKey minSize)
    {
        if (n.MaxGap < minSize)
        {
            return default;
        }
        for (int i = n.NrSegments; i >= 0; i--)
        {
            if (n.HasChildren)
            {
                GapIterator g = SearchLastLargeEnoughGap(n.Children[i]!, minSize);
                if (g.Ok)
                {
                    return g;
                }
            }
            else if (new GapIterator(n, i).Range.Length() >= minSize)
            {
                return new GapIterator(n, i);
            }
        }
        throw Panic($"invalid maxGap in {NodeString(n)}");
    }

    /// <summary>Returns a debug dump of the tree, as Go's String does.</summary>
    public override string ToString() => NodeString(_root);

    private static string NodeString(Node n)
    {
        var sb = new StringBuilder();
        WriteDebugString(n, sb, "");
        return sb.ToString();
    }

    private static string Pad3(int i) => (" " + i).PadLeft(3);

    private static void WriteDebugString(Node n, StringBuilder buf, string prefix)
    {
        if (n.HasChildren != (n.NrSegments > 0 && n.Children[0] is not null))
        {
            buf.Append(prefix).Append($"WARNING: inconsistent value of hasChildren: got {(n.HasChildren ? "true" : "false")}, want {(!n.HasChildren ? "true" : "false")}\n");
        }
        for (int i = 0; i < n.NrSegments; i++)
        {
            if (n.Children[i] is { } child)
            {
                string cprefix = $"{prefix}- {Pad3(i)} ";
                if (child.Parent != n || child.ParentIndex != i)
                {
                    buf.Append(cprefix).Append($"WARNING: inconsistent linkage to parent: got ({child.ParentIndex}), want ({i})\n");
                }
                WriteDebugString(child, buf, cprefix);
            }
            buf.Append(prefix);
            string kv = $"- {Pad3(i)}: {Fr(n.Keys[i])} => {TFunctions.FormatValue(n.Values[i])}";
            if (n.HasChildren && TFunctions.TrackGaps)
            {
                buf.Append(kv).Append($", maxGap: {n.MaxGap}\n");
            }
            else
            {
                buf.Append(kv).Append('\n');
            }
        }
        if (n.Children[n.NrSegments] is { } last)
        {
            WriteDebugString(last, buf, $"{prefix}- {Pad3(n.NrSegments)} ");
        }
    }

    /// <summary>Returns every segment in order.</summary>
    public FlatSegment[] ExportSlice()
    {
        var fs = new List<FlatSegment>();
        for (Iterator seg = FirstSegment(); seg.Ok; seg = seg.NextSegment())
        {
            fs.Add(new FlatSegment(seg.Start, seg.End, seg.Value));
        }
        return [.. fs];
    }

    /// <summary>
    /// Inserts sorted, non-overlapping segments into this empty set without
    /// merging. Throws <see cref="FormatException"/> with Go's message otherwise.
    /// </summary>
    public void ImportSlice(ReadOnlySpan<FlatSegment> fs)
    {
        if (!IsEmpty())
        {
            throw new FormatException($"cannot import into non-empty set {this}");
        }
        GapIterator gap = FirstGap();
        foreach (FlatSegment f in fs)
        {
            var r = new Range<TKey>(f.Start, f.End);
            if (!gap.Range.IsSupersetOf(r))
            {
                throw new FormatException($"segment overlaps a preceding segment or is incorrectly sorted: {Fr(r)} => {TFunctions.FormatValue(f.Value)}");
            }
            gap = InsertWithoutMerging(gap, r, f.Value).NextGap();
        }
    }

    /// <summary>Returns the number of segments.</summary>
    public long CountSegments()
    {
        long n = 0;
        for (Iterator seg = FirstSegment(); seg.Ok; seg = seg.NextSegment())
        {
            n++;
        }
        return n;
    }
}
