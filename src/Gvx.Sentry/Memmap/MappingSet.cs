// Port of pkg/sentry/memmap/mapping_set.go. mapping_set_impl.go, the
// segment set instantiation, is Gvx.Segment.SegmentSet with
// MappingSetFunctions (minDegree 3, no gap tracking).

using System.Globalization;
using Gvx.Segment;

namespace Gvx.Sentry.Memmap;

/// <summary>One mapping of a Mappable range into a MappingSpace (Go: memmap.MappingOfRange).</summary>
public readonly record struct MappingOfRange(IMappingSpace MappingSpace, AddrRange AddrRange, bool Writable)
{
    internal void Invalidate(InvalidateOpts opts) => MappingSpace.Invalidate(AddrRange, opts);

    /// <summary>Formats AddrRange as Go's %#v: hostarch.AddrRange{Start:0x0, End:0x1000}.</summary>
    public override string ToString() =>
        $"hostarch.AddrRange{{Start:0x{AddrRange.Start.Value.ToString("x", CultureInfo.InvariantCulture)}, End:0x{AddrRange.End.Value.ToString("x", CultureInfo.InvariantCulture)}}}";
}

/// <summary>The mappings of one Mappable range (Go: memmap.MappingsOfRange, a map used as a set).</summary>
public sealed class MappingsOfRange : HashSet<MappingOfRange>
{
    public MappingsOfRange()
    {
    }

    public MappingsOfRange(int capacity)
        : base(capacity)
    {
    }
}

/// <summary>The segment set parameters of a MappingSet (Go: mappingSetFunctions).</summary>
public readonly struct MappingSetFunctions : ISetFunctions<ulong, MappingsOfRange?>
{
    public static ulong MinKey => 0;

    public static ulong MaxKey => ulong.MaxValue;

    public static void ClearValue(ref MappingsOfRange? value) => value = null;

    /// <summary>Merges two ranges whose mappings all continue from r1 into r2.</summary>
    public static bool Merge(Range<ulong> r1, MappingsOfRange? val1, Range<ulong> r2, MappingsOfRange? val2, out MappingsOfRange? merged)
    {
        merged = null;
        int n1 = val1?.Count ?? 0;
        if (n1 != (val2?.Count ?? 0))
        {
            return false;
        }
        var m = new MappingsOfRange(n1);
        if (val1 is not null)
        {
            foreach (MappingOfRange k1 in val1)
            {
                // Each mapping in val1 must continue into val2.
                var k2 = new MappingOfRange(k1.MappingSpace, new AddrRange(k1.AddrRange.End, k1.AddrRange.End + r2.Length()), k1.Writable);
                if (!val2!.Contains(k2))
                {
                    return false;
                }
                m.Add(new MappingOfRange(k1.MappingSpace, new AddrRange(k1.AddrRange.Start, k2.AddrRange.End), k1.Writable));
            }
        }
        merged = m;
        return true;
    }

    public static void Split(Range<ulong> r, MappingsOfRange? val, ulong split, out MappingsOfRange? val1, out MappingsOfRange? val2)
    {
        if (split <= r.Start || split >= r.End)
        {
            throw new InvalidOperationException($"split is not within range {r}");
        }
        int n = val?.Count ?? 0;
        var m1 = new MappingsOfRange(n);
        var m2 = new MappingsOfRange(n);
        // split is a value in the Mappable's address space; the offset applies to the mappings' addresses.
        ulong offset = split - r.Start;
        if (val is not null)
        {
            foreach (MappingOfRange k in val)
            {
                m1.Add(new MappingOfRange(k.MappingSpace, new AddrRange(k.AddrRange.Start, k.AddrRange.Start + offset), k.Writable));
                m2.Add(new MappingOfRange(k.MappingSpace, new AddrRange(k.AddrRange.Start + offset, k.AddrRange.End), k.Writable));
            }
        }
        val1 = m1;
        val2 = m2;
    }
}

/// <summary>
/// The mappings of a Mappable, keyed by Mappable offset (Go: memmap.MappingSet).
/// Not thread-safe.
/// </summary>
public sealed partial class MappingSet : SegmentSet<ulong, MappingsOfRange?, MappingSetFunctions>
{
    // subsetMapping returns the MappingOfRange that maps subsetRange, given
    // that ms maps wholeRange beginning at addr.
    private static MappingOfRange SubsetMapping(MappableRange wholeRange, MappableRange subsetRange, IMappingSpace ms, Addr addr, bool writable)
    {
        if (!wholeRange.IsSupersetOf(subsetRange))
        {
            throw new InvalidOperationException($"{wholeRange} is not a superset of {subsetRange}");
        }
        ulong offset = subsetRange.Start - wholeRange.Start;
        Addr start = addr + offset;
        return new MappingOfRange(ms, new AddrRange(start, start + subsetRange.Length()), writable);
    }

    /// <summary>
    /// Adds the mapping of ar in ms to [offset, offset+ar.Length()). Returns
    /// the ranges that had no mappings before, in increasing order.
    /// </summary>
    public List<MappableRange> AddMapping(IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
        var mr = new MappableRange(offset, offset + ar.Length());
        var mapped = new List<MappableRange>();
        (Iterator seg, GapIterator gap) = Find(mr.Start);
        while (true)
        {
            if (seg.Ok && seg.Start < mr.End)
            {
                seg = Isolate(seg, mr);
                seg.Value!.Add(SubsetMapping(mr, seg.Range, ms, ar.Start, writable));
                (seg, gap) = seg.NextNonEmpty();
            }
            else if (gap.Ok && gap.Start < mr.End)
            {
                MappableRange gapMR = ((MappableRange)gap.Range).Intersect(mr);
                mapped.Add(gapMR);
                // Insert a set and continue from the new segment.
                seg = Insert(gap, gapMR, new MappingsOfRange());
                gap = default;
            }
            else
            {
                return mapped;
            }
        }
    }

    /// <summary>
    /// Removes a mapping added by AddMapping. Returns the ranges that now have
    /// no mappings, in increasing order.
    /// </summary>
    public List<MappableRange> RemoveMapping(IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
        var mr = new MappableRange(offset, offset + ar.Length());
        var unmapped = new List<MappableRange>();
        Iterator seg = FindSegment(mr.Start);
        if (!seg.Ok)
        {
            throw new InvalidOperationException($"MappingSet.RemoveMapping({mr}): no segment containing {Memmap.Hex(mr.Start)}: {this}");
        }
        while (seg.Ok && seg.Start < mr.End)
        {
            seg = Isolate(seg, mr);
            MappingsOfRange mappings = seg.Value!;
            mappings.Remove(SubsetMapping(mr, seg.Range, ms, ar.Start, writable));
            if (mappings.Count == 0)
            {
                unmapped.Add(seg.Range);
                seg = Remove(seg).NextSegment();
            }
            else
            {
                seg = seg.NextSegment();
            }
        }
        MergeOutsideRange(mr);
        return unmapped;
    }

    /// <summary>Invalidates all mappings of mr. The order follows hash set order.</summary>
    public void Invalidate(MappableRange mr, InvalidateOpts opts)
    {
        if (!mr.WellFormed() || mr.Length() == 0)
        {
            return;
        }
        for (Iterator seg = LowerBoundSegment(mr.Start); seg.Ok && seg.Start < mr.End; seg = seg.NextSegment())
        {
            MappableRange segMR = seg.Range;
            foreach (MappingOfRange m in seg.Value!)
            {
                SubsetMapping(segMR, segMR.Intersect(mr), m.MappingSpace, m.AddrRange.Start, m.Writable).Invalidate(opts);
            }
        }
    }

    /// <summary>Invalidates every mapping.</summary>
    public void InvalidateAll(InvalidateOpts opts)
    {
        for (Iterator seg = FirstSegment(); seg.Ok; seg = seg.NextSegment())
        {
            foreach (MappingOfRange m in seg.Value!)
            {
                m.Invalidate(opts);
            }
        }
    }
}
