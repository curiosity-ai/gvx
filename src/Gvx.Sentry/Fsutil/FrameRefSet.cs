// Port of pkg/sentry/fsutil/frame_ref_set.go. frame_ref_set_impl.go, the
// segment set instantiation, is Gvx.Segment.SegmentSet with
// FrameRefSetFunctions (minDegree 3, no gap tracking).

using System.Globalization;
using Gvx.Segment;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Usage;
using UsagePkg = Gvx.Sentry.Usage.Usage;

namespace Gvx.Sentry.Fsutil;

/// <summary>
/// The reference count and memory cgroup of a FrameRefSet segment (Go:
/// fsutil.FrameRefSegInfo). The cgroup is that of the first task that
/// touched the segment and never changes.
/// </summary>
public record struct FrameRefSegInfo(ulong Refs, uint MemCgID)
{
    /// <summary>Formats as Go's %v: {refs memCgID}.</summary>
    public override readonly string ToString() =>
        string.Create(CultureInfo.InvariantCulture, $"{{{Refs} {MemCgID}}}");
}

/// <summary>The segment set parameters of a FrameRefSet (Go: fsutil.FrameRefSetFunctions).</summary>
public readonly struct FrameRefSetFunctions : ISetFunctions<ulong, FrameRefSegInfo>
{
    public static ulong MinKey => 0;

    public static ulong MaxKey => ulong.MaxValue;

    public static void ClearValue(ref FrameRefSegInfo value)
    {
    }

    public static bool Merge(Range<ulong> r1, FrameRefSegInfo v1, Range<ulong> r2, FrameRefSegInfo v2, out FrameRefSegInfo merged)
    {
        if (v1 != v2)
        {
            merged = default;
            return false;
        }
        merged = v1;
        return true;
    }

    public static void Split(Range<ulong> r, FrameRefSegInfo v, ulong split, out FrameRefSegInfo v1, out FrameRefSegInfo v2) => (v1, v2) = (v, v);

    public static string FormatRange(Range<ulong> r) => ((FileRange)r).ToString();
}

/// <summary>Reference counts of File ranges with memory accounting (Go: fsutil.FrameRefSet).</summary>
public partial class FrameRefSet : SegmentSet<ulong, FrameRefSegInfo, FrameRefSetFunctions>
{
    /// <summary>
    /// Adds a reference on fr. Newly inserted segments are accounted as
    /// mapped host page cache memory of memCgID; existing segments keep
    /// their cgroup.
    /// </summary>
    public void IncRefAndAccount(FileRange fr, uint memCgID)
    {
        (Iterator seg, GapIterator gap) = Find(fr.Start);
        while (true)
        {
            if (seg.Ok && seg.Start < fr.End)
            {
                seg = Isolate(seg, fr);
                seg.ValueRef.Refs++;
                (seg, gap) = seg.NextNonEmpty();
            }
            else if (gap.Ok && gap.Start < fr.End)
            {
                FileRange newRange = ((FileRange)gap.Range).Intersect(fr);
                UsagePkg.MemoryAccounting!.Inc(newRange.Length(), MemoryKind.Mapped, memCgID);
                (seg, gap) = InsertWithoutMerging(gap, newRange, new FrameRefSegInfo(1, memCgID)).NextNonEmpty();
            }
            else
            {
                MergeOutsideRange(fr);
                return;
            }
        }
    }

    /// <summary>Removes a reference on fr; segments that reach zero leave the accounting.</summary>
    public void DecRefAndAccount(FileRange fr)
    {
        Iterator seg = FindSegment(fr.Start);
        while (seg.Ok && seg.Start < fr.End)
        {
            seg = Isolate(seg, fr);
            ref FrameRefSegInfo v = ref seg.ValueRef;
            if (v.Refs == 1)
            {
                UsagePkg.MemoryAccounting!.Dec(seg.Range.Length(), MemoryKind.Mapped, v.MemCgID);
                seg = Remove(seg).NextSegment();
            }
            else
            {
                v.Refs--;
                seg = seg.NextSegment();
            }
        }
        MergeOutsideRange(fr);
    }
}
