// Port of pkg/sentry/fsutil/dirty_set.go. dirty_set_impl.go, the segment set
// instantiation, is Gvx.Segment.SegmentSet with DirtySetFunctions
// (minDegree 3, no gap tracking).

using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Segment;
using Gvx.Sentry.Memmap;
using UsagePkg = Gvx.Sentry.Usage.Usage;

namespace Gvx.Sentry.Fsutil;

/// <summary>
/// The value of a DirtySet: a Mappable offset whose cached data is newer
/// than its source (Go: fsutil.DirtyInfo).
/// </summary>
/// <param name="Keep">
/// The offset is concurrently writable, so writing it back does not make it
/// clean (MarkClean keeps it).
/// </param>
public readonly record struct DirtyInfo(bool Keep)
{
    /// <summary>Formats as Go's %v: {true}.</summary>
    public override string ToString() => Keep ? "{true}" : "{false}";
}

/// <summary>The segment set parameters of a DirtySet (Go: dirtySetFunctions).</summary>
public readonly struct DirtySetFunctions : ISetFunctions<ulong, DirtyInfo>
{
    public static ulong MinKey => 0;

    public static ulong MaxKey => ulong.MaxValue;

    public static void ClearValue(ref DirtyInfo value)
    {
    }

    public static bool Merge(Range<ulong> r1, DirtyInfo v1, Range<ulong> r2, DirtyInfo v2, out DirtyInfo merged)
    {
        if (v1 != v2)
        {
            merged = default;
            return false;
        }
        merged = v1;
        return true;
    }

    public static void Split(Range<ulong> r, DirtyInfo v, ulong split, out DirtyInfo v1, out DirtyInfo v2) => (v1, v2) = (v, v);

    public static string FormatRange(Range<ulong> r) => ((MappableRange)r).ToString();
}

/// <summary>Reads into dsts from offset of a cached object's source (Go: the readAt callback of FileRangeSet.Fill).</summary>
public delegate Errno ReadAtFunc(IContext ctx, BlockSeq dsts, ulong offset, out ulong n);

/// <summary>Writes srcs at offset of a cached object's source (Go: the writeAt callback of SyncDirty).</summary>
public delegate Errno WriteAtFunc(IContext ctx, BlockSeq srcs, ulong offset, out ulong n);

/// <summary>
/// Maps offsets into a Mappable to DirtyInfo, for Mappables that cache data
/// from another source (Go: fsutil.DirtySet).
/// </summary>
public partial class DirtySet : SegmentSet<ulong, DirtyInfo, DirtySetFunctions>
{
    /// <summary>Removes every segment and subtracts each from the dirty memory accounting.</summary>
    public void RemoveAllAndAccount()
    {
        for (Iterator seg = FirstSegment(); seg.Ok; seg = seg.NextSegment())
        {
            UsagePkg.DirtyMemoryAccounting.DecDirty(seg.Range.Length());
        }
        RemoveAll();
    }

    /// <summary>Marks the offsets in mr not dirty, except those kept by KeepDirty.</summary>
    public void MarkClean(MappableRange mr)
    {
        Iterator seg = LowerBoundSegment(mr.Start);
        while (seg.Ok && seg.Start < mr.End)
        {
            if (seg.Value.Keep)
            {
                seg = seg.NextSegment();
                continue;
            }
            seg = Isolate(seg, mr);
            UsagePkg.DirtyMemoryAccounting.DecDirty(seg.Range.Length());
            seg = Remove(seg).NextSegment();
        }
    }

    /// <summary>Marks the offsets in mr not dirty, including those kept by KeepDirty.</summary>
    public void KeepClean(MappableRange mr)
    {
        // RemoveRangeWith, without a delegate.
        (Iterator seg, GapIterator gap) = Find(mr.Start);
        if (seg.Ok)
        {
            seg = Isolate(seg, mr);
            UsagePkg.DirtyMemoryAccounting.DecDirty(seg.Range.Length());
            gap = Remove(seg);
        }
        for (seg = gap.NextSegment(); seg.Ok && seg.Start < mr.End; seg = gap.NextSegment())
        {
            seg = SplitAfter(seg, mr.End);
            UsagePkg.DirtyMemoryAccounting.DecDirty(seg.Range.Length());
            gap = Remove(seg);
        }
    }

    /// <summary>Marks the offsets in mr dirty.</summary>
    public void MarkDirty(MappableRange mr) => SetDirty(mr, false);

    /// <summary>Marks the offsets in mr dirty and keeps MarkClean from cleaning them.</summary>
    public void KeepDirty(MappableRange mr) => SetDirty(mr, true);

    private void SetDirty(MappableRange mr, bool keep)
    {
        bool changedAny = false;
        try
        {
            (Iterator seg, GapIterator gap) = Find(mr.Start);
            while (true)
            {
                if (seg.Ok && seg.Start < mr.End)
                {
                    if (keep && !seg.Value.Keep)
                    {
                        changedAny = true;
                        seg = Isolate(seg, mr);
                        seg.ValueRef = new DirtyInfo(true);
                    }
                    (seg, gap) = seg.NextNonEmpty();
                }
                else if (gap.Ok && gap.Start < mr.End)
                {
                    changedAny = true;
                    MappableRange gapMR = ((MappableRange)gap.Range).Intersect(mr);
                    UsagePkg.DirtyMemoryAccounting.IncDirty(gapMR.Length());
                    seg = Insert(gap, gapMR, new DirtyInfo(keep));
                    (seg, gap) = seg.NextNonEmpty();
                }
                else
                {
                    return;
                }
            }
        }
        finally
        {
            if (changedAny)
            {
                // Merge segments split by Isolate to reduce the cost of iteration.
                MergeInsideRange(mr);
            }
        }
    }

    /// <summary>
    /// Lets MarkClean clean the offsets in mr again, ending a KeepDirty. It
    /// does not itself mark them clean.
    /// </summary>
    public void AllowClean(MappableRange mr)
    {
        bool changedAny = false;
        try
        {
            for (Iterator seg = LowerBoundSegment(mr.Start); seg.Ok && seg.Start < mr.End; seg = seg.NextSegment())
            {
                if (seg.Value.Keep)
                {
                    changedAny = true;
                    seg = Isolate(seg, mr);
                    seg.ValueRef = new DirtyInfo(false);
                }
            }
        }
        finally
        {
            if (changedAny)
            {
                // Merge segments split by Isolate to reduce the cost of iteration.
                MergeInsideRange(mr);
            }
        }
    }
}

/// <summary>Package-level functions of pkg/sentry/fsutil.</summary>
public static partial class Fsutil
{
    /// <summary>
    /// Passes the cached, dirty pages in mr to writeAt and updates dirty to
    /// reflect successful writes. writeAt is called again after a short write.
    /// Offsets at or beyond max, the true size of the object, are not written.
    /// </summary>
    public static Errno SyncDirty(IContext ctx, MappableRange mr, FileRangeSet cache, DirtySet dirty, ulong max, IFile mem, WriteAtFunc writeAt)
    {
        bool changedDirty = false;
        try
        {
            DirtySet.Iterator dseg = dirty.LowerBoundSegment(mr.Start);
            while (dseg.Ok && dseg.Start < mr.End)
            {
                MappableRange dr;
                if (dseg.Value.Keep)
                {
                    dr = ((MappableRange)dseg.Range).Intersect(mr);
                }
                else
                {
                    changedDirty = true;
                    dseg = dirty.Isolate(dseg, mr);
                    dr = dseg.Range;
                }
                // These bytes are now being written back to storage.
                ulong drLen = dr.Length();
                UsagePkg.DirtyMemoryAccounting.IncWriteback(drLen);
                Errno err = SyncDirtyRange(ctx, dr, cache, max, mem, writeAt);
                UsagePkg.DirtyMemoryAccounting.DecWriteback(drLen);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (dseg.Value.Keep)
                {
                    dseg = dseg.NextSegment();
                }
                else
                {
                    // The segment is removed, so it is no longer dirty.
                    UsagePkg.DirtyMemoryAccounting.DecDirty(dseg.Range.Length());
                    dseg = dirty.Remove(dseg).NextSegment();
                }
            }
            return Errno.NOERRNO;
        }
        finally
        {
            if (changedDirty)
            {
                // Merge segments split by Isolate to reduce the cost of iteration.
                dirty.MergeInsideRange(mr);
            }
        }
    }

    /// <summary>Like SyncDirty, but for every dirty page.</summary>
    public static Errno SyncDirtyAll(IContext ctx, FileRangeSet cache, DirtySet dirty, ulong max, IFile mem, WriteAtFunc writeAt)
    {
        DirtySet.Iterator dseg = dirty.FirstSegment();
        while (dseg.Ok)
        {
            MappableRange dr = dseg.Range;
            // These bytes are now being written back to storage.
            ulong drLen = dr.Length();
            UsagePkg.DirtyMemoryAccounting.IncWriteback(drLen);
            Errno err = SyncDirtyRange(ctx, dr, cache, max, mem, writeAt);
            UsagePkg.DirtyMemoryAccounting.DecWriteback(drLen);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (dseg.Value.Keep)
            {
                dseg = dseg.NextSegment();
            }
            else
            {
                // The segment is removed, so it is no longer dirty.
                UsagePkg.DirtyMemoryAccounting.DecDirty(dseg.Range.Length());
                dseg = dirty.Remove(dseg).NextSegment();
            }
        }
        return Errno.NOERRNO;
    }

    // Preconditions: mr must be page-aligned.
    private static Errno SyncDirtyRange(IContext ctx, MappableRange mr, FileRangeSet cache, ulong max, IFile mem, WriteAtFunc writeAt)
    {
        for (FileRangeSet.Iterator cseg = cache.LowerBoundSegment(mr.Start); cseg.Ok && cseg.Start < mr.End; cseg = cseg.NextSegment())
        {
            MappableRange wbr = ((MappableRange)cseg.Range).Intersect(mr);
            if (max < wbr.Start)
            {
                break;
            }
            Errno err = mem.MapInternal(cseg.FileRangeOf(wbr), AccessType.ReadOnly, out BlockSeq ims);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (max < wbr.End)
            {
                ims = ims.TakeFirst64(max - wbr.Start);
            }
            ulong offset = wbr.Start;
            while (!ims.IsEmpty)
            {
                err = writeAt(ctx, ims, offset, out ulong n);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                offset += n;
                ims = ims.DropFirst64(n);
            }
        }
        return Errno.NOERRNO;
    }
}
