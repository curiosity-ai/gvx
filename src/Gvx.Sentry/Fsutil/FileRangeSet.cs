// Port of pkg/sentry/fsutil/file_range_set.go. file_range_set_impl.go, the
// segment set instantiation, is Gvx.Segment.SegmentSet with
// FileRangeSetFunctions (minDegree 3, no gap tracking).

using System.Runtime.CompilerServices;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Segment;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;

namespace Gvx.Sentry.Fsutil;

/// <summary>
/// The segment set parameters of a FileRangeSet (Go:
/// fsutil.FileRangeSetFunctions). A value is the File offset that the
/// segment's start maps to.
/// </summary>
public readonly struct FileRangeSetFunctions : ISetFunctions<ulong, ulong>
{
    public static ulong MinKey => 0;

    public static ulong MaxKey => ulong.MaxValue;

    public static void ClearValue(ref ulong value)
    {
    }

    public static bool Merge(Range<ulong> r1, ulong frstart1, Range<ulong> r2, ulong frstart2, out ulong merged)
    {
        if (frstart1 + r1.Length() != frstart2)
        {
            merged = 0;
            return false;
        }
        merged = frstart1;
        return true;
    }

    public static void Split(Range<ulong> r, ulong frstart, ulong split, out ulong v1, out ulong v2)
    {
        v1 = frstart;
        v2 = frstart + (split - r.Start);
    }

    public static string FormatRange(Range<ulong> r) => ((MappableRange)r).ToString();
}

/// <summary>Methods of FileRangeSet iterators (Go: FileRangeIterator.FileRange and FileRangeOf).</summary>
public static class FileRangeIteratorExtensions
{
    /// <summary>Returns the File range mapped by seg.</summary>
    public static FileRange FileRange(this SegmentSet<ulong, ulong, FileRangeSetFunctions>.Iterator seg) => seg.FileRangeOf(seg.Range);

    /// <summary>
    /// Returns the File range mapped by mr.
    /// Preconditions: seg.Range is a superset of mr; mr is not empty.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static FileRange FileRangeOf(this SegmentSet<ulong, ulong, FileRangeSetFunctions>.Iterator seg, MappableRange mr)
    {
        ulong frstart = seg.Value + (mr.Start - seg.Start);
        return new FileRange(frstart, frstart + mr.Length());
    }
}

/// <summary>
/// Maps offsets into a Mappable to offsets into a File, for Mappables that
/// keep data in sparsely allocated memory (Go: fsutil.FileRangeSet).
/// </summary>
public partial class FileRangeSet : SegmentSet<ulong, ulong, FileRangeSetFunctions>
{
    /// <summary>Returns an upper bound on the pages Fill would allocate for required and optional.</summary>
    public ulong PagesToFill(MappableRange required, MappableRange optional)
    {
        ulong numPages = 0;
        GapIterator gap = LowerBoundGap(required.Start);
        while (gap.Ok && gap.Start < required.End)
        {
            MappableRange gr = ((MappableRange)gap.Range).Intersect(optional);
            numPages += gr.Length() >> HostArch.PageShift;
            gap = gap.NextGap();
        }
        return numPages;
    }

    /// <summary>
    /// Ensures every offset in required maps to a File offset, allocating from
    /// mf with opts and filling the memory with readAt (which replaces
    /// opts.ReaderFunc when not null). Bytes after EOF on the same page read
    /// as zero, as mmap(2) requires; bytes after fileSize are zeroed without
    /// calling readAt. Fill may read offsets in optional but outside
    /// required. Any error is returned, even one that affects only optional.
    /// n is the number of pages allocated.
    /// Preconditions: required is not empty; optional is a superset of
    /// required; both are page-aligned.
    /// </summary>
    public Errno Fill(IContext ctx, MappableRange required, MappableRange optional, ulong fileSize, MemoryFile mf, AllocOpts opts, ReadAtFunc? readAt, out ulong n)
    {
        GapIterator gap = LowerBoundGap(required.Start);
        ulong pagesAlloced = 0;
        while (gap.Ok && gap.Start < required.End)
        {
            if (gap.Range.Length() == 0)
            {
                gap = gap.NextGap();
                continue;
            }
            MappableRange gr = ((MappableRange)gap.Range).Intersect(optional);

            // Read data into the gap.
            if (readAt is not null)
            {
                opts.ReaderFunc = new FillReader(ctx, gr.Start, fileSize, readAt).Read;
            }

            // opts.Huge needs a hugepage-aligned allocation. If gr spans an
            // aligned hugepage but an end is unaligned, allocate small pages
            // up to the first hugepage boundary, then huge pages up to the
            // last one; later iterations handle the rest.
            bool wantHuge = opts.Huge;
            if (!HostArch.IsHugePageAligned(gr.Start) || !HostArch.IsHugePageAligned(gr.End))
            {
                opts.Huge = false;
                if (wantHuge)
                {
                    ulong hugeStart = HostArch.HugePageRoundUp(gr.Start, out bool ok);
                    ulong hugeEnd = HostArch.HugePageRoundDown(gr.End);
                    if (ok && hugeStart < hugeEnd)
                    {
                        if (gr.Start < hugeStart)
                        {
                            gr.End = hugeStart;
                        }
                        else
                        {
                            gr.End = hugeEnd;
                            opts.Huge = true;
                        }
                    }
                }
            }
            Errno err = mf.Allocate(gr.Length(), opts, out FileRange fr);
            opts.Huge = wantHuge;

            // Store anything read into the cache.
            ulong done = fr.Length();
            if (done != 0)
            {
                gr.End = gr.Start + done;
                pagesAlloced += gr.Length() >> HostArch.PageShift;
                gap = Insert(gap, gr, fr.Start).NextGap();
            }

            if (err != Errno.NOERRNO)
            {
                n = pagesAlloced;
                return err;
            }
        }
        n = pagesAlloced;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Removes the segments for offsets in mr and releases their File ranges.
    /// Preconditions: mr must be page-aligned.
    /// </summary>
    public void Drop(MappableRange mr, MemoryFile mf)
    {
        // RemoveRangeWith, without a delegate.
        (Iterator seg, GapIterator gap) = Find(mr.Start);
        if (seg.Ok)
        {
            seg = Isolate(seg, mr);
            mf.DecRef(seg.FileRange());
            gap = Remove(seg);
        }
        for (seg = gap.NextSegment(); seg.Ok && seg.Start < mr.End; seg = gap.NextSegment())
        {
            seg = SplitAfter(seg, mr.End);
            mf.DecRef(seg.FileRange());
            gap = Remove(seg);
        }
    }

    /// <summary>Removes every segment and releases its File range. Returns the number of pages freed.</summary>
    public ulong DropAll(MemoryFile mf)
    {
        ulong pagesFreed = 0;
        for (Iterator seg = FirstSegment(); seg.Ok; seg = seg.NextSegment())
        {
            mf.DecRef(seg.FileRange());
            pagesFreed += seg.Range.Length() >> HostArch.PageShift;
        }
        RemoveAll();
        return pagesFreed;
    }

    /// <summary>
    /// Updates the set for truncation of the Mappable to end: bytes after
    /// the new EOF on its page are zeroed and later pages are freed. Returns
    /// the number of pages freed.
    /// </summary>
    public ulong Truncate(ulong end, MemoryFile mf)
    {
        ulong pagesFreed = 0;
        ulong pgend = HostArch.PageRoundUp(end, out bool ok);
        if (ok)
        {
            // Free truncated pages.
            Iterator seg = LowerBoundSegmentSplitBefore(pgend);
            while (seg.Ok)
            {
                mf.DecRef(seg.FileRange());
                pagesFreed += seg.Range.Length() >> HostArch.PageShift;
                seg = Remove(seg).NextSegment();
            }
            if (end == pgend)
            {
                return pagesFreed;
            }
        }

        // end < end.RoundUp(). If the new EOF is inside a cached page, zero
        // the page beyond the new length.
        Iterator eseg = FindSegment(end);
        if (eseg.Ok)
        {
            FileRange fr = eseg.FileRange();
            fr.Start += end - eseg.Start;
            Errno err = mf.MapInternal(fr, AccessType.WriteOnly, out BlockSeq ims);
            if (err != Errno.NOERRNO)
            {
                // Cached memory can no longer match the new end of file, and
                // the caller may already have resized the backing file. Go
                // panics rather than continue.
                ThrowTruncate("Failed to map", fr, err);
            }
            err = BlockSeq.ZeroSeq(ims, out _);
            if (err != Errno.NOERRNO)
            {
                ThrowTruncate("Zeroing", fr, err);
            }
        }
        return pagesFreed;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowTruncate(string what, FileRange fr, Errno err) =>
        throw new InvalidOperationException(what == "Zeroing" ? $"Zeroing {fr} failed: {err.Message()}" : $"Failed to map {fr}: {err.Message()}");

    /// <summary>The ReaderFunc that Fill passes to MemoryFile.Allocate for one gap.</summary>
    private sealed class FillReader(IContext ctx, ulong start, ulong fileSize, ReadAtFunc readAt)
    {
        public Errno Read(BlockSeq dsts, out ulong total)
        {
            ulong done = 0;
            while (!dsts.IsEmpty)
            {
                Errno err = ReadOnce(dsts, start + done, out ulong n);
                done += n;
                dsts = dsts.DropFirst64(n);
                if (err != Errno.NOERRNO)
                {
                    if (err == GoErr.EOF)
                    {
                        // MemoryFile.Allocate truncates down to a page
                        // boundary, but Fill zero-fills to the end of the page.
                        ulong donepg = HostArch.PageRoundUp(done, out bool ok);
                        if (ok && donepg != done)
                        {
                            // Go discards the result of this DropFirst64, so
                            // the emptiness check below sees the undropped dsts.
                            _ = dsts.DropFirst64(donepg - done);
                            done = donepg;
                            if (dsts.IsEmpty)
                            {
                                total = done;
                                return Errno.NOERRNO;
                            }
                        }
                    }
                    total = done;
                    return err;
                }
            }
            total = done;
            return Errno.NOERRNO;
        }

        private Errno ReadOnce(BlockSeq dsts, ulong off, out ulong n)
        {
            if (off >= fileSize)
            {
                n = 0;
                return GoErr.EOF;
            }
            if (off + dsts.NumBytes > fileSize)
            {
                ulong rd = fileSize - off;
                Errno err = readAt(ctx, dsts.TakeFirst64(rd), off, out n);
                if (n == rd && err == Errno.NOERRNO)
                {
                    return GoErr.EOF;
                }
                return err;
            }
            return readAt(ctx, dsts, off, out n);
        }
    }
}
