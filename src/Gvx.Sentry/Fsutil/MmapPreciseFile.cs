// Port of pkg/sentry/fsutil/mmap_precise_file.go. refs_set.go and
// mapping_set.go, its segment set instantiations, are Gvx.Segment.SegmentSet
// with PreciseRefsSetFunctions and PreciseMappingSetFunctions (minDegree 3,
// no gap tracking).

using System.Runtime.CompilerServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Safemem;
using Gvx.Segment;
using Gvx.Sentry.Memmap;
using MemmapPkg = Gvx.Sentry.Memmap.Memmap;

namespace Gvx.Sentry.Fsutil;

/// <summary>The segment set parameters of MmapPreciseFile's reference counts (Go: refsSetFuncs).</summary>
public readonly struct PreciseRefsSetFunctions : ISetFunctions<ulong, ulong>
{
    public static ulong MinKey => 0;

    public static ulong MaxKey => ulong.MaxValue;

    public static void ClearValue(ref ulong value) => value = 0;

    public static bool Merge(Range<ulong> r1, ulong v1, Range<ulong> r2, ulong v2, out ulong merged)
    {
        merged = v1;
        return v1 == v2;
    }

    public static void Split(Range<ulong> r, ulong v, ulong split, out ulong v1, out ulong v2) => (v1, v2) = (v, v);

    public static string FormatRange(Range<ulong> r) => ((FileRange)r).ToString();
}

/// <summary>An internal mapping of an MmapPreciseFile range (Go: mapping).</summary>
public record struct PreciseMapping(nint Addr, bool Writable);

/// <summary>The segment set parameters of MmapPreciseFile's mappings (Go: mappingSetFuncs).</summary>
public readonly struct PreciseMappingSetFunctions : ISetFunctions<ulong, PreciseMapping>
{
    public static ulong MinKey => 0;

    public static ulong MaxKey => ulong.MaxValue;

    public static void ClearValue(ref PreciseMapping value) => value = default;

    public static bool Merge(Range<ulong> r1, PreciseMapping v1, Range<ulong> r2, PreciseMapping v2, out PreciseMapping merged)
    {
        // The writability must match and the host addresses must be contiguous.
        if (v1.Writable != v2.Writable || v1.Addr + (nint)r1.Length() != v2.Addr)
        {
            merged = default;
            return false;
        }
        merged = v1;
        return true;
    }

    public static void Split(Range<ulong> r, PreciseMapping v, ulong split, out PreciseMapping v1, out PreciseMapping v2)
    {
        ulong n = split - r.Start;
        v1 = v;
        v2 = v with { Addr = v.Addr + (nint)n };
    }

    public static string FormatRange(Range<ulong> r) => ((FileRange)r).ToString();
}

/// <summary>
/// An MmapFile that does not account referenced pages, and maps them into
/// the sentry at exactly the page boundaries requested (Go:
/// fsutil.MmapPreciseFile). Call SetFD before first use.
/// </summary>
public sealed class MmapPreciseFile : IMmapFile
{
    // Immutable after initialization.
    private long _fd;
    private MemoryType _memType;
    private bool _addrMustEqualFileOffset;

    private readonly Lock _refsMu = new();

    // Guarded by _refsMu.
    private bool _mappableReleased;

    // Guarded by _refsMu.
    private readonly SegmentSet<ulong, ulong, PreciseRefsSetFunctions> _refs = new();

    private readonly Lock _mapsMu = new();

    // Internal mappings of the device. They hold host addresses of this
    // process, so they are never saved. Guarded by _mapsMu.
    private readonly SegmentSet<ulong, PreciseMapping, PreciseMappingSetFunctions> _mappings = new();

    /// <summary>Implements MmapFile.SetFD.</summary>
    public void SetFD(long fd) => _fd = fd;

    /// <summary>Sets the value MemoryType returns. Call before first use.</summary>
    public void SetMemType(MemoryType mt) => _memType = mt;

    /// <summary>Maps the descriptor at addresses equal to its file offsets. Call before first use.</summary>
    public void RequireAddrEqualsFileOffset() => _addrMustEqualFileOffset = true;

    private void CloseFD()
    {
        if (_fd >= 0)
        {
            Posix.Close((int)_fd);
            _fd = -1;
        }
    }

    /// <summary>Implements MmapFile.MappableRelease.</summary>
    public void MappableRelease()
    {
        lock (_refsMu)
        {
            if (_mappableReleased)
            {
                return;
            }
            _mappableReleased = true;
            if (_refs.IsEmpty())
            {
                CloseFD();
            }
        }
    }

    /// <summary>Implements memmap.File.IncRef.</summary>
    public void IncRef(FileRange fr, uint memCgID)
    {
        lock (_refsMu)
        {
            var (seg, gap) = _refs.Find(fr.Start);
            while (seg.Ok || gap.Ok)
            {
                if (seg.Ok)
                {
                    seg = _refs.Isolate(seg, fr);
                    ref ulong refs = ref seg.ValueRef;
                    ulong newRefs = refs + 1;
                    if (newRefs < refs)
                    {
                        ThrowOverflow(fr, seg.Range);
                    }
                    refs = newRefs;
                }
                else if (gap.Ok)
                {
                    seg = _refs.InsertWithoutMerging(gap, fr.Intersect(gap.Range), 1);
                }
                if (seg.End >= fr.End)
                {
                    break;
                }
                fr.Start = seg.End;
                (seg, gap) = seg.NextNonEmpty();
            }
        }
    }

    /// <summary>Implements memmap.File.DecRef.</summary>
    public void DecRef(FileRange fr)
    {
        lock (_refsMu)
        {
            var rseg = _refs.FindSegment(fr.Start);
            if (!rseg.Ok)
            {
                ThrowMissing(fr);
            }
            while (fr.Length() > 0 && rseg.Ok)
            {
                rseg = _refs.Isolate(rseg, fr);
                ref ulong refs = ref rseg.ValueRef;
                refs--;
                SegmentSet<ulong, ulong, PreciseRefsSetFunctions>.GapIterator gap = default;
                fr.Start = rseg.End;
                if (refs == 0)
                {
                    Range<ulong> rr = rseg.Range;
                    lock (_mapsMu)
                    {
                        UnmapRangeLocked(rr);
                    }
                    gap = _refs.RemoveRange(rr);
                }
                rseg = gap.Ok ? gap.NextSegment() : rseg.NextSegment();
            }
            if (_mappableReleased && _refs.IsEmpty())
            {
                CloseFD();
            }
        }
    }

    // RemoveRangeWith(r, unmapSegmentLocked) on the mappings, without a
    // delegate. Preconditions: _mapsMu is held.
    private void UnmapRangeLocked(Range<ulong> r)
    {
        var (seg, gap) = _mappings.Find(r.Start);
        if (seg.Ok)
        {
            seg = _mappings.Isolate(seg, r);
            UnmapSegmentLocked(seg);
            gap = _mappings.Remove(seg);
        }
        for (seg = gap.NextSegment(); seg.Ok && seg.Start < r.End; seg = gap.NextSegment())
        {
            seg = _mappings.SplitAfter(seg, r.End);
            UnmapSegmentLocked(seg);
            gap = _mappings.Remove(seg);
        }
    }

    /// <summary>Implements memmap.File.MapInternal.</summary>
    public Errno MapInternal(FileRange fr, AccessType at, out BlockSeq bs)
    {
        lock (_mapsMu)
        {
            int prot = Linux.PROT_READ;
            if (at.Write)
            {
                prot |= Linux.PROT_WRITE;
            }
            FileRange origFR = fr;
            var blocks = new List<Block>();
            var (seg, gap) = _mappings.Find(fr.Start);
            while (seg.Ok || gap.Ok)
            {
                if (seg.Ok)
                {
                    Errno errno = MapInternalSegment(ref fr, ref seg, prot, at.Write, out Block block);
                    if (errno != Errno.NOERRNO)
                    {
                        bs = default;
                        return errno;
                    }
                    blocks.Add(block);
                    (seg, gap) = seg.NextNonEmpty();
                    if (fr.Length() == 0)
                    {
                        break;
                    }
                }
                if (gap.Ok)
                {
                    Errno errno = MapInternalGap(ref fr, gap, prot, at.Write, out Block block, out var newSeg);
                    if (errno != Errno.NOERRNO)
                    {
                        bs = default;
                        return errno;
                    }
                    blocks.Add(block);
                    (seg, gap) = (newSeg.NextSegment(), default);
                    if (fr.Length() == 0)
                    {
                        break;
                    }
                }
            }
            if (fr.Length() > 0)
            {
                // A gap's new mapping merged with the next segment (the host
                // placed it just below), so the loop skipped past fr. Go
                // returns fmt.Errorf("failed to map range %v").
                Log.Warningf($"fsutil.MmapPreciseFile: failed to map range {origFR}");
                bs = default;
                return Errno.EFAULT;
            }
            bs = BlockSeq.FromSlice([.. blocks]);
            return Errno.NOERRNO;
        }
    }

    // Preconditions: _mapsMu is held.
    private Errno MapInternalSegment(ref FileRange fr, ref SegmentSet<ulong, PreciseMapping, PreciseMappingSetFunctions>.Iterator seg, int prot, bool write, out Block block)
    {
        nint addr = seg.Value.Addr + (nint)(fr.Start - seg.Start);
        FileRange mapRange = ((FileRange)seg.Range).Intersect(fr);
        if (!seg.Value.Writable && write)
        {
            // Upgrade permissions in place, so a failure keeps the mapping.
            // If the segment spans several host VMAs, mprotect can fail after
            // changing some of them; that is harmless, since the segment
            // stays read-only and the next upgrade retries.
            Errno errno = HostErrno.FromResult(Posix.Mprotect(addr, mapRange.Length(), prot));
            if (errno != Errno.NOERRNO)
            {
                block = default;
                return errno;
            }
            seg = _mappings.Isolate(seg, fr);
            seg.ValueRef.Writable = write;
            seg = _mappings.Unisolate(seg);
            mapRange = ((FileRange)seg.Range).Intersect(fr);
        }
        fr.Start = mapRange.End;
        block = Fsutil.UnsafeBlockFromMapping(addr, (int)mapRange.Length());
        return Errno.NOERRNO;
    }

    // Preconditions: _mapsMu is held.
    private Errno MapInternalGap(ref FileRange fr, SegmentSet<ulong, PreciseMapping, PreciseMappingSetFunctions>.GapIterator gap, int prot, bool write, out Block block, out SegmentSet<ulong, PreciseMapping, PreciseMappingSetFunctions>.Iterator seg)
    {
        FileRange newRange = fr.Intersect(gap.Range);
        long addr;
        Errno errno;
        if (_addrMustEqualFileOffset)
        {
            addr = Posix.Mmap((nint)newRange.Start, newRange.Length(), prot, Linux.MAP_SHARED | Linux.MAP_FIXED_NOREPLACE, (int)_fd, (long)newRange.Start);
            errno = HostErrno.FromResult(addr);
            if (errno == Errno.NOERRNO && (ulong)addr != newRange.Start)
            {
                // The host predates MAP_FIXED_NOREPLACE and the address
                // would conflict with a mapping. Report EEXIST as
                // MAP_FIXED_NOREPLACE does.
                errno = Errno.EEXIST;
                Posix.Munmap((nint)addr, newRange.Length());
            }
        }
        else
        {
            addr = Posix.Mmap(0, newRange.Length(), prot, Linux.MAP_SHARED, (int)_fd, (long)newRange.Start);
            errno = HostErrno.FromResult(addr);
        }
        if (errno != Errno.NOERRNO)
        {
            block = default;
            seg = default;
            return errno;
        }
        fr.Start = newRange.End;
        seg = _mappings.Insert(gap, newRange, new PreciseMapping((nint)addr, write));
        block = Fsutil.UnsafeBlockFromMapping((nint)addr, (int)newRange.Length());
        return Errno.NOERRNO;
    }

    // Preconditions: _mapsMu is held.
    private static void UnmapSegmentLocked(SegmentSet<ulong, PreciseMapping, PreciseMappingSetFunctions>.Iterator mseg)
    {
        int r = Posix.Munmap(mseg.Value.Addr, mseg.Range.Length());
        if (r < 0)
        {
            // This leaks address space but is otherwise harmless.
            Log.Warningf($"fsutil.MmapPreciseFile: failed to unmap mapping 0x{mseg.Range.Start:x}: {HostErrno.FromResult(r).Message()}");
        }
    }

    /// <summary>Implements memmap.File.MemoryType.</summary>
    public MemoryType MemoryType() => _memType;

    public Errno BufferReadAt(ulong off, Span<byte> dst, out ulong n) => MemmapPkg.NoBufferedIOFallback(out n);

    public Errno BufferWriteAt(ulong off, ReadOnlySpan<byte> src, out ulong n) => MemmapPkg.NoBufferedIOFallback(out n);

    /// <summary>Implements memmap.File.DataFD.</summary>
    public Errno DataFD(FileRange fr, out long fd)
    {
        fd = _fd;
        return Errno.NOERRNO;
    }

    /// <summary>Implements memmap.File.FD.</summary>
    public long FD() => _fd;

    // Test views of the unexported state.
    internal SegmentSet<ulong, ulong, PreciseRefsSetFunctions> RefsForTest() => _refs;

    /// <summary>The saved fields other than the reference set, for checkpoints.</summary>
    internal (long Fd, MemoryType MemType, bool AddrMustEqualFileOffset, bool MappableReleased) SavedState
    {
        get
        {
            lock (_refsMu)
            {
                return (_fd, _memType, _addrMustEqualFileOffset, _mappableReleased);
            }
        }
        set
        {
            lock (_refsMu)
            {
                (_fd, _memType, _addrMustEqualFileOffset, _mappableReleased) = value;
            }
        }
    }

    internal bool MappableReleasedForTest() => _mappableReleased;

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowOverflow(FileRange fr, Range<ulong> r) =>
        throw new InvalidOperationException($"fsutil.MmapPreciseFile.IncRef({fr}): adding page reference to {(FileRange)r} would overflow");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowMissing(FileRange fr) =>
        throw new InvalidOperationException($"could not find segment for range {fr}");
}
