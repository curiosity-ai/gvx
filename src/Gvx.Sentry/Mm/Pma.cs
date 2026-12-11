// Port of pkg/sentry/mm/pma.go, the pma type of mm.go, the pma_set.go
// instantiation (Gvx.Segment.SegmentSet with PmaSetFunctions: minimum
// degree 8, no gap tracking), and mapInternalOf from
// hostwrite_observe_xplat.go.

using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Segment;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Usage;
using MemmapPkg = Gvx.Sentry.Memmap.Memmap;
using PmaGapIterator = Gvx.Segment.SegmentSet<ulong, Gvx.Sentry.Mm.Pma, Gvx.Sentry.Mm.PmaSetFunctions>.GapIterator;
using PmaIterator = Gvx.Segment.SegmentSet<ulong, Gvx.Sentry.Mm.Pma, Gvx.Sentry.Mm.PmaSetFunctions>.Iterator;
using VmaIterator = Gvx.Segment.SegmentSet<ulong, Gvx.Sentry.Mm.Vma, Gvx.Sentry.Mm.VmaSetFunctions>.Iterator;

namespace Gvx.Sentry.Mm;

/// <summary>A platform mapping area: memory that backs part of a vma (Go: mm.pma).</summary>
internal struct Pma
{
    /// <summary>The file that backs this pma; the pma holds a reference on its range.</summary>
    public IFile? File;

    /// <summary>The offset into File of the pma start.</summary>
    public ulong Off;

    /// <summary>The permissions returned by Mappable.Translate.</summary>
    public AccessType TranslatePerms;

    public AccessType EffectivePerms;
    public AccessType MaxPerms;

    /// <summary>Whether the pma must be copied before writes.</summary>
    public bool NeedCOW;

    /// <summary>Whether the memory is exclusive to this MemoryManager.</summary>
    public bool Private;

    /// <summary>Whether the memory is backed by huge pages.</summary>
    public bool Huge;

    /// <summary>Cached internal mappings of the whole pma, or empty.</summary>
    public BlockSeq InternalMappings;
}

/// <summary>The segment set parameters of the pma set (Go: pmaSetFunctions).</summary>
internal readonly struct PmaSetFunctions : ISetFunctions<ulong, Pma>
{
    public static ulong MinKey => 0;

    public static ulong MaxKey => ulong.MaxValue;

    public static int MinDegree => 8;

    public static void ClearValue(ref Pma pma)
    {
        pma.File = null;
        pma.InternalMappings = default;
    }

    public static bool Merge(Range<ulong> ar1, Pma pma1, Range<ulong> ar2, Pma pma2, out Pma merged)
    {
        if (!ReferenceEquals(pma1.File, pma2.File) ||
            pma1.Off + ar1.Length() != pma2.Off ||
            pma1.TranslatePerms != pma2.TranslatePerms ||
            pma1.EffectivePerms != pma2.EffectivePerms ||
            pma1.MaxPerms != pma2.MaxPerms ||
            pma1.NeedCOW != pma2.NeedCOW ||
            pma1.Private != pma2.Private ||
            pma1.Huge != pma2.Huge)
        {
            merged = default;
            return false;
        }

        // Discard internal mappings instead of merging them, since merging
        // allocates and getting them again may not.
        pma1.InternalMappings = default;
        merged = pma1;
        return true;
    }

    public static void Split(Range<ulong> ar, Pma p, ulong split, out Pma p1, out Pma p2)
    {
        ulong newlen1 = split - ar.Start;
        p1 = p;
        p2 = p;
        p2.Off += newlen1;
        if (!p.InternalMappings.IsEmpty)
        {
            p1.InternalMappings = p.InternalMappings.TakeFirst64(newlen1);
            p2.InternalMappings = p.InternalMappings.DropFirst64(newlen1);
        }
    }

    public static string FormatRange(Range<ulong> r) => new AddrRange(r.Start, r.End).ToString();
}

/// <summary>Helpers over pma iterators.</summary>
internal static class PmaExtensions
{
    public static AddrRange AddrRange(this PmaIterator pseg) => pseg.Range.AR();

    public static AddrRange AddrRange(this PmaGapIterator pgap) => pgap.Range.AR();

    public static FileRange FileRange(this PmaIterator pseg) => pseg.FileRangeOf(pseg.AddrRange());

    /// <summary>Preconditions: the pma contains ar; ar.Length() != 0.</summary>
    public static FileRange FileRangeOf(this PmaIterator pseg, AddrRange ar)
    {
        ulong off = pseg.ValueRef.Off;
        ulong pstart = pseg.Start;
        return new FileRange(off + (ar.Start.Value - pstart), off + (ar.End.Value - pstart));
    }

    /// <summary>
    /// Returns internal mappings for ar and caches those of the whole pma.
    /// Preconditions: activeMu is write-locked; the pma contains ar.
    /// </summary>
    public static Errno GetInternalMappingsLocked(this PmaIterator pseg, AddrRange ar, out BlockSeq bs)
    {
        ref Pma pma = ref pseg.ValueRef;
        if (pma.InternalMappings.IsEmpty && !pseg.InternalMappingsUncached())
        {
            Errno err = pseg.InternalMappingsOfLocked(pseg.AddrRange(), out BlockSeq ims);
            if (err != Errno.NOERRNO)
            {
                bs = default;
                return err;
            }
            pma.InternalMappings = ims;
        }
        return pseg.InternalMappingsOfLocked(ar, out bs);
    }

    /// <summary>Returns internal mappings for ar from the cache or the file.</summary>
    public static Errno InternalMappingsOfLocked(this PmaIterator pseg, AddrRange ar, out BlockSeq bs)
    {
        ref Pma pma = ref pseg.ValueRef;
        if (!pma.InternalMappings.IsEmpty)
        {
            bs = pma.InternalMappings.DropFirst64(ar.Start.Value - pseg.Start).TakeFirst64(ar.Length());
            return Errno.NOERRNO;
        }
        // Use maxPerms: some constraints, such as read-only file mappings,
        // are only visible to vmas. Internal mappings never execute.
        AccessType perms = pma.MaxPerms with { Execute = false };
        return Mm.MapInternalOf(pma.File!, pseg.FileRangeOf(ar), perms, out bs);
    }

    /// <summary>
    /// Reports whether internal mappings of pseg must not be cached, so that
    /// each access waits only for the async page loading of the pages it
    /// accesses rather than of the whole pma (Go: internalMappingsUncached).
    /// </summary>
    public static bool InternalMappingsUncached(this PmaIterator pseg) =>
        pseg.ValueRef.File is Gvx.Sentry.Pgalloc.MemoryFile mf && mf.IsAsyncLoading() && pseg.AddrRange().Length() > MemoryManager.AsyncLoadMapUnit;
}

/// <summary>File references to drop once no lock is held (Go: pendingFileDecRefs).</summary>
internal sealed class PendingFileDecRefs
{
    [ThreadStatic]
    private static PendingFileDecRefs? t_pool;

    private readonly List<(IFile File, FileRange Fr)> _slice = [];

    public static PendingFileDecRefs Append(PendingFileDecRefs? pfdrs, IFile file, FileRange fr)
    {
        if (pfdrs is null)
        {
            pfdrs = t_pool ?? new PendingFileDecRefs();
            t_pool = null;
        }
        pfdrs._slice.Add((file, fr));
        return pfdrs;
    }

    /// <summary>Releases every reference and returns the object to the pool.</summary>
    public void Cleanup()
    {
        foreach (var (file, fr) in _slice)
        {
            file.DecRef(fr);
        }
        _slice.Clear();
        t_pool = this;
    }
}

/// <summary>Reads a BlockSeq for an allocation (Go: safemem.BlockSeqReader.ReadToBlocks as a func value).</summary>
internal sealed class BlockSeqReaderFunc(BlockSeq blocks)
{
    private BlockSeqReader _r = new(blocks);

    public Errno ReadToBlocks(BlockSeq dsts, out ulong n) => _r.ReadToBlocks(dsts, out n);
}

public sealed partial class MemoryManager
{
    /// <summary>
    /// Checks that pmas exist for all addresses in ar and allow access at. If
    /// so, returns the pma containing ar.Start, else a terminal iterator.
    /// Preconditions: ar.Length() != 0.
    /// </summary>
    internal PmaIterator ExistingPMAsLocked(AddrRange ar, AccessType at, bool ignorePermissions, bool needInternalMappings)
    {
        PmaIterator first = _pmas.FindSegment(ar.Start.Value);
        PmaIterator pseg = first;
        while (pseg.Ok)
        {
            ref Pma pma = ref pseg.ValueRef;
            AccessType perms = ignorePermissions ? pma.MaxPerms : pma.EffectivePerms;
            if (!perms.SupersetOf(at))
            {
                return default;
            }
            if (needInternalMappings && pma.InternalMappings.IsEmpty && !pseg.InternalMappingsUncached())
            {
                return default;
            }
            if (ar.End.Value <= pseg.End)
            {
                return first;
            }
            pseg = pseg.NextNonEmpty().Seg;
        }

        // Ran out of pmas before reaching ar.End.
        return default;
    }

    /// <summary>Reports whether pmas exist for all addresses in ars and allow access at.</summary>
    internal bool ExistingVecPMAsLocked(AddrRangeSeq ars, AccessType at, bool ignorePermissions, bool needInternalMappings)
    {
        for (; !ars.IsEmpty; ars = ars.Tail())
        {
            AddrRange ar = ars.Head();
            if (ar.Length() != 0 && !ExistingPMAsLocked(ar, at, ignorePermissions, needInternalMappings).Ok)
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>
    /// Ensures that pmas exist for all addresses in ar and allow access at.
    /// Returns the pma containing ar.Start (unspecified if none), the gap
    /// after the last pma in ar, and an error if only a prefix is covered.
    /// Preconditions: ar.Length() != 0; vseg contains ar.Start; vmas allow
    /// access at for all of ar.
    /// </summary>
    internal Errno GetPMAsLocked(IContext ctx, VmaIterator vseg, AddrRange ar, AccessType at, bool callerIndirectCommit, bool forPin, out PmaIterator pstart, out PmaGapIterator pend)
    {
        // Page-align ar so that all AddrRanges are aligned.
        Addr end = ar.End.RoundUp(out bool ok);
        Errno alignerr = Errno.NOERRNO;
        if (!ok)
        {
            end = ar.End.RoundDown();
            alignerr = Errno.EFAULT;
        }
        ar = new AddrRange(ar.Start.RoundDown(), end);

        Errno perr = GetPMAsInternalLocked(ctx, vseg, ar, at, callerIndirectCommit, forPin, out pstart, out pend);
        if (pend.Start <= ar.Start.Value)
        {
            pstart = default;
            return perr;
        }
        // pstart may be terminal due to iterator invalidation.
        if (!pstart.Ok)
        {
            pstart = FindOrSeekPrevUpperBoundPMA(ar.Start, pend);
        }
        return perr != Errno.NOERRNO ? perr : alignerr;
    }

    /// <summary>
    /// Ensures that pmas exist for all addresses in ars. Returns the prefix
    /// of ars that pmas cover, with an error if it is not all of ars.
    /// </summary>
    internal Errno GetVecPMAsLocked(IContext ctx, AddrRangeSeq ars, AccessType at, bool callerIndirectCommit, out AddrRangeSeq covered)
    {
        for (AddrRangeSeq arsit = ars; !arsit.IsEmpty; arsit = arsit.Tail())
        {
            AddrRange ar = arsit.Head();
            if (ar.Length() == 0)
            {
                continue;
            }

            // Page-align ar so that all AddrRanges are aligned.
            Addr end = ar.End.RoundUp(out bool ok);
            Errno alignerr = Errno.NOERRNO;
            if (!ok)
            {
                end = ar.End.RoundDown();
                alignerr = Errno.EFAULT;
            }
            ar = new AddrRange(ar.Start.RoundDown(), end);

            Errno perr = GetPMAsInternalLocked(ctx, _vmas.FindSegment(ar.Start.Value), ar, at, callerIndirectCommit, false, out _, out PmaGapIterator pend);
            if (perr != Errno.NOERRNO)
            {
                covered = TruncatedAddrRangeSeq(ars, arsit, pend.Start);
                return perr;
            }
            if (alignerr != Errno.NOERRNO)
            {
                covered = TruncatedAddrRangeSeq(ars, arsit, pend.Start);
                return alignerr;
            }
        }
        covered = ars;
        return Errno.NOERRNO;
    }

    private Direction GetDefaultAllocationDirection() =>
        _layout.DefaultDirection == Arch.MmapDirection.MmapTopDown ? Direction.TopDown : Direction.BottomUp;

    /// <summary>Picks the file allocation direction from the address space direction and access order.</summary>
    private Direction GetAllocationDirection(AddrRange ar, ref Vma vma)
    {
        ulong lastFault = Volatile.Read(ref vma.LastFault);
        ulong arStart = ar.Start.Value;
        if (lastFault == 0 || lastFault == arStart)
        {
            return GetDefaultAllocationDirection();
        }
        // Allocate downward for downward access, so pages coalesce.
        return arStart < lastFault ? Direction.TopDown : Direction.BottomUp;
    }

    /// <summary>
    /// GetPMAsLocked for a page-aligned ar. pstart is best effort: it may be
    /// terminal even if a pma contains ar.Start.
    /// </summary>
    private Errno GetPMAsInternalLocked(IContext ctx, VmaIterator vseg, AddrRange ar, AccessType at, bool callerIndirectCommit, bool forPin, out PmaIterator pstart, out PmaGapIterator pgapOut)
    {
        PendingFileDecRefs? pfdrs = null;
        AddrRange unmapAR = default;
        try
        {
            return GetPMAsInternalLockedBody(ctx, vseg, ar, at, callerIndirectCommit, forPin, ref pfdrs, ref unmapAR, out pstart, out pgapOut);
        }
        finally
        {
            UnmapASLocked(unmapAR);
            pfdrs?.Cleanup();
        }
    }

    private Errno GetPMAsInternalLockedBody(IContext ctx, VmaIterator vseg, AddrRange ar, AccessType at, bool callerIndirectCommit, bool forPin,
        ref PendingFileDecRefs? pfdrs, ref AddrRange unmapAR, out PmaIterator pstart, out PmaGapIterator pgapOut)
    {
        ref Vma vma0 = ref vseg.ValueRef;
        uint memCgID = MemoryFile.MemoryCgroupIDFromContext(ctx);
        Direction allocDir = GetAllocationDirection(ar, ref vma0);
        Volatile.Write(ref vma0.LastFault, ar.Start.Value);

        // Limit the allocated range to ar, aligned to huge page boundaries.
        AddrRange hugeMaskAR = HugepageAligned(ar);
        // Iterate vmas and pmas only within ar, so no unneeded pma is
        // allocated or copied.
        var (pseg, pgap) = _pmas.Find(ar.Start.Value);
        pstart = pseg;
        while (true)
        {
            // Get pmas for this vma.
            AddrRange vsegAR = vseg.AddrRange().Intersect(ar);
            ref Vma vma = ref vseg.ValueRef;
            while (true)
            {
                if (pgap.Ok && pgap.Start < vsegAR.End.Value)
                {
                    // Need a pma here.
                    AddrRange optAR = vseg.AddrRange().Intersect(pgap.AddrRange());
                    if (vma.Mappable is null)
                    {
                        // Private anonymous mappings get pmas by allocating,
                        // limited to ar expanded to huge page alignment.
                        AddrRange allocAR = optAR.Intersect(hugeMaskAR);
                        // Don't back stacks with huge pages.
                        bool mayHuge = _mf.HugepagesEnabled() && !vma.GrowsDown && !vma.IsStack;
                        bool huge = false;
                        if (mayHuge)
                        {
                            if (allocAR.IsHugePageAligned())
                            {
                                huge = true;
                            }
                            else
                            {
                                Addr startHugeRoundUp = allocAR.Start.HugeRoundUp(out bool hok);
                                Addr endHugeRoundDown = allocAR.End.HugeRoundDown();
                                if (hok && startHugeRoundUp < endHugeRoundDown)
                                {
                                    // allocAR contains a full aligned huge page.
                                    if (allocAR.Start != startHugeRoundUp)
                                    {
                                        // Leave the full huge pages to a later iteration.
                                        allocAR = allocAR with { End = startHugeRoundUp };
                                    }
                                    else
                                    {
                                        // Leave the sub-huge-page tail to a later iteration.
                                        allocAR = allocAR with { End = endHugeRoundDown };
                                        huge = true;
                                    }
                                }
                            }
                        }
                        var allocOpts = new AllocOpts
                        {
                            Kind = MemoryKind.Anonymous,
                            MemCgID = memCgID,
                            Mode = AllocationMode.AllocateUncommitted,
                            Huge = huge,
                            Dir = allocDir,
                        };
                        // The caller commits every page only for huge
                        // allocations or single pages.
                        if (callerIndirectCommit && (huge || allocAR.Length() == HostArch.PageSize))
                        {
                            allocOpts.Mode = AllocationMode.AllocateCallerIndirectCommit;
                        }
                        Errno aerr = _mf.Allocate(allocAR.Length(), allocOpts, out FileRange fr);
                        if (aerr != Errno.NOERRNO)
                        {
                            pgapOut = pgap;
                            return aerr;
                        }
                        AddRSSLocked(allocAR);
                        (pseg, pgap) = _pmas.Insert(pgap, allocAR.R(), new Pma
                        {
                            File = _mf,
                            Off = fr.Start,
                            TranslatePerms = AccessType.AnyAccess,
                            EffectivePerms = vma.EffectivePerms,
                            MaxPerms = vma.MaxPerms,
                            // The new memory has one reference, so no copy-on-write.
                            Private = true,
                            Huge = huge,
                        }).NextNonEmpty();
                        pstart = default; // iterators invalidated
                    }
                    else
                    {
                        // Other mappings get pmas by translating.
                        MappableRange optMR = vseg.MappableRangeOf(optAR);
                        AddrRange reqAR = optAR.Intersect(ar);
                        MappableRange reqMR = vseg.MappableRangeOf(reqAR);
                        AccessType perms = at;
                        if (vma.Private)
                        {
                            // The pma will be copy-on-write: require read
                            // permission for the copy, but not write.
                            perms = perms with { Read = true, Write = false };
                        }
                        Errno terr = vma.Mappable.Translate(ctx, reqMR, optMR, perms, out Translation[] ts, out bool bus);
                        if (bus)
                        {
                            terr = MemmapPkg.WrapBusError(terr);
                        }
                        // Install a pma for each translation.
                        if (ts is null || ts.Length == 0)
                        {
                            pgapOut = pgap;
                            return terr;
                        }
                        pstart = default; // iterators invalidated
                        foreach (Translation t in ts)
                        {
                            AddrRange newpmaAR = vseg.AddrRangeOf(t.Source);
                            var newpma = new Pma
                            {
                                File = t.File,
                                Off = t.Offset,
                                TranslatePerms = t.Perms,
                                EffectivePerms = vma.EffectivePerms.Intersect(t.Perms),
                                MaxPerms = vma.MaxPerms.Intersect(t.Perms),
                            };
                            if (vma.Private)
                            {
                                newpma.EffectivePerms = newpma.EffectivePerms with { Write = false };
                                newpma.MaxPerms = newpma.MaxPerms with { Write = false };
                                newpma.NeedCOW = true;
                            }
                            AddRSSLocked(newpmaAR);
                            t.File!.IncRef(t.FileRange(), memCgID);
                            // Translations come in increasing Source order.
                            pseg = _pmas.Insert(pgap, newpmaAR.R(), newpma);
                            pgap = pseg.NextGap();
                        }
                        // Translate's error matters only before ar.End.
                        if (terr != Errno.NOERRNO && vseg.AddrRangeOf(ts[^1].Source).End < ar.End)
                        {
                            pgapOut = pgap;
                            return terr;
                        }
                        // Rewind to the first inserted pma to check whether
                        // copy-on-write must be broken. A translation can
                        // start before vsegAR; a pma that ends before it
                        // needs no copy.
                        Addr rewindStart = vseg.AddrRangeOf(ts[0].Source).Start;
                        if (rewindStart < vsegAR.Start)
                        {
                            rewindStart = vsegAR.Start;
                        }
                        pseg = FindOrSeekPrevUpperBoundPMA(rewindStart, pgap);
                        pgap = default;
                        continue;
                    }
                }
                else if (pseg.Ok && pseg.Start < vsegAR.End.Value)
                {
                    ref Pma oldpma = ref pseg.ValueRef;
                    if ((at.Write || forPin) && IsPMACopyOnWriteLocked(vseg, pseg))
                    {
                        // Break copy-on-write by copying.
                        AddrRange copyAR;
                        if (vma.EffectivePerms.Execute)
                        {
                            // Copy-on-write breaks of executable pages (ELF
                            // loader zeroing, breakpoints) have little
                            // locality, so copy only the required pages.
                            copyAR = pseg.AddrRange().Intersect(ar);
                        }
                        else if (vma.GrowsDown || vma.IsStack)
                        {
                            // A forked process rarely uses much of its stack,
                            // so copy up to one host block on each side.
                            const ulong hostBlockMask = 0x4000 - 1;
                            Addr smStart = ar.Start.Value & ~hostBlockMask;
                            Addr smEnd = (ar.End.Value + hostBlockMask) & ~hostBlockMask;
                            Addr newStart = smStart - 0x4000UL;
                            if (newStart < smStart)
                            {
                                smStart = newStart;
                            }
                            Addr newEnd = smEnd + 0x4000UL;
                            if (newEnd > smEnd)
                            {
                                smEnd = newEnd;
                            }
                            copyAR = pseg.AddrRange().Intersect(new AddrRange(smStart, smEnd));
                        }
                        else
                        {
                            // Huge-page-align the copy, as for private
                            // anonymous allocations.
                            copyAR = pseg.AddrRange().Intersect(hugeMaskAR);
                        }
                        // Get internal mappings from the pma to copy from.
                        Errno ierr = pseg.GetInternalMappingsLocked(copyAR, out BlockSeq ims);
                        if (ierr != Errno.NOERRNO)
                        {
                            pgapOut = pseg.PrevGap();
                            return ierr;
                        }
                        // Copy contents.
                        bool huge = _mf.HugepagesEnabled() && copyAR.IsHugePageAligned();
                        var reader = new BlockSeqReaderFunc(ims);
                        Errno cerr = _mf.Allocate(copyAR.Length(), new AllocOpts
                        {
                            Kind = MemoryKind.Anonymous,
                            MemCgID = memCgID,
                            Mode = AllocationMode.AllocateAndWritePopulate,
                            Huge = huge,
                            Dir = allocDir,
                            ReaderFunc = reader.ReadToBlocks,
                        }, out FileRange fr);
                        if (cerr == GoErr.SafecopyBus)
                        {
                            // If we got SIGBUS during the copy, deliver
                            // SIGBUS to userspace (instead of SIGSEGV) if we're
                            // breaking copy-on-write due to an application
                            // page fault.
                            cerr = MemmapPkg.WrapBusError(cerr);
                        }
                        if (fr.Length() == 0)
                        {
                            pgapOut = pseg.PrevGap();
                            return cerr;
                        }
                        // Replace the pma with the copy where copying
                        // succeeded. RSS does not change.
                        copyAR = copyAR with { End = copyAR.Start + fr.Length() };
                        if (copyAR != pseg.AddrRange())
                        {
                            pseg = _pmas.Isolate(pseg, copyAR.R());
                            pstart = default; // iterators invalidated
                        }
                        oldpma = ref pseg.ValueRef;
                        unmapAR = JoinAddrRanges(unmapAR, copyAR);
                        pfdrs = PendingFileDecRefs.Append(pfdrs, oldpma.File!, pseg.FileRange());
                        oldpma.File = _mf;
                        oldpma.Off = fr.Start;
                        oldpma.TranslatePerms = AccessType.AnyAccess;
                        oldpma.EffectivePerms = vma.EffectivePerms;
                        oldpma.MaxPerms = vma.MaxPerms;
                        oldpma.NeedCOW = false;
                        oldpma.Private = true;
                        oldpma.Huge = huge;
                        oldpma.InternalMappings = default;
                        // Try to merge the pma with its neighbors.
                        PmaIterator prev = pseg.PrevSegment();
                        if (prev.Ok)
                        {
                            PmaIterator merged = _pmas.Merge(prev, pseg);
                            if (merged.Ok)
                            {
                                pseg = merged;
                                pstart = default; // iterators invalidated
                            }
                        }
                        PmaIterator next = pseg.NextSegment();
                        if (next.Ok)
                        {
                            PmaIterator merged = _pmas.Merge(pseg, next);
                            if (merged.Ok)
                            {
                                pseg = merged;
                                pstart = default; // iterators invalidated
                            }
                        }
                        // The copy error matters only before ar.End.
                        if (cerr != Errno.NOERRNO && pseg.End < ar.End.Value)
                        {
                            pgapOut = pseg.NextGap();
                            return cerr;
                        }
                        // Set pseg and pgap for the next iteration.
                        (pseg, pgap) = pseg.NextNonEmpty();
                    }
                    else if (!oldpma.TranslatePerms.SupersetOf(at))
                    {
                        // Get pmas with enough permissions by translating again.
                        // Allow the entire pma to be replaced.
                        AddrRange optAR = pseg.AddrRange();
                        MappableRange optMR = vseg.MappableRangeOf(optAR);
                        AddrRange reqAR = optAR.Intersect(ar);
                        MappableRange reqMR = vseg.MappableRangeOf(reqAR);
                        AccessType perms = oldpma.TranslatePerms.Union(at);
                        Errno terr = vma.Mappable!.Translate(ctx, reqMR, optMR, perms, out Translation[] ts, out bool bus);
                        if (bus)
                        {
                            terr = MemmapPkg.WrapBusError(terr);
                        }
                        // Remove the part of the pma that new translations
                        // cover, then insert new pmas. RSS does not change.
                        if (ts is null || ts.Length == 0)
                        {
                            pgapOut = pseg.PrevGap();
                            return terr;
                        }
                        var transMR = new MappableRange(ts[0].Source.Start, ts[^1].Source.End);
                        AddrRange transAR = vseg.AddrRangeOf(transMR);
                        pseg = _pmas.Isolate(pseg, transAR.R());
                        unmapAR = JoinAddrRanges(unmapAR, transAR);
                        pfdrs = PendingFileDecRefs.Append(pfdrs, pseg.ValueRef.File!, pseg.FileRange());
                        pgap = _pmas.Remove(pseg);
                        pstart = default; // iterators invalidated
                        foreach (Translation t in ts)
                        {
                            AddrRange newpmaAR = vseg.AddrRangeOf(t.Source);
                            var newpma = new Pma
                            {
                                File = t.File,
                                Off = t.Offset,
                                TranslatePerms = t.Perms,
                                EffectivePerms = vma.EffectivePerms.Intersect(t.Perms),
                                MaxPerms = vma.MaxPerms.Intersect(t.Perms),
                            };
                            if (vma.Private)
                            {
                                newpma.EffectivePerms = newpma.EffectivePerms with { Write = false };
                                newpma.MaxPerms = newpma.MaxPerms with { Write = false };
                                newpma.NeedCOW = true;
                            }
                            t.File!.IncRef(t.FileRange(), memCgID);
                            pseg = _pmas.Insert(pgap, newpmaAR.R(), newpma);
                            pgap = pseg.NextGap();
                        }
                        // Translate's error matters only before ar.End.
                        if (terr != Errno.NOERRNO && pseg.End < ar.End.Value)
                        {
                            pgapOut = pgap;
                            return terr;
                        }
                        // Set pseg and pgap for the next iteration.
                        if (pgap.Range.Length() == 0)
                        {
                            pseg = pgap.NextSegment();
                            pgap = default;
                        }
                        else
                        {
                            pseg = default;
                        }
                    }
                    else
                    {
                        // A usable pma; continue.
                        (pseg, pgap) = pseg.NextNonEmpty();
                    }
                }
                else
                {
                    break;
                }
            }
            // Go to the next vma.
            if (ar.End.Value <= vseg.End)
            {
                pgapOut = pgap.Ok ? pgap : pseg.PrevGap();
                return Errno.NOERRNO;
            }
            vseg = vseg.NextSegment();
        }
    }

    private static AddrRange HugepageAligned(AddrRange ar)
    {
        var aligned = new AddrRange(ar.Start.HugeRoundDown(), ar.End);
        Addr end = ar.End.HugeRoundUp(out bool ok);
        if (ok)
        {
            aligned = aligned with { End = end };
        }
        return aligned;
    }

    /// <summary>
    /// Reports whether the pma must be copied to be written. A private
    /// copy-on-write pma that holds the only reference on its memory takes
    /// ownership instead and stops needing copy-on-write.
    /// </summary>
    internal bool IsPMACopyOnWriteLocked(VmaIterator vseg, PmaIterator pseg)
    {
        ref Pma pma = ref pseg.ValueRef;
        if (!pma.NeedCOW)
        {
            return false;
        }
        if (!pma.Private)
        {
            return true;
        }
        // Only Fork takes more references, and activeMu excludes it.
        if (_mf.HasUniqueRef(pseg.FileRange()))
        {
            pma.NeedCOW = false;
            // pma.private implies translatePerms == AnyAccess.
            ref Vma vma = ref vseg.ValueRef;
            pma.EffectivePerms = vma.EffectivePerms;
            pma.MaxPerms = vma.MaxPerms;
            return false;
        }
        return true;
    }

    /// <summary>Implements IMappingSpace.Invalidate.</summary>
    public void Invalidate(AddrRange ar, InvalidateOpts opts)
    {
        _activeMu.Lock();
        try
        {
            if (_captureInvalidations)
            {
                (_capturedInvalidations ??= []).Add((ar, opts));
                return;
            }
            InvalidateLocked(ar, opts.InvalidatePrivate, true);
        }
        finally
        {
            _activeMu.Unlock();
        }
    }

    /// <summary>
    /// Removes pmas and their AddressSpace mappings in ar.
    /// Preconditions: ar.Length() != 0; ar is page-aligned.
    /// </summary>
    internal void InvalidateLocked(AddrRange ar, bool invalidatePrivate, bool invalidateShared)
    {
        bool didUnmapAS = false;
        PmaIterator pseg = _pmas.LowerBoundSegment(ar.Start.Value);
        while (pseg.Ok && pseg.Start < ar.End.Value)
        {
            bool priv = pseg.ValueRef.Private;
            if ((invalidatePrivate && priv) || (invalidateShared && !priv))
            {
                pseg = _pmas.Isolate(pseg, ar.R());
                if (!didUnmapAS)
                {
                    // Unmap all of ar to minimize host syscalls, extended to
                    // the neighboring pmas so lower layers can free page
                    // table pages. Mappings go before file DecRefs.
                    Addr ustart, uend;
                    PmaIterator prev = pseg.PrevSegment();
                    ustart = prev.Ok ? prev.End : _layout.MinAddr;
                    PmaIterator last = _pmas.LowerBoundSegment(ar.End.Value);
                    if (last.Ok)
                    {
                        uend = last.Start < ar.End.Value ? ar.End : last.Start;
                    }
                    else
                    {
                        uend = _layout.MaxAddr;
                    }
                    UnmapASLocked(new AddrRange(ustart, uend));
                    didUnmapAS = true;
                }
                RemoveRSSLocked(pseg.AddrRange());
                pseg.ValueRef.File!.DecRef(pseg.FileRange());
                pseg = _pmas.Remove(pseg).NextSegment();
            }
            else
            {
                pseg = pseg.NextSegment();
            }
        }
    }

    /// <summary>
    /// Returns the file ranges mapped by ar with a reference on each, which
    /// the caller drops with Unpin. Breaks copy-on-write even for reads.
    /// May return both ranges and an error.
    /// Preconditions: ar.Length() != 0; ar is page-aligned.
    /// </summary>
    public Errno Pin(IContext ctx, AddrRange ar, AccessType at, bool ignorePermissions, out PinnedRange[] prs)
    {
        prs = [];
        // Ensure that we have usable vmas.
        _mappingMu.RLock();
        Errno verr = GetVMAsLocked(ar, at, ignorePermissions, out VmaIterator vseg, out var vend);
        Addr vendaddr = vend.Start;
        if (vendaddr < ar.End)
        {
            if (vendaddr <= ar.Start)
            {
                _mappingMu.RUnlock();
                return verr;
            }
            ar = ar with { End = vendaddr };
        }

        // Ensure that we have usable pmas.
        _activeMu.Lock();
        _hasPinned = true;
        Errno perr = GetPMAsLocked(ctx, vseg, ar, at, false, true, out PmaIterator pseg, out PmaGapIterator pend);
        _mappingMu.RUnlock();
        Addr pendaddr = pend.Start;
        if (pendaddr < ar.End)
        {
            if (pendaddr <= ar.Start)
            {
                _activeMu.Unlock();
                return perr;
            }
            ar = ar with { End = pendaddr };
        }

        uint memCgID = MemoryFile.MemoryCgroupIDFromContext(ctx);
        // Gather pmas.
        var list = new List<PinnedRange>();
        while (pseg.Ok && pseg.Start < ar.End.Value)
        {
            AddrRange psar = pseg.AddrRange().Intersect(ar);
            IFile f = pseg.ValueRef.File!;
            FileRange fr = pseg.FileRangeOf(psar);
            f.IncRef(fr, memCgID);
            list.Add(new PinnedRange(psar, f, fr.Start));
            pseg = pseg.NextSegment();
        }
        _activeMu.Unlock();
        prs = [.. list];

        // Return the first error in order of progress through ar.
        return perr != Errno.NOERRNO ? perr : verr;
    }

    /// <summary>
    /// Moves every pma in oldAR to newAR.
    /// Preconditions: oldAR and newAR are page-aligned, do not overlap, and
    /// newAR is at least as long and holds no pmas.
    /// </summary>
    internal void MovePMAsLocked(AddrRange oldAR, AddrRange newAR)
    {
        var moved = new List<(AddrRange OldAR, Pma Pma)>();
        PmaIterator pseg = _pmas.LowerBoundSegment(oldAR.Start.Value);
        while (pseg.Ok && pseg.Start < oldAR.End.Value)
        {
            pseg = _pmas.Isolate(pseg, oldAR.R());
            moved.Add((pseg.AddrRange(), pseg.Value));
            // No RSS change: the same pmas are inserted again below.
            pseg = _pmas.Remove(pseg).NextSegment();
        }

        ulong off = newAR.Start - oldAR.Start;
        PmaGapIterator pgap = _pmas.FindGap(newAR.Start.Value);
        foreach (var (mar, mpma) in moved)
        {
            var pmaNewAR = new AddrRange(mar.Start + off, mar.End + off);
            pgap = _pmas.Insert(pgap, pmaNewAR.R(), mpma).NextGap();
        }

        UnmapASLocked(oldAR);
    }

    /// <summary>
    /// Returns internal mappings for ar. Preconditions: existingPMAsLocked
    /// with needInternalMappings succeeded for ar; pseg contains ar.Start.
    /// </summary>
    internal Errno InternalMappingsLocked(PmaIterator pseg, AddrRange ar, out BlockSeq bs)
    {
        if (ar.End.Value <= pseg.End)
        {
            // One pma: return its mappings without allocating.
            return pseg.InternalMappingsOfLocked(ar, out bs);
        }

        var ims = new List<Block>();
        while (true)
        {
            Errno err = pseg.InternalMappingsOfLocked(pseg.AddrRange().Intersect(ar), out BlockSeq pims);
            if (err != Errno.NOERRNO)
            {
                bs = default;
                return err;
            }
            for (; !pims.IsEmpty; pims = pims.Tail())
            {
                ims.Add(pims.Head());
            }
            if (ar.End.Value <= pseg.End)
            {
                break;
            }
            pseg = pseg.NextSegment();
        }
        bs = BlockSeq.FromSlice([.. ims]);
        return Errno.NOERRNO;
    }

    /// <summary>Returns internal mappings for ars, under the same preconditions as InternalMappingsLocked.</summary>
    internal Errno VecInternalMappingsLocked(AddrRangeSeq ars, out BlockSeq bs)
    {
        var ims = new List<Block>();
        for (; !ars.IsEmpty; ars = ars.Tail())
        {
            AddrRange ar = ars.Head();
            if (ar.Length() == 0)
            {
                continue;
            }
            Errno err = InternalMappingsLocked(_pmas.FindSegment(ar.Start.Value), ar, out BlockSeq pims);
            if (err != Errno.NOERRNO)
            {
                bs = default;
                return err;
            }
            for (; !pims.IsEmpty; pims = pims.Tail())
            {
                ims.Add(pims.Head());
            }
        }
        bs = BlockSeq.FromSlice([.. ims]);
        return Errno.NOERRNO;
    }

    /// <summary>Accounts for a new pma at ar in the current and maximum RSS.</summary>
    internal void AddRSSLocked(AddrRange ar)
    {
        _curRSS += ar.Length();
        if (_curRSS > _maxRSS)
        {
            _maxRSS = _curRSS;
        }
    }

    /// <summary>Accounts for the removal of a pma at ar.</summary>
    internal void RemoveRSSLocked(AddrRange ar) => _curRSS -= ar.Length();

    /// <summary>
    /// Returns UpperBoundSegment(addr), scanning back from pgap when cheap.
    /// Preconditions: addr &lt;= pgap.Start.
    /// </summary>
    internal PmaIterator FindOrSeekPrevUpperBoundPMA(Addr addr, PmaGapIterator pgap)
    {
        // pgap.PrevSegment() is the answer when one pma covers the range.
        PmaIterator pseg = pgap.PrevSegment();
        if (pseg.Start <= addr.Value)
        {
            return pseg;
        }
        return _pmas.UpperBoundSegment(addr.Value);
    }

    /// <summary>Returns the smallest range that contains ar1 and ar2, ignoring empty ones.</summary>
    internal static AddrRange JoinAddrRanges(AddrRange ar1, AddrRange ar2)
    {
        if (ar1.Length() == 0)
        {
            return ar2;
        }
        if (ar2.Length() == 0)
        {
            return ar1;
        }
        return new AddrRange(ar1.Start < ar2.Start ? ar1.Start : ar2.Start, ar1.End < ar2.End ? ar2.End : ar1.End);
    }
}

/// <summary>A range pinned by MemoryManager.Pin (Go: mm.PinnedRange).</summary>
/// <param name="Source">The addresses that map the range.</param>
/// <param name="File">The mapped file.</param>
/// <param name="Offset">The offset into File where the range begins.</param>
public readonly record struct PinnedRange(AddrRange Source, IFile File, ulong Offset)
{
    /// <summary>Returns the file offsets mapped by the range.</summary>
    public FileRange FileRange() => new(Offset, Offset + Source.Length());
}
