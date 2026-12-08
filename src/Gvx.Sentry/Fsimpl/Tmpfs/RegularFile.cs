// Port of pkg/sentry/fsimpl/tmpfs/regular_file.go: regular file data in a
// MemoryFile, mappings, file I/O, fallocate, memfd seals, and zero files.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Usage;
using Gvx.Sentry.Vfs;
using Gvx.Sync;
using Gvx.Usermem;
using FileMode = Gvx.Abi.FileMode;
using FileRangeSet = Gvx.Sentry.Fsutil.FileRangeSet;
using FsmetricPkg = Gvx.Sentry.Fsmetric;
using HostfdPkg = Gvx.Sentry.Hostfd.Hostfd;
using VfsFns = Gvx.Sentry.Vfs.Vfs;
using static Gvx.Sentry.Fsutil.FileRangeIteratorExtensions;

namespace Gvx.Sentry.Fsimpl.Tmpfs;

/// <summary>A regular tmpfs file (Go tmpfs.regularFile).</summary>
internal sealed partial class RegularFile : Inode, IMappable
{
    // The memory accounting category of the file's pages.
    public MemoryKind MemoryUsageKind;

    // MapsMu protects Mappings and WritableMappingPages.
    public readonly System.Threading.Lock MapsMu = new();
    public readonly MappingSet Mappings = new();

    // The pages mapped potentially writable, counting each mapping.
    public ulong WritableMappingPages;

    // DataMu protects Data and Seals.
    public RWMutex DataMu;

    // Data maps file offsets to MemoryFile offsets.
    public readonly FileRangeSet Data = new();

    public uint Seals;

    // InitiallyUnlinked is true for files from NewZeroFile and NewMemfd.
    public bool InitiallyUnlinked;

    // Memfd is true for files from NewMemfd.
    public bool Memfd;

    // Huge is true if pages may be hugepage-backed.
    public bool Huge;

    // Size is written under both Inode.Mu and DataMu; either suffices to read.
    private ulong _size;

    public ulong Size => Volatile.Read(ref _size);

    public ulong RacySize => _size;

    public void StoreSize(ulong v) => Volatile.Write(ref _size, v);

    protected override void OnLastRef(IContext ctx)
    {
        // The file is no longer usable, so no locks are needed.
        ulong pagesDec = Data.DropAll(Fs.Mf);
        Fs.UnaccountPages(pagesDec);
    }

    protected override void StatTypeTo(ref Statx stat)
    {
        stat.Size = Size;
        // This should be Data.Span() / 512, which is too expensive to compute here.
        stat.Blocks = Tmpfs.AllocatedBlocksForSize(stat.Size);
    }

    public override byte DirentType() => Linux.DT_REG;

    /// <summary>Grows or shrinks the file and updates mtime and ctime.</summary>
    public Errno Truncate(ulong newSize)
    {
        lock (Mu)
        {
            Errno err = TruncateNoTimeUpdateLocked(newSize);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            TouchCMtimeLocked();
            return Errno.NOERRNO;
        }
    }

    // Preconditions: Inode.Mu is held; DataMu is locked for writing; newSize > size.
    private Errno GrowLocked(ulong newSize)
    {
        if ((Seals & Linux.F_SEAL_GROW) != 0)
        {
            return Errno.EPERM;
        }
        StoreSize(newSize);
        return Errno.NOERRNO;
    }

    /// <summary>Grows or shrinks the file without updating times. Inode.Mu must be held.</summary>
    public Errno TruncateNoTimeUpdateLocked(ulong newSize)
    {
        ulong oldSize = RacySize;
        if (newSize == oldSize)
        {
            return Errno.NOERRNO;
        }

        // Inode.Mu and DataMu must both be held while modifying the size.
        DataMu.Lock();
        if (newSize > oldSize)
        {
            Errno gerr = GrowLocked(newSize);
            DataMu.Unlock();
            return gerr;
        }

        // Shrinking; check that it is allowed.
        if ((Seals & Linux.F_SEAL_SHRINK) != 0)
        {
            DataMu.Unlock();
            return Errno.EPERM;
        }
        StoreSize(newSize);
        DataMu.Unlock();

        // Invalidate past translations of truncated pages.
        ulong oldpgend = Tmpfs.OffsetPageEnd((long)oldSize);
        ulong newpgend = Tmpfs.OffsetPageEnd((long)newSize);
        if (newpgend < oldpgend)
        {
            lock (MapsMu)
            {
                // Compare Linux's mm/shmem.c:shmem_setattr() =>
                // mm/memory.c:unmap_mapping_range(evencows=1).
                Mappings.Invalidate(new MappableRange(newpgend, oldpgend), new InvalidateOpts(InvalidatePrivate: true));
            }
        }

        // No translations of truncated pages remain, so they can be removed.
        DataMu.Lock();
        ulong decPages = Data.Truncate(newSize, Fs.Mf);
        DataMu.Unlock();
        Fs.UnaccountPages(decPages);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno AddMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
        lock (MapsMu)
        {
            DataMu.RLock();
            try
            {
                // Reject writable mappings if F_SEAL_WRITE is set.
                if ((Seals & Linux.F_SEAL_WRITE) != 0 && writable)
                {
                    return Errno.EPERM;
                }
                Mappings.AddMapping(ms, ar, offset, writable);
                if (writable)
                {
                    ulong pagesBefore = WritableMappingPages;
                    // ar is page aligned per memmap.Mappable.
                    WritableMappingPages += ar.Length() >> HostArch.PageShift;
                    if (WritableMappingPages < pagesBefore)
                    {
                        throw new InvalidOperationException($"Overflow while mapping potentially writable pages pointing to a tmpfs file. Before {pagesBefore}, after {WritableMappingPages}");
                    }
                }
                return Errno.NOERRNO;
            }
            finally
            {
                DataMu.RUnlock();
            }
        }
    }

    /// <inheritdoc/>
    public void RemoveMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
        lock (MapsMu)
        {
            Mappings.RemoveMapping(ms, ar, offset, writable);
            if (writable)
            {
                ulong pagesBefore = WritableMappingPages;
                WritableMappingPages -= ar.Length() >> HostArch.PageShift;
                if (WritableMappingPages > pagesBefore)
                {
                    throw new InvalidOperationException($"Underflow while unmapping potentially writable pages pointing to a tmpfs file. Before {pagesBefore}, after {WritableMappingPages}");
                }
            }
        }
    }

    /// <inheritdoc/>
    public Errno CopyMapping(IContext ctx, IMappingSpace ms, AddrRange srcAR, AddrRange dstAR, ulong offset, bool writable) =>
        AddMapping(ctx, ms, dstAR, offset, writable);

    /// <inheritdoc/>
    public Errno Translate(IContext ctx, MappableRange required, MappableRange optional, AccessType at, out Translation[] ts, out bool busError)
    {
        busError = false;
        uint memCgID = MemoryFile.MemoryCgroupIDFromContext(ctx);
        MemoryFile mf = Fs.Mf;
        bool mayHuge = Huge && mf.HugepagesEnabled();

        // Constrain allocation to required, rounded to the nearest
        // faultAroundAlignment (64 KiB, Linux's default fault_around_pages).
        ulong faultAroundAlignment = 64 << 10;
        if (mayHuge)
        {
            faultAroundAlignment = HostArch.HugePageSize;
        }
        ulong faultAroundMask = faultAroundAlignment - 1;
        var fillRange = new MappableRange(required.Start & ~faultAroundMask, required.End);
        ulong fillEnd = (required.End + faultAroundMask) & ~faultAroundMask;
        if (fillRange.End < fillEnd)
        {
            // no overflow
            fillRange.End = fillEnd;
        }

        DataMu.Lock();
        try
        {
            // Constrain allocation and translation to the size (rounded up)
            // to avoid pages that may be concurrently truncated.
            ulong pgend = Tmpfs.OffsetPageEnd((long)RacySize);
            bool beyondEOF = false;
            if (required.End > pgend)
            {
                if (required.Start >= pgend)
                {
                    ts = [];
                    busError = true;
                    return GoErr.EOF;
                }
                beyondEOF = true;
                required.End = pgend;
            }
            if (fillRange.End > pgend)
            {
                fillRange.End = pgend;
            }
            if (optional.End > pgend)
            {
                optional.End = pgend;
            }

            ulong pagesToFill = Data.PagesToFill(required, fillRange);
            if (!Fs.AccountPages(pagesToFill))
            {
                // Retry with just the required range, which fillRange may
                // exceed. Fail only if even that cannot be accounted.
                pagesToFill = Data.PagesToFill(required, required);
                if (!Fs.AccountPages(pagesToFill))
                {
                    ts = [];
                    busError = true;
                    return Errno.ENOSPC;
                }
                fillRange = required;
            }
            // The first access to any page of a huge page commits all of it,
            // so a fill of whole huge pages can commit them indirectly.
            AllocationMode allocMode = AllocationMode.AllocateUncommitted;
            if (mayHuge && HostArch.IsHugePageAligned(fillRange.Start) && HostArch.IsHugePageAligned(fillRange.End) && pagesToFill << HostArch.PageShift == fillRange.Length())
            {
                allocMode = AllocationMode.AllocateCallerIndirectCommit;
            }
            Errno cerr = Data.Fill(ctx, required, fillRange, RacySize, mf, new AllocOpts
            {
                Kind = MemoryUsageKind,
                MemCgID = memCgID,
                Mode = allocMode,
                Huge = mayHuge,
            }, null, out ulong pagesAlloced);
            // Fill may fail midway; account the pages it allocated anyway.
            Fs.AdjustPageAcct(pagesToFill, pagesAlloced);

            // translateRange bounds how far translations extend over pages
            // that are already present. That does not allocate, so it may
            // exceed fillRange; larger translations mean fewer host mappings.
            const ulong maxTranslateBytes = 2 << 20; // 2 MiB
            MappableRange translateRange = MaxOptionalRange(required, optional, maxTranslateBytes);

            var list = new List<Translation>();
            ulong translatedEnd = 0;
            for (var seg = Data.FindSegment(required.Start); seg.Ok && seg.Start < required.End; seg = seg.NextNonEmpty().Seg)
            {
                MappableRange segMR = ((MappableRange)seg.Range).Intersect(translateRange);
                list.Add(new Translation(segMR, mf, seg.FileRangeOf(segMR).Start, AccessType.AnyAccess));
                translatedEnd = segMR.End;
            }
            ts = [.. list];

            // Don't return the error from Fill if it occurred outside required.
            if (translatedEnd < required.End && cerr != Errno.NOERRNO)
            {
                busError = true;
                return cerr;
            }
            if (beyondEOF)
            {
                busError = true;
                return GoErr.EOF;
            }
            return Errno.NOERRNO;
        }
        finally
        {
            DataMu.Unlock();
        }
    }

    /// <summary>
    /// The largest subrange of optional that contains required and is at
    /// most maxBytes long, or required itself if it is longer (Go
    /// maxOptionalRange). optional must be a superset of required.
    /// </summary>
    internal static MappableRange MaxOptionalRange(MappableRange required, MappableRange optional, ulong maxBytes)
    {
        if (required.Length() >= maxBytes)
        {
            return required;
        }
        if (optional.Length() <= maxBytes)
        {
            return optional;
        }
        optional.Start = required.Start;
        if (optional.Length() <= maxBytes)
        {
            return optional;
        }
        optional.End = optional.Start + maxBytes;
        return optional;
    }

    /// <inheritdoc/>
    public bool MayUseHugepages() => Huge && Fs.Mf.HugepagesEnabled();

    /// <inheritdoc/>
    public Errno InvalidateUnsavable(IContext ctx) => Errno.NOERRNO;

    /// <summary>
    /// Allocates required and grows the file to newSize (Go allocateLocked).
    /// Inode.Mu must be held; required is page-aligned with
    /// required.Start &lt; newSize &lt;= required.End.
    /// </summary>
    public Errno AllocateLocked(IContext ctx, ulong mode, ulong newSize, MappableRange required, uint memCgID)
    {
        DataMu.Lock();
        try
        {
            // Pages in the range must be allocated even if the size does not
            // grow: "After a successful call, subsequent writes into the
            // range specified by offset and len are guaranteed not to fail
            // because of lack of disk space." - fallocate(2)
            ulong pagesToFill = Data.PagesToFill(required, required);
            if (!Fs.AccountPages(pagesToFill))
            {
                return Errno.ENOSPC;
            }
            // fallocate(2) implies that pages must be committed. Populate
            // memory-backed pages too, since they are likely to be written.
            AllocationMode allocMode = Fs.Mf.IsDiskBacked() ? AllocationMode.AllocateAndCommit : AllocationMode.AllocateAndWritePopulate;
            Errno err = Data.Fill(ctx, required, required, newSize, Fs.Mf, new AllocOpts
            {
                Kind = MemoryUsageKind,
                MemCgID = memCgID,
                Mode = allocMode,
                Huge = Huge && Fs.Mf.HugepagesEnabled(),
            }, null, out ulong pagesAlloced);
            // Fill may fail midway; account the pages it allocated anyway.
            Fs.AdjustPageAcct(pagesToFill, pagesAlloced);
            if (err != Errno.NOERRNO && err != GoErr.EOF)
            {
                return err;
            }
            ulong oldSize = Size;
            if (oldSize >= newSize)
            {
                return Errno.NOERRNO;
            }
            return GrowLocked(newSize);
        }
        finally
        {
            DataMu.Unlock();
        }
    }
}

/// <summary>
/// Reads and writes a regular file at an offset (Go regularFileReadWriter).
/// Instances are pooled per thread, as Go pools them with sync.Pool.
/// </summary>
internal sealed class RegularFileReadWriter : IReader, IWriter
{
    // hostWriteThreshold is the smallest contiguous write to a disk-backed
    // MemoryFile issued as a host write rather than a copy: disk-backed
    // pages are not prepopulated, and one write faults them all at once.
    internal static readonly ulong HostWriteThreshold = 16 * HostArch.PageSize;

    [ThreadStatic]
    private static RegularFileReadWriter? t_cached;

    private RegularFile _file = null!;

    // The file offset to read or write at.
    private ulong _off;

    // The memory cgroup that allocated pages are accounted to.
    private uint _memCgID;

    // InUse is set while the thread's cached instance is handed out, so a
    // nested Get allocates a fresh one.
    private bool _inUse;

    public static RegularFileReadWriter Get(RegularFile file, long offset, uint memCgID)
    {
        RegularFileReadWriter rw = t_cached ??= new RegularFileReadWriter();
        if (rw._inUse)
        {
            rw = new RegularFileReadWriter();
        }
        rw._inUse = true;
        rw._file = file;
        rw._off = (ulong)offset;
        rw._memCgID = memCgID;
        return rw;
    }

    public static void Put(RegularFileReadWriter rw)
    {
        rw._file = null!;
        rw._inUse = false;
    }

    /// <inheritdoc/>
    public Errno ReadToBlocks(BlockSeq dsts, out ulong n)
    {
        RegularFile file = _file;
        file.DataMu.RLock();
        try
        {
            ulong size = file.RacySize;

            // Compute the range to read (limited by size, overflow-checked).
            if (_off >= size)
            {
                n = 0;
                return GoErr.EOF;
            }
            ulong end = size;
            ulong rend = _off + dsts.NumBytes;
            if (rend > _off && rend < end)
            {
                end = rend;
            }

            ulong done = 0;
            MemoryFile mf = file.Fs.Mf;
            var (seg, gap) = file.Data.Find(_off);
            while (_off < end)
            {
                var mr = new MappableRange(_off, end);
                if (seg.Ok)
                {
                    // Get internal mappings.
                    Errno err = mf.MapInternal(seg.FileRangeOf(((MappableRange)seg.Range).Intersect(mr)), AccessType.ReadOnly, out BlockSeq ims);
                    if (err != Errno.NOERRNO)
                    {
                        n = done;
                        return err;
                    }
                    // Copy from internal mappings.
                    err = BlockSeq.CopySeq(dsts, ims, out ulong cn);
                    done += cn;
                    _off += cn;
                    dsts = dsts.DropFirst64(cn);
                    if (err != Errno.NOERRNO)
                    {
                        n = done;
                        return err;
                    }
                    (seg, gap) = seg.NextNonEmpty();
                }
                else if (gap.Ok)
                {
                    // Tmpfs holes are zero-filled.
                    MappableRange gapmr = ((MappableRange)gap.Range).Intersect(mr);
                    BlockSeq dst = dsts.TakeFirst64(gapmr.Length());
                    Errno err = BlockSeq.ZeroSeq(dst, out ulong zn);
                    done += zn;
                    _off += zn;
                    dsts = dsts.DropFirst64(zn);
                    if (err != Errno.NOERRNO)
                    {
                        n = done;
                        return err;
                    }
                    seg = gap.NextSegment();
                    gap = default;
                }
            }
            n = done;
            return Errno.NOERRNO;
        }
        finally
        {
            file.DataMu.RUnlock();
        }
    }

    /// <inheritdoc/>
    /// <remarks>The file's Inode.Mu must be held.</remarks>
    public Errno WriteFromBlocks(BlockSeq srcs, out ulong n)
    {
        n = 0;
        if (srcs.IsEmpty)
        {
            return Errno.NOERRNO;
        }
        RegularFile file = _file;

        // Hold DataMu to modify the size.
        file.DataMu.Lock();
        try
        {
            // Compute the range to write (overflow-checked).
            ulong end = _off + srcs.NumBytes;
            if (end <= _off)
            {
                end = long.MaxValue;
            }

            // Check if seals prevent either file growth or all writes.
            if ((file.Seals & Linux.F_SEAL_WRITE) != 0)
            {
                return Errno.EPERM;
            }
            if (end > file.RacySize && (file.Seals & Linux.F_SEAL_GROW) != 0)
            {
                // Linux lets writes that would grow a grow-sealed file
                // succeed up to the start of the page containing EOF, since
                // tmpfs writes proceed page by page. See
                // mm/filemap.c:generic_perform_write() and
                // mm/shmem.c:shmem_write_begin().
                ulong pgstart = HostArch.PageRoundDown(file.RacySize);
                if (end > pgstart)
                {
                    end = pgstart;
                }
                if (end <= _off)
                {
                    // Truncation would result in no data being written.
                    return Errno.EPERM;
                }
            }

            // Page-aligned range for allocations. RoundUp can't overflow,
            // since end is an int64.
            ulong pgstartaddr = HostArch.PageRoundDown(_off);
            ulong pgendaddr = HostArch.PageRoundUp(end, out _);
            var pgMR = new MappableRange(pgstartaddr, pgendaddr);
            Filesystem fs = file.Fs;
            MemoryFile mf = fs.Mf;
            bool mayHuge = file.Huge && mf.HugepagesEnabled();

            ulong done = 0;
            Errno retErr = Errno.NOERRNO;
            var (seg, gap) = file.Data.Find(_off);
            while (_off < end)
            {
                var mr = new MappableRange(_off, end);
                if (seg.Ok)
                {
                    FileRange fr = seg.FileRangeOf(((MappableRange)seg.Range).Intersect(mr));
                    Errno err = WriteToMF(mf, fr, srcs, out ulong wn);
                    done += wn;
                    _off += wn;
                    srcs = srcs.DropFirst64(wn);
                    if (err != Errno.NOERRNO)
                    {
                        retErr = err;
                        break;
                    }
                    if (wn < fr.Length())
                    {
                        // A short host write; the rest of the data is for
                        // this segment, so return the short write.
                        break;
                    }
                    (seg, gap) = seg.NextNonEmpty();
                }
                else if (gap.Ok)
                {
                    // Allocate memory for the write.
                    MappableRange gapMR = ((MappableRange)gap.Range).Intersect(pgMR);
                    ulong pagesToFill = gapMR.Length() >> HostArch.PageShift;
                    ulong pagesReserved = fs.AccountPagesPartial(pagesToFill);
                    if (pagesReserved == 0)
                    {
                        if (done == 0)
                        {
                            retErr = Errno.ENOSPC;
                        }
                        break;
                    }
                    gapMR.End = gapMR.Start + (HostArch.PageSize * pagesReserved);
                    // Disk-backed pages are likely written back before they
                    // are written, so they are not prepopulated.
                    AllocationMode allocMode = mf.IsDiskBacked() ? AllocationMode.AllocateCallerIndirectCommit : AllocationMode.AllocateAndWritePopulate;
                    Errno err = mf.Allocate(gapMR.Length(), new AllocOpts
                    {
                        Kind = file.MemoryUsageKind,
                        MemCgID = _memCgID,
                        Mode = allocMode,
                        Huge = mayHuge && HostArch.IsHugePageAligned(gapMR.Start) && HostArch.IsHugePageAligned(gapMR.End),
                    }, out FileRange afr);
                    if (err != Errno.NOERRNO)
                    {
                        retErr = err;
                        fs.UnaccountPages(pagesReserved);
                        break;
                    }
                    // Write to that memory as usual.
                    seg = file.Data.Insert(gap, gapMR, afr.Start);
                    gap = default;
                }
                else
                {
                    throw new InvalidOperationException("unreachable");
                }
            }
            // A write past the previous size grows the file.
            if (_off > file.RacySize)
            {
                file.StoreSize(_off);
            }
            n = done;
            return retErr;
        }
        finally
        {
            file.DataMu.Unlock();
        }
    }

    private static Errno WriteToMF(MemoryFile mf, FileRange fr, BlockSeq srcs, out ulong n)
    {
        if (mf.IsDiskBacked() && fr.Length() >= HostWriteThreshold)
        {
            return HostWriteToMF(mf, fr, srcs, out n);
        }
        // Get internal mappings.
        Errno err = mf.MapInternal(fr, AccessType.WriteOnly, out BlockSeq ims);
        if (err != Errno.NOERRNO)
        {
            n = 0;
            return err;
        }
        if (!mf.IsDiskBacked())
        {
            // Copy to internal mappings.
            return BlockSeq.CopySeq(ims, srcs, out n);
        }
        // Touching a page of a disk-backed MemoryFile may raise SIGBUS if the
        // host cannot allocate disk space, so copy with safecopy and write
        // the rest with a host write, which returns the host error.
        err = BlockSeq.CopySeqToUnsafe(ims, srcs, out ulong cn);
        if (err == Errno.NOERRNO)
        {
            n = cn;
            return Errno.NOERRNO;
        }
        err = HostWriteToMF(mf, new FileRange(fr.Start + cn, fr.End), srcs.DropFirst64(cn), out ulong m);
        n = cn + m;
        return err;
    }

    // Writes up to fr.Length() bytes from srcs to fr in mf with a host write.
    private static Errno HostWriteToMF(MemoryFile mf, FileRange fr, BlockSeq srcs, out ulong n)
    {
        Errno err = mf.DataFD(fr, out long fd);
        if (err != Errno.NOERRNO)
        {
            n = 0;
            return err;
        }
        return HostfdPkg.Pwritev2((int)fd, srcs.TakeFirst64(fr.Length()), (long)fr.Start, 0, out n);
    }
}

/// <summary>A regular file description (Go tmpfs.regularFileFD).</summary>
internal sealed partial class RegularFileFD(Dentry d, FileLocks locks) : TmpfsFD(d, locks)
{
    // Off is the file offset; OffMu serializes operations that change it.
    private long _off;
    private readonly System.Threading.Lock _offMu = new();

    public RegularFile File => (RegularFile)Inode;

    public override void Release(IContext ctx)
    {
        // noop
    }

    public override Errno Allocate(IContext ctx, ulong mode, ulong offset, ulong length)
    {
        RegularFile f = File;
        uint memCgID = MemoryFile.MemoryCgroupIDFromContext(ctx);

        // To be consistent with Linux, Inode.Mu is held throughout.
        lock (f.Mu)
        {
            ulong end = offset + length;
            ulong pgEnd = HostArch.PageRoundUp(end, out bool ok);
            if (!ok)
            {
                return Errno.EFBIG;
            }
            // Allocate in chunks: a huge fallocate can take long on the host,
            // and interrupts are checked between chunks, as Linux does.
            const ulong chunkSize = 4UL << 30; // 4 GiB
            for (ulong curPgStart = HostArch.PageRoundDown(offset); curPgStart < pgEnd;)
            {
                ulong curPgEnd = pgEnd;
                ulong newSize = end;
                if (curPgEnd - curPgStart > chunkSize)
                {
                    curPgEnd = curPgStart + chunkSize;
                    newSize = curPgEnd;
                }
                var required = new MappableRange(curPgStart, curPgEnd);
                Errno err = f.AllocateLocked(ctx, mode, newSize, required, memCgID);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                // This loop can take a long time, so check for interrupts.
                if (ctx.Interrupted())
                {
                    return Errno.EINTR;
                }
                curPgStart = curPgEnd;
            }
            f.TouchCMtimeLocked();
            return Errno.NOERRNO;
        }
    }

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        // Go defers FinishReadWait; it does nothing unless wait times are
        // recorded, so the common path skips the try/finally.
        if (!FsmetricPkg.RecordWaitTime)
        {
            return PReadCore(ctx, dst, offset, opts, out n);
        }
        long start = FsmetricPkg.StartReadWait();
        try
        {
            return PReadCore(ctx, dst, offset, opts, out n);
        }
        finally
        {
            FsmetricPkg.FinishReadWait(FsmetricPkg.TmpfsReadWait, start);
        }
    }

    private Errno PReadCore(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        FsmetricPkg.TmpfsReads.Increment();
        n = 0;
        if (offset < 0)
        {
            return Errno.EINVAL;
        }
        // RWF_DSYNC and RWF_SYNC can be ignored, since all state is in memory.
        if ((opts.Flags & ~(uint)(Linux.RWF_HIPRI | Linux.RWF_DSYNC | Linux.RWF_SYNC)) != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        if (dst.NumBytes == 0)
        {
            return Errno.NOERRNO;
        }
        RegularFile f = File;
        // memCgID can be 0, since reads never allocate.
        RegularFileReadWriter rw = RegularFileReadWriter.Get(f, offset, 0);
        Errno err = dst.CopyOutFrom(ctx, rw, out n);
        RegularFileReadWriter.Put(rw);
        f.TouchAtime(Vfsfd.Mount());
        return err;
    }

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        lock (_offMu)
        {
            Errno err = PRead(ctx, dst, _off, opts, out n);
            _off += n;
            return err;
        }
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n) =>
        Pwrite(ctx, src, offset, opts, out n, out _);

    // Returns the bytes written and the final offset, which PWrite ignores.
    private Errno Pwrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long written, out long finalOff)
    {
        written = 0;
        finalOff = offset;
        if (offset < 0)
        {
            return Errno.EINVAL;
        }
        // RWF_DSYNC and RWF_SYNC can be ignored, since all state is in memory.
        if ((opts.Flags & ~(uint)(Linux.RWF_HIPRI | Linux.RWF_DSYNC | Linux.RWF_SYNC)) != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        long srclen = src.NumBytes;
        if (srclen == 0)
        {
            return Errno.NOERRNO;
        }
        RegularFile f = File;
        lock (f.Mu)
        {
            // With O_APPEND, write at the file size. Inode.Mu suffices to read it.
            if ((Vfsfd.StatusFlags() & Linux.O_APPEND) != 0)
            {
                offset = (long)f.RacySize;
                finalOff = offset;
            }
            long end = offset + srclen;
            if (end < offset)
            {
                // Overflow.
                return Errno.EINVAL;
            }
            Errno err = VfsFns.CheckLimit(ctx, offset, srclen, out srclen);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            src = src.TakeFirst(srclen);

            // Perform the write.
            RegularFileReadWriter rw = RegularFileReadWriter.Get(f, offset, MemoryFile.MemoryCgroupIDFromContext(ctx));
            err = src.CopyInTo(ctx, rw, out long n);

            f.TouchCMtimeLocked();
            f.ClearSUIDAndSGIDAfterWrite();
            f.Xattrs.KillPriv();
            RegularFileReadWriter.Put(rw);
            written = n;
            finalOff = n + offset;
            return err;
        }
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        lock (_offMu)
        {
            Errno err = Pwrite(ctx, src, _off, opts, out n, out long off);
            _off = off;
            return err;
        }
    }

    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        result = 0;
        lock (_offMu)
        {
            switch (whence)
            {
                case Linux.SEEK_SET:
                    // use offset as specified
                    break;
                case Linux.SEEK_CUR:
                    offset += _off;
                    break;
                case Linux.SEEK_END:
                    offset += (long)File.Size;
                    break;
                default:
                    return Errno.EINVAL;
            }
            if (offset < 0)
            {
                return Errno.EINVAL;
            }
            _off = offset;
            result = offset;
            return Errno.NOERRNO;
        }
    }

    public override Errno ConfigureMMap(IContext ctx, MMapOpts opts)
    {
        RegularFile file = File;
        opts.SentryOwnedContent = true;
        if (file.InitiallyUnlinked)
        {
            opts.NameMut = NameMut.NameMutAnonShmem;
        }
        return VfsFns.GenericConfigureMMap(Vfsfd, file, opts);
    }
}

internal sealed partial class Filesystem
{
    /// <summary>Creates a regular file; with parentDir, setgid and the default ACL are inherited.</summary>
    public Errno NewRegularFile(KUID kuid, KGID kgid, FileMode mode, Directory? parentDir, out Inode? inode)
    {
        var file = new RegularFile
        {
            MemoryUsageKind = Usage,
            Seals = Linux.F_SEAL_SEAL,
            Huge = Huge,
        };
        Errno err = file.Init(this, kuid, kgid, new FileMode((ushort)(Linux.S_IFREG | mode.Value)), parentDir);
        if (err != Errno.NOERRNO)
        {
            inode = null;
            return err;
        }
        file.SetNlink(1); // from the parent directory
        inode = file;
        return Errno.NOERRNO;
    }
}

public static partial class Tmpfs
{
    /// <summary>
    /// Creates a regular file on the tmpfs of mount that no path reaches,
    /// and opens it (Go newUnlinkedRegularFileDescription, compare
    /// mm/shmem.c:__shmem_file_setup()).
    /// </summary>
    private static Errno NewUnlinkedRegularFileDescription(IContext ctx, Credentials creds, Mount mount, string name, out RegularFileFD? result)
    {
        result = null;
        if (mount.Filesystem().Impl() is not Filesystem fs)
        {
            throw new InvalidOperationException("tmpfs.newUnlinkedRegularFileDescription() called with non-tmpfs mount");
        }
        Errno err = fs.NewRegularFile(creds.FilesystemKUID, creds.FilesystemKGID, new FileMode(0x1FF), null, out Inode? inode);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ((RegularFile)inode!).InitiallyUnlinked = true;
        Dentry d = fs.NewDentry(inode);
        try
        {
            d.Name = ByteString.FromString(name);
            var fd = new RegularFileFD(d, inode.Locks);
            err = fd.Vfsfd.Init(fd, Linux.O_RDWR, creds, mount, d.Vfsd, new FileDescriptionOptions());
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            result = fd;
            return Errno.NOERRNO;
        }
        finally
        {
            d.DecRef(ctx);
        }
    }

    /// <summary>
    /// Creates a file and description as for mmap(MAP_SHARED |
    /// MAP_ANONYMOUS), of the given size and filled with zeroes (Go
    /// NewZeroFile). mount must be a tmpfs mount.
    /// </summary>
    public static Errno NewZeroFile(IContext ctx, Credentials creds, Mount mount, ulong size, out FileDescription? fd)
    {
        fd = null;
        // Compare mm/shmem.c:shmem_zero_setup().
        Errno err = NewUnlinkedRegularFileDescription(ctx, creds, mount, "dev/zero", out RegularFileFD? rfd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        RegularFile rf = rfd!.File;
        rf.MemoryUsageKind = MemoryKind.Anonymous;
        rf.Huge = true;
        rf.StoreSize(size);
        fd = rfd.Vfsfd;
        return Errno.NOERRNO;
    }

    /// <summary>Creates a file and description as for memfd_create (Go NewMemfd). mount must be a tmpfs mount.</summary>
    public static Errno NewMemfd(IContext ctx, Credentials creds, Mount mount, bool allowSeals, string name, out FileDescription? fd)
    {
        fd = null;
        Errno err = NewUnlinkedRegularFileDescription(ctx, creds, mount, name, out RegularFileFD? rfd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        RegularFile rf = rfd!.File;
        rf.Memfd = true;
        if (allowSeals)
        {
            rf.Seals = 0;
        }
        fd = rfd.Vfsfd;
        return Errno.NOERRNO;
    }

    /// <summary>Returns the seals on a memfd inode (Go GetSeals).</summary>
    public static Errno GetSeals(FileDescription fd, out uint seals)
    {
        seals = 0;
        if (fd.Impl() is not RegularFileFD f)
        {
            return Errno.EINVAL;
        }
        RegularFile rf = f.File;
        rf.DataMu.RLock();
        seals = rf.Seals;
        rf.DataMu.RUnlock();
        return Errno.NOERRNO;
    }

    /// <summary>Adds seals to a memfd inode (Go AddSeals).</summary>
    public static Errno AddSeals(FileDescription fd, uint val)
    {
        if (fd.Impl() is not RegularFileFD f)
        {
            return Errno.EINVAL;
        }
        RegularFile rf = f.File;
        lock (rf.MapsMu)
        {
            rf.DataMu.Lock();
            try
            {
                if ((rf.Seals & Linux.F_SEAL_SEAL) != 0)
                {
                    // A seal prevents adding new seals.
                    return Errno.EPERM;
                }
                // F_SEAL_WRITE can only be added without writable mappings.
                if ((rf.Seals & Linux.F_SEAL_WRITE) == 0 && (val & Linux.F_SEAL_WRITE) != 0 && rf.WritableMappingPages > 0)
                {
                    return Errno.EBUSY;
                }
                // Seals can only be added, never removed.
                rf.Seals |= val;
                return Errno.NOERRNO;
            }
            finally
            {
                rf.DataMu.Unlock();
            }
        }
    }

    /// <summary>Reports whether fd is a memfd (Go IsMemfd).</summary>
    public static bool IsMemfd(FileDescription? fd) => fd is not null && IsMemfdDentry(fd.Dentry());

    /// <summary>Reports whether d is the dentry of a memfd (Go IsMemfdDentry).</summary>
    public static bool IsMemfdDentry(Vfs.Dentry? d) => d?.Impl() is Dentry { Inode: RegularFile rf } && rf.Memfd;
}
