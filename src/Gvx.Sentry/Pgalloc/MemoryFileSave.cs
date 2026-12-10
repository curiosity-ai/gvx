// Port of MemoryFile.SaveTo and exportMetadataProto
// (pkg/sentry/pgalloc/save_restore.go). Pages files are written
// synchronously (PagesFile.cs).
//
// As in Go, host holes found with SEEK_DATA are not scanned for zeroes:
// they are already uncommitted.

using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Usage;
using Gvx.State;
using Gvx.State.Wire;
using PgPb = Gvx.Sentry.Pgalloc.Proto;
using MemAcctIterator = Gvx.Segment.SegmentSet<ulong, Gvx.Sentry.Pgalloc.MemAcctInfo, Gvx.Sentry.Pgalloc.MemAcctSetFunctions>.Iterator;
using StateT = Gvx.State.State;

namespace Gvx.Sentry.Pgalloc;

public sealed partial class MemoryFile
{
    /// <summary>
    /// Saves the metadata and committed pages of the file to w (Go: SaveTo).
    /// Pages found to hold only zeroes become uncommitted. With
    /// opts.PagesFile, the page contents go to the pages file instead.
    /// </summary>
    public void SaveTo(IContext ctx, Stream w, SaveOpts? opts = null)
    {
        opts ??= new SaveOpts();
        if (AwaitLoadAll() is var lerr && lerr != Errno.NOERRNO)
        {
            throw new IOException($"previous async page loading failed: {lerr.Message()}");
        }
        _mu.Lock();
        try
        {
            // Wait for memory release.
            while (_haveWaste)
            {
                _mu.Unlock();
                Thread.Yield();
                _mu.Lock();
            }
            if (_evictable.Count != 0)
            {
                throw new InvalidOperationException($"evictions still pending for {_evictable.Count} users; call StartEvictions and WaitForEvictions before SaveTo");
            }
            object? sf = null;
            if (opts.PagesFile is { } pf && pf.NeedRegisterSourceFD())
            {
                ulong fileSize = (ulong)ChunksLoad().Length * ChunkSize;
                Errno rerr = pf.RegisterSourceFD((int)_file, fileSize, out sf);
                if (rerr != Errno.NOERRNO)
                {
                    throw new IOException($"failed to register MemoryFile with pages file: {rerr.Message()}");
                }
            }
            ScanForSaveLocked(opts);
            WriteSavedLocked(w, opts.PagesFile, sf);
        }
        finally
        {
            _mu.Unlock();
        }
    }

    private void ScanForSaveLocked(SaveOpts opts)
    {
        FileRange decommitPending = default;
        void DecommitAddPage(ulong off)
        {
            ulong end = off + HostArch.PageSize;
            if (decommitPending.End == off)
            {
                decommitPending = new FileRange(decommitPending.Start, end);
            }
            else
            {
                if (decommitPending.Length() != 0)
                {
                    DecommitRange(decommitPending);
                }
                decommitPending = new FileRange(off, end);
            }
            if (HostArch.IsHugePageAligned(end))
            {
                DecommitRange(decommitPending);
                decommitPending = default;
            }
        }

        FileRange updatePending = default;
        bool pendingWas = false, pendingNow = false;
        MemAcctIterator UpdateNow(MemAcctIterator maseg, FileRange fr, bool wasCommitted, bool nowCommitted)
        {
            ulong amount = fr.Length();
            if (amount == 0 || wasCommitted == nowCommitted)
            {
                return maseg;
            }
            maseg = _memAcct.Isolate(maseg, new Segment.Range<ulong>(fr.Start, fr.End));
            ref MemAcctInfo ma = ref maseg.ValueRef;
            if (nowCommitted)
            {
                ma.KnownCommitted = true;
                ma.CommitSeq = 0;
                _knownCommittedBytes += amount;
                if (!_opts.DisableMemoryAccounting)
                {
                    Accounting().Inc(amount, ma.Kind, ma.MemCgID);
                }
            }
            else
            {
                ma.KnownCommitted = false;
                ma.CommitSeq = _commitSeq;
                _knownCommittedBytes -= amount;
                if (!_opts.DisableMemoryAccounting)
                {
                    Accounting().Dec(amount, ma.Kind, ma.MemCgID);
                }
            }
            return _memAcct.Unisolate(maseg);
        }
        MemAcctIterator UpdateAddRange(MemAcctIterator maseg, FileRange fr, bool wasCommitted, bool nowCommitted)
        {
            if (updatePending.End == fr.Start && pendingWas == wasCommitted && pendingNow == nowCommitted)
            {
                updatePending = new FileRange(updatePending.Start, fr.End);
                return maseg;
            }
            if (updatePending.Length() != 0)
            {
                maseg = UpdateNow(maseg, updatePending, pendingWas, pendingNow);
                if (maseg.End == fr.Start)
                {
                    maseg = maseg.NextSegment();
                }
            }
            updatePending = fr;
            pendingWas = wasCommitted;
            pendingNow = nowCommitted;
            return maseg;
        }
        MemAcctIterator UpdateFlush(MemAcctIterator maseg)
        {
            if (updatePending.Length() != 0)
            {
                maseg = UpdateNow(maseg, updatePending, pendingWas, pendingNow);
            }
            updatePending = default;
            return maseg;
        }

        var seeker = new HostFileDataSeeker(this);
        // With the seeker, every page scanned is already committed on the
        // host, so keeping committed zero pages does not raise memory usage.
        bool decommitZeroPages = !opts.ExitAfterSaving || !seeker.Enabled;

        // Go: scanRange. Scanning commits the pages it reads, so zero pages
        // that were not committed are decommitted again.
        MemAcctIterator ScanPages(MemAcctIterator seg, FileRange fr, bool wasCommitted)
        {
            for (ulong off = fr.Start; off < fr.End; off += HostArch.PageSize)
            {
                bool zero = !PageSpan(off).ContainsAnyExcept((byte)0);
                if (zero && !wasCommitted && decommitZeroPages)
                {
                    DecommitAddPage(off);
                }
                seg = UpdateAddRange(seg, new FileRange(off, off + HostArch.PageSize), wasCommitted, !zero);
            }
            return seg;
        }

        _memAcct.MergeAll();
        _commitSeq = 0;
        MemAcctIterator seg = _memAcct.FirstSegment();
        ulong unscannedStart = 0;
        while (seg.Ok)
        {
            ref MemAcctInfo ma = ref seg.ValueRef;
            if (ma.WasteOrReleasing)
            {
                throw new InvalidOperationException($"found waste or releasing pages {seg.Range} during pgalloc.MemoryFile.SaveTo()");
            }
            var fr = new FileRange(Math.Max(seg.Start, unscannedStart), seg.End);
            unscannedStart = fr.End;
            ma.CommitSeq = 0;
            bool wasCommitted = ma.KnownCommitted;
            if (wasCommitted && !opts.ExcludeCommittedZeroPages)
            {
                seg = UpdateAddRange(seg, fr, true, true);
            }
            else if (wasCommitted)
            {
                seg = ScanPages(seg, fr, true);
            }
            else if (seeker.Enabled)
            {
                // Go: scanPossiblyCommittedRange.
                while (fr.Length() != 0)
                {
                    long err = seeker.DataAtOrAfter(fr.Start, out FileRange data);
                    if (err < 0)
                    {
                        if (IsSeekDataUnsupported(err))
                        {
                            seeker.Enabled = false;
                            decommitZeroPages = true;
                            seg = ScanPages(seg, fr, false);
                            break;
                        }
                        throw new IOException($"failed to find data ranges in MemoryFile backing file: SEEK_DATA from {fr.Start:#x}: errno {-err}");
                    }
                    var hole = new FileRange(fr.Start, Math.Min(data.Start, fr.End));
                    if (hole.Length() != 0)
                    {
                        seg = UpdateAddRange(seg, hole, false, false);
                    }
                    var dataFR = new FileRange(hole.End, Math.Min(data.End, fr.End));
                    seg = ScanPages(seg, dataFR, false);
                    fr = new FileRange(dataFR.End, fr.End);
                }
            }
            else
            {
                seg = ScanPages(seg, fr, false);
            }
            seg = UpdateFlush(seg);
            if (seg.End == unscannedStart)
            {
                seg = seg.NextSegment();
            }
        }
        if (decommitPending.Length() != 0)
        {
            DecommitRange(decommitPending);
        }
    }

    // Go: hostFileDataSeeker. Finds the data ranges of the backing file
    // with SEEK_DATA and SEEK_HOLE.
    private struct HostFileDataSeeker
    {
        private readonly MemoryFile _f;
        private readonly ulong _size;
        private FileRange _cur;

        public bool Enabled;

        // Go: newHostFileDataSeeker.
        public HostFileDataSeeker(MemoryFile f)
        {
            _f = f;
            _size = f.TotalSize();
            Enabled = !f._opts.DisableSeekData && (!f._opts.DiskBackedFile || f.SeekDataReportsDirtyPages());
        }

        // Go: dataAtOrAfter. Returns 0 or a negated errno.
        public long DataAtOrAfter(ulong off, out FileRange data)
        {
            data = default;
            if (_cur.End <= off)
            {
                long d = _f.SeekFileData((long)off, SeekData);
                if (d == -(long)Errno.ENXIO)
                {
                    _cur = new FileRange(_size, _size);
                    data = _cur;
                    return 0;
                }
                if (d < 0)
                {
                    return d;
                }
                long hole = _f.SeekFileData(d, SeekHole);
                if (hole < 0)
                {
                    return hole;
                }
                if (d < (long)off || (ulong)d >= _size || hole <= d)
                {
                    throw new IOException($"SEEK_DATA from {off:#x} returned {d:#x}, SEEK_HOLE returned {hole:#x}, file size {_size:#x}");
                }
                _cur = new FileRange(HostArch.PageRoundDown((ulong)d), Math.Min(HostArch.MustPageRoundUp((ulong)hole), _size));
            }
            data = new FileRange(Math.Max(off, _cur.Start), _cur.End);
            return 0;
        }
    }

    private const int SeekData = 3;
    private const int SeekHole = 4;

    // Go: seekFileData. Returns the offset or a negated errno.
    private long SeekFileData(long offset, int whence)
    {
        if (OperatingSystem.IsWindows() || UsesAnonBacking())
        {
            return -(long)Errno.EOPNOTSUPP;
        }
        return Posix.Lseek((int)_file, offset, whence);
    }

    // Go: isSeekDataUnsupported.
    private static bool IsSeekDataUnsupported(long err) =>
        err == -(long)Errno.EINVAL || err == -(long)Errno.ENOSYS || err == -(long)Errno.EOPNOTSUPP;

    // Go: seekDataReportsDirtyPages. SEEK_DATA on these file systems
    // reports dirty page cache pages.
    private bool SeekDataReportsDirtyPages()
    {
        if (OperatingSystem.IsWindows())
        {
            return false;
        }
        Span<byte> st = stackalloc byte[120];
        if (Posix.Fstatfs((int)_file, st) < 0)
        {
            Log.Warningf($"PERF: MemoryFile: fstatfs failed, scanning all possibly committed pages");
            return false;
        }
        long type = System.Buffers.Binary.BinaryPrimitives.ReadInt64LittleEndian(st);
        return type is 0x01021994 /* TMPFS_MAGIC */ or 0xEF53 /* EXT_SUPER_MAGIC */ or 0x58465342 /* XFS_SUPER_MAGIC */ or 0x9123683E /* BTRFS_SUPER_MAGIC */;
    }

    // The bytes of the page at off.
    private Span<byte> PageSpan(ulong off)
    {
        ChunkInfo c = ChunksLoad()[(int)(off / ChunkSize)];
        return Posix.SpanAt(c.Mapping + (nint)(off & ChunkMask), (int)HostArch.PageSize);
    }

    private void WriteSavedLocked(Stream w, AsyncPagesFileSave? pf, object? sf)
    {
        if (pf is not null)
        {
            // Go queues the committed ranges to the pages file while it
            // scans, in file order; the pages file gets the same bytes.
            for (MemAcctIterator seg = _memAcct.FirstSegment(); seg.Ok; seg = seg.NextSegment())
            {
                if (!seg.Value.KnownCommitted)
                {
                    continue;
                }
                for (ulong off = seg.Start; off < seg.End;)
                {
                    ChunkInfo c = ChunksLoad()[(int)(off / ChunkSize)];
                    ulong end = Math.Min(seg.End, (off & ~ChunkMask) + ChunkSize);
                    pf.Write(sf, new FileRange(off, end), c.Mapping + (nint)(off & ChunkMask));
                    off = end;
                }
            }
        }
        byte[] meta = Google.Protobuf.MessageExtensions.ToByteArray(ExportMetadataProto());
        Span<byte> len = stackalloc byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(len, (ulong)meta.Length);
        w.Write(len);
        w.Write(meta);
        if (pf is not null)
        {
            return;
        }
        var ww = new Writer(w);
        for (MemAcctIterator seg = _memAcct.FirstSegment(); seg.Ok; seg = seg.NextSegment())
        {
            if (!seg.Value.KnownCommitted)
            {
                continue;
            }
            // A header distinguishes data from objects.
            StateT.WriteHeader(ww, seg.End - seg.Start, false);
            for (ulong off = seg.Start; off < seg.End;)
            {
                ChunkInfo c = ChunksLoad()[(int)(off / ChunkSize)];
                ulong end = Math.Min(seg.End, (off & ~ChunkMask) + ChunkSize);
                w.Write(SliceAt(c, new FileRange(off, end)));
                off = end;
            }
        }
    }

    private PgPb.MemoryFileMetadataProto ExportMetadataProto()
    {
        var pb = new PgPb.MemoryFileMetadataProto { Version = 1 };
        foreach ((ulong k, ulong v) in _subreleased)
        {
            pb.Subreleased[k] = v;
        }
        foreach (ChunkInfo c in ChunksLoad())
        {
            pb.Chunks.Add(new PgPb.ChunkInfoProto { Huge = c.Huge });
        }
        for (MemAcctIterator s = _memAcct.FirstSegment(); s.Ok; s = s.NextSegment())
        {
            MemAcctInfo v = s.Value;
            pb.MemAcct.Add(new PgPb.MemAcctRangeProto { Start = s.Start, End = s.End, Kind = (uint)v.Kind, MemCgId = v.MemCgID, KnownCommitted = v.KnownCommitted });
        }
        for (var s = _unfreeSmall.FirstSegment(); s.Ok; s = s.NextSegment())
        {
            pb.UnfreeSmall.Add(new PgPb.UnfreeRangeProto { Start = s.Start, End = s.End, Refs = s.Value.Refs });
        }
        for (var s = _unfreeHuge.FirstSegment(); s.Ok; s = s.NextSegment())
        {
            pb.UnfreeHuge.Add(new PgPb.UnfreeRangeProto { Start = s.Start, End = s.End, Refs = s.Value.Refs });
        }
        for (var s = _unwasteSmall.FirstSegment(); s.Ok; s = s.NextSegment())
        {
            pb.UnwasteSmall.Add(new PgPb.FileRangeProto { Start = s.Start, End = s.End });
        }
        for (var s = _unwasteHuge.FirstSegment(); s.Ok; s = s.NextSegment())
        {
            pb.UnwasteHuge.Add(new PgPb.FileRangeProto { Start = s.Start, End = s.End });
        }
        return pb;
    }
}
