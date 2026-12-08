// Port of MemoryFile.SaveTo and exportMetadataProto
// (pkg/sentry/pgalloc/save_restore.go), without async page files.
//
// Go skips host holes with SEEK_DATA before it scans pages for zeroes; the
// port scans every allocated page that is not known committed. Holes read
// as zeroes, so both mark the same pages committed.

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
    /// Saves the metadata and committed pages of the file to w (Go: SaveTo
    /// with ExcludeCommittedZeroPages false). Pages found to hold only zeroes
    /// become uncommitted and are decommitted.
    /// </summary>
    public void SaveTo(IContext ctx, Stream w)
    {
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
            ScanForSaveLocked();
            WriteSavedLocked(w);
        }
        finally
        {
            _mu.Unlock();
        }
    }

    private void ScanForSaveLocked()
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
            if (wasCommitted)
            {
                seg = UpdateAddRange(seg, fr, true, true);
            }
            else
            {
                // Scan for pages that hold data.
                for (ulong off = fr.Start; off < fr.End; off += HostArch.PageSize)
                {
                    bool zero = !PageSpan(off).ContainsAnyExcept((byte)0);
                    if (zero)
                    {
                        DecommitAddPage(off);
                    }
                    seg = UpdateAddRange(seg, new FileRange(off, off + HostArch.PageSize), false, !zero);
                }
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

    // The bytes of the page at off.
    private Span<byte> PageSpan(ulong off)
    {
        ChunkInfo c = ChunksLoad()[(int)(off / ChunkSize)];
        return Posix.SpanAt(c.Mapping + (nint)(off & ChunkMask), (int)HostArch.PageSize);
    }

    private void WriteSavedLocked(Stream w)
    {
        byte[] meta = Google.Protobuf.MessageExtensions.ToByteArray(ExportMetadataProto());
        Span<byte> len = stackalloc byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(len, (ulong)meta.Length);
        w.Write(len);
        w.Write(meta);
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
