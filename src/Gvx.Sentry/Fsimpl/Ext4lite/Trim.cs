// Port of the engine part of pkg/sentry/fsimpl/ext4lite/trim.go: online
// hole punching after flushes and the FITRIM range scan.

using Gvx.Errors;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

public static partial class Ext4lite
{
    /// <summary>The minimum free run (64 KiB) that automatic post-flush reclaim punches.</summary>
    internal const uint OnlinePunchMinBlocks = 16;

    /// <summary>Linux _IOWR('X', 121, struct fstrim_range).</summary>
    internal const uint IoctlFITRIM = 0xC0185879;

    internal const int FstrimRangeLen = 24;

    internal static bool AllMarkedPunched(GroupBitmap? p, uint off, uint n)
    {
        if (p is null)
        {
            return false;
        }
        for (uint i = off; i < off + n; i++)
        {
            if (!p.Test(i))
            {
                return false;
            }
        }
        return true;
    }
}

internal sealed partial class VolumeEngine
{
    public bool HasPendingHomeWrites() => Tracked is not null && Tracked.HasPending();

    /// <summary>Punches newly released free runs after a flush. The caller holds FlushMu.</summary>
    public void ReclaimAfterFlushLocked()
    {
        if (ReadOnly || Ext4lite.IsPunchDisabled(Hf) || HasPendingHomeWrites())
        {
            return;
        }
        var groups = new List<uint>();
        Mu.Lock();
        for (int gi = 0; gi < Groups.Count; gi++)
        {
            if (Groups[gi].ReclaimPending is not null)
            {
                groups.Add((uint)gi);
            }
        }
        Mu.Unlock();
        foreach (uint gi in groups)
        {
            ReclaimGroupPendingLocked(gi);
        }
    }

    private void ReclaimGroupPendingLocked(uint gi)
    {
        var spans = new List<(uint R0, uint R1)>();
        Mu.Lock();
        try
        {
            if (gi >= (uint)Groups.Count)
            {
                return;
            }
            Group g = Groups[(int)gi];
            if (g.ReclaimPending is null)
            {
                return;
            }
            GroupBitmap pending = g.ReclaimPending.Clone();
            g.ReclaimPending = null;
            GroupBitmap? mask = g.AllocMask();
            for (uint off = Ext4lite.MetaBlocksOf(gi); off < Ext4lite.BlocksPerGroup;)
            {
                off = g.Blocks.FirstFree(off, mask);
                if (off >= Ext4lite.BlocksPerGroup)
                {
                    break;
                }
                uint n = g.Blocks.FreeRun(off, Ext4lite.BlocksPerGroup - off, mask);
                if (n >= Ext4lite.OnlinePunchMinBlocks && pending.AnySet(off, n) && !Ext4lite.AllMarkedPunched(g.Punched, off, n))
                {
                    spans.Add((off, off + n));
                }
                off += Math.Max(n, 1);
            }
        }
        finally
        {
            Mu.Unlock();
        }
        foreach ((uint r0, uint r1) in spans)
        {
            _ = ExecPunchRunLocked(gi, r0, r1, false, true, out _);
        }
    }

    /// <summary>Punches all unpunched free unheld runs of at least minBlocks. The caller holds FlushMu.</summary>
    public void PunchAllFreeBestEffortLocked(uint minBlocks)
    {
        if (ReadOnly || Ext4lite.IsPunchDisabled(Hf) || HasPendingHomeWrites())
        {
            return;
        }
        ulong totalBlocks = BlocksCountSnapshot();
        _ = PunchFreeRangeLocked(0, totalBlocks, Math.Max(minBlocks, 1), false, true, out _);
    }

    /// <summary>
    /// Scans free unheld runs inside [firstBlk, endBlk) of at least minBlocks
    /// and punches them. The caller holds FlushMu.
    /// </summary>
    public Ext4Error? PunchFreeRangeLocked(ulong firstBlk, ulong endBlk, uint minBlocks, bool strict, bool skipAlreadyPunched, out ulong trimmed)
    {
        trimmed = 0;
        if (firstBlk >= endBlk)
        {
            return null;
        }
        uint startGroup = (uint)(firstBlk / Ext4lite.BlocksPerGroup);
        uint endGroup = (uint)((endBlk - 1) / Ext4lite.BlocksPerGroup);
        for (uint gi = startGroup; gi <= endGroup; gi++)
        {
            var spans = new List<(uint R0, uint R1)>();
            Mu.Lock();
            if (gi >= (uint)Groups.Count)
            {
                Mu.Unlock();
                break;
            }
            Group g = Groups[(int)gi];
            if (skipAlreadyPunched)
            {
                g.ReclaimPending = null;
            }
            ulong gStart = Ext4lite.GroupStart(gi);
            uint loOff = Ext4lite.MetaBlocksOf(gi);
            if (firstBlk > gStart + loOff)
            {
                loOff = (uint)(firstBlk - gStart);
            }
            uint hiOff = Ext4lite.BlocksPerGroup;
            if (endBlk < gStart + Ext4lite.BlocksPerGroup)
            {
                hiOff = (uint)(endBlk - gStart);
            }
            GroupBitmap? mask = g.AllocMask();
            for (uint off = loOff; off < hiOff;)
            {
                off = g.Blocks.FirstFree(off, mask);
                if (off >= hiOff)
                {
                    break;
                }
                uint n = g.Blocks.FreeRun(off, hiOff - off, mask);
                if (n >= minBlocks && (!skipAlreadyPunched || !Ext4lite.AllMarkedPunched(g.Punched, off, n)))
                {
                    spans.Add((off, off + n));
                }
                off += Math.Max(n, 1);
            }
            Mu.Unlock();
            foreach ((uint r0, uint r1) in spans)
            {
                Ext4Error? err = ExecPunchRunLocked(gi, r0, r1, strict, skipAlreadyPunched, out ulong got);
                if (err is not null)
                {
                    return err;
                }
                trimmed += got;
            }
        }
        return null;
    }

    /// <summary>
    /// Pins the host-page-aligned subrange of [r0, r1) in group gi, punches it
    /// outside Mu, and records the punched blocks. The caller holds FlushMu.
    /// </summary>
    private Ext4Error? ExecPunchRunLocked(uint gi, uint r0, uint r1, bool strict, bool skipIfAllPunched, out ulong punched)
    {
        punched = 0;
        if (Ext4lite.IsPunchDisabled(Hf))
        {
            return null;
        }
        long gran = Ext4lite.PunchGranularityOf(Hf);
        long byteStart = (long)(Ext4lite.GroupStart(gi) + r0) * Ext4lite.BlockSize;
        long byteEnd = (long)(Ext4lite.GroupStart(gi) + r1) * Ext4lite.BlockSize;
        long lo = (byteStart + gran - 1) / gran * gran;
        long hi = byteEnd / gran * gran;
        if (lo >= hi)
        {
            return null;
        }
        uint p0 = (uint)((ulong)(lo / Ext4lite.BlockSize) - Ext4lite.GroupStart(gi));
        uint p1 = (uint)((ulong)(hi / Ext4lite.BlockSize) - Ext4lite.GroupStart(gi));
        uint pCount = p1 - p0;
        Mu.Lock();
        if (gi >= (uint)Groups.Count)
        {
            Mu.Unlock();
            return null;
        }
        Group g = Groups[(int)gi];
        if (skipIfAllPunched && Ext4lite.AllMarkedPunched(g.Punched, p0, pCount))
        {
            Mu.Unlock();
            return null;
        }
        for (uint i = p0; i < p1; i++)
        {
            if (g.Blocks.Test(i) || g.IsBlocked(i))
            {
                Mu.Unlock();
                return null;
            }
        }
        Lazy(ref g.Punching).SetRange(p0, pCount);
        g.PunchingCount += pCount;
        PunchingTotal += pCount;
        Mu.Unlock();
        Ext4Error? err = Hf.PunchHole(lo, hi - lo);
        Mu.Lock();
        g.Punching!.ClearRange(p0, pCount);
        g.PunchingCount -= pCount;
        PunchingTotal -= pCount;
        if (g.PunchingCount == 0)
        {
            g.Punching = null;
        }
        bool punchedOK = err is null && !Ext4lite.IsPunchDisabled(Hf);
        if (punchedOK)
        {
            Lazy(ref g.Punched).SetRange(p0, pCount);
        }
        if (HasPunchCond)
        {
            Mu.Broadcast();
        }
        Mu.Unlock();
        if (err is not null && strict)
        {
            return Ext4Error.HostError(err);
        }
        if (!punchedOK)
        {
            return null;
        }
        punched = (ulong)(hi - lo);
        return null;
    }

    /// <summary>
    /// Discards free unheld blocks in [start, start+length) whose runs are at
    /// least minlen bytes long, returning the discarded byte count.
    /// </summary>
    public Ext4Error? Trim(ulong start, ulong length, ulong minlen, Func<Ext4Error?>? dataSync, out ulong trimmed)
    {
        trimmed = 0;
        if (ReadOnly)
        {
            return Ext4lite.L(Errno.EROFS);
        }
        if (IsClosed())
        {
            return Ext4lite.ErrVolumeClosed;
        }
        if (length < Ext4lite.BlockSize || minlen > Ext4lite.GroupBytes)
        {
            return Ext4lite.L(Errno.EINVAL);
        }
        if (dataSync is not null)
        {
            Ext4Error? derr = dataSync();
            if (derr is not null)
            {
                return derr;
            }
        }
        lock (FlushMu)
        {
            Mu.Lock();
            if (Closed)
            {
                Mu.Unlock();
                return Ext4lite.ErrVolumeClosed;
            }
            ulong totalBytes = BlocksCountLocked() * Ext4lite.BlockSize;
            Mu.Unlock();
            if (start >= totalBytes)
            {
                return Ext4lite.L(Errno.EINVAL);
            }
            Ext4Error? err = FlushLocked();
            if (err is not null)
            {
                return err;
            }
            totalBytes = BlocksCountSnapshot() * Ext4lite.BlockSize;
            if (start >= totalBytes)
            {
                return Ext4lite.L(Errno.EINVAL);
            }
            ulong endByte = totalBytes;
            ulong rem = totalBytes - start;
            if (length < rem)
            {
                endByte = start + length;
            }
            ulong firstBlk = start / Ext4lite.BlockSize;
            ulong endBlk = endByte / Ext4lite.BlockSize;
            if (firstBlk >= endBlk)
            {
                return null;
            }
            uint minBlocks = 1;
            if (minlen > Ext4lite.BlockSize)
            {
                minBlocks = (uint)((minlen + Ext4lite.BlockSize - 1) / Ext4lite.BlockSize);
            }
            return PunchFreeRangeLocked(firstBlk, endBlk, minBlocks, true, false, out trimmed);
        }
    }
}
