// Port of pkg/sentry/fsimpl/ext4lite/fallocate.go: zero range, collapse
// range, and insert range. Each changes only the extent list and the size of
// the inode, so one transaction of the journal holds it.

using Gvx.Errors;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

internal sealed partial class Node
{
    /// <summary>
    /// Makes the bytes of [off, off+length) read as zeros. Whole blocks become
    /// uninitialized extents; partial edge blocks are cleared in place. The
    /// node changes nothing when the call fails.
    /// </summary>
    public Ext4Error? ZeroRange(ulong off, ulong length, bool keepSize) => ZeroRangePolicy(off, length, keepSize, AllocPolicy.ReuseHeld);

    public Ext4Error? ZeroRangePolicy(ulong off, ulong length, bool keepSize, AllocPolicy policy)
    {
        Mu.Lock();
        try
        {
            ulong end = off + length;
            Ext4Error? err;
            if ((Flags & Ext4lite.FlagInlineData) != 0)
            {
                if (end <= Ext4lite.MaxInline)
                {
                    ulong lo = Math.Min(off, (ulong)InlineLen);
                    ulong hi = Math.Min(end, (ulong)InlineLen);
                    if (lo < hi)
                    {
                        Inline.AsSpan((int)lo, (int)(hi - lo)).Clear();
                        MarkDirtyLocked();
                    }
                    if (!keepSize && end > Size)
                    {
                        return TruncatePolicyLocked(end, policy);
                    }
                    return null;
                }
                err = ConvertInlinePolicyLocked(policy);
                if (err is not null)
                {
                    return err;
                }
            }
            if ((Flags & Ext4lite.FlagExtents) == 0 || IsDir())
            {
                return Ext4lite.L(Errno.EINVAL);
            }
            ulong first = (off + Ext4lite.BlockSize - 1) / Ext4lite.BlockSize;
            ulong last = end / Ext4lite.BlockSize;
            var edges = new List<(ulong Lo, ulong Hi)>
            {
                (off, Math.Min(end, first * Ext4lite.BlockSize)),
                (Math.Max(off, last * Ext4lite.BlockSize), end),
            };
            if (first > last)
            {
                edges.RemoveAt(1);
            }
            if (first < last)
            {
                err = ZeroMappingLocked((uint)first, (uint)last, policy, out List<Extent>? list, out List<Extent>? fresh);
                if (err is not null)
                {
                    return err;
                }
                err = InstallMappingPolicyLocked(list!, fresh!, Ext4lite.AllBlocks, policy);
                if (err is not null)
                {
                    return err;
                }
            }
            err = ClearEdgesLocked(edges);
            if (err is not null)
            {
                MarkDirtyLocked();
                return err;
            }
            if (!keepSize && end > Size)
            {
                Size = end;
            }
            MarkDirtyLocked();
            return null;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Clears each byte range of edges that lies in a block with data.</summary>
    private Ext4Error? ClearEdgesLocked(List<(ulong Lo, ulong Hi)> edges)
    {
        foreach ((ulong lo, ulong hi) in edges)
        {
            if (lo >= hi)
            {
                continue;
            }
            uint lblk = (uint)(lo / Ext4lite.BlockSize);
            if (!Ext4lite.ExtentAt(Exts, lblk, out Extent e) || e.Uninit)
            {
                continue;
            }
            Ext4Error? err = V.Hf.WriteAt(new byte[hi - lo], (long)e.Pbn(lblk) * Ext4lite.BlockSize + (long)(lo % Ext4lite.BlockSize), out _);
            if (err is not null)
            {
                return Ext4Error.HostError(err);
            }
        }
        return null;
    }

    /// <summary>
    /// The extent list after the file blocks [lb0, lb1) turn into
    /// uninitialized blocks, and the new runs that it adds.
    /// </summary>
    private Ext4Error? ZeroMappingLocked(uint lb0, uint lb1, AllocPolicy policy, out List<Extent>? listOut, out List<Extent>? freshOut)
    {
        listOut = null;
        freshOut = null;
        var output = new List<Extent>(Exts.Count + 2);
        var fresh = new List<Extent>();
        uint pos = lb0;
        Ext4Error? Fill(uint until)
        {
            while (pos < until)
            {
                Ext4Error? aerr = V.AllocBlocksPolicy(GoalLocked(fresh, pos), Math.Min(until - pos, Ext4lite.MaxUninitExtentLen), policy, out ulong blk, out uint got);
                if (aerr is not null)
                {
                    return aerr;
                }
                var e = new Extent(pos, got, blk, true);
                fresh.Add(e);
                Ext4lite.AppendRun(output, e);
                pos += got;
            }
            return null;
        }
        Ext4Error? err = null;
        foreach (Extent e in Exts)
        {
            if (e.End() <= lb0)
            {
                Ext4lite.AppendRun(output, e);
            }
            else if (e.Lblk >= lb1)
            {
                err = Fill(lb1);
                if (err is null)
                {
                    Ext4lite.AppendRun(output, e);
                }
            }
            else
            {
                uint lo = Math.Max(e.Lblk, lb0);
                uint hi = Math.Min(e.End(), lb1);
                if (e.Lblk < lo)
                {
                    Ext4lite.AppendRun(output, e.Sub(e.Lblk, lo));
                }
                err = Fill(lo);
                if (err is null)
                {
                    for (Extent mid = e.Sub(lo, hi); mid.N > 0;)
                    {
                        Extent part = mid.Sub(mid.Lblk, mid.Lblk + Math.Min(mid.N, Ext4lite.MaxUninitExtentLen));
                        part.Uninit = true;
                        Ext4lite.AppendRun(output, part);
                        if (part.N == mid.N)
                        {
                            break;
                        }
                        mid = mid.Sub(part.End(), mid.End());
                    }
                    pos = hi;
                    if (hi < e.End())
                    {
                        Ext4lite.AppendRun(output, e.Sub(hi, e.End()));
                    }
                }
            }
            if (err is not null)
            {
                break;
            }
        }
        if (err is null)
        {
            err = Fill(lb1);
        }
        if (err is null && output.Count > Ext4lite.MaxTreeExtents)
        {
            err = Ext4lite.L(Errno.ENOSPC);
        }
        if (err is not null)
        {
            return Ext4lite.JoinCleanup(err, V.FreeRunsFrom(fresh, 0));
        }
        listOut = output;
        freshOut = fresh;
        return null;
    }

    /// <summary>Removes the file blocks of [off, off+length) and moves the blocks behind them down.</summary>
    public Ext4Error? CollapseRange(ulong off, ulong length) => CollapseRangePolicy(off, length, AllocPolicy.ReuseHeld);

    public Ext4Error? CollapseRangePolicy(ulong off, ulong length, AllocPolicy policy)
    {
        Mu.Lock();
        try
        {
            if ((off | length) % Ext4lite.BlockSize != 0 || off + length >= Size)
            {
                return Ext4lite.L(Errno.EINVAL);
            }
            if ((Flags & Ext4lite.FlagExtents) == 0 || IsDir())
            {
                return Ext4lite.L(Errno.EINVAL);
            }
            uint lb0 = (uint)(off / Ext4lite.BlockSize);
            uint lb1 = (uint)((off + length) / Ext4lite.BlockSize);
            (List<Extent> kept, List<Extent> freed) = Ext4lite.RemoveRange(Exts, lb0, lb1);
            var list = new List<Extent>(kept.Count);
            foreach (Extent k in kept)
            {
                Extent e = k;
                if (e.Lblk >= lb1)
                {
                    e.Lblk -= lb1 - lb0;
                }
                Ext4lite.AppendRun(list, e);
            }
            Ext4Error? err = SetExtentsPolicyLocked(list, policy);
            if (err is not null)
            {
                return err;
            }
            var errs = new List<Ext4Error?>();
            foreach (Extent f in freed)
            {
                Nblocks -= f.N;
                errs.Add(V.FreeBlocks(f.Pblk, f.N));
            }
            Size -= length;
            MarkDirtyLocked();
            return Ext4Error.JoinList(errs);
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Opens a hole of length bytes at off; the blocks from off move up.</summary>
    public Ext4Error? InsertRange(ulong off, ulong length) => InsertRangePolicy(off, length, AllocPolicy.ReuseHeld);

    public Ext4Error? InsertRangePolicy(ulong off, ulong length, AllocPolicy policy)
    {
        Mu.Lock();
        try
        {
            if ((off | length) % Ext4lite.BlockSize != 0)
            {
                return Ext4lite.L(Errno.EINVAL);
            }
            if (length > Ext4lite.MaxFileSize - Size)
            {
                return Ext4lite.L(Errno.EFBIG);
            }
            if (off >= Size)
            {
                return Ext4lite.L(Errno.EINVAL);
            }
            Ext4Error? err = ConvertInlinePolicyLocked(policy);
            if (err is not null)
            {
                return err;
            }
            if ((Flags & Ext4lite.FlagExtents) == 0 || IsDir())
            {
                return Ext4lite.L(Errno.EINVAL);
            }
            uint lb0 = (uint)(off / Ext4lite.BlockSize);
            uint shift = (uint)(length / Ext4lite.BlockSize);
            var list = new List<Extent>(Exts.Count + 1);
            foreach (Extent k in Exts)
            {
                Extent e = k;
                if (e.End() <= lb0)
                {
                    Ext4lite.AppendRun(list, e);
                    continue;
                }
                if ((ulong)e.End() + shift > Ext4lite.MaxLogicalBlock)
                {
                    return Ext4lite.L(Errno.EFBIG);
                }
                if (e.Lblk < lb0)
                {
                    Ext4lite.AppendRun(list, e.Sub(e.Lblk, lb0));
                    e = e.Sub(lb0, e.End());
                }
                e.Lblk += shift;
                Ext4lite.AppendRun(list, e);
            }
            err = SetExtentsPolicyLocked(list, policy);
            if (err is not null)
            {
                return err;
            }
            Size += length;
            MarkDirtyLocked();
            return null;
        }
        finally
        {
            Mu.Unlock();
        }
    }
}
