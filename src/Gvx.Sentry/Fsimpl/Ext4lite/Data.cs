// Port of pkg/sentry/fsimpl/ext4lite/data.go.

using System.Runtime.InteropServices;
using Gvx.Errors;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

/// <summary>
/// A change to the mapping of a node that a write or a fallocate makes (Go:
/// mapPlan). The node keeps its mapping until the caller installs the plan.
/// </summary>
internal sealed class MapPlan
{
    /// <summary>The mapping after the change.</summary>
    public List<Extent> List = null!;

    /// <summary>The runs that the plan allocated and zeroed.</summary>
    public List<Extent> Fresh = [];

    /// <summary>The first byte of the range that the plan does not map.</summary>
    public ulong Limit;

    /// <summary>Why the plan stops before the end of the range.</summary>
    public Ext4Error? Err;

    /// <summary>Ends the plan at file block cur with the error err.</summary>
    public void Stop(uint cur, Ext4Error err)
    {
        Err = err;
        Limit = (ulong)cur * Ext4lite.BlockSize;
    }
}

public static partial class Ext4lite
{
    /// <summary>The size of the system.data entry in the inode: 16 bytes of header and the name "data".</summary>
    internal const int InlineXattrEntry = 20;

    /// <summary>The largest file: 2^32-1 file blocks.</summary>
    internal const ulong MaxFileSize = ((1UL << 32) - 1) * BlockSize;

    /// <summary>The first file block beyond every block of a file.</summary>
    internal const ulong AllBlocks = (ulong)MaxLogicalBlock + 1;

    /// <summary>
    /// The first file block that a failed write keeps and the number of bytes
    /// that it reports.
    /// </summary>
    internal static (ulong Keep, ulong Reported) CutAfterFailure(List<Extent> fresh, ulong off, ulong wrote)
    {
        ulong good = off + wrote;
        if (good % BlockSize != 0 && IsFreshBlock(fresh, good / BlockSize))
        {
            good -= good % BlockSize;
        }
        good = Math.Max(good, off);
        return (good / BlockSize, good - off);
    }

    /// <summary>Reports whether file block lb lies in one of the fresh runs.</summary>
    internal static bool IsFreshBlock(List<Extent> fresh, ulong lb)
    {
        foreach (Extent e in fresh)
        {
            if (e.Lblk <= lb && lb < e.End())
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>The number of blocks of the runs that lie below keep.</summary>
    internal static ulong KeptBlocks(List<Extent> runs, ulong keep)
    {
        ulong output = 0;
        foreach (Extent r in runs)
        {
            if (r.Lblk < keep)
            {
                output += Math.Min(r.End(), keep) - r.Lblk;
            }
        }
        return output;
    }

    internal static readonly byte[] ZeroBlock = new byte[BlockSize];
}

internal sealed partial class VolumeEngine
{
    /// <summary>Reports whether freed blocks or inodes wait for a flush.</summary>
    public bool HasHeld()
    {
        Mu.Lock();
        try
        {
            return HeldBlocksTotal > 0 || HeldInodesTotal > 0 || PunchingTotal > 0;
        }
        finally
        {
            Mu.Unlock();
        }
    }
}

internal sealed partial class Node
{
    /// <summary>
    /// Reads the attributes behind the extra fields of the inode and returns
    /// the value of system.data. Every other attribute stays in the inode.
    /// </summary>
    public Ext4Error? IbodyData(ReadOnlySpan<byte> raw, out byte[]? tail)
    {
        tail = null;
        Ext4Error? perr = Ext4lite.ParseIbodyXattrs(raw[Ext4lite.IbodyOffset..], out List<XattrEntry>? ents);
        if (perr is not null)
        {
            return Ext4lite.Corrupt($"inode {Ino}: {perr.Message}");
        }
        List<XattrEntry>? body = null;
        if (ents is not null)
        {
            foreach (XattrEntry e in ents)
            {
                if (e.Index == Ext4lite.XattrIndexSystem && e.Name.Span.SequenceEqual("data"u8))
                {
                    tail = e.Value;
                    continue;
                }
                (body ??= []).Add(e with { InBody = true });
            }
        }
        if (body is null)
        {
            return null;
        }
        if ((Flags & Ext4lite.FlagInlineData) != 0)
        {
            return Ext4lite.Corrupt($"inline inode {Ino} keeps the attribute {GoText.Quote(Ext4lite.JoinXattrName(body[0].Index, body[0].Name))} in the inode");
        }
        if (Ext4lite.IbodySpace(body) > Ext4lite.IbodySize)
        {
            return Ext4lite.Corrupt($"inode {Ino}: the attributes in the inode do not fit");
        }
        Xa = new XattrData { Entries = body };
        return null;
    }

    /// <summary>Reads the inline content: 60 bytes in i_block, the rest in the value of system.data.</summary>
    public Ext4Error? ParseInline(ReadOnlySpan<byte> raw)
    {
        if (Size > Ext4lite.MaxInline)
        {
            return Ext4lite.Corrupt($"inline inode {Ino} has the size {Size}");
        }
        Ext4Error? err = IbodyData(raw, out byte[]? tail);
        if (err is not null)
        {
            return err;
        }
        int size = (int)Size;
        Inline = new byte[size];
        raw.Slice(Ext4lite.InBlock, Math.Min(size, Ext4lite.IBlockSize)).CopyTo(Inline);
        if (size > Ext4lite.IBlockSize)
        {
            int tlen = tail?.Length ?? 0;
            if (tlen != size - Ext4lite.IBlockSize)
            {
                return Ext4lite.Corrupt($"inline inode {Ino} has {tlen} bytes in the attribute, want {size - Ext4lite.IBlockSize}");
            }
            tail.AsSpan().CopyTo(Inline.AsSpan(Ext4lite.IBlockSize));
        }
        return null;
    }

    /// <summary>Writes the inline content and the system.data attribute.</summary>
    public void SerializeInline(Span<byte> raw)
    {
        ReadOnlySpan<byte> inl = Inline;
        inl[..Math.Min(inl.Length, Ext4lite.IBlockSize)].CopyTo(raw.Slice(Ext4lite.InBlock, Ext4lite.IBlockSize));
        byte[]? tail = inl.Length > Ext4lite.IBlockSize ? inl[Ext4lite.IBlockSize..].ToArray() : null;
        Ext4lite.EncodeIbodyXattrs(raw[Ext4lite.IbodyOffset..], [new XattrEntry(Ext4lite.XattrIndexSystem, Ext4lite.DataName, tail ?? [], false)]);
    }

    /// <summary>Moves the inline content into extents. It changes nothing when it fails.</summary>
    public Ext4Error? ConvertInlineLocked() => ConvertInlinePolicyLocked(AllocPolicy.ReuseHeld);

    public Ext4Error? ConvertInlinePolicyLocked(AllocPolicy policy)
    {
        if ((Flags & Ext4lite.FlagInlineData) == 0)
        {
            return null;
        }
        var list = new List<Extent>();
        Ext4Error? err;
        if (InlineLen > 0)
        {
            err = V.AllocBlocksPolicy(0, 1, policy, out ulong blk, out _);
            if (err is not null)
            {
                return err;
            }
            byte[] buf = new byte[Ext4lite.BlockSize];
            Inline.AsSpan().CopyTo(buf);
            err = V.Hf.WriteAt(buf, (long)blk * Ext4lite.BlockSize, out _);
            if (err is not null)
            {
                return Ext4lite.JoinCleanup(Ext4Error.HostError(err), V.FreeBlocks(blk, 1));
            }
            list.Add(new Extent(0, 1, blk));
        }
        uint flags = Flags;
        byte[]? inline = Inline;
        Flags = flags & ~Ext4lite.FlagInlineData | Ext4lite.FlagExtents;
        Inline = null;
        err = SetExtentsPolicyLocked(list, policy);
        if (err is not null)
        {
            Flags = flags;
            Inline = inline;
            if (list.Count > 0)
            {
                return Ext4lite.JoinCleanup(err, V.FreeBlocks(list[0].Pblk, 1));
            }
            return err;
        }
        Nblocks += (ulong)list.Count;
        return null;
    }

    /// <summary>Reads file content. It returns EOF at or beyond the end. Holes and uninitialized blocks read as zeros.</summary>
    public Ext4Error? ReadAt(Span<byte> p, long off, out int n)
    {
        Mu.RLock();
        try
        {
            return ReadAtLocked(p, off, out n);
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    public Ext4Error? ReadAtLocked(Span<byte> p, long off, out int n)
    {
        n = 0;
        if (off < 0)
        {
            return Ext4lite.L(Errno.EINVAL);
        }
        if ((ulong)off >= Size)
        {
            return Ext4lite.EOF;
        }
        ulong rem = Size - (ulong)off;
        if ((ulong)p.Length > rem)
        {
            p = p[..(int)rem];
        }
        if ((Flags & Ext4lite.FlagInlineData) != 0)
        {
            ReadOnlySpan<byte> src = Inline.AsSpan((int)off);
            int c = Math.Min(src.Length, p.Length);
            src[..c].CopyTo(p);
            n = c;
            return null;
        }
        ReadOnlySpan<Extent> exts = CollectionsMarshal.AsSpan(Exts);
        int done = 0;
        while (done < p.Length)
        {
            ulong pos = (ulong)off + (ulong)done;
            uint lblk = (uint)(pos / Ext4lite.BlockSize);
            int within = (int)(pos % Ext4lite.BlockSize);
            int i = Ext4lite.ExtentIndexIn(exts, lblk);
            int span;
            if (i < exts.Length && exts[i].Lblk <= lblk)
            {
                Extent e = exts[i];
                span = (int)Math.Min((ulong)(p.Length - done), (ulong)(e.End() - lblk) * Ext4lite.BlockSize - (ulong)within);
                if (e.Uninit)
                {
                    p.Slice(done, span).Clear();
                }
                else
                {
                    long phys = (long)e.Pbn(lblk) * Ext4lite.BlockSize + within;
                    Ext4Error? err = V.Hf.ReadAt(p.Slice(done, span), phys, out _);
                    if (err is not null)
                    {
                        n = done;
                        return Ext4Error.HostError(err);
                    }
                }
            }
            else
            {
                ulong hole = Ext4lite.AllBlocks * Ext4lite.BlockSize;
                if (i < exts.Length)
                {
                    hole = (ulong)exts[i].Lblk * Ext4lite.BlockSize;
                }
                span = (int)Math.Min((ulong)(p.Length - done), hole - pos);
                p.Slice(done, span).Clear();
            }
            done += span;
        }
        n = done;
        return null;
    }

    /// <summary>Writes p at off, allocates the blocks it needs, and writes through to the host file.</summary>
    public Ext4Error? WriteAt(ReadOnlySpan<byte> p, long off, out int n) => WriteRange(p, off, false, AllocPolicy.ReuseHeld, out n);

    public Ext4Error? WriteAtPolicy(ReadOnlySpan<byte> p, long off, AllocPolicy policy, out int n) => WriteRange(p, off, false, policy, out n);

    /// <summary>Writes the part of p that lies below the current size. It never grows the file.</summary>
    public Ext4Error? WriteBackAt(ReadOnlySpan<byte> p, long off, out int n)
    {
        V.Gate.EnterInner();
        try
        {
            return WriteRange(p, off, true, AllocPolicy.GrowHeld, out n);
        }
        finally
        {
            V.Gate.Exit();
        }
    }

    public Ext4Error? WriteRange(ReadOnlySpan<byte> p, long off, bool back, AllocPolicy policy, out int n) => WriteOnce(p, off, back, policy, out n);

    /// <summary>Writes as much of p at off as one mapping step allows. A back write stops at the size.</summary>
    public Ext4Error? WriteOnce(ReadOnlySpan<byte> p, long off, bool back, AllocPolicy policy, out int n)
    {
        n = 0;
        if (off < 0)
        {
            return Ext4lite.L(Errno.EINVAL);
        }
        if (p.Length == 0)
        {
            return null;
        }
        Mu.Lock();
        try
        {
            if (back)
            {
                if ((ulong)off >= Size)
                {
                    return null;
                }
                p = p[..(int)Math.Min((ulong)p.Length, Size - (ulong)off)];
            }
            ulong end = (ulong)off + (ulong)p.Length;
            if (end < (ulong)off || end > Ext4lite.MaxFileSize)
            {
                return Ext4lite.L(Errno.EFBIG);
            }
            if ((Flags & Ext4lite.FlagInlineData) != 0)
            {
                if (end <= Ext4lite.MaxInline)
                {
                    if ((ulong)InlineLen < end)
                    {
                        byte[] grown = new byte[end];
                        Inline.AsSpan().CopyTo(grown);
                        Inline = grown;
                    }
                    p.CopyTo(Inline.AsSpan((int)off));
                    Size = Math.Max(Size, end);
                    MarkDirtyLocked();
                    n = p.Length;
                    return null;
                }
                Ext4Error? cerr = ConvertInlinePolicyLocked(policy);
                if (cerr is not null)
                {
                    return cerr;
                }
            }
            if ((Flags & Ext4lite.FlagExtents) == 0 || IsDir())
            {
                return Ext4lite.L(Errno.EINVAL);
            }
            return WriteExtentsLocked(p, (ulong)off, end, policy, out n);
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>
    /// Writes p through the mapping of an extent node: plans the mapping,
    /// writes the data, then installs the blocks that the data fills.
    /// </summary>
    public Ext4Error? WriteExtentsLocked(ReadOnlySpan<byte> p, ulong off, ulong end, AllocPolicy policy, out int n)
    {
        n = 0;
        MapPlan plan = PlanPolicyLocked(off, end, false, policy);
        ulong done = 0;
        Ext4Error? werr = null;
        if (plan.Limit > off)
        {
            werr = WriteListLocked(plan.List, p[..(int)(plan.Limit - off)], off, out int w);
            done = (ulong)w;
        }
        Ext4Error? cause = werr ?? plan.Err;
        ulong keep = Ext4lite.AllBlocks;
        ulong reported = done;
        List<Extent> final = plan.List;
        if (cause is not null)
        {
            (keep, reported) = Ext4lite.CutAfterFailure(plan.Fresh, off, done);
            final = Ext4lite.SpliceMapping(Exts, plan.List, keep);
        }
        bool changed = !Ext4lite.SameExtents(final, Exts);
        Ext4Error? err = InstallMappingPolicyLocked(final, plan.Fresh, keep, policy);
        if (err is not null)
        {
            if (cause is null)
            {
                return err;
            }
            return Ext4Error.Join(cause, err);
        }
        if (reported > 0)
        {
            Size = Math.Max(Size, off + reported);
            changed = true;
        }
        if (changed)
        {
            MarkDirtyLocked();
        }
        n = (int)reported;
        return cause;
    }

    /// <summary>Makes final the extent list of the node; fresh runs below keep join the node.</summary>
    public Ext4Error? InstallMappingLocked(List<Extent> final, List<Extent> fresh, ulong keep) => InstallMappingPolicyLocked(final, fresh, keep, AllocPolicy.ReuseHeld);

    public Ext4Error? InstallMappingPolicyLocked(List<Extent> final, List<Extent> fresh, ulong keep, AllocPolicy policy)
    {
        if (Ext4lite.SameExtents(final, Exts))
        {
            return V.FreeRunsFrom(fresh, 0);
        }
        Ext4Error? err = SetExtentsPolicyLocked(final, policy);
        if (err is not null)
        {
            return Ext4lite.JoinCleanup(err, V.FreeRunsFrom(fresh, 0));
        }
        Nblocks += Ext4lite.KeptBlocks(fresh, keep);
        _ = V.FreeRunsFrom(fresh, keep);
        return null;
    }

    /// <summary>Plans the mapping of the file blocks that [start, end) covers.</summary>
    public MapPlan PlanLocked(ulong start, ulong end, bool zeroAll) => PlanPolicyLocked(start, end, zeroAll, AllocPolicy.ReuseHeld);

    public MapPlan PlanPolicyLocked(ulong start, ulong end, bool zeroAll, AllocPolicy policy)
    {
        uint lb0 = (uint)(start / Ext4lite.BlockSize);
        uint lb1 = (uint)((end + Ext4lite.BlockSize - 1) / Ext4lite.BlockSize);
        var p = new MapPlan { Limit = end };
        for (uint cur = lb0; cur < lb1 && p.Err is null;)
        {
            if (Ext4lite.ExtentAt(Exts, cur, out Extent e))
            {
                cur = e.End();
                continue;
            }
            uint holeEnd = lb1;
            int i = ExtentIndex(cur);
            if (i < Exts.Count)
            {
                holeEnd = Math.Min(holeEnd, Exts[i].Lblk);
            }
            while (cur < holeEnd && p.Err is null)
            {
                cur = FillLocked(p, cur, holeEnd, start, end, zeroAll, policy);
            }
        }
        p.Limit = Math.Max(p.Limit, start);
        uint convEnd = lb0;
        if (!zeroAll && p.Limit > start)
        {
            Ext4Error? err = ZeroUninitEdges(start, p.Limit);
            if (err is not null)
            {
                p.Err = err;
                p.Limit = start;
            }
            else
            {
                convEnd = Math.Min(lb1, (uint)((p.Limit + Ext4lite.BlockSize - 1) / Ext4lite.BlockSize));
            }
        }
        if (p.Fresh.Count == 0 && convEnd == lb0)
        {
            p.List = Exts;
        }
        else
        {
            p.List = MapListLocked(p.Fresh, lb0, convEnd);
        }
        if (p.List.Count > Ext4lite.MaxTreeExtents)
        {
            return new MapPlan
            {
                List = Exts,
                Limit = start,
                Err = Ext4lite.JoinCleanup(Ext4lite.L(Errno.ENOSPC), V.FreeRunsFrom(p.Fresh, 0)),
            };
        }
        return p;
    }

    /// <summary>Allocates a fresh run at file block cur in a hole that ends at holeEnd.</summary>
    private uint FillLocked(MapPlan p, uint cur, uint holeEnd, ulong start, ulong end, bool zeroAll, AllocPolicy policy)
    {
        Ext4Error? err;
        if (zeroAll)
        {
            err = V.AllocBlocksPolicy(GoalLocked(p.Fresh, cur), Math.Min(holeEnd - cur, Ext4lite.MaxUninitExtentLen), policy, out ulong ublk, out uint ugot);
            if (err is not null)
            {
                p.Stop(cur, err);
                return cur;
            }
            p.Fresh.Add(new Extent(cur, ugot, ublk, true));
            return cur + ugot;
        }
        err = V.AllocBlocksPolicy(GoalLocked(p.Fresh, cur), Math.Min(holeEnd - cur, Ext4lite.MaxExtentLen), policy, out ulong blk, out uint got);
        if (err is not null)
        {
            p.Stop(cur, err);
            return cur;
        }
        var e = new Extent(cur, got, blk);
        err = ZeroEdges(e, start, end);
        if (err is not null)
        {
            p.Stop(cur, Ext4lite.JoinCleanup(err, V.FreeBlocks(blk, got))!);
            return cur;
        }
        p.Fresh.Add(e);
        return cur + got;
    }

    /// <summary>The host block where a fresh run at file block cur should start.</summary>
    public ulong GoalLocked(List<Extent> fresh, uint cur)
    {
        int k = fresh.Count - 1;
        if (k >= 0 && fresh[k].End() == cur)
        {
            return fresh[k].Pend();
        }
        if (cur > 0 && Ext4lite.ExtentAt(Exts, cur - 1, out Extent e))
        {
            return e.Pbn(cur - 1) + 1;
        }
        if (k >= 0)
        {
            return fresh[k].Pend();
        }
        int kk = Exts.Count - 1;
        if (kk >= 0)
        {
            return Exts[kk].Pend();
        }
        return 0;
    }

    /// <summary>Clears the first and the last block of a new extent that the write covers only in part.</summary>
    private Ext4Error? ZeroEdges(Extent e, ulong start, ulong end)
    {
        Span<uint> edges = [e.Lblk, e.End() - 1];
        foreach (uint l in edges)
        {
            ulong bs = (ulong)l * Ext4lite.BlockSize;
            ulong be = (ulong)(l + 1) * Ext4lite.BlockSize;
            if (start <= bs && end >= be)
            {
                continue;
            }
            Ext4Error? err = V.Hf.WriteAt(Ext4lite.ZeroBlock, (long)e.Pbn(l) * Ext4lite.BlockSize, out _);
            if (err is not null)
            {
                return Ext4Error.HostError(err);
            }
        }
        return null;
    }

    /// <summary>Clears the uninitialized blocks that a write of [start, limit) covers only in part.</summary>
    private Ext4Error? ZeroUninitEdges(ulong start, ulong limit)
    {
        uint first = (uint)(start / Ext4lite.BlockSize);
        uint last = (uint)((limit - 1) / Ext4lite.BlockSize);
        Span<uint> edges = [first, last];
        int count = last != first ? 2 : 1;
        for (int k = 0; k < count; k++)
        {
            uint lb = edges[k];
            if (!Ext4lite.ExtentAt(Exts, lb, out Extent e) || !e.Uninit)
            {
                continue;
            }
            ulong bs = (ulong)lb * Ext4lite.BlockSize;
            ulong be = (ulong)(lb + 1) * Ext4lite.BlockSize;
            if (start <= bs && limit >= be)
            {
                continue;
            }
            Ext4Error? err = V.Hf.WriteAt(Ext4lite.ZeroBlock, (long)e.Pbn(lb) * Ext4lite.BlockSize, out _);
            if (err is not null)
            {
                return Ext4Error.HostError(err);
            }
        }
        return null;
    }

    /// <summary>Writes p at off to the host blocks that list maps. n is the bytes written before the first failure.</summary>
    public Ext4Error? WriteListLocked(List<Extent> list, ReadOnlySpan<byte> p, ulong off, out int n)
    {
        ReadOnlySpan<Extent> exts = CollectionsMarshal.AsSpan(list);
        int done = 0;
        while (done < p.Length)
        {
            ulong pos = off + (ulong)done;
            uint lblk = (uint)(pos / Ext4lite.BlockSize);
            int within = (int)(pos % Ext4lite.BlockSize);
            if (!Ext4lite.ExtentAt(exts, lblk, out Extent e))
            {
                n = done;
                return Ext4lite.Corrupt($"inode {Ino} block {lblk} lost its mapping");
            }
            int span = (int)Math.Min((ulong)(p.Length - done), (ulong)(e.End() - lblk) * Ext4lite.BlockSize - (ulong)within);
            Ext4Error? err = V.Hf.WriteAt(p.Slice(done, span), (long)e.Pbn(lblk) * Ext4lite.BlockSize + within, out _);
            if (err is not null)
            {
                n = done;
                return Ext4Error.HostError(err);
            }
            done += span;
        }
        n = done;
        return null;
    }

    /// <summary>Sets the size of the file. Growing leaves a hole; shrinking frees the blocks behind the end.</summary>
    public Ext4Error? Truncate(ulong size) => TruncatePolicy(size, AllocPolicy.ReuseHeld);

    public Ext4Error? TruncatePolicy(ulong size, AllocPolicy policy)
    {
        Mu.Lock();
        try
        {
            return TruncatePolicyLocked(size, policy);
        }
        finally
        {
            Mu.Unlock();
        }
    }

    public Ext4Error? TruncateLocked(ulong size) => TruncatePolicyLocked(size, AllocPolicy.ReuseHeld);

    public Ext4Error? TruncatePolicyLocked(ulong size, AllocPolicy policy)
    {
        if (size > Ext4lite.MaxFileSize)
        {
            return Ext4lite.L(Errno.EFBIG);
        }
        Ext4Error? err;
        if ((Flags & Ext4lite.FlagInlineData) != 0)
        {
            if (size == Size)
            {
                return null;
            }
            if (size <= Ext4lite.MaxInline)
            {
                byte[] next = new byte[size];
                Inline.AsSpan()[..Math.Min(InlineLen, (int)size)].CopyTo(next);
                Inline = next;
                Size = size;
                MarkDirtyLocked();
                return null;
            }
            err = ConvertInlinePolicyLocked(policy);
            if (err is not null)
            {
                return err;
            }
        }
        uint lb = (uint)((size + Ext4lite.BlockSize - 1) / Ext4lite.BlockSize);
        if (size == Size)
        {
            return FreeRangePolicyLocked(lb, Ext4lite.MaxLogicalBlock, policy);
        }
        if (size > Size)
        {
            Size = size;
            MarkDirtyLocked();
            return null;
        }
        err = FreeRangePolicyLocked(lb, Ext4lite.MaxLogicalBlock, policy);
        if (err is not null)
        {
            return err;
        }
        ulong rem = size % Ext4lite.BlockSize;
        if (rem != 0 && PhysBlock((uint)(size / Ext4lite.BlockSize), out ulong phys))
        {
            err = V.Hf.WriteAt(Ext4lite.ZeroBlock.AsSpan(0, (int)(Ext4lite.BlockSize - rem)), (long)phys * Ext4lite.BlockSize + (long)rem, out _);
            if (err is not null)
            {
                return Ext4Error.HostError(err);
            }
        }
        Size = size;
        MarkDirtyLocked();
        return null;
    }

    /// <summary>Removes the file blocks [lb0, lb1) from the map and frees their host blocks.</summary>
    public Ext4Error? FreeRangeLocked(uint lb0, uint lb1) => FreeRangePolicyLocked(lb0, lb1, AllocPolicy.ReuseHeld);

    public Ext4Error? FreeRangePolicyLocked(uint lb0, uint lb1, AllocPolicy policy)
    {
        (List<Extent> list, List<Extent> freed) = Ext4lite.RemoveRange(Exts, lb0, lb1);
        if (freed.Count == 0)
        {
            return null;
        }
        Ext4Error? err = SetExtentsPolicyLocked(list, policy);
        if (err is not null)
        {
            return err;
        }
        List<Ext4Error?> errs = [];
        foreach (Extent f in freed)
        {
            Nblocks -= f.N;
            errs.Add(V.FreeBlocks(f.Pblk, f.N));
        }
        return Ext4Error.JoinList(errs);
    }

    /// <summary>Frees the whole blocks inside [off, off+length) and clears the partial edges. The size stays.</summary>
    public Ext4Error? PunchHole(ulong off, ulong length) => PunchHolePolicy(off, length, AllocPolicy.ReuseHeld);

    public Ext4Error? PunchHolePolicy(ulong off, ulong length, AllocPolicy policy)
    {
        Mu.Lock();
        try
        {
            ulong end;
            if ((Flags & Ext4lite.FlagInlineData) != 0)
            {
                end = Math.Min(off + length, (ulong)InlineLen);
                if (off < end)
                {
                    Inline.AsSpan((int)off, (int)(end - off)).Clear();
                    MarkDirtyLocked();
                }
                return null;
            }
            end = Math.Min(off + length, Size);
            if (off >= end)
            {
                return null;
            }
            ulong first = (off + Ext4lite.BlockSize - 1) / Ext4lite.BlockSize;
            ulong last = end / Ext4lite.BlockSize;
            if (first < last)
            {
                Ext4Error? err = FreeRangePolicyLocked((uint)first, (uint)last, policy);
                if (err is not null)
                {
                    return err;
                }
            }
            Span<(ulong Lo, ulong Hi)> edges = [(off, Math.Min(end, first * Ext4lite.BlockSize)), (Math.Max(off, last * Ext4lite.BlockSize), end)];
            foreach ((ulong lo, ulong hi) in edges)
            {
                if (lo >= hi)
                {
                    continue;
                }
                uint lblk = (uint)(lo / Ext4lite.BlockSize);
                if (!PhysBlock(lblk, out ulong phys))
                {
                    continue;
                }
                Ext4Error? err = V.Hf.WriteAt(new byte[hi - lo], (long)phys * Ext4lite.BlockSize + (long)(lo % Ext4lite.BlockSize), out _);
                if (err is not null)
                {
                    return Ext4Error.HostError(err);
                }
            }
            MarkDirtyLocked();
            return null;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Maps uninitialized blocks for [off, off+length). The size grows unless keepSize.</summary>
    public Ext4Error? Preallocate(ulong off, ulong length, bool keepSize) => PreallocatePolicy(off, length, keepSize, AllocPolicy.ReuseHeld);

    public Ext4Error? PreallocatePolicy(ulong off, ulong length, bool keepSize, AllocPolicy policy)
    {
        Mu.Lock();
        try
        {
            ulong end = off + length;
            if (end < off || end > Ext4lite.MaxFileSize)
            {
                return Ext4lite.L(Errno.EFBIG);
            }
            if ((Flags & Ext4lite.FlagInlineData) != 0)
            {
                if (end <= Ext4lite.MaxInline)
                {
                    if (!keepSize && end > Size)
                    {
                        return TruncatePolicyLocked(end, policy);
                    }
                    return null;
                }
                Ext4Error? cerr = ConvertInlinePolicyLocked(policy);
                if (cerr is not null)
                {
                    return cerr;
                }
            }
            MapPlan plan = PlanPolicyLocked(off, end, true, policy);
            Ext4Error? err = InstallMappingPolicyLocked(plan.List, plan.Fresh, Ext4lite.AllBlocks, policy);
            if (err is not null)
            {
                return Ext4lite.JoinCleanup(plan.Err, err);
            }
            if (plan.Err is not null)
            {
                return plan.Err;
            }
            if (!keepSize && end > Size)
            {
                Size = end;
                MarkDirtyLocked();
            }
            return null;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>The first offset at or after off that holds data, or false when the rest is a hole.</summary>
    public bool SeekData(ulong off, out ulong pos)
    {
        Mu.RLock();
        try
        {
            pos = 0;
            if (off >= Size)
            {
                return false;
            }
            if ((Flags & Ext4lite.FlagInlineData) != 0)
            {
                pos = off;
                return true;
            }
            for (int i = ExtentIndex((uint)(off / Ext4lite.BlockSize)); i < Exts.Count; i++)
            {
                Extent e = Exts[i];
                if (e.Uninit)
                {
                    continue;
                }
                ulong p = Math.Max(off, (ulong)e.Lblk * Ext4lite.BlockSize);
                if (p >= Size)
                {
                    return false;
                }
                pos = p;
                return true;
            }
            return false;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <summary>The first offset at or after off that is a hole. The end of the file counts as a hole.</summary>
    public ulong SeekHole(ulong off)
    {
        Mu.RLock();
        try
        {
            if ((Flags & Ext4lite.FlagInlineData) != 0 || off >= Size)
            {
                return Size;
            }
            uint lblk = (uint)(off / Ext4lite.BlockSize);
            int i = ExtentIndex(lblk);
            if (i >= Exts.Count || Exts[i].Lblk > lblk || Exts[i].Uninit)
            {
                return off;
            }
            uint end = Exts[i].End();
            for (i++; i < Exts.Count && Exts[i].Lblk == end && !Exts[i].Uninit; i++)
            {
                end = Exts[i].End();
            }
            return Math.Min((ulong)end * Ext4lite.BlockSize, Size);
        }
        finally
        {
            Mu.RUnlock();
        }
    }
}
