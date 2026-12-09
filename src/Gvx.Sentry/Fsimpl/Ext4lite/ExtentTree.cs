// Port of pkg/sentry/fsimpl/ext4lite/extent.go.
//
// The extent tree of an inode lives in i_block and in up to five levels of
// blocks below it. The root holds up to four entries; each leaf holds up to
// 340 extents, and index levels hold up to 340 child pointers per block until
// the top level fits the four root slots. The engine writes a canonical tree:
// every leaf and index block is full except the last one of its level. A tree
// read from disk keeps its counts until an extent changes.

using System.Runtime.InteropServices;
using Gvx.Errors;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

/// <summary>
/// The tree that a change builds before it installs (Go: treeUpdate). The node
/// keeps its old tree until the update commits.
/// </summary>
internal sealed class TreeUpdate
{
    public List<Extent> List = [];
    public List<LeafBlock> Leaves = [];
    public List<IndexBlock> Ixs = [];
    public List<List<IndexBlock>> IxLevels = [];

    /// <summary>The blocks that the update allocated.</summary>
    public List<ulong> Added = [];

    /// <summary>The blocks of the old tree that the new tree does not use.</summary>
    public List<ulong> Dropped = [];

    /// <summary>Frees the blocks that the update allocated.</summary>
    public Ext4Error? Abandon(VolumeEngine v)
    {
        List<Ext4Error?>? errs = null;
        foreach (ulong b in Added)
        {
            (errs ??= []).Add(v.FreeBlocks(b, 1));
        }
        return Ext4Error.JoinList(errs);
    }
}

public static partial class Ext4lite
{
    /// <summary>Added to the length of an uninitialized extent to form its ee_len.</summary>
    internal const uint UninitExtentOffset = MaxExtentLen;

    /// <summary>The longest uninitialized extent.</summary>
    internal const uint MaxUninitExtentLen = MaxExtentLen - 1;

    /// <summary>The maximum eh_depth of an extent tree in Linux ext4.</summary>
    internal const int MaxExtentDepth = 5;

    /// <summary>The maximum number of extents that an inode can hold.</summary>
    internal static long MaxTreeExtents = MaxLogicalBlock;

    /// <summary>joinCleanup: err joined with the error of a cleanup that failed too.</summary>
    internal static Ext4Error? JoinCleanup(Ext4Error? err, Ext4Error? cleanup) => cleanup is null ? err : Ext4Error.Join(err, cleanup);

    /// <summary>Appends the first cnt extents of a leaf image to list.</summary>
    internal static void AppendLeafExtents(List<Extent> list, ReadOnlySpan<byte> buf, int cnt)
    {
        for (int j = 0; j < cnt; j++)
        {
            list.Add(DecodeExtent(buf[(ExtHeaderSize + j * ExtEntrySize)..]));
        }
    }

    /// <summary>The first file block that each index block of lvl names.</summary>
    internal static uint[] LevelFirsts(uint[] childFirsts, List<IndexBlock> lvl)
    {
        uint[] output = new uint[lvl.Count];
        int child = 0;
        for (int j = 0; j < lvl.Count; j++)
        {
            output[j] = childFirsts[child];
            child += lvl[j].Cnt;
        }
        return output;
    }

    /// <summary>The extent counts of the leaves and of each index level for n extents.</summary>
    internal static (List<int>? Leaves, List<List<int>> IxLevels) CanonicalLevels(int n)
    {
        var ix = new List<List<int>>();
        if (n <= RootExtents)
        {
            return (null, ix);
        }
        List<int> leaves = FullPacks(n, LeafExtents);
        List<int> cur = leaves;
        while (cur.Count > RootExtents)
        {
            List<int> next = FullPacks(cur.Count, LeafExtents);
            ix.Add(next);
            cur = next;
        }
        return (leaves, ix);
    }

    /// <summary>Splits total into runs of per items. Every run is full except the last one.</summary>
    internal static List<int> FullPacks(int total, int per)
    {
        var output = new List<int>();
        for (; total > 0; total -= per)
        {
            output.Add(Math.Min(total, per));
        }
        return output;
    }

    /// <summary>The index of the first extent of list that ends after lblk (sort.Search).</summary>
    internal static int ExtentIndexIn(ReadOnlySpan<Extent> list, uint lblk)
    {
        int lo = 0;
        int hi = list.Length;
        while (lo < hi)
        {
            int h = (int)((uint)(lo + hi) >> 1);
            if (!(list[h].End() > lblk))
            {
                lo = h + 1;
            }
            else
            {
                hi = h;
            }
        }
        return lo;
    }

    internal static int ExtentIndexIn(List<Extent> list, uint lblk) => ExtentIndexIn(CollectionsMarshal.AsSpan(list), lblk);

    /// <summary>The extent of list that maps the file block lblk.</summary>
    internal static bool ExtentAt(ReadOnlySpan<Extent> list, uint lblk, out Extent e)
    {
        int i = ExtentIndexIn(list, lblk);
        if (i < list.Length && list[i].Lblk <= lblk)
        {
            e = list[i];
            return true;
        }
        e = default;
        return false;
    }

    internal static bool ExtentAt(List<Extent> list, uint lblk, out Extent e) => ExtentAt(CollectionsMarshal.AsSpan(list), lblk, out e);

    /// <summary>Reports whether run b continues run a in file and host blocks, with one kind, within one extent.</summary>
    internal static bool CanJoin(Extent a, Extent b) => a.End() == b.Lblk && a.Pend() == b.Pblk && a.Uninit == b.Uninit && a.N + b.N <= a.MaxLen();

    /// <summary>Appends e to list, joining it to the last run when CanJoin allows.</summary>
    internal static void AppendRun(List<Extent> list, Extent e)
    {
        int k = list.Count - 1;
        if (k >= 0 && CanJoin(list[k], e))
        {
            CollectionsMarshal.AsSpan(list)[k].N += e.N;
            return;
        }
        list.Add(e);
    }

    /// <summary>Returns list with the run e inserted, joined to a neighbor when possible.</summary>
    internal static List<Extent> InsertMapping(List<Extent> list, Extent e)
    {
        int lo = 0;
        int hi = list.Count;
        while (lo < hi)
        {
            int h = (int)((uint)(lo + hi) >> 1);
            if (!(list[h].Lblk >= e.Lblk))
            {
                lo = h + 1;
            }
            else
            {
                hi = h;
            }
        }
        var output = new List<Extent>(list.Count + 1);
        output.AddRange(CollectionsMarshal.AsSpan(list)[..lo]);
        output.Add(e);
        output.AddRange(CollectionsMarshal.AsSpan(list)[lo..]);
        var merged = new List<Extent>(output.Count);
        foreach (Extent x in output)
        {
            AppendRun(merged, x);
        }
        return merged;
    }

    /// <summary>Returns list without the file blocks [lb0, lb1) and the host runs that the removal frees.</summary>
    internal static (List<Extent> Out, List<Extent> Freed) RemoveRange(List<Extent> list, uint lb0, uint lb1)
    {
        var output = new List<Extent>();
        var freed = new List<Extent>();
        foreach (Extent e in list)
        {
            if (e.End() <= lb0 || e.Lblk >= lb1)
            {
                output.Add(e);
                continue;
            }
            if (e.Lblk < lb0)
            {
                output.Add(e.Sub(e.Lblk, lb0));
            }
            uint lo = Math.Max(e.Lblk, lb0);
            uint hi = Math.Min(e.End(), lb1);
            freed.Add(e.Sub(lo, hi));
            if (e.End() > lb1)
            {
                output.Add(e.Sub(lb1, e.End()));
            }
        }
        return (output, freed);
    }

    /// <summary>
    /// The mapping that keeps the blocks below keep from next and every other
    /// block from old. A failed write uses it.
    /// </summary>
    internal static List<Extent> SpliceMapping(List<Extent> old, List<Extent> next, ulong keep)
    {
        var output = new List<Extent>();
        foreach (Extent e in next)
        {
            if (e.Lblk >= keep)
            {
                break;
            }
            AppendRun(output, e.Sub(e.Lblk, (uint)Math.Min(e.End(), keep)));
        }
        foreach (Extent e in old)
        {
            if (e.End() <= keep)
            {
                continue;
            }
            AppendRun(output, e.Sub((uint)Math.Max(e.Lblk, keep), e.End()));
        }
        return output;
    }

    /// <summary>Reports whether two lists hold the same runs.</summary>
    internal static bool SameExtents(List<Extent> a, List<Extent> b) =>
        ReferenceEquals(a, b) || CollectionsMarshal.AsSpan(a).SequenceEqual(CollectionsMarshal.AsSpan(b));
}

internal sealed partial class VolumeEngine
{
    /// <summary>Reports whether e names blocks that can hold file data within one group.</summary>
    public bool ValidExtent(Extent e)
    {
        if (e.N == 0 || e.N > e.MaxLen() || (ulong)e.Lblk + e.N > Ext4lite.MaxLogicalBlock)
        {
            return false;
        }
        ulong blocks = BlocksCountSnapshot();
        ulong last = e.Pblk + e.N - 1;
        return Ext4lite.IsValidDataBlock(e.Pblk, blocks) && Ext4lite.IsValidDataBlock(last, blocks) && e.Pblk / Ext4lite.BlocksPerGroup == last / Ext4lite.BlocksPerGroup;
    }

    /// <summary>The current number of blocks.</summary>
    public ulong BlocksCountSnapshot()
    {
        Mu.Lock();
        try
        {
            return BlocksCountLocked();
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Frees the host blocks of the runs of list at or above the file block from.</summary>
    public Ext4Error? FreeRunsFrom(List<Extent> list, ulong from)
    {
        List<Ext4Error?>? errs = null;
        foreach (Extent e in list)
        {
            if (e.End() <= from)
            {
                continue;
            }
            ulong lo = Math.Max(e.Lblk, from);
            (errs ??= []).Add(FreeBlocks(e.Pbn((uint)lo), (uint)(e.End() - lo)));
        }
        return Ext4Error.JoinList(errs);
    }
}

internal sealed partial class Node
{
    /// <summary>Verifies that the list is ordered, without overlap, and valid.</summary>
    public Ext4Error? CheckExtentList(List<Extent> list)
    {
        ulong next = 0;
        for (int i = 0; i < list.Count; i++)
        {
            Extent e = list[i];
            if (!V.ValidExtent(e))
            {
                return Ext4lite.Corrupt($"inode {Ino} extent {i} ({e.Lblk}+{e.N} at {e.Pblk}) is not valid");
            }
            if (e.Lblk < next)
            {
                return Ext4lite.Corrupt($"inode {Ino} extent {i} overlaps or precedes the extent before it");
            }
            next = (ulong)e.Lblk + e.N;
        }
        return null;
    }

    /// <summary>Reads the extent tree that i_block holds.</summary>
    public Ext4Error? ParseExtents(ReadOnlySpan<byte> raw)
    {
        ReadOnlySpan<byte> root = raw.Slice(Ext4lite.InBlock, Ext4lite.IBlockSize);
        if (Ext4lite.U16(root, 0) != Ext4lite.ExtMagic)
        {
            return Ext4lite.Corrupt($"inode {Ino} has a bad extent header");
        }
        int entries = Ext4lite.U16(root, 2);
        int max = Ext4lite.U16(root, 4);
        int depth = Ext4lite.U16(root, 6);
        if (max != Ext4lite.RootExtents || entries > max)
        {
            return Ext4lite.Corrupt($"inode {Ino} extent root has {entries} of {max} entries");
        }
        var list = new List<Extent>();
        var leaves = new List<LeafBlock>();
        var ixs = new List<IndexBlock>();
        var ixLevels = new List<List<IndexBlock>>();
        if (depth == 0)
        {
            for (int i = 0; i < entries; i++)
            {
                list.Add(Ext4lite.DecodeExtent(root[(Ext4lite.ExtHeaderSize + i * Ext4lite.ExtEntrySize)..]));
            }
        }
        else if (depth >= 1 && depth <= Ext4lite.MaxExtentDepth)
        {
            if (entries == 0)
            {
                return Ext4lite.Corrupt($"inode {Ino} extent root names no child block");
            }
            if (depth >= 2)
            {
                for (int i = 0; i < depth - 1; i++)
                {
                    ixLevels.Add([]);
                }
            }
            var seen = new HashSet<ulong>();
            for (int i = 0; i < entries; i++)
            {
                (_, ulong blk) = Ext4lite.DecodeExtentIdx(root[(Ext4lite.ExtHeaderSize + i * Ext4lite.ExtEntrySize)..]);
                Ext4Error? err = WalkTree(blk, depth - 1, seen, list, leaves, ixLevels);
                if (err is not null)
                {
                    return err;
                }
            }
            foreach (List<IndexBlock> lvl in ixLevels)
            {
                ixs.AddRange(lvl);
            }
        }
        else
        {
            return Ext4lite.Corrupt($"inode {Ino} extent tree has depth {depth}");
        }
        Ext4Error? cerr = CheckExtentList(list);
        if (cerr is not null)
        {
            return cerr;
        }
        cerr = CheckTreeBlocks(list, leaves, ixs);
        if (cerr is not null)
        {
            return cerr;
        }
        Exts = list;
        Leaves = leaves;
        Ixs = ixs;
        IxLevels = ixLevels;
        Nblocks = (ulong)(leaves.Count + ixs.Count);
        foreach (Extent e in list)
        {
            Nblocks += e.N;
        }
        if (FileACL != 0)
        {
            Nblocks++;
        }
        return null;
    }

    private Ext4Error? WalkTree(ulong blk, int d, HashSet<ulong> seen, List<Extent> list, List<LeafBlock> leaves, List<List<IndexBlock>> ixLevels)
    {
        if (!seen.Add(blk))
        {
            return Ext4lite.Corrupt($"inode {Ino} extent tree block {blk} is named twice");
        }
        byte[] buf = new byte[Ext4lite.BlockSize];
        Ext4Error? err = ReadTreeBlock(blk, (ushort)d, buf, out int cnt);
        if (err is not null)
        {
            return err;
        }
        if (d == 0)
        {
            Ext4lite.AppendLeafExtents(list, buf, cnt);
            leaves.Add(new LeafBlock(blk, cnt));
            return null;
        }
        ixLevels[d - 1].Add(new IndexBlock(blk, cnt));
        for (int j = 0; j < cnt; j++)
        {
            (_, ulong child) = Ext4lite.DecodeExtentIdx(buf.AsSpan(Ext4lite.ExtHeaderSize + j * Ext4lite.ExtEntrySize));
            err = WalkTree(child, d - 1, seen, list, leaves, ixLevels);
            if (err is not null)
            {
                return err;
            }
        }
        return null;
    }

    /// <summary>Reads the tree block blk; its header must name depth and hold 1 to leafExtents entries.</summary>
    public Ext4Error? ReadTreeBlock(ulong blk, ushort depth, Span<byte> buf, out int cnt)
    {
        cnt = 0;
        if (!Ext4lite.IsValidDataBlock(blk, V.BlocksCountSnapshot()))
        {
            return Ext4lite.Corrupt($"inode {Ino} extent tree block {blk} is not valid");
        }
        Ext4Error? err = V.Hf.ReadAt(buf, (long)blk * Ext4lite.BlockSize, out _);
        if (err is not null)
        {
            return Ext4Error.HostError(err);
        }
        if (Ext4lite.U16(buf, 0) != Ext4lite.ExtMagic || Ext4lite.U16(buf, 6) != depth)
        {
            return Ext4lite.Corrupt($"inode {Ino} extent tree block {blk} has a bad header");
        }
        int c = Ext4lite.U16(buf, 2);
        int lmax = Ext4lite.U16(buf, 4);
        if (lmax > Ext4lite.LeafExtents || c < 1 || c > lmax)
        {
            return Ext4lite.Corrupt($"inode {Ino} extent tree block {blk} has {c} of {lmax} entries");
        }
        cnt = c;
        return null;
    }

    /// <summary>
    /// Verifies that no tree block repeats, that no tree block is the xattr
    /// block, and that no tree block lies inside a data run of the file.
    /// </summary>
    public Ext4Error? CheckTreeBlocks(List<Extent> list, List<LeafBlock> leaves, List<IndexBlock> ixs)
    {
        if (leaves.Count == 0)
        {
            return null;
        }
        var blks = new List<ulong>(leaves.Count + ixs.Count);
        foreach (IndexBlock x in ixs)
        {
            blks.Add(x.Blk);
        }
        foreach (LeafBlock l in leaves)
        {
            blks.Add(l.Blk);
        }
        blks.Sort();
        var runs = new List<Extent>(list);
        GoSort.Slice<Extent>(runs, static (a, b) => a.Pblk < b.Pblk);
        for (int i = 0; i < blks.Count; i++)
        {
            ulong b = blks[i];
            if (i > 0 && blks[i - 1] == b)
            {
                return Ext4lite.Corrupt($"inode {Ino} extent tree block {b} is named twice");
            }
            if (FileACL != 0 && b == FileACL)
            {
                return Ext4lite.Corrupt($"inode {Ino} extent tree block {b} is also the xattr block");
            }
            int lo = 0;
            int hi = runs.Count;
            while (lo < hi)
            {
                int h = (int)((uint)(lo + hi) >> 1);
                if (!(runs[h].Pend() > b))
                {
                    lo = h + 1;
                }
                else
                {
                    hi = h;
                }
            }
            if (lo < runs.Count && runs[lo].Pblk <= b)
            {
                return Ext4lite.Corrupt($"inode {Ino} extent tree block {b} is also a data block");
            }
        }
        return null;
    }

    /// <summary>Writes the root of the tree into the 60 bytes of i_block.</summary>
    public void SerializeExtents(Span<byte> dst)
    {
        dst.Clear();
        if (Leaves.Count == 0)
        {
            Ext4lite.EncodeExtentHeader(dst, Exts.Count, Ext4lite.RootExtents, 0);
            for (int i = 0; i < Exts.Count; i++)
            {
                Ext4lite.EncodeExtent(dst[(Ext4lite.ExtHeaderSize + i * Ext4lite.ExtEntrySize)..], Exts[i]);
            }
        }
        else if (IxLevels.Count == 0)
        {
            uint[] firsts = LeafFirsts();
            Ext4lite.EncodeExtentHeader(dst, Leaves.Count, Ext4lite.RootExtents, 1);
            for (int i = 0; i < Leaves.Count; i++)
            {
                Ext4lite.EncodeExtentIdx(dst[(Ext4lite.ExtHeaderSize + i * Ext4lite.ExtEntrySize)..], firsts[i], Leaves[i].Blk);
            }
        }
        else
        {
            uint[] firsts = LeafFirsts();
            foreach (List<IndexBlock> lvl in IxLevels)
            {
                firsts = Ext4lite.LevelFirsts(firsts, lvl);
            }
            List<IndexBlock> top = IxLevels[^1];
            Ext4lite.EncodeExtentHeader(dst, top.Count, Ext4lite.RootExtents, 1 + IxLevels.Count);
            for (int j = 0; j < top.Count; j++)
            {
                Ext4lite.EncodeExtentIdx(dst[(Ext4lite.ExtHeaderSize + j * Ext4lite.ExtEntrySize)..], firsts[j], top[j].Blk);
            }
        }
    }

    /// <summary>The first file block that each leaf names.</summary>
    public uint[] LeafFirsts()
    {
        uint[] output = new uint[Leaves.Count];
        int k = 0;
        for (int i = 0; i < Leaves.Count; i++)
        {
            output[i] = Exts[k].Lblk;
            k += Leaves[i].Cnt;
        }
        return output;
    }

    /// <summary>The images of every tree block: the leaves and all index levels above them.</summary>
    public List<BlockWrite> LeafImagesLocked()
    {
        var output = new List<BlockWrite>();
        int ext = 0;
        ulong[] childBlks = new ulong[Leaves.Count];
        for (int i = 0; i < Leaves.Count; i++)
        {
            LeafBlock l = Leaves[i];
            byte[] buf = new byte[Ext4lite.BlockSize];
            Ext4lite.EncodeExtentHeader(buf, l.Cnt, Ext4lite.LeafExtents, 0);
            for (int j = 0; j < l.Cnt; j++)
            {
                Ext4lite.EncodeExtent(buf.AsSpan(Ext4lite.ExtHeaderSize + j * Ext4lite.ExtEntrySize), Exts[ext + j]);
            }
            ext += l.Cnt;
            childBlks[i] = l.Blk;
            output.Add(new BlockWrite(l.Blk, buf));
        }
        if (IxLevels.Count == 0)
        {
            return output;
        }
        uint[] childFirsts = LeafFirsts();
        for (int d = 0; d < IxLevels.Count; d++)
        {
            List<IndexBlock> lvl = IxLevels[d];
            ulong[] nextBlks = new ulong[lvl.Count];
            int k = 0;
            for (int i = 0; i < lvl.Count; i++)
            {
                IndexBlock x = lvl[i];
                byte[] buf = new byte[Ext4lite.BlockSize];
                Ext4lite.EncodeExtentHeader(buf, x.Cnt, Ext4lite.LeafExtents, d + 1);
                for (int j = 0; j < x.Cnt; j++)
                {
                    Ext4lite.EncodeExtentIdx(buf.AsSpan(Ext4lite.ExtHeaderSize + j * Ext4lite.ExtEntrySize), childFirsts[k + j], childBlks[k + j]);
                }
                k += x.Cnt;
                nextBlks[i] = x.Blk;
                output.Add(new BlockWrite(x.Blk, buf));
            }
            childFirsts = Ext4lite.LevelFirsts(childFirsts, lvl);
            childBlks = nextBlks;
        }
        return output;
    }

    /// <summary>The block numbers of every tree block: the index blocks and the leaves.</summary>
    public List<ulong> TreeBlocksLocked()
    {
        var output = new List<ulong>(Ixs.Count + Leaves.Count);
        foreach (IndexBlock x in Ixs)
        {
            output.Add(x.Blk);
        }
        foreach (LeafBlock l in Leaves)
        {
            output.Add(l.Blk);
        }
        return output;
    }

    /// <summary>
    /// Builds the canonical tree for list. A tree block keeps its position when
    /// reuse allows it; every other position takes a block from alloc. It
    /// changes nothing of the node.
    /// </summary>
    public Ext4Error? PrepareTreeLocked(List<Extent> list, Func<ulong, bool> reuse, AllocOne alloc, out TreeUpdate? update)
    {
        update = null;
        if (list.Count > Ext4lite.MaxTreeExtents)
        {
            return Ext4lite.L(Errno.ENOSPC);
        }
        (List<int>? leafCnt, List<List<int>> ixLvls) = Ext4lite.CanonicalLevels(list.Count);
        if (1 + ixLvls.Count > Ext4lite.MaxExtentDepth)
        {
            return Ext4lite.L(Errno.ENOSPC);
        }
        ulong goal = list.Count > 0 ? list[0].Pblk : 0;
        var u = new TreeUpdate { List = list };
        if (leafCnt is not null)
        {
            for (int i = 0; i < leafCnt.Count; i++)
            {
                int cnt = leafCnt[i];
                if (i < Leaves.Count && reuse(Leaves[i].Blk))
                {
                    u.Leaves.Add(new LeafBlock(Leaves[i].Blk, cnt));
                    continue;
                }
                Ext4Error? err = alloc(goal, out ulong blk);
                if (err is not null)
                {
                    return Ext4lite.JoinCleanup(err, u.Abandon(V));
                }
                u.Added.Add(blk);
                u.Leaves.Add(new LeafBlock(blk, cnt));
            }
        }
        int jx = 0;
        foreach (List<int> lvlCnt in ixLvls)
        {
            var lvl = new List<IndexBlock>(lvlCnt.Count);
            foreach (int cnt in lvlCnt)
            {
                IndexBlock ib;
                if (jx < Ixs.Count && reuse(Ixs[jx].Blk))
                {
                    ib = new IndexBlock(Ixs[jx].Blk, cnt);
                }
                else
                {
                    Ext4Error? err = alloc(goal, out ulong blk);
                    if (err is not null)
                    {
                        return Ext4lite.JoinCleanup(err, u.Abandon(V));
                    }
                    u.Added.Add(blk);
                    ib = new IndexBlock(blk, cnt);
                }
                lvl.Add(ib);
                u.Ixs.Add(ib);
                jx++;
            }
            u.IxLevels.Add(lvl);
        }
        for (int i = 0; i < Leaves.Count; i++)
        {
            if (i >= u.Leaves.Count || u.Leaves[i].Blk != Leaves[i].Blk)
            {
                u.Dropped.Add(Leaves[i].Blk);
            }
        }
        for (int j = 0; j < Ixs.Count; j++)
        {
            if (j >= u.Ixs.Count || u.Ixs[j].Blk != Ixs[j].Blk)
            {
                u.Dropped.Add(Ixs[j].Blk);
            }
        }
        update = u;
        return null;
    }

    /// <summary>Installs the update and frees the blocks that it dropped. The caller holds Mu.</summary>
    public void CommitTreeLocked(TreeUpdate u)
    {
        Exts = u.List;
        Leaves = u.Leaves;
        Ixs = u.Ixs;
        IxLevels = u.IxLevels;
        Nblocks += (ulong)u.Added.Count;
        foreach (ulong b in u.Dropped)
        {
            Nblocks--;
            _ = V.FreeBlocks(b, 1);
        }
        DirtyLeaf = true;
        MarkDirtyLocked();
    }

    /// <summary>Installs list as the extent list and rebuilds the tree in canonical form.</summary>
    public Ext4Error? SetExtentsLocked(List<Extent> list) => SetExtentsPolicyLocked(list, AllocPolicy.ReuseHeld);

    public Ext4Error? SetExtentsPolicyLocked(List<Extent> list, AllocPolicy policy)
    {
        Ext4Error? err = PrepareTreeLocked(list, static _ => true, (ulong goal, out ulong blk) =>
        {
            Ext4Error? e = V.AllocBlocksPolicy(goal, 1, policy, out blk, out _);
            return e;
        }, out TreeUpdate? u);
        if (err is not null)
        {
            return err;
        }
        CommitTreeLocked(u!);
        return null;
    }

    /// <summary>The index of the first extent that ends after lblk.</summary>
    public int ExtentIndex(uint lblk) => Ext4lite.ExtentIndexIn(Exts, lblk);

    /// <summary>The host block of file block lblk.</summary>
    public bool PhysBlock(uint lblk, out ulong phys)
    {
        if (!Ext4lite.ExtentAt(Exts, lblk, out Extent e))
        {
            phys = 0;
            return false;
        }
        phys = e.Pbn(lblk);
        return true;
    }

    /// <summary>The mapping with the fresh runs added and the uninitialized blocks of [lb0, lb1) initialized.</summary>
    public List<Extent> MapListLocked(List<Extent> fresh, uint lb0, uint lb1)
    {
        var bas = new List<Extent>(Exts.Count + 2);
        foreach (Extent e in Exts)
        {
            if (!e.Uninit || e.End() <= lb0 || e.Lblk >= lb1)
            {
                Ext4lite.AppendRun(bas, e);
                continue;
            }
            uint lo = Math.Max(e.Lblk, lb0);
            uint hi = Math.Min(e.End(), lb1);
            if (e.Lblk < lo)
            {
                Ext4lite.AppendRun(bas, e.Sub(e.Lblk, lo));
            }
            Ext4lite.AppendRun(bas, new Extent(lo, hi - lo, e.Pbn(lo)));
            if (hi < e.End())
            {
                Ext4lite.AppendRun(bas, e.Sub(hi, e.End()));
            }
        }
        var output = new List<Extent>(bas.Count + fresh.Count);
        int i = 0;
        foreach (Extent f in fresh)
        {
            for (; i < bas.Count && bas[i].Lblk < f.Lblk; i++)
            {
                Ext4lite.AppendRun(output, bas[i]);
            }
            Ext4lite.AppendRun(output, f);
        }
        for (; i < bas.Count; i++)
        {
            Ext4lite.AppendRun(output, bas[i]);
        }
        return output;
    }

    /// <summary>Releases every data block and every tree block.</summary>
    public Ext4Error? FreeAllBlocksLocked()
    {
        List<Ext4Error?>? errs = null;
        foreach (Extent e in Exts)
        {
            (errs ??= []).Add(V.FreeBlocks(e.Pblk, e.N));
        }
        foreach (ulong b in TreeBlocksLocked())
        {
            (errs ??= []).Add(V.FreeBlocks(b, 1));
        }
        Exts = [];
        Leaves = [];
        Ixs = [];
        IxLevels = [];
        return Ext4Error.JoinList(errs);
    }

    /// <summary>Takes one block near goal for a tree.</summary>
    public Ext4Error? AllocTreeBlock(ulong goal, out ulong blk) => V.AllocBlocks(goal, 1, out blk, out _);
}

/// <summary>Allocates one tree block near goal.</summary>
internal delegate Ext4Error? AllocOne(ulong goal, out ulong blk);
