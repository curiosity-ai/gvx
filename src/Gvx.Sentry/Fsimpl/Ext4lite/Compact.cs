// Port of pkg/sentry/fsimpl/ext4lite/compact.go.
//
// A clean unmount returns the unused tail of the host file to the host. The
// shutdown first moves the blocks of the trailing groups into free holes of
// lower groups. It moves blocks only: an inode keeps its number, so a group
// that holds an inode stays.

namespace Gvx.Sentry.Fsimpl.Ext4lite;

/// <summary>A data run that moves below the target (Go: runMove). Dst replaces Src.</summary>
internal record struct RunMove(Extent Src, List<Extent> Dst);

public static partial class Ext4lite
{
    /// <summary>The free space below the compaction target cannot hold a move.</summary>
    internal static readonly Ext4Error ErrNoRoom = Ext4Error.New("ext4lite: no free block below the compaction target");
}

internal sealed partial class VolumeEngine
{
    /// <summary>Ends a writable mount. The caller holds FlushMu.</summary>
    public Ext4Error? ShutdownLocked()
    {
        var errs = new List<Ext4Error?>();
        DestroyUnlinkedNodes();
        Ext4Error? err = FlushLocked();
        if (err is not null)
        {
            return err;
        }
        Ext4Error? compactErr = CompactLocked();
        if (compactErr is not null)
        {
            errs.Add(compactErr);
        }
        int removed = 0;
        if (compactErr is null)
        {
            Mu.Lock();
            removed = TrimGroupsLocked();
            Mu.Unlock();
            if (removed > 0)
            {
                err = FlushLocked();
                if (err is not null)
                {
                    errs.Add(err);
                    return Ext4Error.JoinList(errs);
                }
            }
        }
        Mu.Lock();
        int groups = Groups.Count;
        Mu.Unlock();
        if (J is not null)
        {
            err = EndSession(true);
            if (err is not null)
            {
                errs.Add(err);
                return Ext4Error.JoinList(errs);
            }
        }
        long want = groups * Ext4lite.GroupBytes;
        if (compactErr is null && (Hf.Tier() != StorageTier.Fallback || removed > 0))
        {
            if (Hf.Size(out long size) is null && size != want)
            {
                err = Hf.Truncate(want);
                if (err is not null)
                {
                    errs.Add(Ext4Error.HostError(err));
                    return Ext4Error.JoinList(errs);
                }
                Mu.Lock();
                HostBytes = want;
                Mu.Unlock();
            }
        }
        else if (Hf.Tier() == StorageTier.Fallback)
        {
            err = Hf.EnsureSize(want);
            if (err is not null)
            {
                errs.Add(Ext4Error.HostError(err));
            }
        }
        if (compactErr is null)
        {
            PunchAllFreeBestEffortLocked(1);
        }
        if (J is not null)
        {
            return Ext4Error.JoinList(errs);
        }
        if (errs.Count == 0)
        {
            Mu.Lock();
            State |= Ext4lite.StateValid;
            SbDirty = true;
            Mu.Unlock();
        }
        err = WriteSuperblockNow();
        if (err is not null)
        {
            errs.Add(err);
        }
        return Ext4Error.JoinList(errs);
    }

    /// <summary>Frees the nodes that no directory names.</summary>
    public void DestroyUnlinkedNodes()
    {
        List<Node> nodes;
        lock (NodeMu)
        {
            nodes = [.. Nodes.Values];
        }
        foreach (Node n in nodes)
        {
            n.Mu.Lock();
            if (n.Links == 0 && !n.Deleted)
            {
                _ = n.DestroyLocked();
            }
            n.Mu.Unlock();
        }
    }

    /// <summary>
    /// The first group whose blocks move to lower groups, or the number of
    /// groups when nothing moves.
    /// </summary>
    public uint CompactTarget()
    {
        Mu.Lock();
        try
        {
            uint n = (uint)Groups.Count;
            ulong[] freeBelow = new ulong[n + 1];
            for (int i = 0; i < Groups.Count; i++)
            {
                freeBelow[i + 1] = freeBelow[i] + Groups[i].Desc.FreeBlocks;
            }
            uint lo = n;
            ulong used = 0;
            for (uint gi = n - 1; gi >= 1; gi--)
            {
                Group g = Groups[(int)gi];
                if (g.Desc.FreeInodes != Ext4lite.InodesOfGroup(gi) || g.HeldBlockCount != 0)
                {
                    break;
                }
                used += Ext4lite.BlocksPerGroup - Ext4lite.MetaBlocksOf(gi) - g.Desc.FreeBlocks;
                if (used > freeBelow[gi])
                {
                    break;
                }
                lo = gi;
            }
            return lo;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Moves the blocks of the trailing groups downward and flushes. The caller holds FlushMu.</summary>
    public Ext4Error? CompactLocked()
    {
        uint lo = CompactTarget();
        if (lo >= NumGroups())
        {
            return null;
        }
        ulong low = (ulong)lo * Ext4lite.BlocksPerGroup;
        var errs = new List<Ext4Error?>();
        foreach (uint ino in AllocatedInodes())
        {
            Ext4Error? err = GetNode(ino, out Node? n);
            if (err is not null)
            {
                errs.Add(err);
                continue;
            }
            n!.Mu.Lock();
            err = n.RelocateLocked(low);
            n.Mu.Unlock();
            PutNode(n);
            if (err is not null && !err.Is(Ext4lite.ErrNoRoom))
            {
                errs.Add(err);
            }
        }
        Ext4Error? ferr = FlushLocked();
        if (ferr is not null)
        {
            errs.Add(ferr);
        }
        return Ext4Error.JoinList(errs);
    }

    /// <summary>The inode numbers that hold a file, a directory, or another object.</summary>
    public List<uint> AllocatedInodes()
    {
        Mu.Lock();
        try
        {
            var output = new List<uint>();
            for (int gi = 0; gi < Groups.Count; gi++)
            {
                Group g = Groups[gi];
                for (uint idx = 0; idx < Ext4lite.InodesPerGroup; idx++)
                {
                    if (!g.Inodes.Test(idx))
                    {
                        continue;
                    }
                    uint ino = (uint)gi * Ext4lite.InodesPerGroup + idx + 1;
                    if (ino == Ext4lite.RootIno || ino >= Ext4lite.FirstIno)
                    {
                        output.Add(ino);
                    }
                }
            }
            return output;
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
    /// Moves every block of the node at or above low to a free block below
    /// low. It plans the whole move before it copies a block; any failure
    /// keeps the node's blocks. The caller holds Mu for writing.
    /// </summary>
    public Ext4Error? RelocateLocked(ulong low)
    {
        if (!TouchedAbove(low))
        {
            return null;
        }
        Ext4Error? err;
        if (IsDir())
        {
            err = LoadDirLocked();
            if (err is not null)
            {
                return err;
            }
        }
        if (FileACL >= low)
        {
            err = XattrsLocked(out _);
            if (err is not null)
            {
                return err;
            }
        }
        var moves = new List<RunMove>();
        TreeUpdate? tree = null;
        ulong newACL = 0;
        bool committed = false;
        err = RelocateCore(low, moves, ref tree, ref newACL, ref committed);
        if (!committed)
        {
            err = Ext4lite.JoinCleanup(err, ReleaseMoveLocked(moves, tree, newACL));
        }
        return err;
    }

    private Ext4Error? RelocateCore(ulong low, List<RunMove> moves, ref TreeUpdate? tree, ref ulong newACL, ref bool committed)
    {
        Ext4Error? err;
        var newList = new List<Extent>();
        foreach (Extent e in Exts)
        {
            if (e.Pblk < low)
            {
                Ext4lite.AppendRun(newList, e);
                continue;
            }
            err = AllocBelowLocked(low, e, out List<Extent>? dst);
            if (err is not null)
            {
                return err;
            }
            moves.Add(new RunMove(e, dst!));
            foreach (Extent d in dst!)
            {
                Ext4lite.AppendRun(newList, d);
            }
        }
        if (newList.Count > Ext4lite.MaxTreeExtents)
        {
            return null;
        }
        err = PrepareTreeLocked(newList, blk => blk < low, (ulong _, out ulong blk) => AllocBelowOneLocked(low, out blk), out tree);
        if (err is not null)
        {
            return err;
        }
        if (FileACL >= low)
        {
            err = AllocBelowOneLocked(low, out newACL);
            if (err is not null)
            {
                return err;
            }
        }
        foreach (RunMove m in moves)
        {
            foreach (Extent d in m.Dst)
            {
                err = CopyBlocks(m.Src.Pbn(d.Lblk), d.Pblk, d.N);
                if (err is not null)
                {
                    return err;
                }
            }
        }
        bool sharedACL = newACL != 0 && Xa is not null && Xa.Shared;
        if (sharedACL)
        {
            err = ReleaseShareLocked();
            if (err is not null)
            {
                return err;
            }
            Xa!.Shared = false;
        }
        committed = true;
        CommitTreeLocked(tree!);
        var errs = new List<Ext4Error?>();
        foreach (RunMove m in moves)
        {
            errs.Add(V.FreeBlocks(m.Src.Pblk, m.Src.N));
        }
        if (newACL != 0)
        {
            if (!sharedACL)
            {
                errs.Add(V.FreeBlocks(FileACL, 1));
            }
            FileACL = newACL;
            DirtyXattr = true;
        }
        if (IsDir())
        {
            foreach (DirBlock b in Dir!.Blocks)
            {
                b.Dirty = true;
            }
        }
        return Ext4Error.JoinList(errs);
    }

    /// <summary>Reports whether the node holds a block at or above low.</summary>
    public bool TouchedAbove(ulong low)
    {
        if (FileACL >= low)
        {
            return true;
        }
        foreach (LeafBlock l in Leaves)
        {
            if (l.Blk >= low)
            {
                return true;
            }
        }
        foreach (IndexBlock x in Ixs)
        {
            if (x.Blk >= low)
            {
                return true;
            }
        }
        foreach (Extent e in Exts)
        {
            if (e.Pblk >= low)
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Frees the blocks that a move allocated and did not commit.</summary>
    private Ext4Error? ReleaseMoveLocked(List<RunMove> moves, TreeUpdate? tree, ulong newACL)
    {
        var errs = new List<Ext4Error?>();
        foreach (RunMove m in moves)
        {
            foreach (Extent d in m.Dst)
            {
                errs.Add(V.FreeBlocks(d.Pblk, d.N));
            }
        }
        if (tree is not null)
        {
            errs.Add(tree.Abandon(V));
        }
        if (newACL != 0)
        {
            errs.Add(V.FreeBlocks(newACL, 1));
        }
        return Ext4Error.JoinList(errs);
    }

    /// <summary>Takes free runs below low that hold the blocks of e. A failure frees what it took.</summary>
    private Ext4Error? AllocBelowLocked(ulong low, Extent e, out List<Extent>? result)
    {
        result = null;
        var output = new List<Extent>();
        for (uint done = 0; done < e.N;)
        {
            Ext4Error? err = V.AllocBlocks(0, e.N - done, out ulong blk, out uint got);
            if (err is null && blk >= low)
            {
                err = Ext4lite.JoinCleanup(Ext4lite.ErrNoRoom, V.FreeBlocks(blk, got));
            }
            if (err is not null)
            {
                return Ext4lite.JoinCleanup(err, ReleaseRuns(output));
            }
            output.Add(new Extent(e.Lblk + done, got, blk, e.Uninit));
            done += got;
        }
        result = output;
        return null;
    }

    /// <summary>Frees the host blocks of the runs.</summary>
    private Ext4Error? ReleaseRuns(List<Extent> runs)
    {
        var errs = new List<Ext4Error?>();
        foreach (Extent r in runs)
        {
            errs.Add(V.FreeBlocks(r.Pblk, r.N));
        }
        return Ext4Error.JoinList(errs);
    }

    /// <summary>Takes one free block below low.</summary>
    private Ext4Error? AllocBelowOneLocked(ulong low, out ulong blk)
    {
        Ext4Error? err = V.AllocBlocks(0, 1, out blk, out uint got);
        if (err is not null)
        {
            blk = 0;
            return err;
        }
        if (blk >= low)
        {
            Ext4Error? e2 = Ext4lite.JoinCleanup(Ext4lite.ErrNoRoom, V.FreeBlocks(blk, got));
            blk = 0;
            return e2;
        }
        return null;
    }

    /// <summary>Copies count blocks from host block src to host block dst.</summary>
    private Ext4Error? CopyBlocks(ulong src, ulong dst, uint count)
    {
        byte[] buf = new byte[1 << 20];
        ulong total = (ulong)count * Ext4lite.BlockSize;
        for (ulong off = 0; off < total; off += (ulong)buf.Length)
        {
            Span<byte> chunk = buf.AsSpan(0, (int)Math.Min((ulong)buf.Length, total - off));
            Ext4Error? err = V.Hf.ReadAt(chunk, (long)src * Ext4lite.BlockSize + (long)off, out int k);
            if (err is not null && !err.Is(Ext4lite.EOF))
            {
                return Ext4Error.HostError(err);
            }
            chunk[k..].Clear();
            err = V.Hf.WriteAt(chunk, (long)dst * Ext4lite.BlockSize + (long)off, out _);
            if (err is not null)
            {
                return Ext4Error.HostError(err);
            }
        }
        return null;
    }
}
