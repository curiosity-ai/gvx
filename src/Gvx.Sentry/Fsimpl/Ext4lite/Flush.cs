// Port of pkg/sentry/fsimpl/ext4lite/flush.go.
//
// Every node registers itself in DirtyNodes when a change needs a write;
// every group has a dirty flag; the volume has flags for the superblock, the
// descriptor area, and the journal inode. A flush has two steps. The snapshot
// copies every dirty structure into block images while the operation gate is
// closed. The write step then makes the images durable: with a journal as one
// transaction, without one in an order that fsckLite repairs.

using Gvx.Errors;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

/// <summary>One 4 KiB block image for the host file (Go: blockWrite).</summary>
internal record struct BlockWrite(ulong Blk, byte[] Data);

/// <summary>The holds that one flush releases when it succeeds (Go: groupSnap).</summary>
internal record struct GroupSnap(uint Gi, GroupBitmap? HeldBlocks, GroupBitmap? HeldInodes);

/// <summary>The images of one flush (Go: flushPlan).</summary>
internal sealed class FlushPlan
{
    public List<BlockWrite> Leaves = [];
    public List<InodeImage> Inodes = [];
    public List<BlockWrite> Dirs = [];
    public List<BlockWrite> Bitmaps = [];
    public List<BlockWrite> Descs = [];
    public List<BlockWrite> Backups = [];
    public BlockWrite Super;
    public bool HasSuper;
    public List<uint> BackupOf = [];
    public List<Node> Nodes = [];
    public List<GroupSnap> Groups = [];

    /// <summary>The blocks that this transaction frees and that an earlier transaction can hold.</summary>
    public List<ulong> Revokes = [];

    /// <summary>The guest allocated a block since the last snapshot.</summary>
    public bool Allocated;

    public bool SbDirty;
    public bool DescDirty;
    public bool JournalInode;

    /// <summary>This plan writes a new orphan chain head.</summary>
    public bool OrphanChanged;

    public bool Empty() => Leaves.Count == 0 && Inodes.Count == 0 && Dirs.Count == 0 && Bitmaps.Count == 0 &&
        Descs.Count == 0 && Backups.Count == 0 && !HasSuper && Revokes.Count == 0;

    /// <summary>The numbers of the blocks that the plan writes.</summary>
    public List<ulong> BlockNumbers()
    {
        var output = new List<ulong>();
        foreach (List<BlockWrite> list in (List<BlockWrite>[])[Leaves, Dirs, Bitmaps, Descs, Backups])
        {
            foreach (BlockWrite w in list)
            {
                output.Add(w.Blk);
            }
        }
        foreach (InodeImage im in Inodes)
        {
            output.Add(Ext4lite.InodeLocation(im.Ino).Block);
        }
        if (HasSuper)
        {
            output.Add(0);
        }
        return output;
    }

    /// <summary>The images of the plan as whole blocks; inode images patch inode table blocks read from hf.</summary>
    public Ext4Error? BlockImages(IHostFile hf, out List<BlockWrite>? result)
    {
        result = null;
        Ext4Error? err = Ext4lite.PatchInodeBlocks(hf, Inodes, out List<BlockWrite>? inodeBlocks);
        if (err is not null)
        {
            return err;
        }
        var output = new List<BlockWrite>();
        var seen = new Dictionary<ulong, int>();
        void Add(List<BlockWrite> list)
        {
            foreach (BlockWrite w in list)
            {
                if (seen.TryGetValue(w.Blk, out int i))
                {
                    output[i] = w;
                    continue;
                }
                seen[w.Blk] = output.Count;
                output.Add(w);
            }
        }
        Add(Leaves);
        Add(inodeBlocks!);
        Add(Dirs);
        Add(Bitmaps);
        Add(Descs);
        Add(Backups);
        if (HasSuper)
        {
            Add([Super]);
        }
        result = output;
        return null;
    }
}

public static partial class Ext4lite
{
    /// <summary>The number of dirty nodes at which a guest operation waits for a flush.</summary>
    internal const int MaxDirtyNodes = 96;

    /// <summary>The inode table blocks that the images change.</summary>
    internal static Ext4Error? PatchInodeBlocks(IHostFile hf, List<InodeImage> imgs, out List<BlockWrite>? result)
    {
        result = null;
        var byBlock = new Dictionary<ulong, List<int>>();
        var order = new List<ulong>();
        for (int i = 0; i < imgs.Count; i++)
        {
            ulong blk = InodeLocation(imgs[i].Ino).Block;
            if (!byBlock.TryGetValue(blk, out List<int>? l))
            {
                order.Add(blk);
                byBlock[blk] = l = [];
            }
            l.Add(i);
        }
        order.Sort();
        var output = new List<BlockWrite>(order.Count);
        foreach (ulong blk in order)
        {
            byte[] buf = new byte[BlockSize];
            Ext4Error? err = hf.ReadAt(buf, (long)blk * BlockSize, out _);
            if (err is not null)
            {
                return err;
            }
            foreach (int i in byBlock[blk])
            {
                int off = InodeLocation(imgs[i].Ino).Off;
                imgs[i].Raw.CopyTo(buf.AsSpan(off, InodeSize));
            }
            output.Add(new BlockWrite(blk, buf));
        }
        result = output;
        return null;
    }
}

internal sealed partial class VolumeEngine
{
    /// <summary>Registers n for the next flush. The caller holds n.Mu.</summary>
    public void MarkDirty(Node n)
    {
        lock (NodeMu)
        {
            DirtyNodes[n.Ino] = n;
        }
    }

    /// <summary>The dirty node threshold for the volume journal.</summary>
    public int DirtyNodeLimit()
    {
        if (J is not null && J.Super.Maxlen > Ext4lite.JournalBlocks)
        {
            return Math.Max(Ext4lite.MaxDirtyNodes, (int)J.Super.Maxlen / 10);
        }
        return Ext4lite.MaxDirtyNodes;
    }

    /// <summary>Flushes before an operation when too many nodes wait for a flush.</summary>
    public Ext4Error? Throttle()
    {
        int n;
        lock (NodeMu)
        {
            n = DirtyNodes.Count;
        }
        if (n < DirtyNodeLimit())
        {
            return null;
        }
        return Sync();
    }

    /// <summary>Writes every dirty metadata block and flushes the host file.</summary>
    public Ext4Error? Sync()
    {
        lock (FlushMu)
        {
            return FlushLocked();
        }
    }

    public Ext4Error? FlushLocked()
    {
        if (ReadOnly)
        {
            return null;
        }
        Ext4Error? err = WritePendingHome();
        if (err is not null)
        {
            return err;
        }
        err = SnapshotPlan(out FlushPlan? plan);
        if (err is not null)
        {
            return err;
        }
        if (plan!.Empty())
        {
            err = SyncData();
            if (err is not null)
            {
                return err;
            }
            ReclaimAfterFlushLocked();
            return null;
        }
        err = J is not null ? WritePlanJournal(plan) : WritePlanDirect(plan);
        if (err is null)
        {
            ReclaimAfterFlushLocked();
        }
        return err;
    }

    /// <summary>Flushes without the journal (mount and format).</summary>
    public Ext4Error? FlushDirectLocked()
    {
        Ext4Error? err = SnapshotPlan(out FlushPlan? plan);
        if (err is not null)
        {
            return err;
        }
        if (plan!.Empty())
        {
            return null;
        }
        return WritePlanDirect(plan);
    }

    /// <summary>Flushes file data that no metadata change covers.</summary>
    public Ext4Error? SyncData()
    {
        if (Tracked is not null && !Tracked.DataDirty && (J is null || !J.Unsynced))
        {
            return null;
        }
        Ext4Error? err = Hf.Sync();
        if (err is not null)
        {
            return Ext4Error.HostError(err);
        }
        if (J is not null)
        {
            J.Unsynced = false;
        }
        return null;
    }

    /// <summary>Copies the dirty state into block images. The gate is closed while it copies.</summary>
    public Ext4Error? SnapshotPlan(out FlushPlan? result)
    {
        result = null;
        Gate.CloseForCopy();
        try
        {
            var plan = new FlushPlan();
            List<Node> dirty;
            lock (NodeMu)
            {
                dirty = new List<Node>(DirtyNodes.Values);
                DirtyNodes.Clear();
            }
            dirty.Sort(static (a, b) => a.Ino.CompareTo(b.Ino));
            foreach (Node n in dirty)
            {
                n.Snapshot(plan);
            }
            plan.Nodes = dirty;
            UpdateOrphans(plan, dirty);
            Mu.Lock();
            Ext4Error? err;
            try
            {
                err = SnapshotAllocLocked(plan);
            }
            finally
            {
                Mu.Unlock();
            }
            if (err is not null)
            {
                RestorePlan(plan);
                return err;
            }
            result = plan;
            return null;
        }
        finally
        {
            Gate.OpenAfterCopy();
        }
    }

    /// <summary>Captures the bitmaps, the descriptors, and the superblock. The caller holds Mu.</summary>
    private Ext4Error? SnapshotAllocLocked(FlushPlan p)
    {
        p.SbDirty = SbDirty;
        p.DescDirty = DescDirty;
        p.Allocated = AllocSinceSnap;
        AllocSinceSnap = false;
        p.Revokes = RevokePending;
        RevokePending = [];
        if (p.OrphanChanged)
        {
            SetSbU32(Ext4lite.SbLastOrphan, OrphanHead);
            SbDirty = true;
            p.SbDirty = true;
        }
        if (PendingJournalInode)
        {
            p.Inodes.Add(JournalInode);
            p.JournalInode = true;
            PendingJournalInode = false;
        }
        var descBlocksDirty = new SortedSet<uint>();
        for (int gi = 0; gi < Groups.Count; gi++)
        {
            Group g = Groups[gi];
            if (!g.Dirty && !DescDirty)
            {
                continue;
            }
            if (g.Dirty)
            {
                byte[] bm = new byte[Ext4lite.BlockSize];
                g.Blocks.Encode(bm);
                bm.AsSpan(GroupBitmap.Words * 8).Fill(0xFF);
                p.Bitmaps.Add(new BlockWrite(g.Desc.BlockBitmap, bm));
                byte[] ib = new byte[Ext4lite.BlockSize];
                g.Inodes.Encode(ib);
                ib.AsSpan(GroupBitmap.Words * 8).Fill(0xFF);
                p.Bitmaps.Add(new BlockWrite(g.Desc.InodeBitmap, ib));
                descBlocksDirty.Add((uint)gi / Ext4lite.DescsPerBlock);
                p.Groups.Add(new GroupSnap((uint)gi, g.HeldBlocks?.Clone(), g.HeldInodes?.Clone()));
                g.FreshBlocks = null;
                g.FreshInodes = null;
                g.Dirty = false;
            }
        }
        if (DescDirty)
        {
            for (uint i = 0; i < Ext4lite.DescBlocks((uint)Groups.Count); i++)
            {
                descBlocksDirty.Add(i);
            }
        }
        foreach (uint bi in descBlocksDirty)
        {
            byte[] img = DescBlockLocked(bi);
            p.Descs.Add(new BlockWrite(Ext4lite.PrimaryDescBlock(bi), img));
            uint bg = bi * Ext4lite.DescsPerBlock;
            foreach (uint off in (ReadOnlySpan<uint>)[1, Ext4lite.DescsPerBlock - 1])
            {
                if (bg + off < (uint)Groups.Count)
                {
                    p.Backups.Add(new BlockWrite(Ext4lite.MetaDescBlock(bg + off), img));
                }
            }
        }
        p.Descs.Sort(static (a, b) => a.Blk.CompareTo(b.Blk));
        FillSuperLocked();
        byte[] b0 = new byte[Ext4lite.BlockSize];
        Sb.CopyTo(b0.AsSpan(Ext4lite.SuperOffset));
        p.Super = new BlockWrite(0, b0);
        p.HasSuper = SbDirty || p.Bitmaps.Count > 0 || p.Descs.Count > 0;
        for (int gi = 0; gi < Groups.Count; gi++)
        {
            Group g = Groups[gi];
            if (!g.NeedsBackup)
            {
                continue;
            }
            g.NeedsBackup = false;
            p.BackupOf.Add((uint)gi);
            if (Ext4lite.HasSuper((uint)gi))
            {
                p.Backups.Add(new BlockWrite(Ext4lite.GroupStart((uint)gi), BackupSuperLocked((uint)gi)));
            }
            if (Ext4lite.HasMetaDesc((uint)gi) && (uint)gi % Ext4lite.DescsPerBlock != 0)
            {
                p.Backups.Add(new BlockWrite(Ext4lite.MetaDescBlock((uint)gi), DescBlockLocked((uint)gi / Ext4lite.DescsPerBlock)));
            }
        }
        // Equal block numbers carry equal images, so any sort order and a
        // compaction that keeps the first of each run match Go's result.
        var sorted = new List<BlockWrite>(p.Backups);
        sorted.Sort(static (a, b) => a.Blk.CompareTo(b.Blk));
        p.Backups = [];
        foreach (BlockWrite w in sorted)
        {
            if (p.Backups.Count > 0 && p.Backups[^1].Blk == w.Blk)
            {
                continue;
            }
            p.Backups.Add(w);
        }
        SbDirty = false;
        DescDirty = false;
        foreach (ulong b in p.BlockNumbers())
        {
            Inflight.Add(b);
        }
        return null;
    }

    /// <summary>The image of descriptor block bi.</summary>
    public byte[] DescBlockLocked(uint bi)
    {
        byte[] blk = new byte[Ext4lite.BlockSize];
        for (uint j = 0; j < Ext4lite.DescsPerBlock; j++)
        {
            uint gi = bi * Ext4lite.DescsPerBlock + j;
            if (gi >= (uint)Groups.Count)
            {
                break;
            }
            Groups[(int)gi].Desc.Encode(blk.AsSpan((int)(j * Ext4lite.DescSize)));
        }
        return blk;
    }

    /// <summary>The image of the superblock copy of backup group gi.</summary>
    public byte[] BackupSuperLocked(uint gi)
    {
        byte[] cp = new byte[Ext4lite.BlockSize];
        Sb.CopyTo(cp, 0);
        Ext4lite.Put16(cp, Ext4lite.SbBlockGroupNr, (ushort)gi);
        Ext4lite.Put16(cp, Ext4lite.SbState, Ext4lite.StateValid);
        Ext4lite.Put32(cp, Ext4lite.SbFeatureIncompat, Ext4lite.U32(cp, Ext4lite.SbFeatureIncompat) & ~Ext4lite.IncompatRecover);
        return cp;
    }

    /// <summary>Refreshes the counters of the superblock image.</summary>
    public void FillSuperLocked()
    {
        ulong blocks = BlocksCountLocked();
        SetSbU32(Ext4lite.SbBlocksCountLo, (uint)blocks);
        SetSbU32(Ext4lite.SbBlocksCountHi, (uint)(blocks >> 32));
        uint inodeGroups = Math.Min((uint)Groups.Count, Ext4lite.MaxInodeGroups);
        SetSbU32(Ext4lite.SbInodesCount, inodeGroups * Ext4lite.InodesPerGroup);
        SetSbU32(Ext4lite.SbFreeBlocksLo, (uint)FreeBlocksTotal);
        SetSbU32(Ext4lite.SbFreeBlocksHi, (uint)(FreeBlocksTotal >> 32));
        SetSbU32(Ext4lite.SbFreeInodes, (uint)FreeInodesTotal);
        SetSbU16(Ext4lite.SbState, State);
        SetSbU32(Ext4lite.SbWtime, (uint)Now().Sec);
    }

    private Ext4Error? WriteList(List<BlockWrite> list)
    {
        foreach (BlockWrite w in list)
        {
            Ext4Error? err = WriteMeta(w.Data, (long)w.Blk * Ext4lite.BlockSize);
            if (err is not null)
            {
                return err;
            }
        }
        return null;
    }

    /// <summary>
    /// Writes the plan to the home blocks in the order that fsckLite can
    /// repair, and flushes the host file. A volume without a journal uses it.
    /// </summary>
    public Ext4Error? WritePlanDirect(FlushPlan plan)
    {
        Ext4Error? err = Ext4lite.PatchInodeBlocks(Hf, plan.Inodes, out List<BlockWrite>? inodeBlocks);
        if (err is not null)
        {
            RestorePlan(plan);
            return Ext4Error.HostError(err);
        }
        var nodes = new List<BlockWrite>();
        nodes.AddRange(plan.Leaves);
        nodes.AddRange(inodeBlocks!);
        nodes.AddRange(plan.Dirs);
        var groups = new List<BlockWrite>();
        groups.AddRange(plan.Bitmaps);
        groups.AddRange(plan.Descs);
        groups.AddRange(plan.Backups);
        Ext4Error? SyncStep() => Ext4Error.HostError(Hf.Sync());
        Ext4Error? SuperStep() => plan.HasSuper ? WriteList([plan.Super]) : null;
        Mu.Lock();
        int now = Groups.Count;
        Mu.Unlock();
        Func<Ext4Error?>[] steps;
        if (now > DiskGroups)
        {
            steps = [() => WriteList(groups), SyncStep, SuperStep, SyncStep, () => WriteList(nodes), SyncStep];
        }
        else if (now < DiskGroups)
        {
            steps = [() => WriteList(nodes), SyncStep, SuperStep, SyncStep, () => WriteList(groups), SyncStep];
        }
        else
        {
            steps = [() => WriteList(nodes), () => WriteList(groups), SyncStep, SuperStep, SyncStep];
        }
        foreach (Func<Ext4Error?> step in steps)
        {
            err = step();
            if (err is not null)
            {
                RestorePlan(plan);
                return err;
            }
        }
        DiskGroups = now;
        CommitPlan(plan);
        EvictIdle(plan.Nodes);
        Mu.Lock();
        FlushedOnce = true;
        Mu.Unlock();
        return null;
    }

    /// <summary>Commits the plan as a transaction and then writes the images to the home blocks.</summary>
    public Ext4Error? WritePlanJournal(FlushPlan plan)
    {
        Ext4Error? err = plan.BlockImages(Hf, out List<BlockWrite>? images);
        if (err is not null)
        {
            RestorePlan(plan);
            return Ext4Error.HostError(err);
        }
        bool barrier = false;
        if (Tracked is not null)
        {
            barrier = plan.Allocated && Tracked.DataDirty;
        }
        err = CommitTxn(images!, plan.Revokes, barrier);
        if (err is not null && err.Is(Ext4lite.ErrJournalTooBig))
        {
            err = CommitChunked(plan, images!);
        }
        if (err is not null)
        {
            RestorePlan(plan);
            return err;
        }
        CommitPlan(plan);
        WriteHome(images!);
        EvictIdle(plan.Nodes);
        Mu.Lock();
        FlushedOnce = true;
        Mu.Unlock();
        return null;
    }

    /// <summary>
    /// Commits a plan larger than the journal in several transactions. The
    /// first sets the error flag of the superblock and the last clears it.
    /// </summary>
    private Ext4Error? CommitChunked(FlushPlan plan, List<BlockWrite> images)
    {
        Journal j = J!;
        int limit = (int)((j.Super.Maxlen - j.Super.First) / 2) - 8;
        if (limit < 16)
        {
            return Ext4lite.ErrJournalTooBig;
        }
        var body = new List<BlockWrite>();
        foreach (BlockWrite w in images)
        {
            if (w.Blk != 0)
            {
                body.Add(w);
            }
        }
        BlockWrite SuperImg(ushort state)
        {
            byte[] b0 = new byte[Ext4lite.BlockSize];
            Mu.Lock();
            Sb.CopyTo(b0.AsSpan(Ext4lite.SuperOffset));
            Mu.Unlock();
            Ext4lite.Put16(b0, Ext4lite.SuperOffset + Ext4lite.SbState, state);
            return new BlockWrite(0, b0);
        }
        Mu.Lock();
        ushort st = State;
        Mu.Unlock();
        Ext4Error? err = CommitTxn([SuperImg((ushort)(st | Ext4lite.StateError))], plan.Revokes, plan.Allocated);
        if (err is not null)
        {
            return err;
        }
        int pos = 0;
        while (pos < body.Count)
        {
            int n = Math.Min(body.Count - pos, limit);
            err = CommitTxn(body.GetRange(pos, n), [], false);
            if (err is not null)
            {
                return err;
            }
            pos += n;
        }
        return CommitTxn([SuperImg(st)], [], false);
    }

    /// <summary>
    /// Writes the committed images to their home blocks. A failure keeps the
    /// image in the overlay of the host file for the next flush.
    /// </summary>
    private void WriteHome(List<BlockWrite> images)
    {
        foreach (BlockWrite w in images)
        {
            Ext4Error? err = WriteMeta(w.Data, (long)w.Blk * Ext4lite.BlockSize);
            if (err is not null && Tracked is not null)
            {
                lock (Tracked.Pmu)
                {
                    Tracked.Pending ??= [];
                    Tracked.Pending[w.Blk] = w.Data;
                }
            }
        }
        J!.Unsynced = true;
    }

    /// <summary>Retries the home writes that failed after a commit.</summary>
    public Ext4Error? WritePendingHome()
    {
        if (Tracked is null)
        {
            return null;
        }
        List<BlockWrite> list;
        lock (Tracked.Pmu)
        {
            list = [];
            if (Tracked.Pending is not null)
            {
                foreach (KeyValuePair<ulong, byte[]> kv in Tracked.Pending)
                {
                    list.Add(new BlockWrite(kv.Key, kv.Value));
                }
            }
        }
        foreach (BlockWrite w in list)
        {
            Ext4Error? err = WriteMeta(w.Data, (long)w.Blk * Ext4lite.BlockSize);
            if (err is not null)
            {
                return err;
            }
            lock (Tracked.Pmu)
            {
                Tracked.Pending!.Remove(w.Blk);
            }
        }
        return null;
    }

    /// <summary>Releases the holds that the flush covered. It runs after the plan is durable.</summary>
    public void CommitPlan(FlushPlan p)
    {
        Mu.Lock();
        try
        {
            Inflight.Clear();
            foreach (GroupSnap s in p.Groups)
            {
                if (s.Gi >= (uint)Groups.Count)
                {
                    continue;
                }
                Group g = Groups[(int)s.Gi];
                if (s.HeldBlocks is not null && g.HeldBlocks is not null)
                {
                    var released = new GroupBitmap();
                    for (int w = 0; w < GroupBitmap.Words; w++)
                    {
                        released.W[w] = s.HeldBlocks.W[w] & g.HeldBlocks.W[w] & ~g.Blocks.W[w];
                    }
                    if (!released.IsZero())
                    {
                        if (Hf.Tier() == StorageTier.Fallback)
                        {
                            Lazy(ref g.Punched).Or(released);
                        }
                        else
                        {
                            Lazy(ref g.ReclaimPending).Or(released);
                        }
                    }
                    g.HeldBlocks.AndNot(s.HeldBlocks);
                    uint now = g.HeldBlocks.Count();
                    HeldBlocksTotal -= g.HeldBlockCount - now;
                    g.HeldBlockCount = now;
                    if (now == 0)
                    {
                        g.HeldBlocks = null;
                    }
                }
                if (s.HeldInodes is not null && g.HeldInodes is not null)
                {
                    g.HeldInodes.AndNot(s.HeldInodes);
                    uint now = g.HeldInodes.Count();
                    HeldInodesTotal -= g.HeldInodeCount - now;
                    g.HeldInodeCount = now;
                    if (now == 0)
                    {
                        g.HeldInodes = null;
                    }
                }
            }
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Makes the next flush write again what a failed flush tried.</summary>
    public void RestorePlan(FlushPlan p)
    {
        foreach (Node n in p.Nodes)
        {
            n.MarkAllDirty();
        }
        Mu.Lock();
        try
        {
            Inflight.Clear();
            foreach (GroupSnap s in p.Groups)
            {
                if (s.Gi < (uint)Groups.Count)
                {
                    Groups[(int)s.Gi].Dirty = true;
                }
            }
            SbDirty = SbDirty || p.SbDirty;
            DescDirty = DescDirty || p.DescDirty;
            AllocSinceSnap = AllocSinceSnap || p.Allocated;
            var revokes = new List<ulong>(p.Revokes);
            revokes.AddRange(RevokePending);
            RevokePending = revokes;
            if (p.JournalInode)
            {
                PendingJournalInode = true;
            }
            if (p.OrphanChanged)
            {
                foreach (Node n in Orphans.Values)
                {
                    n.MarkAllDirty();
                }
            }
            foreach (uint gi in p.BackupOf)
            {
                if (gi < (uint)Groups.Count)
                {
                    Groups[(int)gi].NeedsBackup = true;
                }
            }
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Writes block 0 and flushes the host file.</summary>
    public Ext4Error? WriteSuperblockNow()
    {
        byte[] b0 = new byte[Ext4lite.BlockSize];
        Mu.Lock();
        FillSuperLocked();
        Sb.CopyTo(b0.AsSpan(Ext4lite.SuperOffset));
        SbDirty = false;
        Mu.Unlock();
        Ext4Error? err = WriteMeta(b0, 0);
        if (err is not null)
        {
            return err;
        }
        return Ext4Error.HostError(Hf.Sync());
    }
}
