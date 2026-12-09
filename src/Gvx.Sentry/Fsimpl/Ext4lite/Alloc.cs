// Port of pkg/sentry/fsimpl/ext4lite/alloc.go.

using Gvx.Errors;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

/// <summary>How the block allocator behaves while freed blocks wait for the next flush (Go: allocPolicy).</summary>
internal enum AllocPolicy : byte
{
    /// <summary>Returns errSpaceHeld while freed blocks wait for a flush.</summary>
    ReuseHeld = 0,

    /// <summary>Appends a new group even while freed blocks wait for a flush.</summary>
    GrowHeld = 1,
}

/// <summary>
/// The in-memory state of one block group (Go: group). The allocator never
/// reuses a block or an inode that the disk still records as used.
/// </summary>
internal sealed class Group
{
    public GroupDesc Desc;
    public GroupBitmap Blocks = new();
    public GroupBitmap Inodes = new();
    public GroupBitmap? FreshBlocks;
    public GroupBitmap? HeldBlocks;
    public GroupBitmap? FreshInodes;
    public GroupBitmap? HeldInodes;
    public uint HeldBlockCount;
    public uint HeldInodeCount;

    /// <summary>Free blocks whose backing may be sparse on the host file.</summary>
    public GroupBitmap? Punched;

    /// <summary>Blocks whose holds just cleared and that auto-shrink has not inspected.</summary>
    public GroupBitmap? ReclaimPending;

    /// <summary>Free unheld blocks under an in-flight PunchHole call.</summary>
    public GroupBitmap? Punching;

    public uint PunchingCount;

    /// <summary>Set when the bitmaps or the descriptor differ from the disk.</summary>
    public bool Dirty;

    /// <summary>Set for a new group that holds a superblock copy.</summary>
    public bool NeedsBackup;

    /// <summary>One bit for each block that a write changed since the last drain.</summary>
    public GroupBitmap? MigDirty;

    public uint AvailBlocks()
    {
        uint blocked = HeldBlockCount + PunchingCount;
        if (blocked >= Desc.FreeBlocks)
        {
            return 0;
        }
        return Desc.FreeBlocks - blocked;
    }

    public uint AvailInodes() => Desc.FreeInodes - HeldInodeCount;

    public bool IsBlocked(uint off) => (HeldBlocks is not null && HeldBlocks.Test(off)) || (Punching is not null && Punching.Test(off));

    public GroupBitmap? AllocMask()
    {
        if (HeldBlocks is null)
        {
            return Punching;
        }
        if (Punching is null)
        {
            return HeldBlocks;
        }
        var combined = new GroupBitmap();
        for (int i = 0; i < GroupBitmap.Words; i++)
        {
            combined.W[i] = HeldBlocks.W[i] | Punching.W[i];
        }
        return combined;
    }

    /// <summary>
    /// The state of a fresh group number idx. Its metadata blocks are in use
    /// and every allocatable inode is free.
    /// </summary>
    public static Group New(uint idx)
    {
        var g = new Group();
        uint metaBlocks = (uint)Ext4lite.GroupOverhead(idx) + 2 + Ext4lite.InodeTableBlocks;
        for (uint b = 0; b < metaBlocks; b++)
        {
            g.Blocks.Set(b);
        }
        uint freeIno = Ext4lite.InodesOfGroup(idx);
        if (freeIno == 0)
        {
            for (uint i = 0; i < Ext4lite.InodesPerGroup; i++)
            {
                g.Inodes.Set(i);
            }
        }
        g.Desc = new GroupDesc
        {
            BlockBitmap = Ext4lite.BlockBitmapBlock(idx),
            InodeBitmap = Ext4lite.InodeBitmapBlock(idx),
            InodeTable = Ext4lite.InodeTableStart(idx),
            FreeBlocks = Ext4lite.BlocksPerGroup - metaBlocks,
            FreeInodes = freeIno,
        };
        g.Dirty = true;
        g.NeedsBackup = (Ext4lite.HasSuper(idx) && idx > 0) || (Ext4lite.HasMetaDesc(idx) && idx % Ext4lite.DescsPerBlock != 0);
        return g;
    }
}

internal sealed partial class VolumeEngine
{
    /// <summary>lazyBitmap: allocates the bitmap on first use.</summary>
    internal static GroupBitmap Lazy(ref GroupBitmap? p) => p ??= new GroupBitmap();

    /// <summary>
    /// Takes up to want contiguous blocks. It prefers the run that starts at
    /// goal and otherwise takes the lowest free run. The run is at least 1.
    /// </summary>
    public Ext4Error? AllocBlocks(ulong goal, uint want, out ulong start, out uint n) =>
        AllocBlocksPolicy(goal, want, AllocPolicy.ReuseHeld, out start, out n);

    public Ext4Error? AllocBlocksPolicy(ulong goal, uint want, AllocPolicy policy, out ulong start, out uint n)
    {
        start = 0;
        n = 0;
        if (want == 0)
        {
            return null;
        }
        CheckGate();
        Mu.Lock();
        try
        {
            return AllocBlocksLocked(goal, want, policy, out start, out n);
        }
        finally
        {
            Mu.Unlock();
        }
    }

    public Ext4Error? AllocBlocksLocked(ulong goal, uint want, AllocPolicy policy, out ulong start, out uint n)
    {
        start = 0;
        n = 0;
        if (ReadOnly)
        {
            return Ext4lite.L(Errno.EROFS);
        }
        while (true)
        {
            if (goal != 0 && goal < BlocksCountLocked() && !Ext4lite.IsMetadataBlock(goal))
            {
                uint gi = (uint)(goal / Ext4lite.BlocksPerGroup);
                uint off = (uint)(goal % Ext4lite.BlocksPerGroup);
                Group g = Groups[(int)gi];
                if (g.AvailBlocks() > 0 && !g.Blocks.Test(off) && !g.IsBlocked(off))
                {
                    return TakeRunLocked(gi, off, want, out start, out n);
                }
            }
            for (int gi = 0; gi < Groups.Count; gi++)
            {
                Group g = Groups[gi];
                if (g.AvailBlocks() == 0)
                {
                    continue;
                }
                uint off = g.Blocks.FirstFree(0, g.AllocMask());
                if (off >= Ext4lite.BlocksPerGroup)
                {
                    continue;
                }
                return TakeRunLocked((uint)gi, off, want, out start, out n);
            }
            if (PunchingTotal > 0)
            {
                if (HasPunchCond && !Closed)
                {
                    Mu.Wait();
                    continue;
                }
                return Ext4lite.ErrSpaceHeld;
            }
            if (policy == AllocPolicy.ReuseHeld && HeldBlocksTotal > 0)
            {
                return Ext4lite.ErrSpaceHeld;
            }
            Ext4Error? err = AppendGroupLocked();
            if (err is not null)
            {
                if (HeldBlocksTotal > 0)
                {
                    return Ext4lite.ErrSpaceHeld;
                }
                return err;
            }
        }
    }

    /// <summary>Marks the free run that starts at off in group gi as used.</summary>
    private Ext4Error? TakeRunLocked(uint gi, uint off, uint want, out ulong start, out uint n)
    {
        Group g = Groups[(int)gi];
        n = g.Blocks.FreeRun(off, want, g.AllocMask());
        start = Ext4lite.GroupStart(gi) + off;
        Ext4Error? err = EnsureHostLocked(start + n);
        if (err is not null)
        {
            start = 0;
            n = 0;
            return err;
        }
        bool hadPunched = false;
        if (g.Punched is not null && g.Punched.AnySet(off, n))
        {
            hadPunched = true;
            err = EnsurePunchedBackingLocked(gi, off, n);
            if (err is not null)
            {
                if (n > 1 && Ext4lite.LinuxIs(Errno.ENOSPC, err))
                {
                    if (!g.Punched!.Test(off))
                    {
                        n = g.Punched.ClearRun(off, n);
                        hadPunched = false;
                    }
                    else
                    {
                        Ext4Error? err1 = EnsurePunchedBackingLocked(gi, off, 1);
                        if (err1 is null)
                        {
                            n = 1;
                        }
                        else
                        {
                            start = 0;
                            n = 0;
                            return err1;
                        }
                    }
                }
                else
                {
                    start = 0;
                    n = 0;
                    return err;
                }
            }
        }
        GroupBitmap fresh = Lazy(ref g.FreshBlocks);
        for (uint i = off; i < off + n; i++)
        {
            g.Blocks.Set(i);
            fresh.Set(i);
        }
        if (g.Punched is not null)
        {
            g.Punched.ClearRange(off, n);
            if (g.Punched.IsZero())
            {
                g.Punched = null;
            }
        }
        if (g.ReclaimPending is not null)
        {
            g.ReclaimPending.ClearRange(off, n);
            if (g.ReclaimPending.IsZero())
            {
                g.ReclaimPending = null;
            }
        }
        if (hadPunched && MigTracking)
        {
            MarkWrittenLocked((long)start * Ext4lite.BlockSize, (int)n * Ext4lite.BlockSize);
        }
        g.Desc.FreeBlocks -= n;
        FreeBlocksTotal -= n;
        g.Dirty = true;
        AllocSinceSnap = true;
        return null;
    }

    /// <summary>Re-verifies host backing for every punched sub-run of [off, off+n) of group gi.</summary>
    public Ext4Error? EnsurePunchedBackingLocked(uint gi, uint off, uint n)
    {
        Group g = Groups[(int)gi];
        if (g.Punched is null)
        {
            return null;
        }
        if (Hf.Tier() == StorageTier.Fallback)
        {
            ulong punchedBlocks = 0;
            for (uint i = off; i < off + n; i++)
            {
                if (g.Punched.Test(i))
                {
                    punchedBlocks++;
                }
            }
            if (punchedBlocks > 0)
            {
                if (Hf.AvailBytes(out ulong avail) is null && avail < punchedBlocks * Ext4lite.BlockSize)
                {
                    return Ext4lite.L(Errno.ENOSPC);
                }
            }
            return null;
        }
        for (uint i = off; i < off + n;)
        {
            if (!g.Punched.Test(i))
            {
                i++;
                continue;
            }
            uint j = i + 1;
            while (j < off + n && g.Punched.Test(j))
            {
                j++;
            }
            long byteOff = (long)(Ext4lite.GroupStart(gi) + i) * Ext4lite.BlockSize;
            long byteLen = (long)(j - i) * Ext4lite.BlockSize;
            Ext4Error? err = Hf.EnsureRange(byteOff, byteLen);
            if (err is not null)
            {
                return Ext4Error.HostError(err);
            }
            g.Punched.ClearRange(i, j - i);
            i = j;
        }
        if (g.Punched.IsZero())
        {
            g.Punched = null;
        }
        return null;
    }

    /// <summary>Makes the host file cover every block below blockEnd on a tier that grows on demand.</summary>
    private Ext4Error? EnsureHostLocked(ulong blockEnd)
    {
        if (Hf.Tier() != StorageTier.Fallback)
        {
            return null;
        }
        long need = (long)blockEnd * Ext4lite.BlockSize;
        if (need <= HostBytes)
        {
            return null;
        }
        if (MaxBytes > 0 && need > MaxBytes)
        {
            return Ext4lite.L(Errno.ENOSPC);
        }
        Ext4Error? err = Hf.EnsureSize(need);
        if (err is not null)
        {
            return Ext4Error.HostError(err);
        }
        err = Hf.Size(out long size);
        if (err is not null)
        {
            return Ext4Error.HostError(err);
        }
        HostBytes = size;
        return null;
    }

    /// <summary>
    /// Returns n blocks from start to the pool. The blocks that the disk
    /// records as used stay held until the next flush ends.
    /// </summary>
    public Ext4Error? FreeBlocks(ulong start, uint n)
    {
        CheckGate();
        Mu.Lock();
        try
        {
            return FreeBlocksLocked(start, n);
        }
        finally
        {
            Mu.Unlock();
        }
    }

    public Ext4Error? FreeBlocksLocked(ulong start, uint n)
    {
        for (uint i = 0; i < n; i++)
        {
            ulong b = start + i;
            if (!Ext4lite.IsValidDataBlock(b, BlocksCountLocked()))
            {
                return Ext4lite.Corrupt($"free of block {b} outside the data area");
            }
            Group g = Groups[(int)(b / Ext4lite.BlocksPerGroup)];
            uint off = (uint)(b % Ext4lite.BlocksPerGroup);
            if (!g.Blocks.Test(off))
            {
                return Ext4lite.Corrupt($"free of unallocated block {b}");
            }
            g.Blocks.Clear(off);
            if (g.FreshBlocks is not null && g.FreshBlocks.Test(off))
            {
                g.FreshBlocks.Clear(off);
            }
            else
            {
                Lazy(ref g.HeldBlocks).Set(off);
                g.HeldBlockCount++;
                HeldBlocksTotal++;
                RevokeIfLoggedLocked(b);
            }
            g.Desc.FreeBlocks++;
            FreeBlocksTotal++;
            g.Dirty = true;
        }
        return null;
    }

    /// <summary>Panics when a caller changes the allocator outside the operation gate.</summary>
    public void CheckGate()
    {
        if (AssertGate && !Gate.Held())
        {
            throw new InvalidOperationException("ext4lite: the allocator changed outside the operation gate");
        }
    }

    /// <summary>Queues a revoke record for block b when a logged transaction can hold b as metadata.</summary>
    private void RevokeIfLoggedLocked(ulong b)
    {
        if (J is null)
        {
            return;
        }
        if (!J.Logged.Contains(b) && !Inflight.Contains(b))
        {
            return;
        }
        RevokePending.Add(b);
    }

    /// <summary>Takes the lowest free inode number.</summary>
    public Ext4Error? AllocInode(bool isDir, out uint ino) => AllocInodePolicy(isDir, AllocPolicy.ReuseHeld, out ino);

    public Ext4Error? AllocInodePolicy(bool isDir, AllocPolicy policy, out uint ino)
    {
        ino = 0;
        CheckGate();
        Mu.Lock();
        try
        {
            if (ReadOnly)
            {
                return Ext4lite.L(Errno.EROFS);
            }
            while (true)
            {
                for (int gi = 0; gi < Groups.Count; gi++)
                {
                    Group g = Groups[gi];
                    if (g.AvailInodes() == 0)
                    {
                        continue;
                    }
                    uint idx = g.Inodes.FirstFree(0, g.HeldInodes);
                    if (idx >= Ext4lite.InodesPerGroup)
                    {
                        continue;
                    }
                    g.Inodes.Set(idx);
                    Lazy(ref g.FreshInodes).Set(idx);
                    g.Desc.FreeInodes--;
                    if (isDir)
                    {
                        g.Desc.UsedDirs++;
                    }
                    FreeInodesTotal--;
                    g.Dirty = true;
                    ino = (uint)gi * Ext4lite.InodesPerGroup + idx + 1;
                    return null;
                }
                if (policy == AllocPolicy.ReuseHeld && HeldInodesTotal > 0)
                {
                    return Ext4lite.ErrSpaceHeld;
                }
                uint inodeCap = Ext4lite.MaxInodeGroups;
                if (MaxGroups > 0 && MaxGroups < inodeCap)
                {
                    inodeCap = MaxGroups;
                }
                if ((uint)Groups.Count >= inodeCap)
                {
                    if (HeldInodesTotal > 0)
                    {
                        return Ext4lite.ErrSpaceHeld;
                    }
                    return Ext4lite.L(Errno.ENOSPC);
                }
                Ext4Error? err = AppendGroupLocked();
                if (err is not null)
                {
                    if (HeldInodesTotal > 0)
                    {
                        return Ext4lite.ErrSpaceHeld;
                    }
                    return err;
                }
            }
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Returns an inode number to the pool.</summary>
    public Ext4Error? FreeInode(uint ino, bool isDir)
    {
        CheckGate();
        Mu.Lock();
        try
        {
            if (ino < Ext4lite.FirstIno || ino > (uint)Groups.Count * Ext4lite.InodesPerGroup)
            {
                return Ext4lite.Corrupt($"free of inode {ino}");
            }
            uint gi = (ino - 1) / Ext4lite.InodesPerGroup;
            uint idx = (ino - 1) % Ext4lite.InodesPerGroup;
            Group g = Groups[(int)gi];
            if (!g.Inodes.Test(idx))
            {
                return Ext4lite.Corrupt($"free of unallocated inode {ino}");
            }
            g.Inodes.Clear(idx);
            if (g.FreshInodes is not null && g.FreshInodes.Test(idx))
            {
                g.FreshInodes.Clear(idx);
            }
            else
            {
                Lazy(ref g.HeldInodes).Set(idx);
                g.HeldInodeCount++;
                HeldInodesTotal++;
            }
            g.Desc.FreeInodes++;
            if (isDir && g.Desc.UsedDirs > 0)
            {
                g.Desc.UsedDirs--;
            }
            FreeInodesTotal++;
            g.Dirty = true;
            return null;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Adds one 16 MiB block group at the end of the host file.</summary>
    public Ext4Error? AppendGroupLocked()
    {
        uint limitGroups = MaxGroups;
        if (limitGroups == 0)
        {
            limitGroups = (uint)Ext4lite.MaxGroupsConst;
        }
        uint n = (uint)Groups.Count;
        if (n >= limitGroups)
        {
            return Ext4lite.L(Errno.ENOSPC);
        }
        long need = (n + 1) * Ext4lite.GroupBytes;
        if (MaxBytes > 0 && need > MaxBytes)
        {
            return Ext4lite.L(Errno.ENOSPC);
        }
        ulong room = Ext4lite.GroupBytes;
        if (Hf.Tier() == StorageTier.Fallback)
        {
            need = (long)(Ext4lite.GroupStart(n) + Ext4lite.MetaBlocksOf(n) + 1) * Ext4lite.BlockSize;
            room = (ulong)(Ext4lite.MetaBlocksOf(n) + 1) * Ext4lite.BlockSize;
        }
        if (Hf.AvailBytes(out ulong avail) is null && avail < room)
        {
            return Ext4lite.L(Errno.ENOSPC);
        }
        Ext4Error? err = Hf.EnsureSize(need);
        if (err is not null)
        {
            return Ext4Error.HostError(err);
        }
        err = Hf.Size(out long size);
        if (err is not null)
        {
            return Ext4Error.HostError(err);
        }
        HostBytes = size;
        Group g = Group.New(n);
        Groups.Add(g);
        FreeBlocksTotal += g.Desc.FreeBlocks;
        FreeInodesTotal += g.Desc.FreeInodes;
        SbDirty = true;
        DescDirty = true;
        return null;
    }

    /// <summary>Reports whether group gi holds no block and no inode beyond its metadata.</summary>
    public bool GroupIsEmpty(int gi)
    {
        Group g = Groups[gi];
        return g.Desc.FreeBlocks == Ext4lite.BlocksPerGroup - Ext4lite.MetaBlocksOf((uint)gi) &&
            g.Desc.FreeInodes == Ext4lite.InodesOfGroup((uint)gi) &&
            g.HeldBlockCount == 0 && g.HeldInodeCount == 0 && g.PunchingCount == 0;
    }

    /// <summary>Removes the empty groups at the end of the volume, keeping group 0.</summary>
    public int TrimGroupsLocked()
    {
        int removed = 0;
        while (Groups.Count > 1 && GroupIsEmpty(Groups.Count - 1))
        {
            int gi = Groups.Count - 1;
            Group g = Groups[gi];
            FreeBlocksTotal -= g.Desc.FreeBlocks;
            FreeInodesTotal -= g.Desc.FreeInodes;
            Groups.RemoveAt(gi);
            removed++;
        }
        if (removed > 0)
        {
            SbDirty = true;
            DescDirty = true;
        }
        return removed;
    }

    /// <summary>Records that a write changed the bytes [off, off+n) of the host file.</summary>
    public void MarkWrittenLocked(long off, int n)
    {
        if (n <= 0 || off < 0)
        {
            return;
        }
        ulong first = (ulong)off / Ext4lite.BlockSize;
        ulong last = ((ulong)off + (ulong)n - 1) / Ext4lite.BlockSize;
        for (ulong blk = first; blk <= last; blk++)
        {
            ulong gi = blk / Ext4lite.BlocksPerGroup;
            if (gi >= (ulong)Groups.Count)
            {
                return;
            }
            Lazy(ref Groups[(int)gi].MigDirty).Set((uint)(blk % Ext4lite.BlocksPerGroup));
        }
    }

    /// <summary>The allocated blocks of every group as runs in ascending order.</summary>
    public List<BlockExtent> AllocatedExtentsLocked()
    {
        var output = new List<BlockExtent>();
        for (int gi = 0; gi < Groups.Count; gi++)
        {
            AppendBitmapRuns(output, Ext4lite.GroupStart((uint)gi), Groups[gi].Blocks);
        }
        return output;
    }

    /// <summary>The marked blocks of every group as runs. It clears the marks.</summary>
    public List<BlockExtent> TakeDirtyExtentsLocked()
    {
        var output = new List<BlockExtent>();
        for (int gi = 0; gi < Groups.Count; gi++)
        {
            Group g = Groups[gi];
            if (g.MigDirty is null)
            {
                continue;
            }
            AppendBitmapRuns(output, Ext4lite.GroupStart((uint)gi), g.MigDirty);
            g.MigDirty = null;
        }
        return output;
    }

    /// <summary>Appends the runs of set bits of b; a run that continues the last run joins it.</summary>
    internal static void AppendBitmapRuns(List<BlockExtent> output, ulong start, GroupBitmap b)
    {
        for (uint i = 0; i < Ext4lite.BlocksPerGroup;)
        {
            if (!b.Test(i))
            {
                i++;
                continue;
            }
            uint j = i + 1;
            while (j < Ext4lite.BlocksPerGroup && b.Test(j))
            {
                j++;
            }
            ulong blk = start + i;
            ulong n = j - i;
            int last = output.Count - 1;
            if (last >= 0 && output[last].Block + output[last].Count == blk)
            {
                output[last] = output[last] with { Count = output[last].Count + n };
            }
            else
            {
                output.Add(new BlockExtent(blk, n));
            }
            i = j;
        }
    }
}
