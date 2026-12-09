// Port of pkg/sentry/fsimpl/ext4lite/journal.go.
//
// A flush writes the new images of the changed metadata blocks to the log as
// one transaction and flushes the host file. The home blocks follow without a
// flush of their own. Only metadata goes through the log; when a transaction
// makes new blocks reachable, the flush first flushes the file data, as the
// ordered mode of ext4 does. The log is linear: when it is full, the journal
// flushes the home blocks and starts again with a higher sequence number.

using System.Runtime.InteropServices;
using Gvx.Errors;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

/// <summary>The in-memory state of the journal of a mounted volume (Go: journal).</summary>
internal sealed class Journal
{
    public JournalSuper Super;

    /// <summary>Maps the blocks of the journal file to host blocks.</summary>
    public List<Extent> Extents = [];

    /// <summary>The extent leaf blocks of inode 8 when the journal uses a depth-1 tree.</summary>
    public List<ulong> Leaves = [];

    /// <summary>The log position of the next transaction.</summary>
    public uint Head;

    /// <summary>The sequence number of the next transaction.</summary>
    public uint Seq;

    /// <summary>The blocks that a transaction of the current log wrote. The volume's Mu protects it.</summary>
    public HashSet<ulong> Logged = [];

    /// <summary>True while home writes wait for a host flush.</summary>
    public bool Unsynced;

    /// <summary>Reports whether host block blk belongs to the journal.</summary>
    public bool Holds(ulong blk)
    {
        foreach (ulong l in Leaves)
        {
            if (blk == l)
            {
                return true;
            }
        }
        foreach (Extent e in Extents)
        {
            if (blk >= e.Pblk && blk - e.Pblk < e.N)
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>The host block of block pos of the journal file.</summary>
    public bool PhysBlock(uint pos, out ulong blk)
    {
        foreach (Extent e in Extents)
        {
            if (pos >= e.Lblk && pos - e.Lblk < e.N)
            {
                blk = e.Pblk + (pos - e.Lblk);
                return true;
            }
        }
        blk = 0;
        return false;
    }

    /// <summary>Reports whether the log can hold a transaction that the volume did not apply.</summary>
    public bool NeedsReplay(ReadOnlySpan<byte> sb) => Super.Start != 0 || (Ext4lite.U32(sb, Ext4lite.SbFeatureIncompat) & Ext4lite.IncompatRecover) != 0;
}

public static partial class Ext4lite
{
    /// <summary>The number of log blocks of a transaction.</summary>
    internal static uint TxnBlocks(int images, int revokes)
    {
        int nRevoke = (revokes + Jbd2RevokePerBlock - 1) / Jbd2RevokePerBlock;
        int nDesc = (images + Jbd2MaxTags - 1) / Jbd2MaxTags;
        return (uint)(nRevoke + nDesc + images + 1);
    }
}

internal sealed partial class VolumeEngine
{
    /// <summary>Reads block pos of the journal file.</summary>
    public Ext4Error? ReadLog(Journal j, uint pos, out byte[]? b)
    {
        b = null;
        if (!j.PhysBlock(pos, out ulong blk))
        {
            return Ext4lite.Corrupt($"journal block {pos} is not mapped");
        }
        byte[] buf = new byte[Ext4lite.BlockSize];
        Ext4Error? err = Hf.ReadAt(buf, (long)blk * Ext4lite.BlockSize, out _);
        if (err is not null)
        {
            return Ext4Error.HostError(err);
        }
        b = buf;
        return null;
    }

    /// <summary>Writes consecutive blocks of the journal file from block pos, one host write per run.</summary>
    public Ext4Error? WriteLog(Journal j, uint pos, ReadOnlySpan<byte> data)
    {
        while (data.Length > 0)
        {
            if (!j.PhysBlock(pos, out ulong blk))
            {
                return Ext4lite.Corrupt($"journal block {pos} is not mapped");
            }
            uint run = 1;
            while ((ulong)run * Ext4lite.BlockSize < (ulong)data.Length)
            {
                if (!j.PhysBlock(pos + run, out ulong next) || next != blk + run)
                {
                    break;
                }
                run++;
            }
            int n = (int)run * Ext4lite.BlockSize;
            Ext4Error? err = WriteMeta(data[..n], (long)blk * Ext4lite.BlockSize);
            if (err is not null)
            {
                return err;
            }
            data = data[n..];
            pos += run;
        }
        return null;
    }

    /// <summary>Writes metadata to the host file: it marks migration blocks but is not unsynced file data.</summary>
    public Ext4Error? WriteMeta(ReadOnlySpan<byte> p, long off)
    {
        Ext4Error? err = Tracked is not null ? Tracked.WriteMeta(p, off, out _) : Hf.WriteAt(p, off, out _);
        return Ext4Error.HostError(err);
    }

    public byte[] FsUUID() => Sb.AsSpan(Ext4lite.SbUUID, 16).ToArray();

    /// <summary>Reads the journal inode and superblock. j is null when the volume has no journal.</summary>
    public Ext4Error? LoadJournal(out Journal? jout)
    {
        jout = null;
        if ((Ext4lite.U32(Sb, Ext4lite.SbFeatureCompat) & Ext4lite.CompatHasJournal) == 0)
        {
            return null;
        }
        uint got = Ext4lite.U32(Sb, Ext4lite.SbJournalInum);
        if (got != Ext4lite.JournalIno)
        {
            return Ext4lite.Corrupt($"journal inode is {got}, want {Ext4lite.JournalIno}");
        }
        (ulong blk, int off) = Ext4lite.InodeLocation(Ext4lite.JournalIno);
        byte[] buf = new byte[Ext4lite.BlockSize];
        Ext4Error? err = Hf.ReadAt(buf, (long)blk * Ext4lite.BlockSize, out _);
        if (err is not null)
        {
            return Ext4Error.HostError(err);
        }
        ReadOnlySpan<byte> raw = buf.AsSpan(off, Ext4lite.InodeSize);
        ulong size = Ext4lite.U32(raw, Ext4lite.InSizeLo) | (ulong)Ext4lite.U32(raw, Ext4lite.InSizeHi) << 32;
        if ((Ext4lite.U16(raw, Ext4lite.InMode) & Ext4lite.ModeTypeMask) != Ext4lite.ModeRegular || size % Ext4lite.BlockSize != 0 || size / Ext4lite.BlockSize < Ext4lite.JournalBlocks)
        {
            return Ext4lite.Corrupt($"journal inode has the size {size}");
        }
        ulong blocksCount = Ext4lite.U32(Sb, Ext4lite.SbBlocksCountLo) | (ulong)Ext4lite.U32(Sb, Ext4lite.SbBlocksCountHi) << 32;
        err = ParseJournalExtents(raw.Slice(Ext4lite.InBlock, Ext4lite.IBlockSize), size / Ext4lite.BlockSize, blocksCount, out List<Extent>? exts, out List<ulong>? leaves);
        if (err is not null)
        {
            return err;
        }
        var j = new Journal { Extents = exts!, Leaves = leaves! };
        uint blocks = (uint)Math.Min(size / Ext4lite.BlockSize, 1UL << 31);
        err = ReadLog(j, 0, out byte[]? sb);
        if (err is not null)
        {
            return err;
        }
        err = Ext4lite.DecodeJournalSuper(sb, blocks, out j.Super);
        if (err is not null)
        {
            return err;
        }
        if (!j.PhysBlock(j.Super.Maxlen - 1, out _))
        {
            return Ext4lite.Corrupt($"journal length {j.Super.Maxlen} is not mapped");
        }
        jout = j;
        return null;
    }

    /// <summary>Reads the extents of the journal inode (depth 0 or 1).</summary>
    private Ext4Error? ParseJournalExtents(ReadOnlySpan<byte> root, ulong blocks, ulong volumeBlocks, out List<Extent>? extsOut, out List<ulong>? leavesOut)
    {
        extsOut = null;
        leavesOut = null;
        if (Ext4lite.U16(root, 0) != Ext4lite.ExtMagic)
        {
            return Ext4lite.Corrupt("journal inode has no extent header");
        }
        int entries = Ext4lite.U16(root, 2);
        int maxE = Ext4lite.U16(root, 4);
        ushort depth = Ext4lite.U16(root, 6);
        if (maxE != Ext4lite.RootExtents || entries < 1 || entries > Ext4lite.RootExtents || depth > 1)
        {
            return Ext4lite.Corrupt($"journal inode has {entries} entries at depth {depth}");
        }
        var output = new List<Extent>();
        var leaves = new List<ulong>();
        ulong next = 0;
        Ext4Error? AddExt(Extent e, int idx)
        {
            if (e.Uninit || e.N == 0 || e.N > Ext4lite.MaxExtentLen || e.Lblk != next || e.Pblk >= volumeBlocks ||
                e.Pend() > volumeBlocks || Ext4lite.IsMetadataBlock(e.Pblk) || Ext4lite.IsMetadataBlock(e.Pend() - 1))
            {
                return Ext4lite.Corrupt($"journal extent {idx} ({e.Lblk}+{e.N} at {e.Pblk}) is not valid");
            }
            next += e.N;
            output.Add(e);
            return null;
        }
        Ext4Error? err;
        if (depth == 0)
        {
            for (int i = 0; i < entries; i++)
            {
                err = AddExt(Ext4lite.DecodeExtent(root[(Ext4lite.ExtHeaderSize + Ext4lite.ExtEntrySize * i)..]), i);
                if (err is not null)
                {
                    return err;
                }
            }
        }
        else
        {
            byte[] leaf = new byte[Ext4lite.BlockSize];
            for (int i = 0; i < entries; i++)
            {
                (_, ulong lb) = Ext4lite.DecodeExtentIdx(root[(Ext4lite.ExtHeaderSize + Ext4lite.ExtEntrySize * i)..]);
                if (lb >= volumeBlocks || Ext4lite.IsMetadataBlock(lb))
                {
                    return Ext4lite.Corrupt($"journal extent leaf {lb} is not valid");
                }
                err = Hf.ReadAt(leaf, (long)lb * Ext4lite.BlockSize, out _);
                if (err is not null)
                {
                    return Ext4Error.HostError(err);
                }
                if (Ext4lite.U16(leaf, 0) != Ext4lite.ExtMagic || Ext4lite.U16(leaf, 6) != 0)
                {
                    return Ext4lite.Corrupt($"journal extent leaf {lb} has a bad header");
                }
                int lcnt = Ext4lite.U16(leaf, 2);
                int lmax = Ext4lite.U16(leaf, 4);
                if (lmax != Ext4lite.LeafExtents || lcnt < 1 || lcnt > lmax)
                {
                    return Ext4lite.Corrupt($"journal extent leaf {lb} has {lcnt} of {lmax} entries");
                }
                leaves.Add(lb);
                for (int k = 0; k < lcnt; k++)
                {
                    err = AddExt(Ext4lite.DecodeExtent(leaf.AsSpan(Ext4lite.ExtHeaderSize + Ext4lite.ExtEntrySize * k)), output.Count);
                    if (err is not null)
                    {
                        return err;
                    }
                }
            }
        }
        if (next != blocks)
        {
            return Ext4lite.Corrupt($"journal extents cover {next} blocks, the inode has {blocks}");
        }
        var runs = new List<Extent>(output);
        foreach (ulong lb in leaves)
        {
            runs.Add(new Extent(0, 1, lb));
        }
        GoSort.Slice<Extent>(runs, static (a, b) => a.Pblk < b.Pblk);
        for (int i = 1; i < runs.Count; i++)
        {
            if (runs[i].Pblk < runs[i - 1].Pend())
            {
                return Ext4lite.Corrupt($"journal inode names block {runs[i].Pblk} twice");
            }
        }
        extsOut = output;
        leavesOut = leaves;
        return null;
    }

    /// <summary>
    /// Applies every committed transaction of the log to the home blocks,
    /// flushes the host file, and empties the log.
    /// </summary>
    public Ext4Error? ReplayJournal(Journal j)
    {
        Ext4Error? err = Ext4lite.ScanLog(j.Super, (uint pos, out byte[]? b) => ReadLog(j, pos, out b), out List<ReplayedTxn> txns);
        if (err is not null)
        {
            return err;
        }
        var revoked = new Dictionary<ulong, uint>();
        foreach (ReplayedTxn t in txns)
        {
            foreach (ulong b in t.Revokes)
            {
                revoked.TryGetValue(b, out uint rt);
                if (t.Tid > rt)
                {
                    revoked[b] = t.Tid;
                }
            }
        }
        ulong blocks = Ext4lite.U32(Sb, Ext4lite.SbBlocksCountLo) | (ulong)Ext4lite.U32(Sb, Ext4lite.SbBlocksCountHi) << 32;
        for (int i = txns.Count - 1; i >= 0; i--)
        {
            bool found = false;
            foreach (ReplayTag tag in txns[i].Tags)
            {
                if (tag.Blk != 0)
                {
                    continue;
                }
                if (revoked.TryGetValue(0, out uint rt0) && rt0 >= txns[i].Tid)
                {
                    continue;
                }
                err = ReadLog(j, tag.LogPos, out byte[]? data);
                if (err is not null)
                {
                    return err;
                }
                blocks = Ext4lite.U32(data, Ext4lite.SuperOffset + Ext4lite.SbBlocksCountLo) | (ulong)Ext4lite.U32(data, Ext4lite.SuperOffset + Ext4lite.SbBlocksCountHi) << 32;
                found = true;
                break;
            }
            if (found)
            {
                break;
            }
        }
        ulong replayedBlocks = blocks;
        if (HasMaxBytes && replayedBlocks > (ulong)MaxGroups * Ext4lite.BlocksPerGroup)
        {
            return Ext4Error.Wrap($"{Ext4lite.ErrVolumeExceedsMaxBytes.Message}: committed journal replays to {replayedBlocks} blocks, limit is {MaxBytes} bytes", Ext4lite.ErrVolumeExceedsMaxBytes);
        }
        err = Hf.Size(out long hostSize);
        if (err is not null)
        {
            return Ext4Error.HostError(err);
        }
        ulong limitBlocks = (ulong)Ext4lite.MaxGroupsConst * Ext4lite.BlocksPerGroup;
        if (HasMaxBytes)
        {
            limitBlocks = (ulong)MaxGroups * Ext4lite.BlocksPerGroup;
        }
        blocks = Math.Min(Math.Min(replayedBlocks, (ulong)(hostSize / Ext4lite.BlockSize)), limitBlocks);
        foreach (ReplayedTxn t in txns)
        {
            foreach (ReplayTag tag in t.Tags)
            {
                if (revoked.TryGetValue(tag.Blk, out uint rt) && rt >= t.Tid)
                {
                    continue;
                }
                if (tag.Blk >= blocks || j.Holds(tag.Blk))
                {
                    continue;
                }
                err = ReadLog(j, tag.LogPos, out byte[]? data);
                if (err is not null)
                {
                    return err;
                }
                if (tag.Escape)
                {
                    System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(data, Ext4lite.Jbd2Magic);
                }
                err = WriteMeta(data, (long)tag.Blk * Ext4lite.BlockSize);
                if (err is not null)
                {
                    return err;
                }
            }
        }
        err = Hf.Sync();
        if (err is not null)
        {
            return Ext4Error.HostError(err);
        }
        uint next = j.Super.Sequence;
        if (txns.Count > 0)
        {
            next = txns[^1].Tid + 1;
        }
        j.Super.Sequence = next;
        j.Super.Start = 0;
        j.Seq = next;
        err = WriteLog(j, 0, j.Super.Encode());
        if (err is not null)
        {
            return err;
        }
        err = Hf.Sync();
        if (err is not null)
        {
            return Ext4Error.HostError(err);
        }
        byte[] b0 = new byte[Ext4lite.BlockSize];
        err = Hf.ReadAt(b0, 0, out _);
        if (err is not null)
        {
            return Ext4Error.HostError(err);
        }
        b0.AsSpan(Ext4lite.SuperOffset, Ext4lite.SuperSize).CopyTo(Sb);
        return null;
    }

    /// <summary>Marks the log as in use and flushes. The caller holds FlushMu or owns the volume.</summary>
    public Ext4Error? StartSession()
    {
        Journal j = J!;
        j.Super.Start = j.Super.First;
        j.Super.Sequence = j.Seq;
        j.Head = j.Super.First;
        j.Logged.Clear();
        State &= unchecked((ushort)~Ext4lite.StateValid);
        SetSbU32(Ext4lite.SbFeatureIncompat, SbU32(Ext4lite.SbFeatureIncompat) | Ext4lite.IncompatRecover);
        SbDirty = true;
        byte[] b0 = new byte[Ext4lite.BlockSize];
        Mu.Lock();
        FillSuperLocked();
        Sb.CopyTo(b0.AsSpan(Ext4lite.SuperOffset));
        SbDirty = false;
        Mu.Unlock();
        Ext4Error? err = WriteLog(j, 0, j.Super.Encode());
        if (err is not null)
        {
            return err;
        }
        err = WriteMeta(b0, 0);
        if (err is not null)
        {
            return err;
        }
        return Ext4Error.HostError(Hf.Sync());
    }

    /// <summary>Flushes the home blocks and starts the log again. The caller holds FlushMu.</summary>
    public Ext4Error? ResetLog()
    {
        Journal j = J!;
        Ext4Error? err;
        if (j.Unsynced)
        {
            err = Hf.Sync();
            if (err is not null)
            {
                return Ext4Error.HostError(err);
            }
            j.Unsynced = false;
        }
        j.Super.Start = j.Super.First;
        j.Super.Sequence = j.Seq;
        err = WriteLog(j, 0, j.Super.Encode());
        if (err is not null)
        {
            return err;
        }
        err = Hf.Sync();
        if (err is not null)
        {
            return Ext4Error.HostError(err);
        }
        j.Head = j.Super.First;
        Mu.Lock();
        j.Logged.Clear();
        Mu.Unlock();
        return null;
    }

    /// <summary>
    /// Writes the images and the revoke records as one transaction and flushes
    /// the host file. With barrier, it first flushes the guest's file data.
    /// </summary>
    public Ext4Error? CommitTxn(List<BlockWrite> images, List<ulong> revokes, bool barrier)
    {
        Journal j = J!;
        uint need = Ext4lite.TxnBlocks(images.Count, revokes.Count);
        if (need > j.Super.Maxlen - j.Super.First)
        {
            return Ext4lite.ErrJournalTooBig;
        }
        Ext4Error? err;
        if (j.Head + need > j.Super.Maxlen)
        {
            err = ResetLog();
            if (err is not null)
            {
                return err;
            }
        }
        if (barrier)
        {
            err = Hf.Sync();
            if (err is not null)
            {
                return Ext4Error.HostError(err);
            }
            j.Unsynced = false;
        }
        JournalTxn txn = Ext4lite.EncodeTxn(j.Seq, FsUUID(), images, revokes, Now().Sec);
        err = WriteLog(j, j.Head, txn.Buf);
        if (err is not null)
        {
            return err;
        }
        err = Hf.Sync();
        if (err is not null)
        {
            return Ext4Error.HostError(err);
        }
        j.Unsynced = false;
        j.Head += txn.Blocks;
        j.Seq++;
        Mu.Lock();
        foreach (BlockWrite w in images)
        {
            j.Logged.Add(w.Blk);
        }
        Mu.Unlock();
        return null;
    }

    /// <summary>Empties the log after a final checkpoint. The caller holds FlushMu.</summary>
    public Ext4Error? EndSession(bool clean)
    {
        Journal j = J!;
        Ext4Error? err;
        if (j.Unsynced)
        {
            err = Hf.Sync();
            if (err is not null)
            {
                return Ext4Error.HostError(err);
            }
            j.Unsynced = false;
        }
        j.Super.Start = 0;
        j.Super.Sequence = j.Seq;
        err = WriteLog(j, 0, j.Super.Encode());
        if (err is not null)
        {
            return err;
        }
        byte[] b0 = new byte[Ext4lite.BlockSize];
        Mu.Lock();
        SetSbU32(Ext4lite.SbFeatureIncompat, SbU32(Ext4lite.SbFeatureIncompat) & ~Ext4lite.IncompatRecover);
        if (clean)
        {
            State |= Ext4lite.StateValid;
        }
        FillSuperLocked();
        Sb.CopyTo(b0.AsSpan(Ext4lite.SuperOffset));
        SbDirty = false;
        Mu.Unlock();
        err = WriteMeta(b0, 0);
        if (err is not null)
        {
            return err;
        }
        return Ext4Error.HostError(Hf.Sync());
    }

    /// <summary>Looks for a free run of journalBlocks blocks in group 0. The caller holds Mu.</summary>
    private bool FindJournalRunLocked(out ulong start)
    {
        start = 0;
        Group g = Groups[0];
        GroupBitmap? mask = g.AllocMask();
        uint off = 0;
        while (off < Ext4lite.BlocksPerGroup)
        {
            off = g.Blocks.FirstFree(off, mask);
            if (off >= Ext4lite.BlocksPerGroup)
            {
                return false;
            }
            uint n = g.Blocks.FreeRun(off, Ext4lite.JournalBlocks, mask);
            if (n >= Ext4lite.JournalBlocks)
            {
                start = off;
                return true;
            }
            off += Math.Max(n, 1);
        }
        return false;
    }

    /// <summary>
    /// Allocates the journal in group 0 and adds its inode, its superblock,
    /// and the fields of the volume superblock. ok is false when group 0 has
    /// no free run of the size of the journal.
    /// </summary>
    public Ext4Error? CreateJournal(bool zero, out bool ok)
    {
        ok = false;
        Mu.Lock();
        if (!FindJournalRunLocked(out ulong start))
        {
            Mu.Unlock();
            return null;
        }
        Ext4Error? err = EnsurePunchedBackingLocked(0, (uint)start, Ext4lite.JournalBlocks);
        if (err is not null)
        {
            Mu.Unlock();
            return err;
        }
        Group g = Groups[0];
        for (uint i = 0; i < Ext4lite.JournalBlocks; i++)
        {
            g.Blocks.Set((uint)start + i);
        }
        if (g.ReclaimPending is not null)
        {
            g.ReclaimPending.ClearRange((uint)start, Ext4lite.JournalBlocks);
            if (g.ReclaimPending.IsZero())
            {
                g.ReclaimPending = null;
            }
        }
        g.Desc.FreeBlocks -= Ext4lite.JournalBlocks;
        FreeBlocksTotal -= Ext4lite.JournalBlocks;
        g.Dirty = true;
        Mu.Unlock();
        if (zero)
        {
            byte[] zeros = new byte[1 << 20];
            for (long off = 0; off < Ext4lite.JournalBlocks * Ext4lite.BlockSize; off += zeros.Length)
            {
                err = WriteMeta(zeros, (long)start * Ext4lite.BlockSize + off);
                if (err is not null)
                {
                    return err;
                }
            }
        }
        var j = new Journal
        {
            Extents = [new Extent(0, Ext4lite.JournalBlocks, start)],
            Seq = 1,
        };
        j.Super = new JournalSuper
        {
            BlockType = Ext4lite.Jbd2BlockSuperV2,
            Maxlen = Ext4lite.JournalBlocks,
            First = 1,
            Sequence = 1,
            Compat = Ext4lite.Jbd2WrittenCompat,
            Incompat = Ext4lite.Jbd2WrittenIncompat,
            Uuid = FsUUID(),
        };
        err = WriteLog(j, 0, j.Super.Encode());
        if (err is not null)
        {
            return err;
        }
        J = j;
        var im = new InodeImage(Ext4lite.JournalIno);
        Span<byte> raw = im.Raw;
        uint t = Ext4lite.U32(Sb, Ext4lite.SbMkfsTime);
        ulong size = (ulong)Ext4lite.JournalBlocks * Ext4lite.BlockSize;
        Ext4lite.Put16(raw, Ext4lite.InMode, 0x8180 /* 0100600 */);
        Ext4lite.Put32(raw, Ext4lite.InSizeLo, (uint)size);
        Ext4lite.Put32(raw, Ext4lite.InSizeHi, (uint)(size >> 32));
        Ext4lite.Put32(raw, Ext4lite.InAtime, t);
        Ext4lite.Put32(raw, Ext4lite.InCtime, t);
        Ext4lite.Put32(raw, Ext4lite.InMtime, t);
        Ext4lite.Put16(raw, Ext4lite.InLinks, 1);
        Ext4lite.Put32(raw, Ext4lite.InBlocksLo, Ext4lite.JournalBlocks * (Ext4lite.BlockSize / 512));
        Ext4lite.Put32(raw, Ext4lite.InFlags, Ext4lite.FlagExtents);
        Ext4lite.Put16(raw, Ext4lite.InExtraSize, Ext4lite.ExtraIsize);
        Ext4lite.Put32(raw, Ext4lite.InCrtime, t);
        Span<byte> root = raw.Slice(Ext4lite.InBlock, Ext4lite.IBlockSize);
        Ext4lite.EncodeExtentHeader(root, 1, Ext4lite.RootExtents, 0);
        Ext4lite.EncodeExtent(root[Ext4lite.ExtHeaderSize..], j.Extents[0]);
        JournalInode = im;
        Mu.Lock();
        try
        {
            SetSbU32(Ext4lite.SbFeatureCompat, SbU32(Ext4lite.SbFeatureCompat) | Ext4lite.CompatHasJournal);
            SetSbU32(Ext4lite.SbJournalInum, Ext4lite.JournalIno);
            for (int i = 0; i < 15; i++)
            {
                SetSbU32(Ext4lite.SbJnlBlocks + 4 * i, Ext4lite.U32(raw, Ext4lite.InBlock + 4 * i));
            }
            SetSbU32(Ext4lite.SbJnlBlocks + 4 * 15, (uint)(size >> 32));
            SetSbU32(Ext4lite.SbJnlBlocks + 4 * 16, (uint)size);
            Sb[Ext4lite.SbJnlBackupType] = 1;
            SbDirty = true;
            PendingJournalInode = true;
            for (int gi = 0; gi < Groups.Count; gi++)
            {
                if (gi > 0 && Ext4lite.HasSuper((uint)gi))
                {
                    Groups[gi].NeedsBackup = true;
                }
            }
        }
        finally
        {
            Mu.Unlock();
        }
        ok = true;
        return null;
    }

    /// <summary>Unused helper that keeps CollectionsMarshal referenced for span access to extent lists.</summary>
    internal static ReadOnlySpan<Extent> AsSpan(List<Extent> l) => CollectionsMarshal.AsSpan(l);
}
