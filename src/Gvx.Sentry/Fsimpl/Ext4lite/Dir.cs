// Port of pkg/sentry/fsimpl/ext4lite/dir.go.
//
// A directory is a list of blocks of ext4_dir_entry_2 records. The directory
// has no hash tree: a lookup reads the whole directory once and then answers
// from a map. A record runs from its entry to the next live entry of the
// block, or to the end of the block. Removing an entry hands its bytes to the
// record in front of it, so no other entry moves, and the byte offset of an
// entry (its cookie) stays valid while the entry lives.

using Gvx.Errors;
using NameComparer = Gvx.Sentry.Fsimpl.Kernfs.NameComparer;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

/// <summary>One live entry of a directory (Go: dirEntry). Off is its byte offset in Blk.</summary>
internal sealed class DirEntry
{
    public ByteString Name;
    public uint Ino;
    public byte Ft;
    public int Off;
    public DirBlock Blk = null!;
}

/// <summary>One 4 KiB block of a directory (Go: dirBlock). Its entries are in offset order.</summary>
internal sealed class DirBlock
{
    public List<DirEntry> Entries = [];

    /// <summary>The sum of the record lengths that the live entries need.</summary>
    public int Used;

    public int Idx;
    public bool Dirty;

    /// <summary>
    /// Encodes the block. Each record runs to the offset of the next live
    /// entry; the bytes in front of the first entry form one empty record.
    /// </summary>
    public byte[] Image()
    {
        byte[] buf = new byte[Ext4lite.BlockSize];
        if (Entries.Count == 0)
        {
            Ext4lite.Put16(buf, 4, (ushort)Ext4lite.BlockSize);
            return buf;
        }
        int first = Entries[0].Off;
        if (first > 0)
        {
            Ext4lite.Put16(buf, 4, (ushort)first);
        }
        for (int i = 0; i < Entries.Count; i++)
        {
            DirEntry e = Entries[i];
            int end = i + 1 < Entries.Count ? Entries[i + 1].Off : Ext4lite.BlockSize;
            Ext4lite.Put32(buf, e.Off, e.Ino);
            Ext4lite.Put16(buf, e.Off + 4, (ushort)(end - e.Off));
            buf[e.Off + 6] = (byte)e.Name.Length;
            buf[e.Off + 7] = e.Ft;
            e.Name.Span.CopyTo(buf.AsSpan(e.Off + 8));
        }
        return buf;
    }

    /// <summary>Stores e at the first offset where its record fits, and reports whether the block had room.</summary>
    public bool Place(DirEntry e)
    {
        int need = Ext4lite.EntryLen(e.Name.Length);
        if (Ext4lite.BlockSize - Used < need)
        {
            return false;
        }
        int lead = Entries.Count > 0 ? Entries[0].Off : Ext4lite.BlockSize;
        if (lead >= need)
        {
            e.Off = 0;
            InsertAt(0, e);
            return true;
        }
        for (int i = 0; i < Entries.Count; i++)
        {
            DirEntry x = Entries[i];
            int end = i + 1 < Entries.Count ? Entries[i + 1].Off : Ext4lite.BlockSize;
            int at = x.Off + Ext4lite.EntryLen(x.Name.Length);
            if (end - at >= need)
            {
                e.Off = at;
                InsertAt(i + 1, e);
                return true;
            }
        }
        return false;
    }

    /// <summary>Puts e at position i of the live entries and sets the block of e.</summary>
    public void InsertAt(int i, DirEntry e)
    {
        e.Blk = this;
        Entries.Insert(i, e);
        Used += Ext4lite.EntryLen(e.Name.Length);
        Dirty = true;
    }

    /// <summary>Takes e out of the block; its record joins the record in front of it.</summary>
    public void Remove(DirEntry e)
    {
        int i = Entries.IndexOf(e);
        if (i < 0)
        {
            return;
        }
        Entries.RemoveAt(i);
        Used -= Ext4lite.EntryLen(e.Name.Length);
        Dirty = true;
    }

    public bool EmptyWithout(DirEntry e) => Entries.Count == 0 || Entries.Count == 1 && Entries[0] == e;
}

/// <summary>The in-memory form of a directory (Go: dirData).</summary>
internal sealed class DirData
{
    public List<DirBlock> Blocks = [];
    public Dictionary<ByteString, DirEntry> Index = new(NameComparer.Instance);

    /// <summary>The lowest block index that has at least minEntryLen bytes of free space.</summary>
    public int FirstFree;

    public bool Loaded;

    public bool TryGet(ReadOnlySpan<byte> name, out DirEntry? e) =>
        Index.GetAlternateLookup<ReadOnlySpan<byte>>().TryGetValue(name, out e);
}

/// <summary>One entry that a directory listing returns (Go: dirEnt). Next is the cookie of the entry after it.</summary>
internal record struct DirEnt(ByteString Name, uint Ino, byte Ft, ulong Next);

public static partial class Ext4lite
{
    internal const int MaxNameLen = 255;

    /// <summary>Caps a directory at 2^20 blocks, which is 4 GiB.</summary>
    internal const ulong MaxDirBlocks = 1 << 20;

    /// <summary>The record length of the shortest valid directory entry.</summary>
    internal const int MinEntryLen = 12;

    internal static readonly ByteString DotName = new("."u8);
    internal static readonly ByteString DotDotName = new(".."u8);

    /// <summary>The record length of an entry with a name of nameLen bytes.</summary>
    internal static int EntryLen(int nameLen) => RoundUp4(8 + nameLen);

    internal static Ext4Error? ValidName(ReadOnlySpan<byte> name)
    {
        if (name.Length == 0 || name.IndexOfAny((byte)'/', (byte)0) >= 0)
        {
            return L(Errno.EINVAL);
        }
        if (name.Length > MaxNameLen)
        {
            return L(Errno.ENAMETOOLONG);
        }
        return null;
    }

    /// <summary>Reports whether the sorted extent list maps every file block below nb.</summary>
    internal static bool MappedPrefix(List<Extent> list, ulong nb)
    {
        ulong next = 0;
        foreach (Extent e in list)
        {
            if (next >= nb)
            {
                break;
            }
            if (e.Lblk > next)
            {
                return false;
            }
            next = Math.Max(next, e.End());
        }
        return next >= nb;
    }

    /// <summary>Returns the blocks of the extents to the pool.</summary>
    internal static Ext4Error? FreeExtents(VolumeEngine v, List<Extent> list)
    {
        Ext4Error? errs = null;
        foreach (Extent f in list)
        {
            errs = Ext4Error.Join(errs, v.FreeBlocks(f.Pblk, f.N));
        }
        return errs;
    }
}

internal sealed partial class VolumeEngine
{
    /// <summary>Reports whether the bitmap marks the n data blocks from start as used.</summary>
    public bool BlocksAllocated(ulong start, uint n)
    {
        Mu.Lock();
        try
        {
            ulong blocks = BlocksCountLocked();
            for (uint i = 0; i < n; i++)
            {
                ulong b = start + i;
                if (!Ext4lite.IsValidDataBlock(b, blocks) || !Groups[(int)(b / Ext4lite.BlocksPerGroup)].Blocks.Test((uint)(b % Ext4lite.BlocksPerGroup)))
                {
                    return false;
                }
            }
            return true;
        }
        finally
        {
            Mu.Unlock();
        }
    }
}

internal sealed partial class Node
{
    /// <summary>The number of file blocks that the extents map.</summary>
    public ulong MappedBlocks()
    {
        ulong total = 0;
        foreach (Extent e in Exts)
        {
            total += e.N;
        }
        return total;
    }

    /// <summary>Reads the blocks of the directory. The caller holds Mu for writing.</summary>
    public Ext4Error? LoadDirLocked()
    {
        DirData? d = Dir;
        if (d is null)
        {
            return Ext4lite.L(Errno.ENOTDIR);
        }
        if (d.Loaded)
        {
            return null;
        }
        ulong nb = Size / Ext4lite.BlockSize;
        var blocks = new List<DirBlock>((int)Math.Min(nb, MappedBlocks()));
        var index = new Dictionary<ByteString, DirEntry>(NameComparer.Instance);
        byte[] buf = new byte[Ext4lite.BlockSize];
        for (uint lb = 0; lb < nb; lb++)
        {
            if (!PhysBlock(lb, out ulong phys))
            {
                return Ext4lite.Corrupt($"directory inode {Ino} has a hole at block {lb}");
            }
            Ext4Error? err = V.Hf.ReadAt(buf, (long)phys * Ext4lite.BlockSize, out _);
            if (err is not null)
            {
                return Ext4Error.HostError(err);
            }
            err = ParseDirBlock(buf, lb == 0, index, out DirBlock? blk);
            if (err is not null)
            {
                return err;
            }
            blk!.Idx = (int)lb;
            blocks.Add(blk);
        }
        d.Blocks = blocks;
        d.Index = index;
        d.Loaded = true;
        return null;
    }

    /// <summary>Decodes one block and adds its live entries to index.</summary>
    public Ext4Error? ParseDirBlock(ReadOnlySpan<byte> buf, bool first, Dictionary<ByteString, DirEntry> index, out DirBlock? result)
    {
        result = null;
        var b = new DirBlock();
        uint inodes = V.NumGroups() * Ext4lite.InodesPerGroup;
        var alt = index.GetAlternateLookup<ReadOnlySpan<byte>>();
        for (int off = 0; off < Ext4lite.BlockSize;)
        {
            if (off + 8 > Ext4lite.BlockSize)
            {
                return Ext4lite.Corrupt($"directory inode {Ino} record at offset {off} overruns the block");
            }
            uint ino = Ext4lite.U32(buf, off);
            int rec = Ext4lite.U16(buf, off + 4);
            int nameLen = buf[off + 6];
            byte ft = buf[off + 7];
            if (rec < 8 || rec % 4 != 0 || off + rec > Ext4lite.BlockSize || 8 + nameLen > rec)
            {
                return Ext4lite.Corrupt($"directory inode {Ino} record at offset {off} has the length {rec}");
            }
            if (ino != 0)
            {
                if (ino > inodes || (ino < Ext4lite.FirstIno && ino != Ext4lite.RootIno))
                {
                    if (V.FsckMode)
                    {
                        b.Dirty = true;
                        off += rec;
                        continue;
                    }
                    return Ext4lite.Corrupt($"directory inode {Ino} entry names inode {ino}");
                }
                ReadOnlySpan<byte> name = buf.Slice(off + 8, nameLen);
                if (nameLen == 0 || name.IndexOfAny((byte)'/', (byte)0) >= 0)
                {
                    if (V.FsckMode)
                    {
                        b.Dirty = true;
                        off += rec;
                        continue;
                    }
                    return Ext4lite.Corrupt($"directory inode {Ino} has an entry with the name {GoText.Quote(name)}");
                }
                if (alt.ContainsKey(name))
                {
                    if (V.FsckMode)
                    {
                        b.Dirty = true;
                        off += rec;
                        continue;
                    }
                    return Ext4lite.Corrupt($"directory inode {Ino} lists {GoText.Quote(name)} twice");
                }
                var e = new DirEntry { Name = new ByteString(name), Ino = ino, Ft = ft, Off = off, Blk = b };
                b.Entries.Add(e);
                b.Used += Ext4lite.EntryLen(nameLen);
                index[e.Name] = e;
            }
            off += rec;
        }
        if (first)
        {
            if (b.Entries.Count < 2 || b.Entries[0].Name != Ext4lite.DotName || b.Entries[0].Ino != Ino || b.Entries[1].Name != Ext4lite.DotDotName)
            {
                return Ext4lite.Corrupt($"directory inode {Ino} lacks the entries . and ..");
            }
        }
        result = b;
        return null;
    }

    /// <summary>The images of the dirty directory blocks.</summary>
    public List<BlockWrite> DirBlockImagesLocked()
    {
        var output = new List<BlockWrite>();
        for (int lb = 0; lb < Dir!.Blocks.Count; lb++)
        {
            DirBlock b = Dir.Blocks[lb];
            if (!b.Dirty)
            {
                continue;
            }
            if (!PhysBlock((uint)lb, out ulong phys))
            {
                continue;
            }
            output.Add(new BlockWrite(phys, b.Image()));
            b.Dirty = false;
        }
        return output;
    }

    /// <summary>Gives a new directory its first block with the entries . and ..</summary>
    public Ext4Error? InitDir(uint parent) => InitDirPolicy(parent, AllocPolicy.ReuseHeld);

    public Ext4Error? InitDirPolicy(uint parent, AllocPolicy policy)
    {
        Mu.Lock();
        try
        {
            Ext4Error? err = V.AllocBlocksPolicy(0, 1, policy, out ulong blk, out _);
            if (err is not null)
            {
                return err;
            }
            err = SetExtentsPolicyLocked([new Extent(0, 1, blk)], policy);
            if (err is not null)
            {
                _ = V.FreeBlocks(blk, 1);
                return err;
            }
            Nblocks++;
            Size = Ext4lite.BlockSize;
            var b = new DirBlock { Dirty = true };
            var self = new DirEntry { Name = Ext4lite.DotName, Ino = Ino, Ft = Ext4lite.FtDir, Off = 0, Blk = b };
            var up = new DirEntry { Name = Ext4lite.DotDotName, Ino = parent, Ft = Ext4lite.FtDir, Off = Ext4lite.EntryLen(1), Blk = b };
            b.Entries = [self, up];
            b.Used = Ext4lite.EntryLen(1) + Ext4lite.EntryLen(2);
            var d = new DirData { Blocks = [b], Loaded = true };
            d.Index[Ext4lite.DotName] = self;
            d.Index[Ext4lite.DotDotName] = up;
            Dir = d;
            MarkDirtyLocked();
            return null;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>The inode and the file type that name has in the directory.</summary>
    public Ext4Error? Lookup(ReadOnlySpan<byte> name, out uint ino, out byte ft)
    {
        ino = 0;
        ft = 0;
        Mu.Lock();
        try
        {
            if (!IsDir())
            {
                return Ext4lite.L(Errno.ENOTDIR);
            }
            Ext4Error? err = LoadDirLocked();
            if (err is not null)
            {
                return err;
            }
            if (!Dir!.TryGet(name, out DirEntry? e))
            {
                return Ext4lite.L(Errno.ENOENT);
            }
            ino = e!.Ino;
            ft = e.Ft;
            return null;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Adds name for inode ino. It returns EEXIST when name exists.</summary>
    public Ext4Error? AddEntry(ByteString name, uint ino, byte ft) => AddEntryPolicy(name, ino, ft, AllocPolicy.ReuseHeld);

    public Ext4Error? AddEntryPolicy(ByteString name, uint ino, byte ft, AllocPolicy policy)
    {
        Ext4Error? err = Ext4lite.ValidName(name.Span);
        if (err is not null)
        {
            return err;
        }
        Mu.Lock();
        try
        {
            if (!IsDir())
            {
                return Ext4lite.L(Errno.ENOTDIR);
            }
            err = LoadDirLocked();
            if (err is not null)
            {
                return err;
            }
            DirData d = Dir!;
            if (d.Index.ContainsKey(name))
            {
                return Ext4lite.L(Errno.EEXIST);
            }
            var e = new DirEntry { Name = name, Ino = ino, Ft = ft };
            bool placed = false;
            for (int i = d.FirstFree; i < d.Blocks.Count; i++)
            {
                DirBlock b = d.Blocks[i];
                if (i == d.FirstFree && Ext4lite.BlockSize - b.Used < Ext4lite.MinEntryLen)
                {
                    d.FirstFree = i + 1;
                    continue;
                }
                if (b.Place(e))
                {
                    placed = true;
                    if (i == d.FirstFree && Ext4lite.BlockSize - b.Used < Ext4lite.MinEntryLen)
                    {
                        d.FirstFree = i + 1;
                    }
                    break;
                }
            }
            if (!placed)
            {
                err = AppendDirBlockLocked(policy, out DirBlock? nb);
                if (err is not null)
                {
                    return err;
                }
                if (!nb!.Place(e))
                {
                    return Ext4lite.Corrupt($"directory inode {Ino}: an empty block has no room for {GoText.Quote(name.Span)}");
                }
            }
            d.Index[name] = e;
            MarkDirtyLocked();
            return null;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Adds one empty block at the end of the directory.</summary>
    private Ext4Error? AppendDirBlockLocked(AllocPolicy policy, out DirBlock? b)
    {
        b = null;
        if ((ulong)Dir!.Blocks.Count >= Ext4lite.MaxDirBlocks)
        {
            return Ext4lite.L(Errno.ENOSPC);
        }
        ulong goal = 0;
        if (Exts.Count > 0)
        {
            goal = Exts[^1].Pend();
        }
        Ext4Error? err = V.AllocBlocksPolicy(goal, 1, policy, out ulong phys, out _);
        if (err is not null)
        {
            return err;
        }
        uint lb = (uint)(Size / Ext4lite.BlockSize);
        err = SetExtentsPolicyLocked(Ext4lite.InsertMapping(Exts, new Extent(lb, 1, phys)), policy);
        if (err is not null)
        {
            _ = V.FreeBlocks(phys, 1);
            return err;
        }
        Nblocks++;
        Size += Ext4lite.BlockSize;
        b = new DirBlock { Idx = Dir.Blocks.Count, Dirty = true };
        Dir.Blocks.Add(b);
        return null;
    }

    /// <summary>
    /// Removes name from the directory. The blocks that the removal empties
    /// leave the end of the directory first, because that step can fail.
    /// </summary>
    public Ext4Error? RemoveEntry(ReadOnlySpan<byte> name)
    {
        Mu.Lock();
        try
        {
            if (!IsDir())
            {
                return Ext4lite.L(Errno.ENOTDIR);
            }
            Ext4Error? err = LoadDirLocked();
            if (err is not null)
            {
                return err;
            }
            DirData d = Dir!;
            if (!d.TryGet(name, out DirEntry? e) || name.SequenceEqual("."u8) || name.SequenceEqual(".."u8))
            {
                return Ext4lite.L(Errno.ENOENT);
            }
            int keep = d.Blocks.Count;
            while (keep > 1 && d.Blocks[keep - 1].EmptyWithout(e!))
            {
                keep--;
            }
            List<Extent>? freed = null;
            if (keep < d.Blocks.Count)
            {
                err = DropTailLocked(keep, out freed);
                if (err is not null)
                {
                    return err;
                }
            }
            e!.Blk.Remove(e);
            if (e.Blk.Idx < d.Blocks.Count && e.Blk.Idx < d.FirstFree && Ext4lite.BlockSize - e.Blk.Used >= Ext4lite.MinEntryLen)
            {
                d.FirstFree = e.Blk.Idx;
            }
            d.Index.Remove(e.Name);
            MarkDirtyLocked();
            return freed is null ? null : Ext4lite.FreeExtents(V, freed);
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Drops the directory blocks from index keep on. It changes nothing on error.</summary>
    private Ext4Error? DropTailLocked(int keep, out List<Extent>? freedOut)
    {
        freedOut = null;
        (List<Extent> list, List<Extent> freed) = Ext4lite.RemoveRange(Exts, (uint)keep, Ext4lite.MaxLogicalBlock);
        foreach (Extent f in freed)
        {
            if (!V.BlocksAllocated(f.Pblk, f.N))
            {
                return Ext4lite.Corrupt($"directory inode {Ino} maps blocks {f.Pblk}+{f.N} that the bitmap does not hold");
            }
        }
        Ext4Error? err = SetExtentsLocked(list);
        if (err is not null)
        {
            return err;
        }
        Dir!.Blocks.RemoveRange(keep, Dir.Blocks.Count - keep);
        if (Dir.FirstFree > keep)
        {
            Dir.FirstFree = keep;
        }
        Size = (ulong)keep * Ext4lite.BlockSize;
        foreach (Extent f in freed)
        {
            Nblocks -= f.N;
        }
        freedOut = freed;
        return null;
    }

    /// <summary>Points the existing entry name at another inode.</summary>
    public Ext4Error? ReplaceEntry(ReadOnlySpan<byte> name, uint ino, byte ft)
    {
        Mu.Lock();
        try
        {
            Ext4Error? err = LoadDirLocked();
            if (err is not null)
            {
                return err;
            }
            if (!Dir!.TryGet(name, out DirEntry? e))
            {
                return Ext4lite.L(Errno.ENOENT);
            }
            e!.Ino = ino;
            e.Ft = ft;
            e.Blk.Dirty = true;
            MarkDirtyLocked();
            return null;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    public Ext4Error? SetParent(uint parent) => ReplaceEntry(".."u8, parent, Ext4lite.FtDir);

    /// <summary>
    /// Lists the live entries whose cookies are at or after pos, in directory
    /// order. Each entry carries the cookie of the entry after it.
    /// </summary>
    public Ext4Error? EntriesFrom(ulong pos, out List<DirEnt>? result)
    {
        result = null;
        Mu.Lock();
        try
        {
            if (!IsDir())
            {
                return Ext4lite.L(Errno.ENOTDIR);
            }
            Ext4Error? err = LoadDirLocked();
            if (err is not null)
            {
                return err;
            }
            var output = new List<DirEnt>();
            bool appended = false;
            for (int bi = 0; bi < Dir!.Blocks.Count; bi++)
            {
                ulong bas = (ulong)bi * Ext4lite.BlockSize;
                foreach (DirEntry e in Dir.Blocks[bi].Entries)
                {
                    ulong at = bas + (ulong)e.Off;
                    if (appended)
                    {
                        output[^1] = output[^1] with { Next = at };
                    }
                    appended = at >= pos;
                    if (appended)
                    {
                        output.Add(new DirEnt(e.Name, e.Ino, e.Ft, 0));
                    }
                }
            }
            if (appended)
            {
                output[^1] = output[^1] with { Next = Size };
            }
            result = output;
            return null;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Reports whether the directory holds only . and ..</summary>
    public Ext4Error? IsEmptyDir(out bool empty)
    {
        empty = false;
        Mu.Lock();
        try
        {
            Ext4Error? err = LoadDirLocked();
            if (err is not null)
            {
                return err;
            }
            empty = Dir!.Index.Count == 2;
            return null;
        }
        finally
        {
            Mu.Unlock();
        }
    }
}
