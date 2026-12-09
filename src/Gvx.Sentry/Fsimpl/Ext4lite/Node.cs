// Port of pkg/sentry/fsimpl/ext4lite/node.go.

using Gvx.Errors;
using Gvx.Sync;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

/// <summary>The image of one inode for the inode table (Go: inodeImage).</summary>
internal struct InodeImage
{
    public uint Ino;
    public byte[] Raw;

    public InodeImage(uint ino)
    {
        Ino = ino;
        Raw = new byte[Ext4lite.InodeSize];
    }
}

/// <summary>One extent leaf block (Go: leafBlock). Cnt is the number of extents it holds.</summary>
internal record struct LeafBlock(ulong Blk, int Cnt);

/// <summary>One index block (Go: indexBlock). Cnt is the number of child blocks it names.</summary>
internal record struct IndexBlock(ulong Blk, int Cnt);

/// <summary>
/// The in-memory copy of one inode (Go: node). The volume keeps one node for
/// each inode number in use. The fields below Mu are protected by Mu.
/// </summary>
internal sealed partial class Node
{
    public readonly VolumeEngine V;
    public readonly uint Ino;

    /// <summary>Counts the holders of the node. The volume protects it with NodeMu.</summary>
    public int Refs;

    public RWMutex Mu;

    public ushort Mode;
    public uint Uid;
    public uint Gid;
    public uint Links;
    public uint Flags;
    public ulong Size;
    public Tstamp Atime;
    public Tstamp Mtime;
    public Tstamp Ctime;

    /// <summary>The creation time.</summary>
    public Tstamp Crtime;

    public uint Dtime;
    public uint Gen;
    public uint Rdev;

    /// <summary>The content while Flags has FlagInlineData.</summary>
    public byte[]? Inline;

    /// <summary>The file blocks that hold data. A block no extent covers is a hole.</summary>
    public List<Extent> Exts = [];

    /// <summary>The extent leaf blocks in order.</summary>
    public List<LeafBlock> Leaves = [];

    /// <summary>The index blocks of a tree of depth 2 or more in level order.</summary>
    public List<IndexBlock> Ixs = [];

    /// <summary>The index blocks grouped by on-disk eh_depth (1..depth-1).</summary>
    public List<List<IndexBlock>> IxLevels = [];

    /// <summary>The blocks that the inode owns: data, leaves, and the xattr block.</summary>
    public ulong Nblocks;

    public DirData? Dir;
    public XattrData? Xa;

    /// <summary>The block of the xattr block, or 0.</summary>
    public ulong FileACL;

    /// <summary>The refcount write that this node owes for a shared xattr block it gave up.</summary>
    public XattrRelease? XattrRelease;

    public bool DirtyInode;
    public bool DirtyLeaf;
    public bool DirtyXattr;
    public bool Deleted;

    /// <summary>True while the node is in the orphan list; Dtime then holds the next inode.</summary>
    public bool Orphan;

    public Node(VolumeEngine v, uint ino)
    {
        V = v;
        Ino = ino;
    }

    public int InlineLen => Inline?.Length ?? 0;

    public bool IsDir() => (Mode & Ext4lite.ModeTypeMask) == Ext4lite.ModeDir;

    public bool IsRegular() => (Mode & Ext4lite.ModeTypeMask) == Ext4lite.ModeRegular;

    public bool IsSymlink() => (Mode & Ext4lite.ModeTypeMask) == Ext4lite.ModeSymlink;

    /// <summary>Reports whether the node type stores bytes in blocks or inline.</summary>
    public bool HasContent() => IsRegular() || IsSymlink() || IsDir();

    public byte FileType() => Ext4lite.FileTypeOfMode(Mode);

    /// <summary>Registers the inode for the next flush. The caller holds Mu for writing.</summary>
    public void MarkDirtyLocked()
    {
        DirtyInode = true;
        V.MarkDirty(this);
    }

    /// <summary>Makes the next flush write every block of the node again.</summary>
    public void MarkAllDirty()
    {
        Mu.Lock();
        try
        {
            DirtyInode = true;
            DirtyLeaf = true;
            DirtyXattr = true;
            if (Dir is not null)
            {
                foreach (DirBlock b in Dir.Blocks)
                {
                    b.Dirty = true;
                }
            }
            V.MarkDirty(this);
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Frees the blocks and the inode of an unlinked node. The caller holds Mu.</summary>
    public Ext4Error? DestroyLocked()
    {
        Ext4Error? errs = FreeAllBlocksLocked();
        if (FileACL != 0)
        {
            Ext4Error? err = DropXattrBlockLocked();
            if (err is not null && errs is null)
            {
                errs = err;
            }
            FileACL = 0;
        }
        Ext4Error? ierr = V.FreeInode(Ino, IsDir());
        if (ierr is not null && errs is null)
        {
            errs = ierr;
        }
        Deleted = true;
        Orphan = false;
        Nblocks = 0;
        Inline = null;
        Exts = [];
        Leaves = [];
        Ixs = [];
        IxLevels = [];
        Dir = null;
        Xa = null;
        MarkDirtyLocked();
        return errs;
    }

    /// <summary>
    /// Checks the size against the type. A directory must be covered by its
    /// extents. The check runs after the content is parsed.
    /// </summary>
    public Ext4Error? ValidateSize()
    {
        if (IsRegular())
        {
            if (Size > Ext4lite.MaxFileSize)
            {
                return Ext4lite.Corrupt($"regular inode {Ino} has the size {Size}");
            }
        }
        else if (IsSymlink())
        {
            if (Size == 0 || Size > Ext4lite.MaxSymlinkTarget)
            {
                return Ext4lite.Corrupt($"symlink inode {Ino} has the size {Size}");
            }
        }
        else if (IsDir())
        {
            ulong blocks = Size / Ext4lite.BlockSize;
            if (Size == 0 || Size % Ext4lite.BlockSize != 0 || (Flags & Ext4lite.FlagExtents) == 0 || blocks > Ext4lite.MaxDirBlocks || !Ext4lite.MappedPrefix(Exts, blocks))
            {
                return Ext4lite.Corrupt($"directory inode {Ino} has the size {Size} or a bad format");
            }
        }
        return null;
    }

    /// <summary>Reports whether the node is a symlink short enough for a fast symlink.</summary>
    public bool FastSymlink() => IsSymlink() && (Flags & Ext4lite.FlagInlineData) != 0 && InlineLen > 0 && InlineLen < Ext4lite.IBlockSize;

    /// <summary>Reads i_block as inline content or as an extent tree.</summary>
    public Ext4Error? ParseContent(ReadOnlySpan<byte> raw)
    {
        Ext4Error? err;
        if (IsSymlink() && (Flags & (Ext4lite.FlagInlineData | Ext4lite.FlagExtents)) == 0)
        {
            if (Size == 0 || Size >= Ext4lite.IBlockSize)
            {
                return Ext4lite.Corrupt($"fast symlink inode {Ino} has a bad target size");
            }
            int size = (int)Size;
            if (raw[Ext4lite.InBlock + size] != 0 || raw.Slice(Ext4lite.InBlock, size).IndexOf((byte)0) >= 0)
            {
                return Ext4lite.Corrupt($"fast symlink inode {Ino} has a bad target");
            }
            err = IbodyData(raw, out _);
            if (err is not null)
            {
                return err;
            }
            Flags |= Ext4lite.FlagInlineData;
            Inline = raw.Slice(Ext4lite.InBlock, size).ToArray();
            return null;
        }
        if ((Flags & Ext4lite.FlagInlineData) != 0)
        {
            if ((Flags & Ext4lite.FlagExtents) != 0)
            {
                return Ext4lite.Corrupt($"inode {Ino} has both the inline and the extent flag");
            }
            if (IsDir())
            {
                return Ext4lite.Corrupt($"directory inode {Ino} stores its content inline");
            }
            return ParseInline(raw);
        }
        if ((Flags & Ext4lite.FlagExtents) != 0)
        {
            err = IbodyData(raw, out _);
            if (err is not null)
            {
                return err;
            }
            return ParseExtents(raw);
        }
        return Ext4lite.Corrupt($"inode {Ino} has neither the inline nor the extent flag");
    }

    /// <summary>Returns the inode image. The caller holds Mu.</summary>
    public InodeImage SerializeLocked()
    {
        var im = new InodeImage(Ino);
        if (Deleted)
        {
            return im;
        }
        Span<byte> raw = im.Raw;
        Ext4lite.Put16(raw, Ext4lite.InMode, Mode);
        Ext4lite.Put16(raw, Ext4lite.InUID, (ushort)Uid);
        Ext4lite.Put16(raw, Ext4lite.InUIDHi, (ushort)(Uid >> 16));
        Ext4lite.Put16(raw, Ext4lite.InGID, (ushort)Gid);
        Ext4lite.Put16(raw, Ext4lite.InGIDHi, (ushort)(Gid >> 16));
        Ext4lite.Put32(raw, Ext4lite.InSizeLo, (uint)Size);
        Ext4lite.Put32(raw, Ext4lite.InSizeHi, (uint)(Size >> 32));
        Ext4lite.Put16(raw, Ext4lite.InLinks, (ushort)Links);
        ulong sectors = Nblocks * (Ext4lite.BlockSize / 512);
        Ext4lite.Put32(raw, Ext4lite.InBlocksLo, (uint)sectors);
        Ext4lite.Put16(raw, Ext4lite.InBlocksHi, (ushort)(sectors >> 32));
        uint flags = Flags;
        if (FastSymlink())
        {
            flags &= ~Ext4lite.FlagInlineData;
        }
        Ext4lite.Put32(raw, Ext4lite.InFlags, flags);
        Ext4lite.Put32(raw, Ext4lite.InGen, Gen);
        Ext4lite.Put32(raw, Ext4lite.InFileACLLo, (uint)FileACL);
        Ext4lite.Put16(raw, Ext4lite.InFileACLHi, (ushort)(FileACL >> 32));
        uint dtime = Dtime;
        if (Links == 0 && dtime == 0 && !Orphan)
        {
            // e2fsck expects a deletion time on an inode that no directory names.
            dtime = (uint)V.Now().Sec;
        }
        Ext4lite.Put32(raw, Ext4lite.InDtime, dtime);
        Ext4lite.Put16(raw, Ext4lite.InExtraSize, Ext4lite.ExtraIsize);
        (uint at, uint ae) = Ext4lite.EncodeTime(Atime);
        (uint ct, uint ce) = Ext4lite.EncodeTime(Ctime);
        (uint mt, uint me) = Ext4lite.EncodeTime(Mtime);
        (uint cr, uint cre) = Ext4lite.EncodeTime(Crtime);
        Ext4lite.Put32(raw, Ext4lite.InAtime, at);
        Ext4lite.Put32(raw, Ext4lite.InAtimeEx, ae);
        Ext4lite.Put32(raw, Ext4lite.InCtime, ct);
        Ext4lite.Put32(raw, Ext4lite.InCtimeEx, ce);
        Ext4lite.Put32(raw, Ext4lite.InMtime, mt);
        Ext4lite.Put32(raw, Ext4lite.InMtimeEx, me);
        Ext4lite.Put32(raw, Ext4lite.InCrtime, cr);
        Ext4lite.Put32(raw, Ext4lite.InCrtimeEx, cre);
        switch (Mode & Ext4lite.ModeTypeMask)
        {
            case Ext4lite.ModeChar:
            case Ext4lite.ModeBlock:
                uint major = Rdev >> 8 & 0xFFF;
                uint minor = Rdev & 0xFF | Rdev >> 12 & 0xFFF00;
                if (major < 256 && minor < 256)
                {
                    Ext4lite.Put32(raw, Ext4lite.InBlock, major << 8 | minor);
                }
                else
                {
                    Ext4lite.Put32(raw, Ext4lite.InBlock + 4, Rdev);
                }
                break;
            default:
                if (FastSymlink())
                {
                    Inline.AsSpan().CopyTo(raw.Slice(Ext4lite.InBlock, Ext4lite.IBlockSize));
                }
                else if ((Flags & Ext4lite.FlagInlineData) != 0)
                {
                    SerializeInline(raw);
                }
                else if ((Flags & Ext4lite.FlagExtents) != 0)
                {
                    SerializeExtents(raw.Slice(Ext4lite.InBlock, Ext4lite.IBlockSize));
                }
                break;
        }
        EncodeBodyXattrsLocked(raw);
        return im;
    }

    /// <summary>Adds the images of the node to the plan and clears the dirty flags. It takes Mu.</summary>
    public void Snapshot(FlushPlan p)
    {
        Mu.Lock();
        try
        {
            if (!DirtyInode && !DirtyLeaf && !DirtyXattr && !HasDirtyDirBlocks())
            {
                return;
            }
            EmitReleasedBlockLocked(p);
            if (Deleted)
            {
                p.Inodes.Add(new InodeImage(Ino));
                DirtyInode = false;
                DirtyLeaf = false;
                DirtyXattr = false;
                return;
            }
            if (DirtyLeaf)
            {
                p.Leaves.AddRange(LeafImagesLocked());
                DirtyLeaf = false;
            }
            if (DirtyXattr)
            {
                if (XattrBlockImageLocked(out BlockWrite w))
                {
                    p.Leaves.Add(w);
                }
                DirtyXattr = false;
            }
            p.Inodes.Add(SerializeLocked());
            DirtyInode = false;
            if (Dir is not null)
            {
                p.Dirs.AddRange(DirBlockImagesLocked());
            }
        }
        finally
        {
            Mu.Unlock();
        }
    }

    public bool HasDirtyDirBlocks()
    {
        if (Dir is null)
        {
            return false;
        }
        foreach (DirBlock b in Dir.Blocks)
        {
            if (b.Dirty)
            {
                return true;
            }
        }
        return false;
    }
}

public static partial class Ext4lite
{
    /// <summary>The seconds field and the extra field of an inode time.</summary>
    internal static (uint Lo, uint Extra) EncodeTime(Tstamp t)
    {
        uint epoch = (uint)((t.Sec - (int)t.Sec) >> 32) & 3;
        return ((uint)t.Sec, t.Nsec << 2 | epoch);
    }

    /// <summary>The largest valid nanosecond count of a timestamp.</summary>
    internal const uint MaxNsec = 999_999_999;

    /// <summary>The time of an inode time field; the nanoseconds are clamped.</summary>
    internal static Tstamp DecodeTime(uint lo, uint extra) => new((int)lo + ((long)(extra & 3) << 32), Math.Min(extra >> 2, MaxNsec));

    internal static byte FileTypeOfMode(ushort mode) => (ushort)(mode & ModeTypeMask) switch
    {
        ModeRegular => FtRegular,
        ModeDir => FtDir,
        ModeChar => FtChar,
        ModeBlock => FtBlock,
        ModeFIFO => FtFIFO,
        ModeSocket => FtSocket,
        ModeSymlink => FtSymlink,
        _ => FtUnknown,
    };

    /// <summary>The largest content that the inode holds without a block.</summary>
    internal const int MaxInline = IBlockSize + IbodySize - 4 - InlineXattrEntry - 4;

    internal static readonly Ext4Error ErrNotDir = L(Errno.ENOTDIR);
}

internal sealed partial class VolumeEngine
{
    /// <summary>Returns the node of inode ino and adds a reference. The caller calls PutNode once.</summary>
    public Ext4Error? GetNode(uint ino, out Node? n)
    {
        lock (NodeMu)
        {
            if (Nodes.TryGetValue(ino, out n))
            {
                n.Refs++;
                return null;
            }
        }
        Ext4Error? err = LoadNode(ino, out Node? loaded);
        if (err is not null)
        {
            n = null;
            return err;
        }
        lock (NodeMu)
        {
            if (Nodes.TryGetValue(ino, out Node? existing))
            {
                existing.Refs++;
                n = existing;
                return null;
            }
            loaded!.Refs = 1;
            Nodes[ino] = loaded;
            n = loaded;
            return null;
        }
    }

    /// <summary>Drops a reference. The last reference of an unlinked node frees its storage.</summary>
    public void PutNode(Node n)
    {
        bool last;
        lock (NodeMu)
        {
            n.Refs--;
            last = n.Refs == 0;
        }
        if (!last)
        {
            return;
        }
        Mu.Lock();
        bool saved = SavedForCheckpoint;
        Mu.Unlock();
        if (saved)
        {
            Evict(n);
            return;
        }
        Gate.EnterInner();
        try
        {
            n.Mu.Lock();
            bool unlinked = n.Links == 0 && !n.Deleted;
            if (unlinked)
            {
                _ = n.DestroyLocked();
            }
            bool dirty = n.DirtyInode || n.DirtyLeaf || n.DirtyXattr;
            n.Mu.Unlock();
            if (!dirty)
            {
                Evict(n);
            }
        }
        finally
        {
            Gate.Exit();
        }
    }

    /// <summary>Removes an idle clean node from the cache.</summary>
    public void Evict(Node n)
    {
        lock (NodeMu)
        {
            if (n.Refs == 0 && Nodes.TryGetValue(n.Ino, out Node? cur) && cur == n)
            {
                Nodes.Remove(n.Ino);
            }
        }
    }

    /// <summary>Drops a reference that RebindNode added without destroying the node.</summary>
    public void UnrebindNode(Node n)
    {
        lock (NodeMu)
        {
            n.Refs--;
            if (n.Refs <= 0 && Nodes.TryGetValue(n.Ino, out Node? cur) && cur == n)
            {
                Nodes.Remove(n.Ino);
            }
        }
    }

    /// <summary>Removes every idle node that the last flush wrote.</summary>
    public void EvictIdle(List<Node> nodes)
    {
        foreach (Node n in nodes)
        {
            n.Mu.RLock();
            bool dirty = n.DirtyInode || n.DirtyLeaf || n.DirtyXattr;
            n.Mu.RUnlock();
            if (!dirty)
            {
                Evict(n);
            }
        }
    }

    /// <summary>Allocates an inode and returns an unlinked node with one reference.</summary>
    public Ext4Error? NewNode(ushort mode, uint uid, uint gid, uint rdev, Tstamp now, out Node? n) =>
        NewNodePolicy(mode, uid, gid, rdev, now, AllocPolicy.ReuseHeld, out n);

    public Ext4Error? NewNodePolicy(ushort mode, uint uid, uint gid, uint rdev, Tstamp now, AllocPolicy policy, out Node? n)
    {
        n = null;
        bool isDir = (mode & Ext4lite.ModeTypeMask) == Ext4lite.ModeDir;
        Ext4Error? err = AllocInodePolicy(isDir, policy, out uint ino);
        if (err is not null)
        {
            return err;
        }
        var nn = new Node(this, ino)
        {
            Mode = mode,
            Uid = uid,
            Gid = gid,
            Rdev = rdev,
            Atime = now,
            Mtime = now,
            Ctime = now,
            Crtime = now,
            Gen = now.Nsec ^ ino * 2654435761,
        };
        if (isDir)
        {
            nn.Flags = Ext4lite.FlagExtents;
            nn.Dir = new DirData();
        }
        else if (nn.IsRegular() || nn.IsSymlink())
        {
            nn.Flags = Ext4lite.FlagInlineData;
        }
        nn.Refs = 1;
        lock (NodeMu)
        {
            Nodes[ino] = nn;
        }
        nn.Mu.Lock();
        nn.MarkDirtyLocked();
        nn.Mu.Unlock();
        n = nn;
        return null;
    }

    /// <summary>Reads inode ino from the inode table and checks it.</summary>
    public Ext4Error? LoadNode(uint ino, out Node? n)
    {
        n = null;
        Mu.Lock();
        uint groups = (uint)Groups.Count;
        if (ino < 1 || ino > groups * Ext4lite.InodesPerGroup || (ino < Ext4lite.FirstIno && ino != Ext4lite.RootIno))
        {
            Mu.Unlock();
            return Ext4lite.Corrupt($"inode number {ino} is not valid");
        }
        Group g = Groups[(int)((ino - 1) / Ext4lite.InodesPerGroup)];
        bool allocated = g.Inodes.Test((ino - 1) % Ext4lite.InodesPerGroup);
        Mu.Unlock();
        if (!allocated)
        {
            return Ext4lite.Corrupt($"inode {ino} is not allocated");
        }
        (ulong blk, int off) = Ext4lite.InodeLocation(ino);
        byte[] buf = new byte[Ext4lite.BlockSize];
        Ext4Error? err = Hf.ReadAt(buf, (long)blk * Ext4lite.BlockSize, out _);
        if (err is not null)
        {
            return Ext4Error.HostError(err);
        }
        return ParseInode(ino, buf.AsSpan(off, Ext4lite.InodeSize), out n);
    }

    /// <summary>
    /// Loads or returns the active node for ino during checkpoint restore. It
    /// accepts an allocated inode whose link count is zero on disk.
    /// </summary>
    public Ext4Error? RebindNode(uint ino, out Node? n)
    {
        lock (NodeMu)
        {
            if (Nodes.TryGetValue(ino, out n))
            {
                n.Refs++;
                return null;
            }
        }
        n = null;
        Mu.Lock();
        uint groups = (uint)Groups.Count;
        if (ino < 1 || ino > groups * Ext4lite.InodesPerGroup || (ino < Ext4lite.FirstIno && ino != Ext4lite.RootIno))
        {
            Mu.Unlock();
            return Ext4lite.Corrupt($"inode number {ino} is not valid");
        }
        Group g = Groups[(int)((ino - 1) / Ext4lite.InodesPerGroup)];
        bool allocated = g.Inodes.Test((ino - 1) % Ext4lite.InodesPerGroup);
        Mu.Unlock();
        if (!allocated)
        {
            return Ext4lite.Corrupt($"inode {ino} is not allocated");
        }
        (ulong blk, int off) = Ext4lite.InodeLocation(ino);
        byte[] buf = new byte[Ext4lite.BlockSize];
        Ext4Error? err = Hf.ReadAt(buf, (long)blk * Ext4lite.BlockSize, out _);
        if (err is not null)
        {
            return Ext4Error.HostError(err);
        }
        Span<byte> raw = buf.AsSpan(off, Ext4lite.InodeSize);
        bool zeroLinks = Ext4lite.U16(raw, Ext4lite.InLinks) == 0;
        if (zeroLinks)
        {
            if (ino == Ext4lite.RootIno)
            {
                return Ext4lite.Corrupt($"root inode {ino} has no link");
            }
            Ext4lite.Put16(raw, Ext4lite.InLinks, 1);
        }
        err = ParseInode(ino, raw, out Node? parsed);
        if (err is not null)
        {
            return err;
        }
        if (zeroLinks)
        {
            parsed!.Links = 0;
        }
        lock (NodeMu)
        {
            if (Nodes.TryGetValue(ino, out Node? existing))
            {
                existing.Refs++;
                n = existing;
                return null;
            }
            parsed!.Refs = 1;
            Nodes[ino] = parsed;
            n = parsed;
            return null;
        }
    }

    /// <summary>Decodes and validates the raw inode.</summary>
    public Ext4Error? ParseInode(uint ino, ReadOnlySpan<byte> raw, out Node? result)
    {
        result = null;
        var n = new Node(this, ino)
        {
            Mode = Ext4lite.U16(raw, Ext4lite.InMode),
            Uid = Ext4lite.U16(raw, Ext4lite.InUID) | (uint)Ext4lite.U16(raw, Ext4lite.InUIDHi) << 16,
            Gid = Ext4lite.U16(raw, Ext4lite.InGID) | (uint)Ext4lite.U16(raw, Ext4lite.InGIDHi) << 16,
            Links = Ext4lite.U16(raw, Ext4lite.InLinks),
            Flags = Ext4lite.U32(raw, Ext4lite.InFlags),
            Size = Ext4lite.U32(raw, Ext4lite.InSizeLo) | (ulong)Ext4lite.U32(raw, Ext4lite.InSizeHi) << 32,
            Dtime = Ext4lite.U32(raw, Ext4lite.InDtime),
            Gen = Ext4lite.U32(raw, Ext4lite.InGen),
            FileACL = Ext4lite.U32(raw, Ext4lite.InFileACLLo) | (ulong)Ext4lite.U16(raw, Ext4lite.InFileACLHi) << 32,
        };
        ulong sectors = Ext4lite.U32(raw, Ext4lite.InBlocksLo) | (ulong)Ext4lite.U16(raw, Ext4lite.InBlocksHi) << 32;
        n.Nblocks = sectors / (Ext4lite.BlockSize / 512);
        ushort extra = Ext4lite.U16(raw, Ext4lite.InExtraSize);
        if (extra < 28)
        {
            n.Atime = Ext4lite.DecodeTime(Ext4lite.U32(raw, Ext4lite.InAtime), 0);
            n.Ctime = Ext4lite.DecodeTime(Ext4lite.U32(raw, Ext4lite.InCtime), 0);
            n.Mtime = Ext4lite.DecodeTime(Ext4lite.U32(raw, Ext4lite.InMtime), 0);
            n.Crtime = n.Ctime;
        }
        else
        {
            n.Atime = Ext4lite.DecodeTime(Ext4lite.U32(raw, Ext4lite.InAtime), Ext4lite.U32(raw, Ext4lite.InAtimeEx));
            n.Ctime = Ext4lite.DecodeTime(Ext4lite.U32(raw, Ext4lite.InCtime), Ext4lite.U32(raw, Ext4lite.InCtimeEx));
            n.Mtime = Ext4lite.DecodeTime(Ext4lite.U32(raw, Ext4lite.InMtime), Ext4lite.U32(raw, Ext4lite.InMtimeEx));
            n.Crtime = Ext4lite.DecodeTime(Ext4lite.U32(raw, Ext4lite.InCrtime), Ext4lite.U32(raw, Ext4lite.InCrtimeEx));
        }
        if (n.Links == 0)
        {
            return Ext4lite.Corrupt($"inode {ino} is allocated and has no link");
        }
        Ext4Error? err;
        switch (n.Mode & Ext4lite.ModeTypeMask)
        {
            case Ext4lite.ModeRegular:
            case Ext4lite.ModeDir:
            case Ext4lite.ModeSymlink:
                err = n.ParseContent(raw);
                if (err is not null)
                {
                    return err;
                }
                break;
            case Ext4lite.ModeChar:
            case Ext4lite.ModeBlock:
                uint old = Ext4lite.U32(raw, Ext4lite.InBlock);
                n.Rdev = old != 0 ? old & 0xFF | (old >> 8 & 0xFF) << 8 : Ext4lite.U32(raw, Ext4lite.InBlock + 4);
                break;
            case Ext4lite.ModeFIFO:
            case Ext4lite.ModeSocket:
                break;
            default:
                return Ext4lite.Corrupt($"inode {ino} has the mode {Ext4lite.GoOctal(n.Mode)}");
        }
        if (!n.HasContent())
        {
            err = n.IbodyData(raw, out _);
            if (err is not null)
            {
                return err;
            }
        }
        err = n.ValidateSize();
        if (err is not null)
        {
            return err;
        }
        if (n.IsDir())
        {
            n.Dir = new DirData();
        }
        err = n.ReadXattrRef();
        if (err is not null)
        {
            return err;
        }
        result = n;
        return null;
    }
}
