// Port of pkg/sentry/fsimpl/ext4lite/fsck.go.
//
// fsckLite repairs a volume that has no journal to replay. It walks the tree
// from the root inode, trusts only what the walk reaches, and rebuilds the
// bitmaps, the free counts, and the link counts from it. It frees every
// unreachable inode and its blocks. A damaged object below the root does not
// fail the mount: the walk drops the directory entry that names it. Go walks
// the map of reached inodes in random order when it queues repairs; the port
// walks it in inode order (docs/port/divergences.md).

using Gvx.Errors;
using NameComparer = Gvx.Sentry.Fsimpl.Kernfs.NameComparer;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

/// <summary>What the walk records about one reachable inode (Go: fsckInode).</summary>
internal sealed class FsckInode
{
    public ushort Mode;
    public uint Links;
    public uint Refs;
    public uint Subdirs;
    public uint Parent;
    public uint Dotdot;

    /// <summary>The node of an inode whose link count is zero on the disk.</summary>
    public Node? Unlinked;
}

/// <summary>A directory entry that the repair removes (Go: fsckDrop).</summary>
internal record struct FsckDrop(Node Dir, ByteString Name, string Reason);

internal sealed partial class Node
{
    /// <summary>
    /// Reads the blocks of a directory and replaces a block that does not
    /// parse with an empty block. It reports whether it changed anything.
    /// </summary>
    public bool LoadDirTolerantLocked(uint parent)
    {
        DirData d = Dir!;
        if (d.Loaded)
        {
            return false;
        }
        bool repaired = false;
        ulong nb = Size / Ext4lite.BlockSize;
        var blocks = new List<DirBlock>((int)Math.Min(nb, MappedBlocks()));
        var index = new Dictionary<ByteString, DirEntry>(NameComparer.Instance);
        byte[] buf = new byte[Ext4lite.BlockSize];
        for (uint lb = 0; lb < nb; lb++)
        {
            var names = new Dictionary<ByteString, DirEntry>(NameComparer.Instance);
            DirBlock? blk = null;
            if (PhysBlock(lb, out ulong phys))
            {
                if (V.Hf.ReadAt(buf, (long)phys * Ext4lite.BlockSize, out _) is null)
                {
                    if (ParseDirBlock(buf, lb == 0, names, out DirBlock? b) is null)
                    {
                        blk = b;
                        repaired = repaired || b!.Dirty;
                    }
                }
            }
            if (blk is null)
            {
                repaired = true;
                blk = new DirBlock { Dirty = true };
                names = new Dictionary<ByteString, DirEntry>(NameComparer.Instance);
                if (lb == 0)
                {
                    var self = new DirEntry { Name = Ext4lite.DotName, Ino = Ino, Ft = Ext4lite.FtDir, Off = 0, Blk = blk };
                    var up = new DirEntry { Name = Ext4lite.DotDotName, Ino = parent, Ft = Ext4lite.FtDir, Off = Ext4lite.EntryLen(1), Blk = blk };
                    blk.Entries = [self, up];
                    blk.Used = Ext4lite.EntryLen(1) + Ext4lite.EntryLen(2);
                    names[Ext4lite.DotDotName] = up;
                    names[Ext4lite.DotName] = self;
                }
            }
            foreach (KeyValuePair<ByteString, DirEntry> kv in names)
            {
                if (index.ContainsKey(kv.Key))
                {
                    DirEntry e = kv.Value;
                    blk.Entries.RemoveAll(x => x == e);
                    blk.Used -= Ext4lite.EntryLen(kv.Key.Length);
                    blk.Dirty = true;
                    repaired = true;
                    continue;
                }
                index[kv.Key] = kv.Value;
            }
            blk.Idx = (int)lb;
            blocks.Add(blk);
        }
        d.Blocks = blocks;
        d.Index = index;
        d.Loaded = true;
        return repaired;
    }
}

internal sealed partial class VolumeEngine
{
    private record struct Run(ulong Blk, uint N);

    public Ext4Error? FsckLite()
    {
        if (ReadOnly)
        {
            return Ext4lite.Corrupt("the volume was not unmounted cleanly and cannot be repaired in a read-only mount");
        }
        FsckMode = true;
        try
        {
            return FsckLiteCore();
        }
        finally
        {
            FsckMode = false;
        }
    }

    private Ext4Error? FsckLiteCore()
    {
        uint nGroups = (uint)Groups.Count;
        var claimed = new GroupBitmap[nGroups];
        for (int i = 0; i < claimed.Length; i++)
        {
            claimed[i] = new GroupBitmap();
        }
        Ext4Error? ClaimRuns(List<Run> runs, uint owner)
        {
            foreach (Run r in runs)
            {
                for (uint i = 0; i < r.N; i++)
                {
                    ulong b = r.Blk + i;
                    if (claimed[b / Ext4lite.BlocksPerGroup].Test((uint)(b % Ext4lite.BlocksPerGroup)))
                    {
                        return Ext4lite.Corrupt($"block {b} of inode {owner} is also owned by another inode");
                    }
                }
            }
            foreach (Run r in runs)
            {
                for (uint i = 0; i < r.N; i++)
                {
                    ulong b = r.Blk + i;
                    claimed[b / Ext4lite.BlocksPerGroup].Set((uint)(b % Ext4lite.BlocksPerGroup));
                }
            }
            return null;
        }
        Ext4Error? err;
        if (J is not null)
        {
            foreach (ulong l in J.Leaves)
            {
                err = ClaimRuns([new Run(l, 1)], Ext4lite.JournalIno);
                if (err is not null)
                {
                    return err;
                }
            }
            foreach (Extent e in J.Extents)
            {
                err = ClaimRuns([new Run(e.Pblk, e.N)], Ext4lite.JournalIno);
                if (err is not null)
                {
                    return err;
                }
            }
        }
        var seen = new Dictionary<uint, FsckInode>();
        byte[] table = new byte[Ext4lite.BlockSize];
        ulong tableBlock = ulong.MaxValue;
        var zeroOnDisk = new HashSet<uint>();
        Ext4Error? Load(uint ino, out Node? n)
        {
            n = null;
            if (ino != Ext4lite.RootIno && (ino < Ext4lite.FirstIno || ino > nGroups * Ext4lite.InodesPerGroup))
            {
                return Ext4lite.Corrupt($"directory entry names inode {ino}");
            }
            (ulong blk, int off) = Ext4lite.InodeLocation(ino);
            if (blk != tableBlock)
            {
                Ext4Error? rerr = Hf.ReadAt(table, (long)blk * Ext4lite.BlockSize, out _);
                if (rerr is not null)
                {
                    return Ext4Error.HostError(rerr);
                }
                tableBlock = blk;
            }
            byte[] raw = table.AsSpan(off, Ext4lite.InodeSize).ToArray();
            if (Ext4lite.U16(raw, Ext4lite.InLinks) == 0)
            {
                Ext4lite.Put16(raw, Ext4lite.InLinks, 1);
                zeroOnDisk.Add(ino);
            }
            Ext4Error? perr = ParseInode(ino, raw, out n);
            if (perr is not null)
            {
                return perr;
            }
            n!.Dtime = 0;
            return null;
        }
        var xattrOwned = new HashSet<ulong>();
        var xattrRefs = new Dictionary<ulong, uint>();
        Ext4Error? Take(Node n, uint parent)
        {
            var runs = new List<Run>();
            foreach (Extent e in n.Exts)
            {
                runs.Add(new Run(e.Pblk, e.N));
            }
            foreach (LeafBlock l in n.Leaves)
            {
                runs.Add(new Run(l.Blk, 1));
            }
            foreach (IndexBlock x in n.Ixs)
            {
                runs.Add(new Run(x.Blk, 1));
            }
            if (n.FileACL != 0)
            {
                if (!Ext4lite.IsValidDataBlock(n.FileACL, (ulong)nGroups * Ext4lite.BlocksPerGroup))
                {
                    return Ext4lite.Corrupt($"inode {n.Ino} xattr block {n.FileACL} is not valid");
                }
                if (!xattrOwned.Contains(n.FileACL))
                {
                    runs.Add(new Run(n.FileACL, 1));
                }
            }
            Ext4Error? cerr = ClaimRuns(runs, n.Ino);
            if (cerr is not null)
            {
                return cerr;
            }
            if (n.FileACL != 0)
            {
                xattrOwned.Add(n.FileACL);
                xattrRefs.TryGetValue(n.FileACL, out uint c);
                xattrRefs[n.FileACL] = c + 1;
            }
            var info = new FsckInode { Mode = n.Mode, Links = n.Links, Parent = parent };
            if (zeroOnDisk.Contains(n.Ino))
            {
                info.Links = 0;
                info.Unlinked = n;
            }
            seen[n.Ino] = info;
            return null;
        }
        err = Load(Ext4lite.RootIno, out Node? root);
        if (err is not null)
        {
            return err;
        }
        if (!root!.IsDir())
        {
            return Ext4lite.Corrupt("root inode is not a directory");
        }
        err = Take(root, Ext4lite.RootIno);
        if (err is not null)
        {
            return err;
        }
        var drops = new List<FsckDrop>();
        var repairedDirs = new Dictionary<uint, Node>();
        var stack = new List<Node> { root };
        while (stack.Count > 0)
        {
            Node dir = stack[^1];
            stack.RemoveAt(stack.Count - 1);
            FsckInode info = seen[dir.Ino];
            dir.Mu.Lock();
            if (dir.LoadDirTolerantLocked(info.Parent))
            {
                repairedDirs[dir.Ino] = dir;
                RepairNotes.Add($"directory inode {dir.Ino} had a damaged block");
            }
            var entries = new List<DirEntry>();
            foreach (DirBlock b in dir.Dir!.Blocks)
            {
                entries.AddRange(b.Entries);
            }
            dir.Mu.Unlock();
            foreach (DirEntry e in entries)
            {
                if (e.Name == Ext4lite.DotName)
                {
                    continue;
                }
                if (e.Name == Ext4lite.DotDotName)
                {
                    info.Dotdot = e.Ino;
                    continue;
                }
                if (seen.TryGetValue(e.Ino, out FsckInode? child))
                {
                    if ((child.Mode & Ext4lite.ModeTypeMask) == Ext4lite.ModeDir)
                    {
                        drops.Add(new FsckDrop(dir, e.Name, "the directory is reachable twice"));
                        continue;
                    }
                    child.Refs++;
                    continue;
                }
                err = Load(e.Ino, out Node? n);
                if (err is not null)
                {
                    drops.Add(new FsckDrop(dir, e.Name, err.Message));
                    continue;
                }
                err = Take(n!, dir.Ino);
                if (err is not null)
                {
                    drops.Add(new FsckDrop(dir, e.Name, err.Message));
                    continue;
                }
                byte ft = Ext4lite.FileTypeOfMode(n!.Mode);
                if (e.Ft != ft)
                {
                    e.Ft = ft;
                    e.Blk.Dirty = true;
                    repairedDirs[dir.Ino] = dir;
                }
                if (n.IsDir())
                {
                    info.Subdirs++;
                    stack.Add(n);
                }
                else
                {
                    seen[n.Ino].Refs = 1;
                }
            }
        }
        err = RebuildFromWalk(seen, claimed);
        if (err is not null)
        {
            return err;
        }
        err = RepairXattrRefcounts(xattrRefs);
        if (err is not null)
        {
            return err;
        }
        foreach (FsckDrop dr in drops)
        {
            err = dr.Dir.RemoveEntry(dr.Name.Span);
            if (err is not null)
            {
                return err;
            }
            repairedDirs[dr.Dir.Ino] = dr.Dir;
            RepairNotes.Add($"dropped the entry {GoText.Quote(dr.Name.Span)} of directory inode {dr.Dir.Ino}: {dr.Reason}");
        }
        foreach (KeyValuePair<uint, Node> kv in repairedDirs)
        {
            kv.Value.Mu.Lock();
            kv.Value.MarkDirtyLocked();
            kv.Value.Mu.Unlock();
            lock (NodeMu)
            {
                Nodes[kv.Key] = kv.Value;
            }
        }
        return null;
    }

    /// <summary>
    /// Rewrites the bitmaps and the counts from what the walk reached, and
    /// queues the repairs of the link counts and of the .. entries.
    /// </summary>
    private Ext4Error? RebuildFromWalk(Dictionary<uint, FsckInode> seen, GroupBitmap[] claimed)
    {
        uint nGroups = (uint)Groups.Count;
        Mu.Lock();
        try
        {
            FreeBlocksTotal = 0;
            FreeInodesTotal = 0;
            HeldBlocksTotal = 0;
            HeldInodesTotal = 0;
            PunchingTotal = 0;
            uint[] usedDirs = new uint[nGroups];
            foreach (KeyValuePair<uint, FsckInode> kv in seen)
            {
                if ((kv.Value.Mode & Ext4lite.ModeTypeMask) == Ext4lite.ModeDir)
                {
                    usedDirs[(kv.Key - 1) / Ext4lite.InodesPerGroup]++;
                }
            }
            for (int gi = 0; gi < Groups.Count; gi++)
            {
                Group g = Groups[gi];
                g.Blocks = new GroupBitmap();
                g.Inodes = new GroupBitmap();
                g.FreshBlocks = null;
                g.FreshInodes = null;
                g.HeldBlocks = null;
                g.HeldInodes = null;
                g.HeldBlockCount = 0;
                g.HeldInodeCount = 0;
                g.ReclaimPending = null;
                g.Punching = null;
                g.PunchingCount = 0;
                for (uint b = 0; b < Ext4lite.MetaBlocksOf((uint)gi); b++)
                {
                    g.Blocks.Set(b);
                }
                for (uint b = 0; b < Ext4lite.BlocksPerGroup; b++)
                {
                    if (claimed[gi].Test(b))
                    {
                        g.Blocks.Set(b);
                    }
                }
                if (!ReadOnly)
                {
                    var p = new GroupBitmap();
                    for (int w = 0; w < GroupBitmap.Words; w++)
                    {
                        p.W[w] = ~g.Blocks.W[w];
                    }
                    g.Punched = p.IsZero() ? null : p;
                }
                else
                {
                    g.Punched = null;
                }
                if (gi == 0)
                {
                    for (uint i = 0; i < Ext4lite.FirstIno - 1; i++)
                    {
                        g.Inodes.Set(i);
                    }
                }
                if ((uint)gi >= Ext4lite.MaxInodeGroups)
                {
                    for (uint i = 0; i < Ext4lite.InodesPerGroup; i++)
                    {
                        g.Inodes.Set(i);
                    }
                }
                g.Desc.UsedDirs = usedDirs[gi];
                g.Dirty = true;
            }
            foreach (uint ino in seen.Keys)
            {
                Group g = Groups[(int)((ino - 1) / Ext4lite.InodesPerGroup)];
                g.Inodes.Set((ino - 1) % Ext4lite.InodesPerGroup);
            }
            foreach (Group g in Groups)
            {
                g.Desc.FreeBlocks = Ext4lite.BlocksPerGroup - g.Blocks.Count();
                g.Desc.FreeInodes = Ext4lite.InodesPerGroup - g.Inodes.Count();
                FreeBlocksTotal += g.Desc.FreeBlocks;
                FreeInodesTotal += g.Desc.FreeInodes;
            }
            State &= unchecked((ushort)~Ext4lite.StateError);
            SetSbU32(Ext4lite.SbLastOrphan, 0);
            SbDirty = true;
            DescDirty = true;
            var inos = new List<uint>(seen.Keys);
            inos.Sort();
            foreach (uint ino in inos)
            {
                FsckInode info = seen[ino];
                uint want = info.Refs;
                if ((info.Mode & Ext4lite.ModeTypeMask) == Ext4lite.ModeDir)
                {
                    want = 2 + info.Subdirs;
                }
                if (want == 0)
                {
                    return Ext4lite.Corrupt($"inode {ino} has no reference");
                }
                if (want > 0xFFFF)
                {
                    return Ext4lite.L(Errno.EMLINK);
                }
                if (info.Links != want)
                {
                    uint fixIno = ino;
                    uint fixWant = want;
                    Node? unlinked = info.Unlinked;
                    Fixups.Add(() =>
                    {
                        if (unlinked is not null)
                        {
                            unlinked.Mu.Lock();
                            unlinked.Links = fixWant;
                            unlinked.MarkDirtyLocked();
                            unlinked.Mu.Unlock();
                            lock (NodeMu)
                            {
                                Nodes.TryAdd(fixIno, unlinked);
                            }
                            return null;
                        }
                        Ext4Error? gerr = GetNode(fixIno, out Node? n);
                        if (gerr is not null)
                        {
                            return gerr;
                        }
                        try
                        {
                            n!.Mu.Lock();
                            n.Links = fixWant;
                            n.MarkDirtyLocked();
                            n.Mu.Unlock();
                            return null;
                        }
                        finally
                        {
                            PutNode(n!);
                        }
                    });
                }
                if ((info.Mode & Ext4lite.ModeTypeMask) == Ext4lite.ModeDir && info.Dotdot != info.Parent)
                {
                    uint fixIno = ino;
                    uint parent = info.Parent;
                    Fixups.Add(() =>
                    {
                        Ext4Error? gerr = GetNode(fixIno, out Node? n);
                        if (gerr is not null)
                        {
                            return gerr;
                        }
                        try
                        {
                            return n!.SetParent(parent);
                        }
                        finally
                        {
                            PutNode(n!);
                        }
                    });
                }
            }
            return null;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Sets the reference count of each xattr block to the number of live inodes that name it.</summary>
    private Ext4Error? RepairXattrRefcounts(Dictionary<ulong, uint> refs)
    {
        byte[] hdr = new byte[8];
        var keys = new List<ulong>(refs.Keys);
        keys.Sort();
        foreach (ulong blk in keys)
        {
            long off = (long)blk * Ext4lite.BlockSize;
            Ext4Error? err = Hf.ReadAt(hdr, off, out _);
            if (err is not null)
            {
                return Ext4Error.HostError(err);
            }
            if (Ext4lite.U32(hdr, 0) != Ext4lite.XattrMagic)
            {
                continue;
            }
            uint have = Ext4lite.U32(hdr, 4);
            uint want = refs[blk];
            if (have == want)
            {
                continue;
            }
            Ext4lite.Put32(hdr, 4, want);
            err = Hf.WriteAt(hdr.AsSpan(4, 4), off + 4, out _);
            if (err is not null)
            {
                return Ext4Error.HostError(err);
            }
            RepairNotes.Add($"set the reference count of xattr block {blk} from {have} to {want}");
        }
        return null;
    }

    /// <summary>Applies the repairs that fsckLite queued.</summary>
    public Ext4Error? RunFixups()
    {
        List<Func<Ext4Error?>> fix = Fixups;
        Fixups = [];
        foreach (Func<Ext4Error?> f in fix)
        {
            Ext4Error? err = f();
            if (err is not null)
            {
                return err;
            }
        }
        return null;
    }
}
