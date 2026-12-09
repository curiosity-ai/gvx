// Port of pkg/sentry/fsimpl/ext4lite/orphan.go.
//
// A guest can unlink a file and keep it open. ext4 keeps such inodes on the
// orphan list: s_last_orphan names the first inode, and i_dtime of each inode
// names the next. The mount frees every inode of the list. The volume derives
// the list from the nodes that have no link and that a guest still holds; the
// snapshot of a flush rebuilds the chain when this set changes.

namespace Gvx.Sentry.Fsimpl.Ext4lite;

internal sealed partial class VolumeEngine
{
    /// <summary>
    /// Refreshes the set of orphan nodes from the nodes that the snapshot
    /// copied, and rebuilds the chain when the set changes. The gate is closed.
    /// </summary>
    public void UpdateOrphans(FlushPlan p, List<Node> dirty)
    {
        bool changed = false;
        foreach (Node n in dirty)
        {
            n.Mu.Lock();
            bool live = n.Links == 0 && !n.Deleted && n.Ino >= Ext4lite.FirstIno;
            n.Mu.Unlock();
            bool inSet = Orphans.ContainsKey(n.Ino);
            if (live && !inSet)
            {
                Orphans[n.Ino] = n;
                changed = true;
            }
            else if (!live && inSet)
            {
                Orphans.Remove(n.Ino);
                n.Mu.Lock();
                n.Orphan = false;
                if (!n.Deleted)
                {
                    n.Dtime = 0;
                    p.Inodes.Add(n.SerializeLocked());
                }
                n.Mu.Unlock();
                changed = true;
            }
        }
        if (!changed)
        {
            return;
        }
        RebuildOrphanChain(p);
        p.OrphanChanged = true;
    }

    private void RebuildOrphanChain(FlushPlan p)
    {
        var inos = new List<uint>(Orphans.Keys);
        inos.Sort();
        OrphanHead = inos.Count > 0 ? inos[0] : 0;
        for (int i = 0; i < inos.Count; i++)
        {
            uint next = i + 1 < inos.Count ? inos[i + 1] : 0;
            Node n = Orphans[inos[i]];
            n.Mu.Lock();
            if (!n.Orphan || n.Dtime != next)
            {
                n.Orphan = true;
                n.Dtime = next;
                p.Inodes.Add(n.SerializeLocked());
            }
            n.Mu.Unlock();
        }
    }

    /// <summary>
    /// Frees the inodes of the orphan list. A writable mount calls it after
    /// the volume loaded its groups. The frees go to the first transaction.
    /// </summary>
    public Ext4Error? CleanOrphans(out bool cleaned)
    {
        cleaned = false;
        uint head = SbU32(Ext4lite.SbLastOrphan);
        if (head == 0)
        {
            return null;
        }
        uint inodes = NumGroups() * Ext4lite.InodesPerGroup;
        var seen = new HashSet<uint>();
        byte[] buf = new byte[Ext4lite.BlockSize];
        for (uint ino = head; ino != 0;)
        {
            if (ino < Ext4lite.FirstIno || ino > inodes || !seen.Add(ino))
            {
                break;
            }
            (ulong blk, int off) = Ext4lite.InodeLocation(ino);
            Ext4Error? err = Hf.ReadAt(buf, (long)blk * Ext4lite.BlockSize, out _);
            if (err is not null)
            {
                return Ext4Error.HostError(err);
            }
            Span<byte> raw = buf.AsSpan(off, Ext4lite.InodeSize);
            uint next = Ext4lite.U32(raw, Ext4lite.InDtime);
            if (Ext4lite.U16(raw, Ext4lite.InLinks) == 0)
            {
                Ext4lite.Put16(raw, Ext4lite.InLinks, 1);
                if (ParseInode(ino, raw, out Node? n) is null)
                {
                    n!.Links = 0;
                    n.Mu.Lock();
                    _ = n.DestroyLocked();
                    n.Mu.Unlock();
                }
            }
            ino = next;
        }
        Mu.Lock();
        SetSbU32(Ext4lite.SbLastOrphan, 0);
        SbDirty = true;
        Mu.Unlock();
        cleaned = true;
        return null;
    }

    /// <summary>
    /// Sweeps unreferenced inodes from the on-disk orphan list after
    /// CompleteRestore rebinds active inodes, then rebuilds the active chain.
    /// </summary>
    public Ext4Error? CompleteDeferredOrphans()
    {
        lock (FlushMu)
        {
            Mu.Lock();
            uint head = SbU32(Ext4lite.SbLastOrphan);
            Mu.Unlock();
            bool changed = false;
            if (head != 0)
            {
                uint inodes = NumGroups() * Ext4lite.InodesPerGroup;
                var seen = new HashSet<uint>();
                byte[] buf = new byte[Ext4lite.BlockSize];
                for (uint ino = head; ino != 0;)
                {
                    if (ino < Ext4lite.FirstIno || ino > inodes || !seen.Add(ino))
                    {
                        break;
                    }
                    (ulong blk, int off) = Ext4lite.InodeLocation(ino);
                    Ext4Error? err = Hf.ReadAt(buf, (long)blk * Ext4lite.BlockSize, out _);
                    if (err is not null)
                    {
                        return Ext4Error.HostError(err);
                    }
                    Span<byte> raw = buf.AsSpan(off, Ext4lite.InodeSize);
                    uint next = Ext4lite.U32(raw, Ext4lite.InDtime);
                    Node? bound;
                    lock (NodeMu)
                    {
                        Nodes.TryGetValue(ino, out bound);
                    }
                    if (bound is null && Ext4lite.U16(raw, Ext4lite.InLinks) == 0)
                    {
                        byte[] rawCopy = raw.ToArray();
                        Ext4lite.Put16(rawCopy, Ext4lite.InLinks, 1);
                        if (ParseInode(ino, rawCopy, out Node? n) is null)
                        {
                            n!.Links = 0;
                            Gate.EnterInner();
                            n.Mu.Lock();
                            _ = n.DestroyLocked();
                            n.Mu.Unlock();
                            Gate.Exit();
                            changed = true;
                        }
                    }
                    ino = next;
                }
            }
            Orphans.Clear();
            lock (NodeMu)
            {
                foreach (KeyValuePair<uint, Node> kv in Nodes)
                {
                    if (kv.Key < Ext4lite.FirstIno)
                    {
                        continue;
                    }
                    Node n = kv.Value;
                    n.Mu.RLock();
                    bool live = n.Links == 0 && !n.Deleted;
                    n.Mu.RUnlock();
                    if (live)
                    {
                        Orphans[kv.Key] = n;
                    }
                }
            }
            var inos = new List<uint>(Orphans.Keys);
            inos.Sort();
            OrphanHead = inos.Count > 0 ? inos[0] : 0;
            for (int i = 0; i < inos.Count; i++)
            {
                uint next = i + 1 < inos.Count ? inos[i + 1] : 0;
                Node n = Orphans[inos[i]];
                n.Mu.Lock();
                n.Orphan = true;
                if (n.Dtime != next)
                {
                    n.Dtime = next;
                    n.MarkDirtyLocked();
                    changed = true;
                }
                n.Mu.Unlock();
            }
            Mu.Lock();
            if (SbU32(Ext4lite.SbLastOrphan) != OrphanHead)
            {
                SetSbU32(Ext4lite.SbLastOrphan, OrphanHead);
                SbDirty = true;
                changed = true;
            }
            Mu.Unlock();
            DeferredOrphanCleanup = false;
            if (changed && !ReadOnly)
            {
                return FlushLocked();
            }
            return null;
        }
    }
}
