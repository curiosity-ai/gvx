// Port of pkg/sentry/fsimpl/hostfs save_restore.go: the restore workspace
// map, OpenWorkspaceForRestore, the staging of open unlinked files, and the
// PrepareSave, BeforeResume, and CompleteRestore steps of the filesystem;
// and the source dentry of mapping_reopen.go (setSource), which a save keeps.

using Gvx.Errors;
using Gvx.Sentry.Vfs;
using static Gvx.Sentry.Fsimpl.Hostfs.HostfsErrors;
using CacheChunk = Gvx.Sentry.Fsimpl.Chunkcache.Chunk;
using ResourceID = Gvx.Sentry.Checkpoint.ResourceID;

namespace Gvx.Sentry.Fsimpl.Hostfs;

public sealed partial class Workspace
{
    /// <summary>The Context.Value key of the restore workspace map (Go: ctxRestoreWorkspaceMap).</summary>
    public static readonly object CtxRestoreWorkspaceMap = new RestoreWorkspaceKey();

    private sealed class RestoreWorkspaceKey
    {
        public override string ToString() => "hostfs.ctxRestoreWorkspaceMap";
    }

    /// <summary>
    /// Attaches the pre-opened workspaces, keyed by mount UniqueID, to ctx for
    /// CompleteRestore (Go: WithRestoreWorkspacesContext).
    /// </summary>
    public static IContext WithRestoreWorkspaces(IContext ctx, IReadOnlyDictionary<ResourceID, Workspace> wsMap) =>
        Context.WithValue(ctx, CtxRestoreWorkspaceMap, wsMap);

    /// <summary>Attaches one pre-opened workspace under id to ctx (Go: WithRestoreWorkspaceContext).</summary>
    public static IContext WithRestoreWorkspace(IContext ctx, ResourceID id, Workspace ws)
    {
        var merged = new Dictionary<ResourceID, Workspace>();
        if (RestoreWorkspacesFromContext(ctx) is { } existing)
        {
            foreach ((ResourceID k, Workspace v) in existing)
            {
                merged[k] = v;
            }
        }
        merged[id] = ws;
        return WithRestoreWorkspaces(ctx, merged);
    }

    /// <summary>The pre-opened workspace map of ctx, or null (Go: RestoreWorkspacesFromContext).</summary>
    public static IReadOnlyDictionary<ResourceID, Workspace>? RestoreWorkspacesFromContext(IContext? ctx) =>
        ctx?.Value(CtxRestoreWorkspaceMap) as IReadOnlyDictionary<ResourceID, Workspace>;

    /// <summary>
    /// Opens hostPath before the host lockdown without sweeping the ephemeral
    /// and unlinked backing files; CompleteRestore sweeps the ones no restored
    /// inode claims (Go: OpenWorkspaceForRestore). Returns null or Go's error message.
    /// </summary>
    public static string? OpenWorkspaceForRestore(string hostPath, bool readOnly, out Workspace? ws) =>
        OpenWorkspaceInternal(hostPath, readOnly, new WorkspaceOptions { RestoreMode = true }, out ws);

    /// <summary>
    /// Names the staged unlinked files in tests, which pin the names Go's
    /// checkpoints hold (Go's names hold the process ID). Null in production.
    /// </summary>
    [ThreadStatic]
    internal static Func<string>? UnlinkedTmpLeafForTest;

    // newUnlinkedTmpLeaf.
    private static string NewUnlinkedTmpLeaf() => UnlinkedTmpLeafForTest?.Invoke()
        ?? $"{UnlinkedTmpPrefix}{Environment.ProcessId:x}.{WallNow():x}.{Interlocked.Increment(ref s_tmpSeq):x}";

    /// <summary>
    /// stageUnlinkedBacking: copies an open unlinked regular file into a hidden
    /// .gvx_tmp_* file of the pinned workspace root, for the checkpoint.
    /// </summary>
    internal Errno StageUnlinkedBacking(HostHandle src, out string leaf)
    {
        leaf = "";
        if (_readOnly)
        {
            return ErrReadOnly;
        }
        Mu.RLock();
        try
        {
            if (Closed)
            {
                return ErrClosed;
            }
            if (_single.Length != 0)
            {
                return ErrNotPermitted;
            }
            Errno err = src.Fstat(out HostInfo info);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            string name = NewUnlinkedTmpLeaf();
            err = Host.OpenChildAt(RootPin.H, name, HostRoot.O_RDWR | HostRoot.O_CREAT | HostRoot.O_EXCL, 0x180 /* 0600 */, out int fd, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            var dst = new HostHandle(fd, HostRoot.O_RDWR);
            err = CopyBacking(src, dst, info.Size);
            if (err != Errno.NOERRNO)
            {
                _ = dst.DecRef();
                HostRoot.Ignore(Host.Unlink(name));
                return err;
            }
            err = dst.DecRef();
            if (err != Errno.NOERRNO)
            {
                HostRoot.Ignore(Host.Unlink(name));
                return err;
            }
            leaf = name;
            return Errno.NOERRNO;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    // The copy, size, and sync steps of stageUnlinkedBacking.
    private static Errno CopyBacking(HostHandle src, HostHandle dst, long size)
    {
        byte[] buf = new byte[Chunkcache.Chunkcache.ChunkSize];
        for (long off = 0; off < size;)
        {
            int want = (int)Math.Min(buf.Length, size - off);
            Errno rerr = src.ReadAt(buf.AsSpan(0, want), off, out int n);
            if (n > 0)
            {
                Errno werr = dst.WriteAt(buf.AsSpan(0, n), off, out _);
                if (werr != Errno.NOERRNO)
                {
                    return werr;
                }
                off += n;
            }
            if (rerr != Errno.NOERRNO)
            {
                if (rerr == GoErr.EOF)
                {
                    break;
                }
                return rerr;
            }
            if (n == 0)
            {
                break;
            }
        }
        Errno err = dst.Ftruncate(size);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return dst.Sync();
    }

    /// <summary>
    /// openEphemeralHandle: opens a hidden ephemeral or unlinked backing file
    /// relative to the pinned root.
    /// </summary>
    internal Errno OpenEphemeralHandle(string rel, int flags, out HostHandle? h)
    {
        h = null;
        if (_readOnly && (flags & (HostRoot.O_WRONLY | HostRoot.O_RDWR | HostRoot.O_TRUNC)) != 0)
        {
            return ErrReadOnly;
        }
        Mu.RLock();
        try
        {
            if (Closed)
            {
                return ErrClosed;
            }
            (string dirRel, string leaf) = SplitParent(rel);
            Errno err = HostPath(dirRel, out string hostDir);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = Host.Open(HostChild(hostDir, leaf), flags & ~(HostRoot.O_CREAT | HostRoot.O_EXCL), 0, out int fd, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            h = WrapLocked(rel, fd, flags);
            return Errno.NOERRNO;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <summary>removeEphemeral: removes a staged backing file that no inode needs any more.</summary>
    internal void RemoveEphemeral(string rel)
    {
        if (_readOnly || _single.Length != 0)
        {
            return;
        }
        Mu.Lock();
        try
        {
            if (Closed)
            {
                return;
            }
            (string dirRel, string leaf) = SplitParent(rel);
            if (HostPath(dirRel, out string hostDir) != Errno.NOERRNO)
            {
                return;
            }
            Handles?.Detach(rel);
            HostRoot.Ignore(Host.Unlink(HostChild(hostDir, leaf)));
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>sweepUnclaimedEphemeral: removes the ephemeral files that no restored inode claims.</summary>
    internal void SweepUnclaimedEphemeral(HashSet<string> claimed)
    {
        if (_readOnly || _single.Length != 0)
        {
            return;
        }
        Mu.Lock();
        try
        {
            if (Closed)
            {
                return;
            }
            SweepEphemeralExcept(claimed);
        }
        finally
        {
            Mu.Unlock();
        }
    }
}

internal sealed partial class HostfsFilesystem : IFilesystemImplPrepareSave, IFilesystemImplBeforeResume, IFilesystemImplSaveRestoreExtension
{
    /// <summary>The filesystem closes its workspace on release (Go: ownsWS).</summary>
    public bool OwnsWS;

    /// <summary>The key of the workspace in the restore workspace map (Go: uniqueID).</summary>
    public ResourceID UniqueID;

    /// <summary>The workspace binds one file (Go: singleFile).</summary>
    public bool SingleFileMount;

    /// <summary>Set from PrepareSave to BeforeResume: dying inodes keep their staged files (Go: preserveSavedTmp). Mu protects it.</summary>
    public bool PreserveSavedTmp;

    private readonly System.Threading.Lock _openFDsMu = new();
    private readonly HashSet<RegularFD> _openFDs = [];

    /// <summary>trackRegularFD.</summary>
    public void TrackRegularFD(RegularFD fd)
    {
        lock (_openFDsMu)
        {
            _openFDs.Add(fd);
        }
    }

    /// <summary>untrackRegularFD.</summary>
    public void UntrackRegularFD(RegularFD fd)
    {
        lock (_openFDsMu)
        {
            _openFDs.Remove(fd);
        }
    }

    private List<RegularFD> SnapshotRegularFDs()
    {
        lock (_openFDsMu)
        {
            return [.. _openFDs];
        }
    }

    private static void CollectLiveDentriesLocked(HostfsDentry? d, List<HostfsDentry> dst)
    {
        if (d is null)
        {
            return;
        }
        dst.Add(d);
        if (d.Children is not null)
        {
            foreach (HostfsDentry child in d.Children.Values)
            {
                CollectLiveDentriesLocked(child, dst);
            }
        }
    }

    // collectStateGraph: the live dentries and every inode the save holds;
    // records the paths that a restore reopens.
    private List<Inode> CollectStateGraph(List<RegularFD> openFDs)
    {
        Mu.Lock();
        try
        {
            var dentries = new List<HostfsDentry>();
            CollectLiveDentriesLocked(Root, dentries);
            var seen = new HashSet<Inode>();
            var inodes = new List<Inode>();
            void Add(Inode? ino)
            {
                if (ino is not null && seen.Add(ino))
                {
                    inodes.Add(ino);
                }
            }
            foreach (HostfsDentry d in dentries)
            {
                if (!d.Dead)
                {
                    d.Inode.SavedRel = d.Path();
                }
                Add(d.Inode);
            }
            foreach (Inode ino in _inodes.Values)
            {
                Add(ino);
            }
            foreach (Inode ino in _liveInodes)
            {
                Add(ino);
            }
            foreach (RegularFD fd in openFDs)
            {
                fd.SavedRel = fd.Dentry.Path();
                if (!fd.Dentry.Dead && fd.Dentry.Inode.SavedRel.Length == 0)
                {
                    fd.Dentry.Inode.SavedRel = fd.SavedRel;
                }
                Add(fd.Dentry.Inode);
            }
            return inodes;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    private static HostHandle? LiveHandleForInode(Inode ino, List<RegularFD> openFDs)
    {
        HostHandle? mh = ino.Data.MappedOrPendingHandle();
        if (mh is not null)
        {
            return mh;
        }
        foreach (RegularFD fd in openFDs)
        {
            if (ReferenceEquals(fd.Dentry.Inode, ino) && fd.HostHandleOrNull() is { } h)
            {
                return h;
            }
        }
        return null;
    }

    /// <summary>Syncs the files, stages open unlinked files, and drops cached chunks (Go: PrepareSave).</summary>
    public void PrepareSave(IContext ctx)
    {
        Errno err = PrepareSaveErr();
        if (err != Errno.NOERRNO)
        {
            throw new Gvx.State.StateException(err.Message());
        }
    }

    private Errno PrepareSaveErr()
    {
        if (Ws is null)
        {
            return Errno.EINVAL;
        }
        List<RegularFD> openFDs = SnapshotRegularFDs();
        List<Inode> inodes = CollectStateGraph(openFDs);

        Mu.Lock();
        PreserveSavedTmp = true;
        Mu.Unlock();

        foreach (Inode ino in inodes)
        {
            Errno err = ino.Data.SyncFile();
            if (err != Errno.NOERRNO)
            {
                return TranslateHostError(err);
            }
        }
        foreach (RegularFD fd in openFDs)
        {
            Errno err = fd.SyncForSave();
            if (err != Errno.NOERRNO)
            {
                return TranslateHostError(err);
            }
        }

        foreach (Inode ino in inodes)
        {
            if (!ino.IsRegular())
            {
                continue;
            }
            HostHandle? h = LiveHandleForInode(ino, openFDs);
            if (h is not null && h.Fstat(out HostInfo info) == Errno.NOERRNO)
            {
                Entry e = ino.Snapshot();
                e.Info = info;
                ino.Update(e);
                ino.Data.SetSize(info.Size);
            }
            if (!ino.Unlinked)
            {
                ino.SavedTmpRel = "";
                continue;
            }
            Mu.Lock();
            TmpFile? t = ino.Tmp;
            Mu.Unlock();
            if (t is not null && t.Named)
            {
                ino.SavedTmpRel = "";
                continue;
            }
            if (ino.SavedTmpRel.Length == 0 && h is not null && !Ws.ReadOnly() && !Ws.SingleFile())
            {
                Errno err = Ws.StageUnlinkedBacking(h, out string rel);
                if (err != Errno.NOERRNO)
                {
                    return TranslateHostError(err);
                }
                ino.SavedTmpRel = rel;
            }
        }

        Errno serr = Ws.Sync();
        if (serr != Errno.NOERRNO)
        {
            return TranslateHostError(serr);
        }

        // Invalidate active mappings before releasing chunk memory so no
        // MemoryFile pages remain allocated across the serialization.
        foreach (Inode ino in inodes)
        {
            if (!ino.IsRegular())
            {
                continue;
            }
            Errno err = ino.Data.DropForSave();
            if (err != Errno.NOERRNO)
            {
                return TranslateHostError(err);
            }
        }
        return Errno.NOERRNO;
    }

    /// <summary>Removes the staged files of the save (Go: BeforeResume).</summary>
    public void BeforeResume(IContext ctx)
    {
        List<RegularFD> openFDs = SnapshotRegularFDs();
        List<Inode> inodes = CollectStateGraph(openFDs);
        var staged = new List<string>();
        Mu.Lock();
        PreserveSavedTmp = false;
        foreach (Inode ino in inodes)
        {
            if (ino.SavedTmpRel.Length != 0 && (ino.Tmp is null || !ino.Tmp.Named))
            {
                staged.Add(ino.SavedTmpRel);
                ino.SavedTmpRel = "";
            }
        }
        Mu.Unlock();
        if (Ws is not null)
        {
            foreach (string rel in staged)
            {
                Ws.RemoveEphemeral(rel);
            }
        }
    }

    private Errno ReopenInodeHandle(Inode ino, string fallbackRel, int flags, out HostHandle? h)
    {
        h = null;
        if (Ws.SingleFile())
        {
            return Ws.OpenSingle(flags, out h);
        }
        if (ino.Unlinked)
        {
            Mu.Lock();
            TmpFile? t = ino.Tmp;
            Mu.Unlock();
            if (t is not null && t.Named)
            {
                return Ws.OpenTmp(t, flags, out h);
            }
            if (ino.SavedTmpRel.Length != 0)
            {
                return Ws.OpenEphemeralHandle(ino.SavedTmpRel, flags, out h);
            }
            return ErrNotExist;
        }
        string rel = fallbackRel.Length != 0 ? fallbackRel : ino.SavedRel;
        if (rel.Length == 0)
        {
            return ErrNotExist;
        }
        return Ws.OpenHandle(rel, flags, out h);
    }

    /// <summary>Attaches the restored filesystem to its reopened workspace (Go: CompleteRestore).</summary>
    public Errno CompleteRestore(IContext ctx)
    {
        string? fail = CompleteRestoreErr(ctx);
        if (fail is not null)
        {
            throw new Gvx.State.StateException($"vfs.CompleteRestore() failed: restore failed due to external file system state in corruption: {fail}");
        }
        return Errno.NOERRNO;
    }

    // The Go text of a host error in a restore message.
    private static string Text(Errno err) => GoErrno.Text(err);

    private string? CompleteRestoreErr(IContext ctx)
    {
        IReadOnlyDictionary<ResourceID, Workspace>? wsMap = Workspace.RestoreWorkspacesFromContext(ctx);
        if (wsMap is null)
        {
            return "hostfs: missing restore workspace map in context";
        }
        if (!wsMap.TryGetValue(UniqueID, out Workspace? ws) || ws is null)
        {
            return $"hostfs: missing restore workspace for id {{{UniqueID.ContainerName} {UniqueID.Path}}}";
        }
        if (ws.SingleFile() != SingleFileMount)
        {
            return $"hostfs: single-file mode mismatch for workspace {{{UniqueID.ContainerName} {UniqueID.Path}}}";
        }
        Ws = ws;
        OwnsWS = false;

        List<RegularFD> openFDs = SnapshotRegularFDs();
        var dentries = new List<HostfsDentry>();
        var inodes = new List<Inode>();
        var claimed = new HashSet<string>(StringComparer.Ordinal);
        Mu.Lock();
        try
        {
            CollectLiveDentriesLocked(Root, dentries);
            var seen = new HashSet<Inode>();
            void Add(Inode? ino)
            {
                if (ino is not null && seen.Add(ino))
                {
                    inodes.Add(ino);
                }
            }
            foreach (HostfsDentry d in dentries)
            {
                if (!d.Dead && d.Inode.SavedRel.Length == 0)
                {
                    d.Inode.SavedRel = d.Path();
                }
                Add(d.Inode);
            }
            foreach (Inode ino in _inodes.Values)
            {
                Add(ino);
            }
            foreach (Inode ino in _liveInodes)
            {
                Add(ino);
            }
            foreach (RegularFD fd in openFDs)
            {
                Add(fd.Dentry.Inode);
            }
            foreach (Inode ino in inodes)
            {
                if (ino.Refs > 0)
                {
                    _liveInodes.Add(ino);
                }
            }
            foreach (Inode ino in inodes)
            {
                ino.Data.RestoreMappings();
                if (ino.Tmp is { Named: true } t)
                {
                    ino.TmpNamed = true;
                    ino.SavedTmpRel = "";
                    claimed.Add(Workspace.JoinRelPath(t.Parent!.Path(), t.Leaf));
                }
                else
                {
                    ino.TmpNamed = false;
                    if (ino.SavedTmpRel.Length != 0)
                    {
                        claimed.Add(ino.SavedTmpRel);
                    }
                }
            }
        }
        finally
        {
            Mu.Unlock();
        }

        var refreshed = new Dictionary<HostID, Inode>(inodes.Count);
        foreach (Inode ino in inodes)
        {
            if (ino.IsVirtual() || ino.Unlinked)
            {
                continue;
            }
            string rel = ino.SavedRel;
            if (rel.Length == 0)
            {
                continue;
            }
            Errno err = ws.Lookup(rel, out Entry e);
            if (err != Errno.NOERRNO)
            {
                return $"hostfs: lookup {GoText.Quote(rel)} during restore: {Text(err)}";
            }
            if (e.Info.Kind != ino.Kind || e.Virtual != ino.IsVirtual())
            {
                // The host replaced the entry while the sandbox was down. A
                // refresh would join the saved kind to the new host identity
                // and mode.
                return $"hostfs: {GoText.Quote(rel)} changed from kind {(byte)ino.Kind} (virtual {B(ino.IsVirtual())}) to kind {(byte)e.Info.Kind} (virtual {B(e.Virtual)}) during restore";
            }
            if (ws.SingleFile())
            {
                // Single-file mode keeps guest mode, uid, gid, and xattrs in
                // memory; keep the saved attributes while refreshing host size
                // and times.
                Entry saved = ino.Snapshot();
                e.Attr = saved.Attr;
                ws.Mu.Lock();
                ws.PutRec(e.Key, saved.Attr, rel);
                ws.Mu.Unlock();
            }
            ino.RestoreID(e.Info.Id);
            ino.Update(e);
            if (ino.Kind != HostKind.Symlink)
            {
                refreshed[e.Info.Id] = ino;
            }
        }
        Mu.Lock();
        _inodes.Clear();
        foreach ((HostID id, Inode ino) in refreshed)
        {
            _inodes[id] = ino;
        }
        Mu.Unlock();

        foreach (RegularFD fd in openFDs)
        {
            Inode ino = fd.Dentry.Inode;
            Errno err = ReopenInodeHandle(ino, fd.SavedRel, fd.HostFlags, out HostHandle? h);
            if (err != Errno.NOERRNO)
            {
                return $"hostfs: reopen file {GoText.Quote(fd.SavedRel)} during restore: {Text(err)}";
            }
            fd.SetRestoredHandle(h!);
            if (ino.Unlinked && h!.Fstat(out HostInfo info) == Errno.NOERRNO)
            {
                ino.RestoreID(info.Id);
                Entry e = ino.Snapshot();
                e.Info = info;
                ino.Update(e);
            }
        }

        foreach (Inode ino in inodes)
        {
            if (!ino.IsRegular() || ino.Data.Mappings.IsEmpty())
            {
                continue;
            }
            bool writable = ino.Data.WritableMaps > 0;
            int flags = writable ? HostRoot.O_RDWR : HostRoot.O_RDONLY;
            string rel = ino.SavedRel;
            if (rel.Length == 0 && ino.Data.Src is { } src)
            {
                rel = src.Path();
            }
            Errno err = ReopenInodeHandle(ino, rel, flags, out HostHandle? mh);
            if (err != Errno.NOERRNO)
            {
                return $"hostfs: reopen mapped file {GoText.Quote(rel)} during restore: {Text(err)}";
            }
            if (ino.Unlinked && mh!.Fstat(out HostInfo info) == Errno.NOERRNO)
            {
                ino.RestoreID(info.Id);
                Entry e = ino.Snapshot();
                e.Info = info;
                ino.Update(e);
            }
            Errno attachErr = ino.Data.AttachHandle(mh!, writable);
            _ = mh!.DecRef();
            if (attachErr != Errno.NOERRNO)
            {
                return $"hostfs: attach mapped handle {GoText.Quote(rel)} during restore: {Text(attachErr)}";
            }
        }

        var watched = new HashSet<Inode>();
        foreach (HostfsDentry d in dentries)
        {
            if (d.Dead || d.Inode.Watches.Size() == 0 || !watched.Add(d.Inode))
            {
                continue;
            }
            Errno err = ws.WatchDentry(d);
            if (err != Errno.NOERRNO)
            {
                ws.LogWatchRefusal(d, err);
            }
        }

        ws.SweepUnclaimedEphemeral(claimed);
        return null;
    }

    private static string B(bool b) => b ? "true" : "false";
}

internal sealed partial class Inode
{
    /// <summary>The guest path a restore reopens (Go: savedRel).</summary>
    public string SavedRel = "";

    /// <summary>The staged backing file of an open unlinked file (Go: savedTmpRel).</summary>
    public string SavedTmpRel = "";

    /// <summary>Sets the host identity that a restore found.</summary>
    public void RestoreID(HostID id)
    {
        lock (_attrMu)
        {
            _id = id;
        }
    }
}

internal sealed partial class FileData
{
    /// <summary>The dentry that AddMapping can open a handle through (Go: src).</summary>
    public HostfsDentry? Src;

    /// <summary>The writable mapping count that PrepareSave took (Go: savedWritableMaps).</summary>
    public long SavedWritableMaps;

    /// <summary>setSource: records the dentry of the first mapping.</summary>
    public void SetSource(HostfsDentry d)
    {
        lock (MapsMu)
        {
            lock (DataMu)
            {
                if (Src is null || Mappings.IsEmpty())
                {
                    Src = d;
                }
            }
        }
    }

    /// <summary>The handle of the mappings, or the pending one (Go: mh, then pending).</summary>
    public HostHandle? MappedOrPendingHandle()
    {
        lock (DataMu)
        {
            return _mh ?? _pending;
        }
    }

    /// <summary>Sets the file size that a save found.</summary>
    public void SetSize(long size)
    {
        lock (DataMu)
        {
            _size = size;
        }
    }

    /// <summary>
    /// The mapping half of PrepareSave: writes the dirty chunks back, keeps
    /// the writable mapping count, invalidates the mappings, and releases the
    /// chunks.
    /// </summary>
    public Errno DropForSave()
    {
        lock (MapsMu)
        {
            List<CacheChunk> dropped;
            lock (DataMu)
            {
                Errno err = FlushLocked(0, ulong.MaxValue);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                SavedWritableMaps = WritableMaps;
                dropped = Chunks is null ? [] : [.. Chunks.Values];
                Chunks?.Clear();
            }
            Mappings.InvalidateAll(default);
            foreach (CacheChunk ch in dropped)
            {
                ch.Release();
            }
        }
        return Errno.NOERRNO;
    }

    /// <summary>The mapping half of CompleteRestore: Go restores Mappings and WritableMaps from the saved fields.</summary>
    public void RestoreMappings() => WritableMaps = SavedWritableMaps;
}

internal sealed partial class RegularFD
{
    /// <summary>The guest path a restore reopens (Go: savedRel).</summary>
    public string SavedRel = "";

    /// <summary>The dentry of the description.</summary>
    public HostfsDentry Dentry => _d;

    /// <summary>The host open flags (Go: hostFlags).</summary>
    public int HostFlags => _hostFlags;

    /// <summary>hostHandle: the handle of the description, or null.</summary>
    public HostHandle? HostHandleOrNull() => Handle();

    /// <summary>Sets the handle that CompleteRestore reopened.</summary>
    public void SetRestoredHandle(HostHandle h) => _h = h;

    /// <summary>The fd half of PrepareSave: syncs a handle opened for writing.</summary>
    public Errno SyncForSave() => _h is not null && _hostFlags != HostRoot.O_RDONLY ? _h.Sync() : Errno.NOERRNO;
}
