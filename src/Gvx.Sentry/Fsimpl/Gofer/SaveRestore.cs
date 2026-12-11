// Port of pkg/sentry/fsimpl/gofer/save_restore.go, with restoreRoot and
// dentry.restoreFile of inode_impl.go, lisafsInode.restoreInode, and
// directfsInode.restoreFile: PrepareSave, BeforeResume, and CompleteRestore
// of the filesystem.
//
// Go's vfs interface returns errors; the C# interfaces return an Errno or
// nothing, so the steps throw a StateException with Go's text where Go
// returns an error (docs/port/divergences.md). The C# interfaces carry no
// PrepareSaveOptions or CompleteRestoreOptions; the port uses Go's zero
// options, which validate neither metadata, sizes, nor timestamps.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.State;
using FileMode = Gvx.Abi.FileMode;
using LInode = Gvx.Lisafs.Inode;
using LStatx = Gvx.Lisafs.Statx;

namespace Gvx.Sentry.Fsimpl.Gofer;

internal partial class Inode
{
    // SavedDeletedData holds the data of a deleted regular file that open
    // application FDs still reach, between save and restore. Protected by
    // DataMu.
    public byte[]? SavedDeletedData;
}

internal sealed partial class Filesystem : IFilesystemImplPrepareSave, IFilesystemImplBeforeResume, IFilesystemImplSaveRestoreExtension
{
    // SavedDentryRW records the open read and write handles of dentries
    // during save and restore (Go savedDentryRW).
    public Dictionary<Dentry, (bool Read, bool Write)>? SavedDentryRW;

    // SavedDeletedOpenDentries holds deleted dentries that open application
    // FDs still reach, during save and restore.
    public HashSet<Dentry>? SavedDeletedOpenDentries;

    private static StateException Fail(string msg) => new(msg);

    /// <summary>Flushes local state to the server and records open handles (Go: PrepareSave).</summary>
    public void PrepareSave(IContext ctx)
    {
        if (string.IsNullOrEmpty(Iopts.UniqueID.Path))
        {
            throw Fail("gofer.filesystem with no UniqueID cannot be saved");
        }

        // Purge cached dentries, which may not be reopenable after restore
        // due to permission changes.
        RenameMu.Lock();
        EvictAllCachedDentriesLocked(ctx, false);
        RenameMu.Unlock();
        SavedDentryRW = new(ReferenceEqualityComparer.Instance);

        lock (SyncMu)
        {
            // Buffer pipe data so that it is available for reading after
            // restore.
            for (LinkedListNode<SpecialFileFD>? e = SpecialFileFDs.First; e is not null; e = e.Next)
            {
                SpecialFileFD sffd = e.Value;
                if (sffd.Dentry().Inode.FileType() == Linux.S_IFIFO && sffd.Vfsfd.IsReadable())
                {
                    sffd.SavePipeData(ctx);
                }
            }
            // Save file data for deleted regular files which are still
            // accessible through open application FDs.
            for (LinkedListNode<Dentry>? e = SyncableDentries.First; e is not null; e = e.Next)
            {
                if (e.Value.Vfsd.IsDead())
                {
                    e.Value.PrepareSaveDead(ctx);
                }
            }
        }

        // Flush local state to the remote filesystem.
        Errno err = Sync(ctx);
        if (err != Errno.NOERRNO)
        {
            throw Fail(err.Message());
        }
        Root.PrepareSaveRecursive(ctx, Vfs.PrepareSaveOptions.FromContext(ctx));
    }

    /// <summary>Drops the state only a save needs (Go: BeforeResume).</summary>
    public void BeforeResume(IContext ctx)
    {
        if (SavedDeletedOpenDentries is not null)
        {
            foreach (Dentry d in SavedDeletedOpenDentries)
            {
                d.Inode.SavedDeletedData = null;
            }
        }
        SavedDeletedOpenDentries = null;
        SavedDentryRW = null;
    }

    /// <summary>Reconnects to the server and revalidates every dentry (Go: CompleteRestore).</summary>
    public Errno CompleteRestore(IContext ctx)
    {
        string? fail;
        RenameMu.Lock();
        try
        {
            fail = CompleteRestoreLocked(ctx);
        }
        finally
        {
            RenameMu.Unlock();
        }
        if (fail is not null)
        {
            throw Fail($"failed to complete restore for filesystem type \"{Gofer.Name}\": {fail}");
        }
        return Errno.NOERRNO;
    }

    private string? CompleteRestoreLocked(IContext ctx)
    {
        if (Opts.DirectfsEnabled && Gofer.ProcSelfFD < 0)
        {
            return "directfs requires SetProcSelfFD()";
        }
        if (ctx.Value(Vfs.Vfs.CtxRestoreFilesystemFDMap) is not IReadOnlyDictionary<Checkpoint.ResourceID, int> fdmap)
        {
            return "no server FD map available";
        }
        if (!fdmap.TryGetValue(Iopts.UniqueID, out int fd))
        {
            return $"no server FD available for filesystem with unique ID {GoText.Quote(Iopts.UniqueID.ToString())}";
        }
        Opts.Fd = fd;
        lock (InoMu)
        {
            InoByKey.Clear();
        }
        lock (InodeMu)
        {
            InodeByKey.Clear();
        }
        var prevDevMinors = new Dictionary<ulong, uint>(DevMinorByHostDev);
        DevMinorByHostDev.Clear();

        string? err = RestoreRoot(ctx);
        if (err is not null)
        {
            return "failed to restore root: " + err;
        }

        // Restore remaining dentries.
        err = Root.RestoreDescendantsRecursive(ctx);
        if (err is not null)
        {
            return err;
        }

        // Restore deleted files which are still accessible through open
        // application FDs. Go walks a map; the port restores them in inode
        // number order.
        var filesToDelete = new List<(Dentry D, ByteString Name)>();
        var dirsToDelete = new Dictionary<Dentry, ByteString>(ReferenceEqualityComparer.Instance);
        if (SavedDeletedOpenDentries is not null)
        {
            var deleted = new List<Dentry>(SavedDeletedOpenDentries);
            deleted.Sort(static (a, b) => a.Inode.Ino.CompareTo(b.Inode.Ino));
            foreach (Dentry d in deleted)
            {
                if (!SavedDeletedOpenDentries.Contains(d))
                {
                    continue;
                }
                err = d.RestoreDeleted(ctx, filesToDelete, dirsToDelete);
                if (err is not null)
                {
                    return err;
                }
            }
        }

        // Reopen handles for special file FDs. Pipes open without blocking;
        // write-only pipe FDs open last, so that they don't get ENXIO if
        // another FD holds the read end of the same pipe.
        bool haveWriteOnlyPipes = false;
        var sffds = new List<SpecialFileFD>(SpecialFileFDs);
        foreach (SpecialFileFD sffd in sffds)
        {
            if (sffd.Dentry().Inode.FileType() == Linux.S_IFIFO && !sffd.Vfsfd.IsReadable())
            {
                haveWriteOnlyPipes = true;
                continue;
            }
            err = sffd.CompleteRestore(ctx);
            if (err is not null)
            {
                return err;
            }
        }
        if (haveWriteOnlyPipes)
        {
            foreach (SpecialFileFD sffd in sffds)
            {
                if (sffd.Dentry().Inode.FileType() == Linux.S_IFIFO && !sffd.Vfsfd.IsReadable())
                {
                    err = sffd.CompleteRestore(ctx);
                    if (err is not null)
                    {
                        return err;
                    }
                }
            }
        }

        foreach ((Dentry leafD, ByteString name) in filesToDelete)
        {
            Errno uerr = leafD.Parent!.Inode.Unlink(ctx, name, 0);
            if (uerr != Errno.NOERRNO)
            {
                return $"failed to clean up recreated deleted file {GoText.Quote(Fstree.DebugPathname(this, leafD))}: {uerr.Message()}";
            }
        }

        while (dirsToDelete.Count > 0)
        {
            // In case of nested deleted directories, only leaf directories
            // can be deleted; repeat as parent directories become leaves.
            var leaves = new List<Dentry>();
            foreach (Dentry d in dirsToDelete.Keys)
            {
                bool isParent = false;
                foreach (Dentry o in dirsToDelete.Keys)
                {
                    if (ReferenceEquals(o.Parent, d))
                    {
                        isParent = true;
                        break;
                    }
                }
                if (!isParent)
                {
                    leaves.Add(d);
                }
            }
            foreach (Dentry leafD in leaves)
            {
                // Use the name the temporary directory was created with.
                Errno uerr = leafD.Parent!.Inode.Unlink(ctx, dirsToDelete[leafD], Linux.AT_REMOVEDIR);
                if (uerr != Errno.NOERRNO)
                {
                    return $"failed to clean up recreated deleted directory {GoText.Quote(Fstree.DebugPathname(this, leafD))}: {uerr.Message()}";
                }
                dirsToDelete.Remove(leafD);
            }
        }

        ReleaseDevMinors(prevDevMinors);

        // Discard state only required during restore.
        SavedDeletedOpenDentries = null;
        SavedDentryRW = null;
        return null;
    }

    // Go restoreRoot.
    private string? RestoreRoot(IContext ctx)
    {
        Errno err = InitClientAndGetRoot(ctx, out LInode rootInode, out int rootHostFD);
        if (err != Errno.NOERRNO)
        {
            return $"failed to initialize client and get root in mount {GoText.Quote(Iopts.UniqueID.ToString())}: {err.Message()}";
        }
        // The root is always non-synthetic.
        switch (Root.Inode)
        {
            case LisafsInode li:
                return li.RestoreInode(ctx, ref rootInode, Root);
            case DirectfsInode di:
                di.ControlFDLisa = Client!.NewFD(rootInode.ControlFD);
                return di.RestoreFile(ctx, rootHostFD, Root);
            default:
                throw new InvalidOperationException("unknown inode implementation");
        }
    }

    // Go restoreDevMinor.
    internal Errno RestoreDevMinor(InoKey key, uint saved, out uint devMinor)
    {
        ulong dev = Mkdev(key.DevMajor, key.DevMinor);
        DevMu.Lock();
        try
        {
            if (DevMinorByHostDev.TryGetValue(dev, out devMinor))
            {
                return Errno.NOERRNO;
            }
            if (DevMinorByHostDev.ContainsValue(saved))
            {
                return NewDevMinorLocked(dev, out devMinor);
            }
            DevMinorByHostDev[dev] = saved;
            devMinor = saved;
            return Errno.NOERRNO;
        }
        finally
        {
            DevMu.Unlock();
        }
    }

    // Go releaseDevMinors.
    private void ReleaseDevMinors(Dictionary<ulong, uint> prevDevMinors)
    {
        VirtualFilesystem vfsObj = Vfsfs.VirtualFilesystem();
        DevMu.Lock();
        try
        {
            foreach (uint devMinor in prevDevMinors.Values)
            {
                if (!DevMinorByHostDev.ContainsValue(devMinor))
                {
                    vfsObj.PutAnonBlockDevMinor(devMinor);
                }
            }
        }
        finally
        {
            DevMu.Unlock();
        }
    }

    // Go randomNameForDeleted.
    internal static ByteString RandomNameForDeleted(ByteString name)
    {
        Span<byte> b = stackalloc byte[8];
        Rand.Read(b);
        return ByteString.FromString(name.ToString() + ".tmp-gvisor-restore-" + Convert.ToHexStringLower(b));
    }
}

internal partial class Inode
{
    /// <summary>
    /// Returns an error text if the remote file with the given mode and
    /// device number cannot be the file this inode was at checkpoint (Go
    /// validateRestoredFileType).
    /// </summary>
    internal string? ValidateRestoredFileType(uint mode, uint rdevMajor, uint rdevMinor, Dentry d)
    {
        string where = $"gofer.dentry({GoText.Quote(Fstree.DebugPathname(Fs, d))} in mount {GoText.Quote(Fs.Iopts.UniqueID.ToString())}).restoreFile";
        if (DirectfsInode.CheckSupportedFileType(mode) != Errno.NOERRNO)
        {
            return $"{where}: file type validation failed: unsupported file type {DirectfsInode.Octal(mode & Linux.S_IFMT)}";
        }
        if ((mode & Linux.S_IFMT) != FileType())
        {
            return $"{where}: file type validation failed: file type changed from {DirectfsInode.Octal(FileType())} to {DirectfsInode.Octal(mode & Linux.S_IFMT)}";
        }
        if (FileType() == Linux.S_IFCHR && (rdevMajor != RdevMajor || rdevMinor != RdevMinor))
        {
            return $"{where}: device number validation failed: device number changed from {RdevMajor}:{RdevMinor} to {rdevMajor}:{rdevMinor}";
        }
        return null;
    }

    /// <summary>Records the host identity of a restored inode (Go restoreInoKey).</summary>
    internal Errno RestoreInoKey(InoKey key)
    {
        InoKey = key;
        if (Fs.Opts.VirtualInodeNumbers)
        {
            lock (Fs.InoMu)
            {
                Fs.InoByKey[key] = Ino;
            }
        }
        else
        {
            Ino = key.Ino;
            Errno err = Fs.RestoreDevMinor(key, DevMinor, out uint devMinor);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            DevMinor = devMinor;
        }
        // InodeByKey contains non-directory inodes only.
        if (FileType() != Linux.S_IFDIR)
        {
            lock (Fs.InodeMu)
            {
                Fs.InodeByKey[key] = this;
            }
        }
        return Errno.NOERRNO;
    }

    // Reopens the saved handles of d (the tail of Go's restoreInode and
    // restoreFile).
    internal string? RestoreHandles(IContext ctx, Dentry d)
    {
        if (Fs.SavedDentryRW is not null && Fs.SavedDentryRW.TryGetValue(d, out (bool Read, bool Write) rw))
        {
            Errno err = d.EnsureSharedHandle(ctx, rw.Read, rw.Write, false);
            if (err != Errno.NOERRNO)
            {
                return $"failed to restore file handles (read={B(rw.Read)}, write={B(rw.Write)}) for {GoText.Quote(Fstree.DebugPathname(Fs, d))} in mount {GoText.Quote(Fs.Iopts.UniqueID.ToString())}: {err.Message()}";
            }
        }
        return null;

        static string B(bool v) => v ? "true" : "false";
    }
}

internal sealed partial class LisafsInode
{
    /// <summary>Binds the inode to a walked server inode (Go lisafsInode.restoreInode).</summary>
    internal string? RestoreInode(IContext ctx, ref LInode inode, Dentry d)
    {
        string where = $"gofer.dentry({GoText.Quote(Fstree.DebugPathname(Fs, d))} in mount {GoText.Quote(Fs.Iopts.UniqueID.ToString())}).restoreFile";
        if ((inode.Stat.Mask & Linux.STATX_TYPE) == 0)
        {
            Fs.Client!.CloseFD(inode.ControlFD, false);
            return $"{where}: file type validation failed: file type not available";
        }
        string? verr = ValidateRestoredFileType(inode.Stat.Mode, inode.Stat.RdevMajor, inode.Stat.RdevMinor, d);
        if (verr is not null)
        {
            Fs.Client!.CloseFD(inode.ControlFD, false);
            return verr;
        }
        ControlFD = Fs.Client!.NewFD(inode.ControlFD);
        Errno err = RestoreInoKey(InoKey.FromStatx(inode.Stat));
        if (err != Errno.NOERRNO)
        {
            return err.Message();
        }
        // The port's options validate neither sizes nor timestamps.
        lock (MetadataMu)
        {
            if (!CachedMetadataAuthoritative())
            {
                UpdateMetadataFromStatxLocked(inode.Stat);
            }
        }
        return RestoreHandles(ctx, d);
    }
}

internal sealed partial class DirectfsInode
{
    /// <summary>Binds the inode to an opened host file (Go directfsInode.restoreFile).</summary>
    internal string? RestoreFile(IContext ctx, int controlFD, Dentry d)
    {
        if (controlFD < 0)
        {
            return "directfsInode.restoreFile called with invalid controlFD";
        }
        Errno serr = StatxFD(controlFD, out LStatx stat);
        if (serr != Errno.NOERRNO)
        {
            Interop.Posix.Close(controlFD);
            return $"failed to stat {GoText.Quote(Fstree.DebugPathname(Fs, d))} in mount {GoText.Quote(Fs.Iopts.UniqueID.ToString())}: {serr.Message()}";
        }
        string? verr = ValidateRestoredFileType(stat.Mode, stat.RdevMajor, stat.RdevMinor, d);
        if (verr is not null)
        {
            Interop.Posix.Close(controlFD);
            return verr;
        }
        ControlFD = controlFD;
        Errno err = RestoreInoKey(InoKey.FromStatx(stat));
        if (err != Errno.NOERRNO)
        {
            return err.Message();
        }
        lock (MetadataMu)
        {
            if (!CachedMetadataAuthoritative())
            {
                UpdateMetadataFromStatxLocked(stat);
            }
        }
        return RestoreHandles(ctx, d);
    }

    // Opens the child name of dirFD as Go's restoreFile does (tryOpen).
    internal static Errno TryOpenChild(int dirFD, ByteString name, out int childFD)
    {
        childFD = -1;
        Span<byte> scratch = stackalloc byte[256];
        if (!CStr(name.Span, scratch, out ReadOnlySpan<byte> cname))
        {
            return Errno.EINVAL;
        }
        return TryOpen(dirFD, cname, 0, out childFD);
    }

    // Creates the directory name in dirFD with mode (unix.Mkdirat).
    internal static Errno MkdirChild(int dirFD, ByteString name, uint mode)
    {
        Span<byte> scratch = stackalloc byte[256];
        if (!CStr(name.Span, scratch, out ReadOnlySpan<byte> cname))
        {
            return Errno.EINVAL;
        }
        return global::Gvx.Host.HostErrno.FromResult(Interop.Posix.Mkdirat(dirFD, cname, mode));
    }
}

internal sealed partial class Dentry
{
    // Go dentry.prepareSaveDead. Preconditions: Fs.SyncMu is locked.
    internal void PrepareSaveDead(IContext ctx)
    {
        Inode i = Inode;
        if (!i.IsRegularFile() && !IsDir())
        {
            throw new StateException($"gofer.dentry({GoText.Quote(Fstree.DebugPathname(Fs, this))}).prepareSaveDead: only deleted dentries for regular files and directories can be saved, got {new FileMode((ushort)i.Mode)}");
        }
        if (!IsDeleted())
        {
            throw new StateException($"gofer.dentry({GoText.Quote(Fstree.DebugPathname(Fs, this))}).prepareSaveDead: invalidated dentries can't be saved");
        }
        if (i.IsRegularFile())
        {
            if (!i.CachedMetadataAuthoritative())
            {
                // Get updated metadata in case restore validates it.
                Errno err = i.UpdateMetadata(ctx);
                if (err != Errno.NOERRNO)
                {
                    throw new StateException(err.Message());
                }
            }
            PrepareSaveDeletedRegularFile(ctx);
        }
        if (i.IsReadHandleOk() || i.IsWriteHandleOk())
        {
            Fs.SavedDentryRW![this] = (i.IsReadHandleOk(), i.IsWriteHandleOk());
        }
        Fs.SavedDeletedOpenDentries ??= new(ReferenceEqualityComparer.Instance);
        Fs.SavedDeletedOpenDentries.Add(this);
    }

    // Go dentry.prepareSaveDeletedRegularFile.
    private void PrepareSaveDeletedRegularFile(IContext ctx)
    {
        Inode i = Inode;
        string path = GoText.Quote(Fstree.DebugPathname(Fs, this));
        i.HandleMu.RLock();
        try
        {
            // Go readHandleForDeleted.
            if (!i.IsReadHandleOk())
            {
                i.HandleMu.RUnlock();
                Errno oerr = EnsureSharedHandle(ctx, true, false, false);
                i.HandleMu.RLock();
                if (oerr != Errno.NOERRNO)
                {
                    throw new StateException($"failed to open read handle for deleted file {path}: failed to open read handle: {oerr.Message()}");
                }
            }
            Handle h = i.ReadHandle();
            i.DataMu.RLock();
            try
            {
                byte[] data = new byte[i.Size];
                i.SavedDeletedData = data;
                ulong done = 0;
                while (done < (ulong)data.Length)
                {
                    Errno err = h.ReadToBlocksAt(ctx, BlockSeq.Of(Block.FromSafeSlice(data, (int)done, data.Length - (int)done)), done, out ulong n);
                    done += n;
                    if (err != Errno.NOERRNO)
                    {
                        if (err == GoErr.EOF)
                        {
                            break;
                        }
                        throw new StateException($"failed to read deleted file {path}: {err.Message()}");
                    }
                    if (n == 0)
                    {
                        break;
                    }
                }
                if (done < (ulong)data.Length)
                {
                    throw new StateException($"failed to read all of deleted file {path}: read {done} bytes, expected {data.Length}");
                }
            }
            finally
            {
                i.DataMu.RUnlock();
            }
        }
        finally
        {
            i.HandleMu.RUnlock();
        }
    }

    // Go dentry.prepareSaveRecursive.
    internal void PrepareSaveRecursive(IContext ctx, Vfs.PrepareSaveOptions opts)
    {
        Inode i = Inode;
        if (opts.ValidateMetadata && i.IsRegularFile() && !i.CachedMetadataAuthoritative())
        {
            // Get updated metadata in case restore validates it.
            Errno err = i.UpdateMetadata(ctx);
            if (err != Errno.NOERRNO)
            {
                throw new StateException(err.Message());
            }
        }
        if (i.IsReadHandleOk() || i.IsWriteHandleOk())
        {
            Fs.SavedDentryRW![this] = (i.IsReadHandleOk(), i.IsWriteHandleOk());
        }
        lock (ChildrenMu)
        {
            if (Children is null)
            {
                return;
            }
            foreach ((ByteString childName, Dentry? child) in Children.ToArray())
            {
                if (child is null)
                {
                    // Unsaved filesystem state may change across save and
                    // restore. Remove negative entries so that files created
                    // after save are visible after restore.
                    Children.Remove(childName);
                    NegativeChildren--;
                    continue;
                }
                child.PrepareSaveRecursive(ctx, opts);
            }
        }
    }

    // Go dentry.restoreDescendantsRecursive.
    internal string? RestoreDescendantsRecursive(IContext ctx)
    {
        lock (ChildrenMu)
        {
            if (Children is null)
            {
                return null;
            }
            foreach (Dentry? child in Children.Values)
            {
                if (child is null || child.Inode.IsSynthetic())
                {
                    continue;
                }
                string? err = child.RestoreFile(ctx) ?? child.RestoreDescendantsRecursive(ctx);
                if (err is not null)
                {
                    return err;
                }
            }
        }
        return null;
    }

    // Go dentry.restoreFile. Preconditions: the parent is restored.
    internal string? RestoreFile(IContext ctx)
    {
        string What(Inode it, Errno err) =>
            $"failed to walk {GoText.Quote(Fstree.DebugPathname(Fs, this))} of type {new FileMode((ushort)it.FileType())} in mount {GoText.Quote(Fs.Iopts.UniqueID.ToString())}: {err.Message()}";
        switch (Inode)
        {
            case LisafsInode it:
                {
                    // With inode sharing, the inode may be restored already.
                    if (it.ControlFD.Ok())
                    {
                        return null;
                    }
                    Lisafs.ClientFD controlFD = ((LisafsInode)Parent!.Inode).ControlFD;
                    Errno err = controlFD.Walk(new Lisafs.SizedString(Name.Span.ToArray()), out LInode inode);
                    if (err != Errno.NOERRNO)
                    {
                        if (!IsDir() || !ForMountpoint)
                        {
                            return What(it, err);
                        }
                        // Recreate directories that were created for volume
                        // mounts, which restore does not remount.
                        err = controlFD.MkdirAt(new Lisafs.SizedString(Name.Span.ToArray()), it.Mode & 0xfff, it.Uid, it.Gid, out inode);
                        if (err != Errno.NOERRNO)
                        {
                            return $"failed to create mountpoint directory at {GoText.Quote(Fstree.DebugPathname(Fs, this))} in mount {GoText.Quote(Fs.Iopts.UniqueID.ToString())}: {err.Message()}";
                        }
                    }
                    return it.RestoreInode(ctx, ref inode, this);
                }
            case DirectfsInode it:
                {
                    if (it.ControlFD >= 0)
                    {
                        return null;
                    }
                    int controlFD = ((DirectfsInode)Parent!.Inode).ControlFD;
                    Errno err = DirectfsInode.TryOpenChild(controlFD, Name, out int childFD);
                    if (err != Errno.NOERRNO)
                    {
                        if (!IsDir() || !ForMountpoint)
                        {
                            return What(it, err);
                        }
                        err = DirectfsInode.MkdirChild(controlFD, Name, it.Mode);
                        if (err != Errno.NOERRNO)
                        {
                            return $"failed to create mountpoint directory at {GoText.Quote(Fstree.DebugPathname(Fs, this))} in mount {GoText.Quote(Fs.Iopts.UniqueID.ToString())}: {err.Message()}";
                        }
                        err = DirectfsInode.TryOpenChild(controlFD, Name, out childFD);
                        if (err != Errno.NOERRNO)
                        {
                            return $"failed to open {GoText.Quote(Fstree.DebugPathname(Fs, this))} in mount {GoText.Quote(Fs.Iopts.UniqueID.ToString())}: {err.Message()}";
                        }
                    }
                    return it.RestoreFile(ctx, childFD, this);
                }
            default:
                throw new InvalidOperationException("unknown inode implementation");
        }
    }

    // Go dentry.restoreDeleted. Preconditions: the dentry is a regular file
    // or directory.
    internal string? RestoreDeleted(IContext ctx, List<(Dentry D, ByteString Name)> filesToDelete, Dictionary<Dentry, ByteString> dirsToDelete)
    {
        Dentry parent = Parent!;
        if (Fs.SavedDeletedOpenDentries!.Contains(parent))
        {
            // Restore the parent first if it is deleted too.
            string? err = parent.RestoreDeleted(ctx, filesToDelete, dirsToDelete);
            if (err is not null)
            {
                return err;
            }
        }
        if (Inode.IsRegularFile())
        {
            return RestoreDeletedRegularFile(ctx, filesToDelete);
        }
        if (IsDir())
        {
            return RestoreDeletedDirectory(ctx, dirsToDelete);
        }
        return $"gofer.dentry({GoText.Quote(Fstree.DebugPathname(Fs, this))}).restoreDeleted: invalid file type {new FileMode((ushort)Inode.Mode)}";
    }

    // Go dentry.restoreDeletedDirectory.
    private string? RestoreDeletedDirectory(IContext ctx, Dictionary<Dentry, ByteString> dirsToDelete)
    {
        Dentry parent = Parent!;
        Inode i = Inode;
        var mode = new FileMode((ushort)i.Mode);
        ByteString origName = Name;
        Errno err = parent.Inode.Mkdir(ctx, Name, mode, new KUID(i.Uid), new KGID(i.Gid), false, parent, out _);
        bool renamed = false;
        try
        {
            if (err == Errno.EEXIST)
            {
                Fstree.SetParentAndName(Fs, this, parent, Filesystem.RandomNameForDeleted(origName));
                renamed = true;
                Log.Warningf($"Deleted directory {GoText.Quote(Fstree.DebugPathname(Fs, this))} was replaced with a new directory at the same path, using new name {GoText.Quote(Name.ToString())}");
                err = parent.Inode.Mkdir(ctx, Name, mode, new KUID(i.Uid), new KGID(i.Gid), false, parent, out _);
            }
            if (err != Errno.NOERRNO)
            {
                return $"failed to re-create deleted directory {GoText.Quote(Fstree.DebugPathname(Fs, this))}: {err.Message()}";
            }
            string? rerr = RestoreFile(ctx);
            if (rerr is not null)
            {
                Errno uerr = parent.Inode.Unlink(ctx, Name, Linux.AT_REMOVEDIR);
                if (uerr != Errno.NOERRNO)
                {
                    Log.Warningf($"failed to clean up recreated deleted directory {GoText.Quote(Fstree.DebugPathname(Fs, this))}: {uerr.Message()}");
                }
                return "failed to restore deleted directory: " + rerr;
            }
            // Delete the directory later; its children may need it.
            dirsToDelete[this] = Name;
            Fs.SavedDeletedOpenDentries!.Remove(this);
            return null;
        }
        finally
        {
            if (renamed)
            {
                Fstree.SetParentAndName(Fs, this, parent, origName);
            }
        }
    }

    // Go dentry.restoreDeletedRegularFile.
    private string? RestoreDeletedRegularFile(IContext ctx, List<(Dentry D, ByteString Name)> filesToDelete)
    {
        Dentry parent = Parent!;
        Inode i = Inode;
        var mode = new FileMode((ushort)i.Mode);
        ByteString origName = Name;
        // Recreate the file on the host filesystem (temporarily).
        Errno err = parent.Inode.OpenCreate(ctx, Name, Linux.O_WRONLY, mode, new KUID(i.Uid), new KGID(i.Gid), false, parent, out _, out Handle h);
        bool renamed = false;
        try
        {
            if (err == Errno.EEXIST)
            {
                Fstree.SetParentAndName(Fs, this, parent, Filesystem.RandomNameForDeleted(origName));
                renamed = true;
                Log.Warningf($"Deleted file {GoText.Quote(Fstree.DebugPathname(Fs, this))} was replaced with a new file at the same path, using new name {GoText.Quote(Name.ToString())}");
                err = parent.Inode.OpenCreate(ctx, Name, Linux.O_WRONLY, mode, new KUID(i.Uid), new KGID(i.Gid), false, parent, out _, out h);
            }
            if (err != Errno.NOERRNO)
            {
                return $"failed to re-create deleted file {GoText.Quote(Fstree.DebugPathname(Fs, this))}: {err.Message()}";
            }
            ByteString name = Name;
            bool keep = false;
            try
            {
                byte[] data = i.SavedDeletedData ?? [];
                Errno werr = h.WriteFromBlocksAt(ctx, BlockSeq.Of(Block.FromSafeSlice(data)), 0, out ulong n);
                if (werr != Errno.NOERRNO)
                {
                    return $"failed to write deleted file {GoText.Quote(Fstree.DebugPathname(Fs, this))}: {werr.Message()}";
                }
                if (n != (ulong)data.Length)
                {
                    return $"failed to write all of deleted file {GoText.Quote(Fstree.DebugPathname(Fs, this))}: wrote {n} bytes, expected {data.Length}";
                }
                i.SavedDeletedData = null;
                // Timestamps may not match, since the file was recreated; the
                // port's options do not validate them.
                string? rerr = RestoreFile(ctx);
                if (rerr is not null)
                {
                    return "failed to restore deleted regular file: " + rerr;
                }
                keep = true;
                filesToDelete.Add((this, name));
                Fs.SavedDeletedOpenDentries!.Remove(this);
                return null;
            }
            finally
            {
                if (!keep)
                {
                    Errno uerr = parent.Inode.Unlink(ctx, name, 0);
                    if (uerr != Errno.NOERRNO)
                    {
                        Log.Warningf($"failed to clean up recreated deleted file {GoText.Quote(Fstree.DebugPathname(Fs, this))}: {uerr.Message()}");
                    }
                }
                h.Close(ctx);
            }
        }
        finally
        {
            if (renamed)
            {
                Fstree.SetParentAndName(Fs, this, parent, origName);
            }
        }
    }
}

internal sealed partial class SpecialFileFD
{
    // Go specialFileFD.savePipeData. Preconditions: the FD is a readable pipe.
    internal void SavePipeData(IContext ctx)
    {
        lock (_bufMu)
        {
            byte[] buf = new byte[HostArch.PageSize];
            var acc = new List<byte>(_buf ?? []);
            while (true)
            {
                Errno err = Handle.ReadToBlocksAt(ctx, BlockSeq.Of(Block.FromSafeSlice(buf)), ulong.MaxValue, out ulong n);
                if (n != 0)
                {
                    acc.AddRange(buf.AsSpan(0, (int)n));
                }
                if (err != Errno.NOERRNO)
                {
                    if (err == GoErr.EOF || err == Errno.EAGAIN)
                    {
                        break;
                    }
                    throw new StateException(err.Message());
                }
                if (n == 0)
                {
                    break;
                }
            }
            _buf = acc.Count == 0 ? _buf : acc.ToArray();
            if (acc.Count != 0)
            {
                Volatile.Write(ref _haveBuf, 1);
            }
        }
    }

    // Go specialFileFD.completeRestore.
    internal string? CompleteRestore(IContext ctx)
    {
        Dentry d = Dentry();
        Errno err = d.OpenHandle(ctx, Vfsfd.IsReadable(), Vfsfd.IsWritable(), false, out Handle h);
        if (err != Errno.NOERRNO)
        {
            return $"failed to open handle for specialFileFD for {GoText.Quote(Fstree.DebugPathname(d.Fs, d))}: {err.Message()}";
        }
        Handle = h;
        _mmapFile.SetFD(h.Fd);
        if (h.Fd < 0 && !_queue.IsEmpty)
        {
            return $"cannot restore waiters for {GoText.Quote(Fstree.DebugPathname(d.Fs, d))}: gofer did not donate a host file descriptor";
        }
        err = InitWaitQueue(d.Inode.FileType());
        if (err != Errno.NOERRNO)
        {
            return $"restoring wait queue for {GoText.Quote(Fstree.DebugPathname(d.Fs, d))}: {err.Message()}";
        }
        return null;
    }
}
