// Port of pkg/sentry/fsimpl/gofer/filesystem.go: vfs.FilesystemImpl for
// gofer, and the dentry cache eviction of gofer.go.
//
// Go passes **[]*dentry lists that a deferred call drains; the port passes
// a DropList by reference and drains it in finally blocks. Deferred calls
// run last first, so cleanups appear in reverse order of the defers.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Kernel.Pipe;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.Vfs;
using FileMode = Gvx.Abi.FileMode;
using FsmetricPkg = Gvx.Sentry.Fsmetric;
using PipePkg = Gvx.Sentry.Kernel.Pipe.Pipe;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Gofer;

/// <summary>
/// A ResolvingPath with the intent of resolving all components or all but
/// the last (Go resolvingPath).
/// </summary>
internal readonly struct ResolvingPathGofer(ResolvingPath rp, bool excludeLast)
{
    public readonly ResolvingPath Rp = rp;

    // ExcludeLast leaves the last path component unresolved.
    public readonly bool ExcludeLast = excludeLast;

    public static ResolvingPathGofer Full(ResolvingPath rp) => new(rp, false);

    public static ResolvingPathGofer Parent(ResolvingPath rp) => new(rp, true);

    public bool Done() => ExcludeLast ? Rp.Final() : Rp.Done();

    public ResolvingPathGofer Copy() => new(Rp.Copy(), ExcludeLast);

    /// <summary>Preconditions: !Done(); the component is not "." or "..".</summary>
    public void GetComponents(Func<ByteString, bool> emit) => Rp.GetComponents(ExcludeLast, emit);
}

internal sealed partial class Filesystem
{
    private delegate Errno CreateInRemoteDir(Dentry parent, ByteString name, ref DropList? ds, out Dentry? child);

    private delegate Errno CreateInSyntheticDir(Dentry parent, ByteString name, out Dentry? child);

    private static bool IsDot(ReadOnlySpan<byte> name) => name.Length == 1 && name[0] == '.';

    private static bool IsDotDot(ReadOnlySpan<byte> name) => name.Length == 2 && name[0] == '.' && name[1] == '.';

    private static void DecRefAll(IContext ctx, List<IRefCounter>? refs)
    {
        if (refs is null)
        {
            return;
        }
        foreach (IRefCounter r in refs)
        {
            r.DecRef(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno DrainDentryCache(IContext ctx)
    {
        if (DentryCache.IsGlobal)
        {
            return Errno.EOPNOTSUPP;
        }
        RenameMu.Lock();
        try
        {
            // Keep RenameMu locked so lookups cannot repopulate the cache.
            EvictAllCachedDentriesLocked(ctx, true);
            return Client!.FlushCloses();
        }
        finally
        {
            RenameMu.Unlock();
        }
    }

    /// <inheritdoc/>
    public Errno Sync(IContext ctx)
    {
        // Snapshot current syncable dentries and special file FDs.
        List<Dentry> ds;
        List<SpecialFileFD> sffds;
        lock (SyncMu)
        {
            ds = new List<Dentry>(SyncableDentries.Count);
            ds.AddRange(SyncableDentries);
            sffds = new List<SpecialFileFD>(SpecialFileFDs.Count);
            sffds.AddRange(SpecialFileFDs);
        }

        // Return the first error, but sync everything we can regardless.
        Errno retErr = Errno.NOERRNO;
        foreach (Dentry d in ds)
        {
            Errno err = d.SyncCachedFile(ctx, true, false);
            if (err != Errno.NOERRNO)
            {
                Log.Infof($"gofer.filesystem.Sync: dentry.syncCachedFile failed: {err.Message()}");
                if (retErr == Errno.NOERRNO)
                {
                    retErr = err;
                }
            }
        }

        // Sync special files, which may be writable but do not use dentry
        // shared handles.
        foreach (SpecialFileFD sffd in sffds)
        {
            Errno err = sffd.SyncImpl(ctx, true, false);
            if (err != Errno.NOERRNO)
            {
                Log.Infof($"gofer.filesystem.Sync: specialFileFD.sync failed: {err.Message()}");
                if (retErr == Errno.NOERRNO)
                {
                    retErr = err;
                }
            }
        }
        return retErr;
    }

    /// <summary>
    /// Unlocks RenameMu for reading, then checks caching of the dentries in
    /// ds (Go renameMuRUnlockAndCheckCaching).
    /// </summary>
    internal void RenameMuRUnlockAndCheckCaching(IContext ctx, ref DropList? ds)
    {
        RenameMu.RUnlock();
        if (ds is null)
        {
            return;
        }
        foreach (Dentry d in ds)
        {
            d.CheckCachingLocked(ctx, false, false);
        }
        DropList.Put(ds);
        ds = null;
    }

    internal void RenameMuUnlockAndCheckCaching(IContext ctx, ref DropList? ds)
    {
        if (ds is null)
        {
            RenameMu.Unlock();
            return;
        }
        try
        {
            foreach (Dentry d in ds)
            {
                d.CheckCachingLocked(ctx, true, false);
            }
        }
        finally
        {
            RenameMu.Unlock();
        }
        DropList.Put(ds);
        ds = null;
    }

    /// <summary>
    /// Evicts cached dentries until none remain, including ancestors that
    /// become evictable (Go evictAllCachedDentriesLocked).
    /// Preconditions: RenameMu is locked for writing.
    /// </summary>
    public void EvictAllCachedDentriesLocked(IContext ctx, bool keepRenameMu)
    {
        while (EvictCachedDentryLocked(ctx, keepRenameMu))
        {
        }
    }

    /// <summary>
    /// Attempts to evict one cached dentry; reports whether it found a victim
    /// (Go evictCachedDentryLocked). Preconditions: RenameMu is locked for writing.
    /// </summary>
    public bool EvictCachedDentryLocked(IContext ctx, bool keepRenameMu)
    {
        Dentry? victim;
        lock (DentryCache.Mu)
        {
            victim = DentryCache.Dentries.Last?.Value;
        }
        if (victim is null)
        {
            return false;
        }
        if (victim.Fs == this)
        {
            victim.EvictLocked(ctx, keepRenameMu);
            return true;
        }
        // The cache is shared and the victim is from another filesystem.
        // Unlock RenameMu to avoid deadlocking on each other's RenameMu.
        RenameMu.Unlock();
        try
        {
            victim.Evict(ctx);
        }
        finally
        {
            RenameMu.Lock();
        }
        return true;
    }

    /// <summary>
    /// Resolves rp.Component to an existing file, starting from d (Go
    /// stepLocked). Preconditions: RenameMu is locked; d.OpMu is locked for
    /// reading; !rp.Done().
    /// </summary>
    internal Errno StepLocked(IContext ctx, ResolvingPathGofer rpg, Dentry d, bool mayFollowSymlinks, ref DropList? ds, out Dentry? next, out bool followedSymlink)
    {
        next = null;
        followedSymlink = false;
        ResolvingPath rp = rpg.Rp;
        if (!d.IsDir())
        {
            return Errno.ENOTDIR;
        }
        Errno err = d.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ReadOnlySpan<byte> name = rp.Component;
        if (IsDot(name))
        {
            rp.Advance();
            next = d;
            return Errno.NOERRNO;
        }
        if (IsDotDot(name))
        {
            Dentry? parent = d.Parent;
            err = rp.CheckRoot(ctx, d.Vfsd, out bool isRoot);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (isRoot || parent is null)
            {
                rp.Advance();
                next = d;
                return Errno.NOERRNO;
            }
            err = rp.CheckMount(ctx, parent.Vfsd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            rp.Advance();
            next = parent;
            return Errno.NOERRNO;
        }
        err = GetChildAndWalkPathLocked(ctx, d, rpg, ref ds, out Dentry? child);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = rp.CheckMount(ctx, child!.Vfsd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (child.Inode.IsSymlink() && mayFollowSymlinks && rp.ShouldFollowSymlink())
        {
            err = child.Readlink(ctx, rp.Mount(), out ByteString target);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = rp.HandleSymlink(target, out followedSymlink);
            next = d;
            return err;
        }
        rp.Advance();
        next = child;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Returns the child of parent named name; ENOENT if it does not exist
    /// (Go getChildLocked). Preconditions: RenameMu is locked; parent.OpMu is
    /// locked; parent is a directory; name is not "." or "..".
    /// </summary>
    internal Errno GetChildLocked(IContext ctx, Dentry parent, ByteString name, ref DropList? ds, out Dentry? child)
    {
        Errno err = parent.GetCachedChildLocked(name, out child);
        if (child is not null || err != Errno.NOERRNO)
        {
            return err;
        }
        // No race check is needed because parent.OpMu is held for writing.
        return GetRemoteChildLocked(ctx, parent, name, false, ref ds, out child);
    }

    /// <summary>
    /// Like GetChildLocked for a child that is not cached (Go
    /// getRemoteChildLocked). With checkForRace, parent.OpMu may be held for
    /// reading and a racing lookup's cached child wins.
    /// </summary>
    internal Errno GetRemoteChildLocked(IContext ctx, Dentry parent, ByteString name, bool checkForRace, ref DropList? ds, out Dentry? child)
    {
        Errno err = parent.Inode.GetRemoteChild(ctx, name, out child);
        // Cache the result appropriately in the dentry tree.
        if (err != Errno.NOERRNO)
        {
            if (err == Errno.ENOENT)
            {
                lock (parent.ChildrenMu)
                {
                    parent.CacheNegativeLookupLocked(name);
                }
            }
            child = null;
            return err;
        }

        lock (parent.ChildrenMu)
        {
            if (checkForRace)
            {
                // See if we raced with another lookup that cached the child.
                if (parent.Children is not null && parent.Children.TryGetValue(name, out Dentry? cachedChild) && cachedChild is not null)
                {
                    // Destroy our child, which has no handles, no data, and
                    // has not been cached, and return the cached one.
                    bool destroyInode = false;
                    lock (InodeMu)
                    {
                        if (child!.Inode.DecRefReachedZero())
                        {
                            destroyInode = true;
                            if (!child.IsDir() && InodeByKey.TryGetValue(child.Inode.InoKey, out Inode? cur) && ReferenceEquals(cur, child.Inode))
                            {
                                InodeByKey.Remove(child.Inode.InoKey);
                            }
                        }
                    }
                    child.DestroyDisconnected(ctx, destroyInode);
                    child = cachedChild;
                    return Errno.NOERRNO;
                }
            }
            parent.CacheNewChildLocked(child!, name);
            DropList.AppendNewChild(ref ds, parent, child!);
            return Errno.NOERRNO;
        }
    }

    /// <summary>
    /// GetChildLocked that may prefetch the path of rp (Go
    /// getChildAndWalkPathLocked). Preconditions: parent.OpMu is locked for reading.
    /// </summary>
    internal Errno GetChildAndWalkPathLocked(IContext ctx, Dentry parent, ResolvingPathGofer rp, ref DropList? ds, out Dentry? child)
    {
        Errno err = parent.GetCachedChildLocked(rp.Rp.Component, out child);
        if (child is not null || err != Errno.NOERRNO)
        {
            return err;
        }
        // GetRemoteChildAndWalkPathLocked handles dentry caching.
        return parent.Inode.GetRemoteChildAndWalkPathLocked(ctx, rp, ref ds, parent, out child);
    }

    /// <summary>
    /// Resolves all but the last component of rp to a directory, starting at
    /// d (Go walkParentDirLocked). Does not check that it is searchable.
    /// Preconditions: RenameMu is locked; !rp.Done().
    /// </summary>
    internal Errno WalkParentDirLocked(IContext ctx, ResolvingPath vfsRP, Dentry d, ref DropList? ds, out Dentry? parent)
    {
        parent = null;
        ResolvingPathGofer rp = ResolvingPathGofer.Parent(vfsRP);
        Errno err = RevalidatePath(ctx, rp, d, ref ds);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        while (!rp.Done())
        {
            d.OpMu.RLock();
            Dentry? next;
            bool followedSymlink;
            try
            {
                err = StepLocked(ctx, rp, d, true, ref ds, out next, out followedSymlink);
            }
            finally
            {
                d.OpMu.RUnlock();
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            d = next!;
            if (followedSymlink)
            {
                err = RevalidatePath(ctx, rp, d, ref ds);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
        }
        if (!d.IsDir())
        {
            return Errno.ENOTDIR;
        }
        parent = d;
        return Errno.NOERRNO;
    }

    /// <summary>Resolves rp to an existing file (Go resolveLocked). Preconditions: RenameMu is locked.</summary>
    internal Errno ResolveLocked(IContext ctx, ResolvingPath vfsRP, ref DropList? ds, out Dentry? result)
    {
        result = null;
        ResolvingPathGofer rp = ResolvingPathGofer.Full(vfsRP);
        var d = (Dentry)vfsRP.Start().Impl();
        Errno err = RevalidatePath(ctx, rp, d, ref ds);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        while (!rp.Done())
        {
            d.OpMu.RLock();
            Dentry? next;
            bool followedSymlink;
            try
            {
                err = StepLocked(ctx, rp, d, true, ref ds, out next, out followedSymlink);
            }
            finally
            {
                d.OpMu.RUnlock();
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            d = next!;
            if (followedSymlink)
            {
                err = RevalidatePath(ctx, rp, d, ref ds);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
        }
        if (vfsRP.MustBeDir() && !d.IsDir())
        {
            return Errno.ENOTDIR;
        }
        result = d;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Checks that creating a file at rp is permitted, then creates it in a
    /// remote or synthetic parent (Go doCreateAt). Preconditions: !rp.Done();
    /// the final component is not followed.
    /// </summary>
    private Errno DoCreateAt(IContext ctx, ResolvingPath rp, bool dir, CreateInRemoteDir createInRemoteDir, CreateInSyntheticDir? createInSyntheticDir)
    {
        DropList? ds = null;
        RenameMu.RLock();
        try
        {
            var start = (Dentry)rp.Start().Impl();
            Errno err = WalkParentDirLocked(ctx, rp, start, ref ds, out Dentry? parentOut);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            Dentry parent = parentOut!;

            // First check that the parent can be searched, then existence,
            // and lastly that the mount is writable.
            err = parent.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ReadOnlySpan<byte> nameSpan = rp.Component;
            if (IsDot(nameSpan) || IsDotDot(nameSpan))
            {
                return Errno.EEXIST;
            }
            var name = new ByteString(nameSpan);
            if (parent.IsDeleted())
            {
                return Errno.ENOENT;
            }
            err = RevalidateOne(ctx, rp.VirtualFilesystem(), parent, name, ref ds);
            if (err != Errno.NOERRNO)
            {
                return err;
            }

            parent.OpMu.Lock();
            try
            {
                if (name.Length > Gofer.MaxFilenameLen)
                {
                    return Errno.ENAMETOOLONG;
                }
                // Check for existence only if caching information is
                // available; the creation RPCs check otherwise.
                lock (parent.ChildrenMu)
                {
                    if (parent.Children is not null && parent.Children.TryGetValue(name, out Dentry? c) && c is not null)
                    {
                        return Errno.EEXIST;
                    }
                    if (parent.ChildrenSet is not null && parent.ChildrenSet.Contains(name))
                    {
                        return Errno.EEXIST;
                    }
                }

                Mount mnt = rp.Mount();
                err = mnt.CheckBeginWrite();
                if (err != Errno.NOERRNO)
                {
                    // Existence check takes precedence.
                    Errno existenceErr = CheckExistence(ctx, parent, name, ref ds);
                    return existenceErr != Errno.NOERRNO ? existenceErr : err;
                }
                try
                {
                    err = parent.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite);
                    if (err != Errno.NOERRNO)
                    {
                        // Existence check takes precedence.
                        Errno existenceErr = CheckExistence(ctx, parent, name, ref ds);
                        return existenceErr != Errno.NOERRNO ? existenceErr : err;
                    }
                    if (!dir && rp.MustBeDir())
                    {
                        return Errno.ENOENT;
                    }
                    Dentry? child;
                    if (parent.Inode.IsSynthetic())
                    {
                        if (createInSyntheticDir is null)
                        {
                            return Errno.EPERM;
                        }
                        err = createInSyntheticDir(parent, name, out child);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        lock (parent.ChildrenMu)
                        {
                            parent.CacheNewChildLocked(child!, name);
                            parent.SyntheticChildren++;
                            parent.ClearDirentsLocked();
                        }
                        parent.TouchCMtime();
                        uint sev = Linux.IN_CREATE;
                        if (dir)
                        {
                            sev |= Linux.IN_ISDIR;
                        }
                        parent.Inode.Watches.Notify(Dentry.WithCheckCachingList(ctx, ref ds), name, sev, 0, EventType.InodeEvent, false);
                        return Errno.NOERRNO;
                    }
                    // No cached dentry exists; however, in InteropModeShared
                    // there might still be a file at name. The creation RPC
                    // fails with EEXIST in that case, as we would have.
                    err = createInRemoteDir(parent, name, ref ds, out child);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    lock (parent.ChildrenMu)
                    {
                        parent.CacheNewChildLocked(child!, name);
                        if (child!.Inode.IsSynthetic())
                        {
                            parent.SyntheticChildren++;
                            DropList.Append(ref ds, parent);
                        }
                        else
                        {
                            DropList.AppendNewChild(ref ds, parent, child);
                        }
                        if (Opts.Interop != InteropMode.InteropModeShared)
                        {
                            if (parent.Children!.TryGetValue(name, out Dentry? nc) && nc is null)
                            {
                                // Delete the now-stale negative dentry.
                                parent.Children.Remove(name);
                                parent.NegativeChildren--;
                            }
                            parent.ClearDirentsLocked();
                            parent.TouchCMtime();
                        }
                    }
                    uint ev = Linux.IN_CREATE;
                    if (dir)
                    {
                        ev |= Linux.IN_ISDIR;
                    }
                    parent.Inode.Watches.Notify(Dentry.WithCheckCachingList(ctx, ref ds), name, ev, 0, EventType.InodeEvent, false);
                    return Errno.NOERRNO;
                }
                finally
                {
                    mnt.EndWrite();
                }
            }
            finally
            {
                parent.OpMu.Unlock();
            }
        }
        finally
        {
            RenameMuRUnlockAndCheckCaching(ctx, ref ds);
        }
    }

    private Errno CheckExistence(IContext ctx, Dentry parent, ByteString name, ref DropList? ds)
    {
        Errno err = GetChildLocked(ctx, parent, name, ref ds, out Dentry? child);
        if (err != Errno.NOERRNO && err != Errno.ENOENT)
        {
            return err;
        }
        if (child is not null)
        {
            return Errno.EEXIST;
        }
        return Errno.NOERRNO;
    }

    /// <summary>Go filesystem.unlinkAt. Preconditions: !rp.Done().</summary>
    private Errno UnlinkAtImpl(IContext ctx, ResolvingPath rp, bool dir)
    {
        DropList? ds = null;
        RenameMu.RLock();
        // DecRef outside of RenameMu, because forgetting a dead mountpoint
        // could release this filesystem, which takes RenameMu.
        List<IRefCounter>? toDecRef = null;
        try
        {
            try
            {
                return UnlinkAtLocked(ctx, rp, dir, ref ds, ref toDecRef);
            }
            finally
            {
                RenameMuRUnlockAndCheckCaching(ctx, ref ds);
            }
        }
        finally
        {
            DecRefAll(ctx, toDecRef);
        }
    }

    private Errno UnlinkAtLocked(IContext ctx, ResolvingPath rp, bool dir, ref DropList? ds, ref List<IRefCounter>? toDecRef)
    {
        var start = (Dentry)rp.Start().Impl();
        Errno err = WalkParentDirLocked(ctx, rp, start, ref ds, out Dentry? parentOut);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Dentry parent = parentOut!;
        err = parent.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite | AccessTypes.MayExec);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = rp.Mount().CheckBeginWrite();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            ReadOnlySpan<byte> nameSpan = rp.Component;
            if (dir)
            {
                if (IsDot(nameSpan))
                {
                    return Errno.EINVAL;
                }
                if (IsDotDot(nameSpan))
                {
                    return Errno.ENOTEMPTY;
                }
            }
            else if (IsDot(nameSpan) || IsDotDot(nameSpan))
            {
                return Errno.EISDIR;
            }
            var name = new ByteString(nameSpan);

            VirtualFilesystem vfsObj = rp.VirtualFilesystem();
            err = RevalidateOne(ctx, vfsObj, parent, name, ref ds);
            if (err != Errno.NOERRNO)
            {
                return err;
            }

            MountNamespace mntns = VfsFns.MountNamespaceFromContext(ctx)!;
            try
            {
                parent.OpMu.Lock();
                try
                {
                    lock (parent.ChildrenMu)
                    {
                        if (parent.ChildrenSet is not null && !parent.ChildrenSet.Contains(name))
                        {
                            return Errno.ENOENT;
                        }
                    }

                    if (!dir && rp.MustBeDir())
                    {
                        // The trailing slash makes this fail regardless, but
                        // the error depends on whether the child exists and is
                        // a directory.
                        err = GetChildLocked(ctx, parent, name, ref ds, out Dentry? c);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        return c!.IsDir() ? Errno.EISDIR : Errno.ENOTDIR;
                    }

                    // Load the child if the sticky bit is set, to determine
                    // whether deletion is allowed.
                    Dentry? child = null;
                    if ((parent.Inode.Mode & Linux.ModeSticky) == 0)
                    {
                        bool ok;
                        lock (parent.ChildrenMu)
                        {
                            ok = parent.Children is not null && parent.Children.TryGetValue(name, out child);
                        }
                        if (ok && child is null)
                        {
                            // Hit a negative cached entry; the child doesn't exist.
                            return Errno.ENOENT;
                        }
                    }
                    else
                    {
                        err = StepLocked(ctx, ResolvingPathGofer.Full(rp), parent, false, ref ds, out child, out _);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        err = parent.MayDelete(rp.Credentials(), child!);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                    }

                    // If a child dentry exists, prepare to delete it; this
                    // fails if it is a mount point. Lock child.ChildrenMu
                    // first to keep a consistent lock order with VFS.
                    bool childLocked = false;
                    if (child is not null)
                    {
                        child.ChildrenMu.Enter();
                        childLocked = true;
                    }
                    try
                    {
                        if (child is not null)
                        {
                            err = vfsObj.PrepareDeleteDentry(mntns, child.Vfsd);
                            if (err != Errno.NOERRNO)
                            {
                                return err;
                            }
                        }
                        uint flags = 0;
                        // If a dentry exists, use it for best-effort checks on
                        // its deletability.
                        if (dir)
                        {
                            if (child is not null)
                            {
                                // The child must be an empty directory.
                                if (child.SyntheticChildren != 0)
                                {
                                    vfsObj.AbortDeleteDentry(child.Vfsd);
                                    return Errno.ENOTEMPTY;
                                }
                                // Under InteropModeShared the child wasn't
                                // revalidated, so skip these checks.
                                if (child.Inode.CachedMetadataAuthoritative())
                                {
                                    if (!child.IsDir())
                                    {
                                        vfsObj.AbortDeleteDentry(child.Vfsd);
                                        return Errno.ENOTDIR;
                                    }
                                    if (child.Children is not null)
                                    {
                                        foreach (Dentry? grandchild in child.Children.Values)
                                        {
                                            if (grandchild is not null)
                                            {
                                                vfsObj.AbortDeleteDentry(child.Vfsd);
                                                return Errno.ENOTEMPTY;
                                            }
                                        }
                                    }
                                }
                            }
                            flags = Linux.AT_REMOVEDIR;
                        }
                        else if (child is not null && child.IsDir())
                        {
                            // The child must be a non-directory file.
                            vfsObj.AbortDeleteDentry(child.Vfsd);
                            return Errno.EISDIR;
                        }
                        if (parent.Inode.IsSynthetic())
                        {
                            if (child is null)
                            {
                                return Errno.ENOENT;
                            }
                        }
                        else if (child is null || !child.Inode.IsSynthetic())
                        {
                            err = parent.Inode.Unlink(ctx, name, flags);
                            if (err != Errno.NOERRNO)
                            {
                                if (child is not null)
                                {
                                    vfsObj.AbortDeleteDentry(child.Vfsd);
                                }
                                return err;
                            }
                        }

                        IContext nctx = Dentry.WithCheckCachingList(ctx, ref ds);
                        if (!dir)
                        {
                            VfsFns.InotifyRemoveChild(nctx, child?.Inode.Watches, parent.Inode.Watches, name);
                        }

                        lock (parent.ChildrenMu)
                        {
                            if (child is not null)
                            {
                                toDecRef = vfsObj.CommitDeleteDentry(ctx, child.Vfsd);
                                child.SetDeleted();
                                child.DecLinks();
                                // Drop the extra reference described by
                                // Dentry.Refs. We can't race with another
                                // unlink, invalidation, or rename here.
                                if (child.Inode.IsSynthetic())
                                {
                                    parent.SyntheticChildren--;
                                    child.DecRefNoCaching();
                                }
                                else if (child.Inode.Endpoint is not null)
                                {
                                    child.DecRefNoCaching();
                                }
                                if (dir && Volatile.Read(ref child.Refs) == 0)
                                {
                                    // Linux sends the child's IN_DELETE_SELF
                                    // when the last reference is dropped; with
                                    // no extra references left, send it now.
                                    child.Inode.Watches.HandleDeletion(nctx);
                                }
                                DropList.Append(ref ds, child);
                            }
                            if (dir)
                            {
                                parent.Inode.Watches.Notify(nctx, name, Linux.IN_DELETE | Linux.IN_ISDIR, 0, EventType.InodeEvent, true);
                            }
                            parent.CacheNegativeLookupLocked(name);
                            if (parent.Inode.CachedMetadataAuthoritative())
                            {
                                parent.ClearDirentsLocked();
                                parent.TouchCMtime();
                                if (dir)
                                {
                                    parent.DecLinks();
                                }
                            }
                        }
                        return Errno.NOERRNO;
                    }
                    finally
                    {
                        if (childLocked)
                        {
                            child!.ChildrenMu.Exit();
                        }
                    }
                }
                finally
                {
                    parent.OpMu.Unlock();
                }
            }
            finally
            {
                mntns.DecRef(ctx);
            }
        }
        finally
        {
            rp.Mount().EndWrite();
        }
    }

    /// <inheritdoc/>
    public Errno AccessAt(IContext ctx, ResolvingPath rp, Credentials creds, AccessTypes ats)
    {
        DropList? ds = null;
        RenameMu.RLock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, ref ds, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = d!.CheckPermissions(creds, ats);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return VfsFns.CheckMountAccess(rp, ats, new FileMode((ushort)d.Inode.Mode));
        }
        finally
        {
            RenameMuRUnlockAndCheckCaching(ctx, ref ds);
        }
    }

    /// <inheritdoc/>
    public Errno GetDentryAt(IContext ctx, ResolvingPath rp, GetDentryOptions opts, out VfsDentry? result)
    {
        result = null;
        DropList? ds = null;
        RenameMu.RLock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, ref ds, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (opts.CheckSearchable)
            {
                if (!d!.IsDir())
                {
                    return Errno.ENOTDIR;
                }
                err = d.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            d!.IncRef();
            // Check caching so the dentry can leave the cache if needed.
            DropList.Append(ref ds, d);
            result = d.Vfsd;
            return Errno.NOERRNO;
        }
        finally
        {
            RenameMuRUnlockAndCheckCaching(ctx, ref ds);
        }
    }

    /// <inheritdoc/>
    public Errno GetParentDentryAt(IContext ctx, ResolvingPath rp, out VfsDentry? result)
    {
        result = null;
        DropList? ds = null;
        RenameMu.RLock();
        try
        {
            var start = (Dentry)rp.Start().Impl();
            Errno err = WalkParentDirLocked(ctx, rp, start, ref ds, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            d!.IncRef();
            DropList.Append(ref ds, d);
            result = d.Vfsd;
            return Errno.NOERRNO;
        }
        finally
        {
            RenameMuRUnlockAndCheckCaching(ctx, ref ds);
        }
    }

    /// <inheritdoc/>
    public Errno LinkAt(IContext ctx, ResolvingPath rp, VirtualDentry vd)
    {
        Errno err = DoCreateAt(ctx, rp, false, (Dentry parent, ByteString name, ref DropList? ds, out Dentry? child) =>
        {
            child = null;
            if (!ReferenceEquals(rp.Mount(), vd.Mount))
            {
                return Errno.EXDEV;
            }
            var d = (Dentry)vd.Dentry.Impl();
            if (d.IsDir())
            {
                return Errno.EPERM;
            }
            var gid = new KGID(d.Inode.Gid);
            var uid = new KUID(d.Inode.Uid);
            var mode = new FileMode((ushort)d.Inode.Mode);
            Errno e = VfsFns.MayLink(rp.Credentials(), mode, null, uid, gid);
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            if (d.Inode.Nlink == 0)
            {
                return Errno.ENOENT;
            }
            if (d.Inode.Nlink == uint.MaxValue)
            {
                return Errno.EMLINK;
            }
            if (d.Inode.IsSynthetic())
            {
                return Errno.EOPNOTSUPP;
            }
            return parent.Inode.Link(ctx, d, name, parent, out child);
        }, null);
        if (err == Errno.NOERRNO)
        {
            // Success!
            ((Dentry)vd.Dentry.Impl()).IncLinks();
        }
        return err;
    }

    /// <inheritdoc/>
    public Errno MkdirAt(IContext ctx, ResolvingPath rp, MkdirOptions opts)
    {
        Credentials creds = rp.Credentials();
        return DoCreateAt(ctx, rp, true, (Dentry parent, ByteString name, ref DropList? ds, out Dentry? child) =>
        {
            // If the parent is a setgid directory, use the parent's GID
            // rather than the caller's and enable setgid.
            KGID kgid = creds.FilesystemKGID;
            FileMode mode = opts.Mode;
            if ((parent.Inode.Mode & Linux.S_ISGID) != 0)
            {
                kgid = new KGID(parent.Inode.Gid);
                mode = new FileMode((ushort)(mode.Value | Linux.S_ISGID));
            }

            Errno e = parent.Inode.Mkdir(ctx, name, mode, creds.FilesystemKUID, kgid, true, parent, out child);
            if (e == Errno.NOERRNO)
            {
                if (Opts.Interop != InteropMode.InteropModeShared)
                {
                    parent.IncLinks();
                }
                child!.ForMountpoint = opts.ForSyntheticMountpoint;
                return Errno.NOERRNO;
            }

            if (!opts.ForSyntheticMountpoint || e == Errno.EEXIST)
            {
                return e;
            }
            Log.Infof($"Failed to create remote directory {GoText.Quote(name.Span)}: {e.Message()}; falling back to synthetic directory");
            child = NewSyntheticDentry(new CreateSyntheticOpts
            {
                Name = name,
                Mode = new FileMode((ushort)(Linux.S_IFDIR | opts.Mode.Value)),
                Kuid = creds.FilesystemKUID,
                Kgid = creds.FilesystemKGID,
            });
            if (Opts.Interop != InteropMode.InteropModeShared)
            {
                parent.IncLinks();
            }
            return Errno.NOERRNO;
        }, (Dentry parent, ByteString name, out Dentry? child) =>
        {
            child = null;
            if (!opts.ForSyntheticMountpoint)
            {
                // Can't create non-synthetic files in synthetic directories.
                return Errno.EPERM;
            }
            child = NewSyntheticDentry(new CreateSyntheticOpts
            {
                Name = name,
                Mode = new FileMode((ushort)(Linux.S_IFDIR | opts.Mode.Value)),
                Kuid = creds.FilesystemKUID,
                Kgid = creds.FilesystemKGID,
            });
            parent.IncLinks();
            return Errno.NOERRNO;
        });
    }

    /// <inheritdoc/>
    public Errno MknodAt(IContext ctx, ResolvingPath rp, MknodOptions opts)
    {
        return DoCreateAt(ctx, rp, false, (Dentry parent, ByteString name, ref DropList? ds, out Dentry? child) =>
        {
            Credentials creds = rp.Credentials();
            Errno e = parent.Inode.Mknod(ctx, name, creds, opts, parent, out child);
            if (e == Errno.NOERRNO)
            {
                return Errno.NOERRNO;
            }
            if (e != Errno.EPERM)
            {
                return e;
            }

            // EPERM means that the gofer does not allow creating a socket or
            // pipe. Fall back to a synthetic one kept entirely in memory.

            // Check that we're not overriding an existing file.
            e = StepLocked(ctx, ResolvingPathGofer.Full(rp), parent, false, ref ds, out _, out _);
            if (e == Errno.NOERRNO)
            {
                // Step succeeded; another file exists.
                return Errno.EEXIST;
            }
            if (e != Errno.ENOENT)
            {
                // The file may or may not exist.
                return e;
            }

            switch (opts.Mode.FileType().Value)
            {
                case Linux.S_IFSOCK:
                    child = NewSyntheticDentry(new CreateSyntheticOpts
                    {
                        Name = name,
                        Mode = opts.Mode,
                        Kuid = creds.FilesystemKUID,
                        Kgid = creds.FilesystemKGID,
                        Endpoint = opts.Endpoint,
                    });
                    return Errno.NOERRNO;
                case Linux.S_IFIFO:
                    child = NewSyntheticDentry(new CreateSyntheticOpts
                    {
                        Name = name,
                        Mode = opts.Mode,
                        Kuid = creds.FilesystemKUID,
                        Kgid = creds.FilesystemKGID,
                        Pipe = new VFSPipe(true, PipePkg.DefaultPipeSize),
                    });
                    return Errno.NOERRNO;
            }
            // Retain the gofer's error if a synthetic file cannot be created.
            return Errno.EPERM;
        }, null);
    }

    /// <inheritdoc/>
    public Errno OpenAt(IContext ctx, ResolvingPath rp, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        // Reject O_TMPFILE, which needs remote filesystem support.
        if ((opts.Flags & Linux.O_TMPFILE) != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        bool mayCreate = (opts.Flags & Linux.O_CREAT) != 0;
        bool mustCreate = (opts.Flags & (Linux.O_CREAT | Linux.O_EXCL)) == (Linux.O_CREAT | Linux.O_EXCL);

        DropList? ds = null;
        RenameMu.RLock();
        bool unlocked = false;
        Dentry? toOpen = null;
        try
        {
            var start = (Dentry)rp.Start().Impl();
            if (rp.Done())
            {
                // Reject attempts to open mount root directory with O_CREAT.
                if (mayCreate && rp.MustBeDir())
                {
                    return Errno.EISDIR;
                }
                if (mustCreate)
                {
                    return Errno.EEXIST;
                }
                // The start is a file if the path ends at the root of a file
                // bind mount or at a magic link to a file.
                if (rp.MustBeDir() && !start.IsDir())
                {
                    return Errno.ENOTDIR;
                }
                if (!start.Inode.CachedMetadataAuthoritative())
                {
                    // Refresh the dentry's attributes before opening.
                    Errno uerr = start.Inode.UpdateMetadata(ctx);
                    if (uerr != Errno.NOERRNO)
                    {
                        return uerr;
                    }
                }
                start.IncRef();
                toOpen = start;
            }
            else
            {
                while (true)
                {
                    Errno err = WalkParentDirLocked(ctx, rp, start, ref ds, out Dentry? parentOut);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    Dentry parent = parentOut!;
                    // Check for search permission in the parent directory.
                    err = parent.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    // Reject attempts to open directories with O_CREAT.
                    if (mayCreate && rp.MustBeDir())
                    {
                        return Errno.EISDIR;
                    }
                    err = RevalidateOne(ctx, rp.VirtualFilesystem(), parent, new ByteString(rp.Component), ref ds);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    // Don't hold OpMu for writing here, to avoid serializing
                    // opens in the same directory when the file exists.
                    Dentry? child;
                    bool followedSymlink;
                    parent.OpMu.RLock();
                    try
                    {
                        err = StepLocked(ctx, ResolvingPathGofer.Full(rp), parent, true, ref ds, out child, out followedSymlink);
                    }
                    finally
                    {
                        parent.OpMu.RUnlock();
                    }
                    if (followedSymlink)
                    {
                        if (mustCreate)
                        {
                            // EEXIST for an existing symlink opened with O_EXCL.
                            return Errno.EEXIST;
                        }
                        if (err != Errno.NOERRNO)
                        {
                            // The VFS layer handles this symlink resolution error.
                            return err;
                        }
                        start = parent;
                        continue;
                    }
                    if (err == Errno.ENOENT && mayCreate)
                    {
                        if (parent.Inode.IsSynthetic())
                        {
                            return Errno.EPERM;
                        }

                        // Take OpMu for writing; the file may have been
                        // created concurrently since the check above.
                        parent.OpMu.Lock();
                        try
                        {
                            Errno createErr = parent.CreateAndOpenChildLocked(ctx, rp, opts, ref ds, out fd);
                            if (createErr != Errno.EEXIST)
                            {
                                // Success or an unexpected error.
                                return createErr;
                            }
                            // We raced, and now the file exists.
                            if (mustCreate)
                            {
                                return Errno.EEXIST;
                            }
                            // Step to the file again; OpMu is held for writing.
                            err = StepLocked(ctx, ResolvingPathGofer.Full(rp), parent, false, ref ds, out child, out _);
                        }
                        finally
                        {
                            parent.OpMu.Unlock();
                        }
                    }
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    if (mustCreate)
                    {
                        return Errno.EEXIST;
                    }
                    if (rp.MustBeDir() && !child!.IsDir())
                    {
                        return Errno.ENOTDIR;
                    }
                    child!.IncRef();
                    toOpen = child;
                    break;
                }
            }
            // The dentry is intentionally not added to ds (which would
            // remove it from the cache) because that regresses performance.
            RenameMuRUnlockAndCheckCaching(ctx, ref ds);
            unlocked = true;
            try
            {
                return toOpen.Open(ctx, rp, opts, out fd);
            }
            finally
            {
                toOpen.DecRef(ctx);
            }
        }
        finally
        {
            if (!unlocked)
            {
                RenameMuRUnlockAndCheckCaching(ctx, ref ds);
            }
        }
    }

    /// <inheritdoc/>
    public Errno ReadlinkAt(IContext ctx, ResolvingPath rp, out ByteString target)
    {
        target = default;
        DropList? ds = null;
        RenameMu.RLock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, ref ds, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (!d!.Inode.IsSymlink())
            {
                return Errno.EINVAL;
            }
            return d.Readlink(ctx, rp.Mount(), out target);
        }
        finally
        {
            RenameMuRUnlockAndCheckCaching(ctx, ref ds);
        }
    }

    /// <inheritdoc/>
    public Errno RmdirAt(IContext ctx, ResolvingPath rp) => UnlinkAtImpl(ctx, rp, true);

    /// <inheritdoc/>
    public Errno UnlinkAt(IContext ctx, ResolvingPath rp) => UnlinkAtImpl(ctx, rp, false);

    /// <inheritdoc/>
    public Errno SetStatAt(IContext ctx, ResolvingPath rp, SetStatOptions opts)
    {
        DropList? ds = null;
        RenameMu.RLock();
        Errno err = ResolveLocked(ctx, rp, ref ds, out Dentry? d);
        if (err != Errno.NOERRNO)
        {
            RenameMuRUnlockAndCheckCaching(ctx, ref ds);
            return err;
        }
        try
        {
            err = d!.SetStat(ctx, rp.Credentials(), ref opts, rp.Mount());
            if (err == Errno.NOERRNO)
            {
                uint ev = VfsFns.InotifyEventFromStatMask(opts.Stat.Mask);
                if (ev != 0)
                {
                    d.InotifyWithParent(Dentry.WithCheckCachingList(ctx, ref ds), ev, 0, EventType.InodeEvent);
                }
            }
        }
        finally
        {
            RenameMuRUnlockAndCheckCaching(ctx, ref ds);
        }
        return err;
    }

    /// <inheritdoc/>
    public Errno StatAt(IContext ctx, ResolvingPath rp, StatOptions opts, out Statx stat)
    {
        stat = default;
        if (rp.Done() && opts.Sync == Linux.AT_STATX_DONT_SYNC)
        {
            ((Dentry)rp.Start().Impl()).StatTo(ref stat);
            rp.AddMountRootAttr(rp.Start(), ref stat);
            return Errno.NOERRNO;
        }

        DropList? ds = null;
        RenameMu.RLock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, ref ds, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            // Walking updates metadata for all traversed dentries under
            // InteropModeShared, so cached metadata is fine here.
            d!.StatTo(ref stat);
            rp.AddMountRootAttr(d.Vfsd, ref stat);
            return Errno.NOERRNO;
        }
        finally
        {
            RenameMuRUnlockAndCheckCaching(ctx, ref ds);
        }
    }

    /// <inheritdoc/>
    public Errno StatFSAt(IContext ctx, ResolvingPath rp, out Statfs statfs)
    {
        statfs = default;
        DropList? ds = null;
        RenameMu.RLock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, ref ds, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            // If d is synthetic, invoke statfs on the first ancestor that isn't.
            while (d!.Inode.IsSynthetic())
            {
                d = d.Parent;
            }
            err = d.Inode.Statfs(ctx, out statfs);
            if (err != Errno.NOERRNO)
            {
                statfs = default;
                return err;
            }
            if (statfs.NameLength == 0 || statfs.NameLength > Gofer.MaxFilenameLen)
            {
                statfs.NameLength = Gofer.MaxFilenameLen;
            }
            // Use a standard value to distinguish gofer filesystems in tests.
            statfs.Type = Linux.V9FS_MAGIC;
            return Errno.NOERRNO;
        }
        finally
        {
            RenameMuRUnlockAndCheckCaching(ctx, ref ds);
        }
    }

    /// <inheritdoc/>
    public Errno SymlinkAt(IContext ctx, ResolvingPath rp, ByteString target)
    {
        return DoCreateAt(ctx, rp, false, (Dentry parent, ByteString name, ref DropList? ds, out Dentry? child) =>
        {
            Errno e = parent.Inode.Symlink(ctx, name, target, rp.Credentials(), parent, out child);
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            if (Opts.Interop != InteropMode.InteropModeShared)
            {
                // Cache the symlink target on creation to avoid ReadLink RPCs.
                // InteropModeShared must make them, since readlink updates
                // the atime on the host.
                child!.Inode.DataMu.Lock();
                child.Inode.HaveTarget = true;
                child.Inode.Target = target;
                child.Inode.DataMu.Unlock();
            }
            return Errno.NOERRNO;
        }, null);
    }

    /// <inheritdoc/>
    public Errno BoundEndpointAt(IContext ctx, ResolvingPath rp, BoundEndpointOptions opts, out IBoundEndpoint? bep)
    {
        bep = null;
        DropList? ds = null;
        RenameMu.RLock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, ref ds, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = d!.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (!d.Inode.IsSocket())
            {
                return Errno.ECONNREFUSED;
            }
            if (d.Inode.Endpoint is not null)
            {
                bep = d.Inode.Endpoint;
                return Errno.NOERRNO;
            }
            if (!d.Inode.IsSynthetic())
            {
                d.IncRef();
                DropList.Append(ref ds, d);
                bep = new GoferEndpoint(d, opts.Addr);
                return Errno.NOERRNO;
            }
            return Errno.ECONNREFUSED;
        }
        finally
        {
            RenameMuRUnlockAndCheckCaching(ctx, ref ds);
        }
    }

    /// <inheritdoc/>
    public Errno ListXattrAt(IContext ctx, ResolvingPath rp, ulong size, out List<string>? names)
    {
        names = null;
        DropList? ds = null;
        RenameMu.RLock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, ref ds, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return d!.ListXattr(ctx, size, out names);
        }
        finally
        {
            RenameMuRUnlockAndCheckCaching(ctx, ref ds);
        }
    }

    /// <inheritdoc/>
    public Errno GetXattrAt(IContext ctx, ResolvingPath rp, GetXattrOptions opts, out ByteString value)
    {
        value = default;
        DropList? ds = null;
        RenameMu.RLock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, ref ds, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return d!.GetXattr(ctx, rp.Credentials(), opts, out value);
        }
        finally
        {
            RenameMuRUnlockAndCheckCaching(ctx, ref ds);
        }
    }

    /// <inheritdoc/>
    public Errno SetXattrAt(IContext ctx, ResolvingPath rp, SetXattrOptions opts)
    {
        DropList? ds = null;
        RenameMu.RLock();
        Errno err = ResolveLocked(ctx, rp, ref ds, out Dentry? d);
        if (err != Errno.NOERRNO)
        {
            RenameMuRUnlockAndCheckCaching(ctx, ref ds);
            return err;
        }
        try
        {
            err = d!.SetXattr(ctx, rp.Credentials(), opts);
            if (err == Errno.NOERRNO)
            {
                d.InotifyWithParent(Dentry.WithCheckCachingList(ctx, ref ds), Linux.IN_ATTRIB, 0, EventType.InodeEvent);
            }
        }
        finally
        {
            RenameMuRUnlockAndCheckCaching(ctx, ref ds);
        }
        return err;
    }

    /// <inheritdoc/>
    public Errno RemoveXattrAt(IContext ctx, ResolvingPath rp, string name)
    {
        DropList? ds = null;
        RenameMu.RLock();
        Errno err = ResolveLocked(ctx, rp, ref ds, out Dentry? d);
        if (err != Errno.NOERRNO)
        {
            RenameMuRUnlockAndCheckCaching(ctx, ref ds);
            return err;
        }
        try
        {
            err = d!.RemoveXattr(ctx, rp.Credentials(), name);
            if (err == Errno.NOERRNO)
            {
                d.InotifyWithParent(Dentry.WithCheckCachingList(ctx, ref ds), Linux.IN_ATTRIB, 0, EventType.InodeEvent);
            }
        }
        finally
        {
            RenameMuRUnlockAndCheckCaching(ctx, ref ds);
        }
        return err;
    }

    /// <inheritdoc/>
    public Errno GetPosixACLAt(IContext ctx, ResolvingPath rp, ACLType t, out PosixACL? acl)
    {
        acl = null;
        DropList? ds = null;
        RenameMu.RLock();
        try
        {
            // gofer does not currently support POSIX ACLs.
            return ResolveLocked(ctx, rp, ref ds, out _);
        }
        finally
        {
            RenameMuRUnlockAndCheckCaching(ctx, ref ds);
        }
    }

    /// <inheritdoc/>
    public Errno SetPosixACLAt(IContext ctx, ResolvingPath rp, ACLType t, PosixACL? acl, bool clearSGID, out PosixACL? result, out FileMode mode)
    {
        result = null;
        mode = default;
        DropList? ds = null;
        RenameMu.RLock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, ref ds, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            // gofer does not currently support POSIX ACLs.
            return Errno.EOPNOTSUPP;
        }
        finally
        {
            RenameMuRUnlockAndCheckCaching(ctx, ref ds);
        }
    }

    /// <inheritdoc/>
    public Errno PrependPath(IContext ctx, VirtualDentry vfsroot, VirtualDentry vd, ref Fspath.Builder b) =>
        Fstree.PrependPath(this, vfsroot, vd.Mount, (Dentry)vd.Dentry.Impl(), ref b);

    /// <inheritdoc/>
    public bool IsDescendant(VirtualDentry vfsroot, VirtualDentry vd) =>
        Fstree.IsDescendant(this, vfsroot.DentryOrNull, (Dentry)vd.Dentry.Impl());

    /// <inheritdoc/>
    public void WalkAncestors(VfsDentry d, Func<VfsDentry, bool> visit) => Fstree.WalkAncestors(this, (Dentry)d.Impl(), visit);
}
