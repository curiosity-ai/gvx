// Port of pkg/sentry/fsimpl/kernfs/filesystem.go: vfs.FilesystemImpl for
// kernfs.
//
// Go defers fs.processDeferredDecRefs and the unlock of fs.mu; deferred
// calls run last first, so the port unlocks first and then processes the
// deferred references in finally blocks.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.Vfs;
using FileMode = Gvx.Abi.FileMode;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Kernfs;

/// <summary>
/// Checks whether a runtime mountpoint can be created under an inode
/// without changing the directory (Go syntheticMountpointWriter).
/// </summary>
public interface ISyntheticMountpointWriter
{
    Errno CheckSyntheticMountpointWrite(IContext ctx, Credentials creds);
}

public abstract partial class Filesystem
{
    private static bool IsDot(ReadOnlySpan<byte> name) => name.Length == 1 && name[0] == '.';

    private static bool IsDotDot(ReadOnlySpan<byte> name) => name.Length == 2 && name[0] == '.' && name[1] == '.';

    /// <summary>
    /// Resolves rp.Component() in directory d, loosely as fs/namei.c's
    /// walk_component(). Mu must be locked for reading; the caller must
    /// process deferred references.
    /// </summary>
    private Errno StepExistingLocked(IContext ctx, ResolvingPath rp, Dentry d, out Dentry? next, out bool followed)
    {
        next = null;
        followed = false;
        if (!d.IsDir())
        {
            return Errno.ENOTDIR;
        }
        // Directory searchable?
        Errno err = d.Inode().CheckPermissions(ctx, rp.Credentials(), AccessTypes.MayExec);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ReadOnlySpan<byte> name = rp.Component;
        // Revalidation must be skipped for "." and "..", as Linux's
        // handle_dots() does, or invalidation would loop forever.
        if (IsDot(name))
        {
            rp.Advance();
            next = d;
            return Errno.NOERRNO;
        }
        if (IsDotDot(name))
        {
            Dentry? parent = d.Parent();
            err = rp.CheckRoot(ctx, d.VFSDentry(), out bool isRoot);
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
            err = rp.CheckMount(ctx, parent.VFSDentry());
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            rp.Advance();
            next = parent;
            return Errno.NOERRNO;
        }
        if (name.Length > Linux.NAME_MAX && !NoNegativeDentries)
        {
            return Errno.ENAMETOOLONG;
        }
        err = RevalidateChildLocked(ctx, rp.VirtualFilesystem(), d, name, out Dentry? child);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = rp.CheckMount(ctx, child!.VFSDentry());
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // Resolve any symlink at the current path component.
        if (rp.ShouldFollowSymlink() && child.IsSymlink())
        {
            err = child.Inode().Getlink(ctx, rp.Mount(), out VirtualDentry targetVD, out ByteString targetPathname);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            next = d;
            if (targetVD.Ok())
            {
                err = rp.HandleJump(targetVD, out followed);
                DeferDecRefVD(ctx, targetVD);
                return err;
            }
            return rp.HandleSymlink(targetPathname.Span, out followed);
        }
        rp.Advance();
        next = child;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Looks up the child of parent named name, revalidating any cached
    /// dentry. Mu must be locked for at least reading; parent is a
    /// directory; name is not "." or "..". The caller must process deferred
    /// references.
    /// </summary>
    internal Errno RevalidateChildLocked(IContext ctx, VirtualFilesystem vfsObj, Dentry parent, ReadOnlySpan<byte> name, out Dentry? result)
    {
        result = null;
        parent.DirMu.Enter();
        try
        {
            Dentry? child = LookupChildLocked(parent, name);
            while (child is not null)
            {
                // A cached dentry exists; revalidate it.
                if (child.Inode().Valid(ctx, parent, name))
                {
                    break;
                }
                parent.Children!.Remove(child.Name);
                parent.DirMu.Exit();
                try
                {
                    InvalidateRemovedChildLocked(ctx, vfsObj, child);
                }
                finally
                {
                    parent.DirMu.Enter();
                }
                // Check for concurrent insertion of a new cached dentry.
                child = LookupChildLocked(parent, name);
            }
            if (child is null)
            {
                // The dentry isn't cached: it does not exist or failed
                // revalidation. Try Lookup.
                Errno err = parent.Inode().Lookup(ctx, name, out Inode? childInode);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                var newChild = new Dentry();
                newChild.Init(this, childInode!); // childInode's reference moves to newChild.
                parent.InsertChildLocked(new ByteString(name), newChild);
                child = newChild;

                // Drop the reference on newChild, so that the dentry leaves the
                // tree by the end of the operation unless someone else takes one.
                if (!childInode!.Keep())
                {
                    DeferDecRef(newChild);
                }
            }
            result = child;
            return Errno.NOERRNO;
        }
        finally
        {
            parent.DirMu.Exit();
        }
    }

    private static Dentry? LookupChildLocked(Dentry parent, ReadOnlySpan<byte> name) =>
        parent.Children is { } children && children.GetAlternateLookup<ReadOnlySpan<byte>>().TryGetValue(name, out Dentry? c) ? c : null;

    /// <summary>
    /// Invalidates d, which has been removed from its parent's children, and
    /// its descendants. Mu must be locked for at least reading; the caller
    /// must process deferred references.
    /// </summary>
    internal void InvalidateRemovedChildLocked(IContext ctx, VirtualFilesystem vfsObj, Dentry d)
    {
        var toInvalidate = new List<Dentry> { d };
        while (toInvalidate.Count != 0)
        {
            d = toInvalidate[^1];
            toInvalidate.RemoveAt(toInvalidate.Count - 1);

            if (d.Cached)
            {
                // The dentry leaves the cache when its count drops to 0;
                // it can't leave here because Mu isn't locked for writing.
                d.IncRef();
                DeferDecRef(d);
            }
            if (d.Inode().Keep())
            {
                DeferDecRef(d);
            }
            DeferAll(vfsObj.InvalidateDentry(ctx, d.VFSDentry()));

            if (d.IsDir())
            {
                lock (d.DirMu)
                {
                    if (d.Children is not null)
                    {
                        // Go visits the children in map order; the order only
                        // affects which deferred reference drops first.
                        foreach (Dentry child in d.Children.Values)
                        {
                            toInvalidate.Add(child);
                        }
                        d.Children.Clear();
                    }
                }
            }
        }
    }

    private void DeferAll(List<IRefCounter>? rcs)
    {
        if (rcs is null)
        {
            return;
        }
        foreach (IRefCounter rc in rcs)
        {
            DeferDecRef(rc);
        }
    }

    /// <summary>
    /// Resolves rp to an existing file, loosely as Linux's path_lookupat().
    /// Mu must be locked for at least reading.
    /// </summary>
    private Errno WalkExistingLocked(IContext ctx, ResolvingPath rp, out Dentry? result)
    {
        result = null;
        var d = (Dentry)rp.Start().Impl();
        while (!rp.Done())
        {
            Errno err = StepExistingLocked(ctx, rp, d, out Dentry? next, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            d = next!;
        }
        if (rp.MustBeDir() && !d.IsDir())
        {
            return Errno.ENOTDIR;
        }
        result = d;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Resolves all but the last component of rp to an existing directory,
    /// without checking that it is searchable, loosely as Linux's
    /// path_parentat(). Mu must be locked for at least reading; !rp.Done().
    /// </summary>
    private Errno WalkParentDirLocked(IContext ctx, ResolvingPath rp, Dentry d, out Dentry? result)
    {
        result = null;
        while (!rp.Final())
        {
            Errno err = StepExistingLocked(ctx, rp, d, out Dentry? next, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            d = next!;
        }
        if (!d.IsDir())
        {
            return Errno.ENOTDIR;
        }
        result = d;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Checks that a file named name may be created in parent.
    /// forSyntheticMountpoint allows a mountpoint even where the filesystem
    /// keeps no negative dentries or the directory is immutable. Mu must be
    /// locked for writing and parent.DirMu held; it may be released and
    /// reacquired.
    /// </summary>
    private static Errno CheckCreateLocked(IContext ctx, Credentials creds, ByteString name, Dentry parent, bool forSyntheticMountpoint)
    {
        // Check search permission, then existence, then writability.
        Errno err = parent.Inode().CheckPermissions(ctx, creds, AccessTypes.MayExec);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (IsDot(name.Span) || IsDotDot(name.Span))
        {
            return Errno.EEXIST;
        }
        if (parent.Fs.NoNegativeDentries && !forSyntheticMountpoint)
        {
            // RevalidateChildLocked takes DirMu. The caller holds Mu for
            // writing, so the children cannot change while DirMu is released.
            parent.DirMu.Exit();
            try
            {
                err = parent.Fs.RevalidateChildLocked(ctx, parent.Fs.VFSFilesystem().VirtualFilesystem(), parent, name.Span, out _);
            }
            finally
            {
                parent.DirMu.Enter();
            }
            return err != Errno.NOERRNO ? err : Errno.EEXIST;
        }
        if (name.Length > Linux.NAME_MAX)
        {
            return Errno.ENAMETOOLONG;
        }
        if (parent.Children is not null && parent.Children.ContainsKey(name))
        {
            return Errno.EEXIST;
        }
        if (parent.VFSDentry().IsDead())
        {
            return Errno.ENOENT;
        }
        // An immutable directory may allow a synthetic mountpoint if creds
        // would otherwise have write access.
        if (forSyntheticMountpoint && parent.Inode() is ISyntheticMountpointWriter writer)
        {
            return writer.CheckSyntheticMountpointWrite(ctx, creds);
        }
        return parent.Inode().CheckPermissions(ctx, creds, AccessTypes.MayWrite);
    }

    /// <summary>Checks that d may be deleted. Mu must be locked for at least reading.</summary>
    private static Errno CheckDeleteLocked(IContext ctx, ResolvingPath rp, Dentry d)
    {
        Dentry? parent = d.Parent();
        if (parent is null)
        {
            return Errno.EBUSY;
        }
        if (parent.VFSDentry().IsDead())
        {
            return Errno.ENOENT;
        }
        if (d.VFSDentry().IsDead())
        {
            // A duplicate unlink of an orphan through a dirfd; see Linux's
            // fs/namei.c:do_rmdir().
            return Errno.EINVAL;
        }
        Errno err = parent.Inode().CheckPermissions(ctx, rp.Credentials(), AccessTypes.MayWrite | AccessTypes.MayExec);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return VfsFns.CheckDeleteSticky(rp.Credentials(), parent.Inode().Mode(), parent.Inode().UID(), d.Inode().UID(), d.Inode().GID());
    }

    /// <inheritdoc/>
    public virtual void Release(IContext ctx)
    {
        Dentry? root = RootDentry();
        if (root is null)
        {
            return;
        }
        Mu.Lock();
        try
        {
            root.ReleaseKeptDentriesLocked(ctx);
            EvictAllCachedDentriesLocked(ctx);
        }
        finally
        {
            Mu.Unlock();
        }
        // Drop the reference taken in Dentry.InitRoot.
        root.DecRef(ctx);
    }

    /// <summary>
    /// Evicts all dentries kept alive only by the dentry cache, except those
    /// with inotify watches.
    /// </summary>
    public void EvictCachedDentries(IContext ctx)
    {
        Mu.Lock();
        try
        {
            // Inotify watches hold no reference on their target, so a watched
            // dentry can be cached with no references. Evicting it may destroy
            // its inode and watches, so set it aside and cache it again below.
            var watched = new DentryList();
            while (CachedDentriesLen != 0)
            {
                Dentry d = CachedDentries.Back()!;
                if (Volatile.Read(ref d.RefsField) == 0 && !d.VFSDentry().IsDead() && d.Inode().Watches().Size() > 0)
                {
                    CachedDentries.Remove(d);
                    CachedDentriesLen--;
                    d.Cached = false;
                    watched.PushBack(d);
                    continue;
                }
                d.EvictLocked(ctx);
            }
            // Cache watched dentries as most recently used, so they are the last
            // to be evicted if the cache overflows.
            while (!watched.Empty())
            {
                Dentry d = watched.Front()!;
                watched.Remove(d);
                CachedDentries.PushFront(d);
                CachedDentriesLen++;
                d.Cached = true;
            }
        }
        finally
        {
            Mu.Unlock();
            ProcessDeferredDecRefs(ctx);
        }
    }

    /// <summary>Evicts the least recently used dentry. Mu must be locked for writing.</summary>
    internal void EvictCachedDentryLocked(IContext ctx) => CachedDentries.Back()?.EvictLocked(ctx);

    private void EvictAllCachedDentriesLocked(IContext ctx)
    {
        // Evicting a dentry can cache its parent, so loop until empty.
        while (CachedDentriesLen != 0)
        {
            EvictCachedDentryLocked(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno DrainDentryCache(IContext ctx) => Errno.EOPNOTSUPP;

    /// <inheritdoc/>
    public Errno Sync(IContext ctx) => Errno.NOERRNO; // All state is in memory.

    /// <inheritdoc/>
    public Errno AccessAt(IContext ctx, ResolvingPath rp, Credentials creds, AccessTypes ats)
    {
        Mu.RLock();
        try
        {
            Errno err = WalkExistingLocked(ctx, rp, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = d!.Inode().CheckPermissions(ctx, creds, ats);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return VfsFns.CheckMountAccess(rp, ats, d.Inode().Mode());
        }
        finally
        {
            Mu.RUnlock();
            ProcessDeferredDecRefs(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno GetDentryAt(IContext ctx, ResolvingPath rp, GetDentryOptions opts, out VfsDentry? result)
    {
        result = null;
        Mu.RLock();
        try
        {
            Errno err = WalkExistingLocked(ctx, rp, out Dentry? d);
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
                err = d.Inode().CheckPermissions(ctx, rp.Credentials(), AccessTypes.MayExec);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            VfsDentry vfsd = d!.VFSDentry();
            vfsd.IncRef(); // Ownership moves to the caller.
            result = vfsd;
            return Errno.NOERRNO;
        }
        finally
        {
            Mu.RUnlock();
            ProcessDeferredDecRefs(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno GetParentDentryAt(IContext ctx, ResolvingPath rp, out VfsDentry? result)
    {
        result = null;
        Mu.RLock();
        try
        {
            Errno err = WalkParentDirLocked(ctx, rp, (Dentry)rp.Start().Impl(), out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            d!.IncRef(); // Ownership moves to the caller.
            result = d.VFSDentry();
            return Errno.NOERRNO;
        }
        finally
        {
            Mu.RUnlock();
            ProcessDeferredDecRefs(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno LinkAt(IContext ctx, ResolvingPath rp, VirtualDentry vd)
    {
        if (rp.Done())
        {
            return Errno.EEXIST;
        }
        Mu.Lock();
        try
        {
            Errno err = WalkParentDirLocked(ctx, rp, (Dentry)rp.Start().Impl(), out Dentry? parent);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            var pc = new ByteString(rp.Component);
            if (NoNegativeDentries)
            {
                // Linux's do_linkat looks up the destination before checking the
                // mounts or the source inode.
                lock (parent!.DirMu)
                {
                    return CheckCreateLocked(ctx, rp.Credentials(), pc, parent, false);
                }
            }
            if (!ReferenceEquals(rp.Mount(), vd.Mount))
            {
                return Errno.EXDEV;
            }
            Inode inode = ((Dentry)vd.Dentry.Impl()).Inode();
            if (inode.Mode().IsDir())
            {
                return Errno.EPERM;
            }
            err = VfsFns.MayLink(rp.Credentials(), inode.Mode(), null, inode.UID(), inode.GID());
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            lock (parent!.DirMu)
            {
                err = CheckCreateLocked(ctx, rp.Credentials(), pc, parent, false);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (rp.MustBeDir())
                {
                    return Errno.ENOENT;
                }
                err = rp.Mount().CheckBeginWrite();
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                try
                {
                    err = parent.Inode().NewLink(ctx, pc, inode, out Inode? childI);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    parent.Inode().Watches().Notify(ctx, pc.Span, Linux.IN_CREATE, 0, EventType.InodeEvent, false);
                    inode.Watches().Notify(ctx, default, Linux.IN_ATTRIB, 0, EventType.InodeEvent, false);
                    var child = new Dentry();
                    child.Init(this, childI!);
                    parent.InsertChildLocked(pc, child);
                    return Errno.NOERRNO;
                }
                finally
                {
                    rp.Mount().EndWrite();
                }
            }
        }
        finally
        {
            Mu.Unlock();
            ProcessDeferredDecRefs(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno MkdirAt(IContext ctx, ResolvingPath rp, MkdirOptions opts)
    {
        if (rp.Done())
        {
            return Errno.EEXIST;
        }
        Mu.Lock();
        try
        {
            Errno err = WalkParentDirLocked(ctx, rp, (Dentry)rp.Start().Impl(), out Dentry? parent);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            lock (parent!.DirMu)
            {
                var pc = new ByteString(rp.Component);
                err = CheckCreateLocked(ctx, rp.Credentials(), pc, parent, opts.ForSyntheticMountpoint);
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
                    err = parent.Inode().NewDir(ctx, pc, opts, out Inode? childI);
                    if (err != Errno.NOERRNO)
                    {
                        if (!opts.ForSyntheticMountpoint || err == Errno.EEXIST)
                        {
                            return err;
                        }
                        childI = SyntheticDirectory.New(ctx, rp.Credentials(), opts.Mode);
                    }
                    var child = new Dentry();
                    child.Init(this, childI!);
                    parent.Inode().Watches().Notify(ctx, pc.Span, Linux.IN_CREATE | Linux.IN_ISDIR, 0, EventType.InodeEvent, false);
                    parent.InsertChildLocked(pc, child);
                    return Errno.NOERRNO;
                }
                finally
                {
                    rp.Mount().EndWrite();
                }
            }
        }
        finally
        {
            Mu.Unlock();
            ProcessDeferredDecRefs(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno MknodAt(IContext ctx, ResolvingPath rp, MknodOptions opts)
    {
        if (rp.Done())
        {
            return Errno.EEXIST;
        }
        Mu.Lock();
        try
        {
            Errno err = WalkParentDirLocked(ctx, rp, (Dentry)rp.Start().Impl(), out Dentry? parent);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            lock (parent!.DirMu)
            {
                var pc = new ByteString(rp.Component);
                err = CheckCreateLocked(ctx, rp.Credentials(), pc, parent, false);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (rp.MustBeDir())
                {
                    return Errno.ENOENT;
                }
                err = rp.Mount().CheckBeginWrite();
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                try
                {
                    err = parent.Inode().NewNode(ctx, pc, opts, out Inode? newI);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    parent.Inode().Watches().Notify(ctx, pc.Span, Linux.IN_CREATE, 0, EventType.InodeEvent, false);
                    var newD = new Dentry();
                    newD.Init(this, newI!);
                    parent.InsertChildLocked(pc, newD);
                    return Errno.NOERRNO;
                }
                finally
                {
                    rp.Mount().EndWrite();
                }
            }
        }
        finally
        {
            Mu.Unlock();
            ProcessDeferredDecRefs(ctx);
        }
    }

    /// <summary>Checks that the open described by opts is allowed (Go mayOpen).</summary>
    private static Errno MayOpen(Dentry d, IContext ctx, Credentials creds, in OpenOptions opts)
    {
        AccessTypes ats = VfsFns.AccessTypesForOpenFlags(opts);
        // Linux rejects a writable open of a directory before checking inode
        // permissions. O_TMPFILE creates a file inside the directory instead.
        if (d.IsDir() && (opts.Flags & Linux.O_TMPFILE) == 0 && ((opts.Flags & Linux.O_CREAT) != 0 || ats.MayWrite()))
        {
            return Errno.EISDIR;
        }
        Errno err = d.Inode().CheckPermissions(ctx, creds, ats);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // A non-regular inode's open handler may block or acquire a
        // controlling terminal. Symlinks produce ELOOP, as in may_open().
        if (opts.FileExec && !d.IsRegular() && !d.IsSymlink())
        {
            return Errno.EACCES;
        }
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno OpenAt(IContext ctx, ResolvingPath rp, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        bool trunc = (opts.Flags & Linux.O_TRUNC) != 0;
        Mount mnt = rp.Mount();

        // Do not create a new file.
        if ((opts.Flags & Linux.O_CREAT) == 0)
        {
            bool endWrite = false;
            try
            {
                Mu.RLock();
                Errno err = WalkExistingLocked(ctx, rp, out Dentry? d);
                if (err != Errno.NOERRNO)
                {
                    Mu.RUnlock();
                    return err;
                }
                err = MayOpen(d!, ctx, rp.Credentials(), opts);
                if (err != Errno.NOERRNO)
                {
                    Mu.RUnlock();
                    return err;
                }
                if (trunc && d!.IsRegular())
                {
                    err = mnt.CheckBeginWrite();
                    if (err != Errno.NOERRNO)
                    {
                        Mu.RUnlock();
                        return err;
                    }
                    endWrite = true;
                }
                // Open may block, so unlock Mu. The reference keeps d alive.
                d!.IncRef();
                Mu.RUnlock();
                err = d.Inode().Open(ctx, rp, d, opts, out fd);
                d.DecRef(ctx);
                return err;
            }
            finally
            {
                if (endWrite)
                {
                    mnt.EndWrite();
                }
                ProcessDeferredDecRefs(ctx);
            }
        }

        // May create a new file.
        bool mustCreate = (opts.Flags & Linux.O_EXCL) != 0;
        var start = (Dentry)rp.Start().Impl();
        Mu.Lock();
        bool unlocked = false;
        int endWrites = 0;
        try
        {
            return OpenCreateLocked(ctx, rp, opts, mnt, start, trunc, mustCreate, ref unlocked, ref endWrites, out fd);
        }
        finally
        {
            // Go defers EndWrite calls inside the function; they run before
            // unlock and processDeferredDecRefs.
            for (; endWrites > 0; endWrites--)
            {
                mnt.EndWrite();
            }
            if (!unlocked)
            {
                Mu.Unlock();
            }
            ProcessDeferredDecRefs(ctx);
        }
    }

    private Errno OpenCreateLocked(IContext ctx, ResolvingPath rp, OpenOptions opts, Mount mnt, Dentry start, bool trunc, bool mustCreate, ref bool unlocked, ref int endWrites, out FileDescription? fd)
    {
        fd = null;
        Errno err;
        if (rp.Done())
        {
            if (rp.MustBeDir())
            {
                return Errno.EISDIR;
            }
            if (mustCreate)
            {
                return Errno.EEXIST;
            }
            err = MayOpen(start, ctx, rp.Credentials(), opts);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (trunc && start.IsRegular())
            {
                err = mnt.CheckBeginWrite();
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                endWrites++;
            }
            // Open may block, so unlock Mu. The reference keeps start alive.
            start.IncRef();
            Mu.Unlock();
            unlocked = true;
            err = start.Inode().Open(ctx, rp, start, opts, out fd);
            start.DecRef(ctx);
            return err;
        }
        while (true)
        {
            err = WalkParentDirLocked(ctx, rp, start, out Dentry? parent);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            // Check for search permission in the parent directory.
            err = parent!.Inode().CheckPermissions(ctx, rp.Credentials(), AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            // Reject attempts to open directories with O_CREAT.
            if (rp.MustBeDir())
            {
                return Errno.EISDIR;
            }
            var pc = new ByteString(rp.Component);
            if (IsDot(pc.Span) || IsDotDot(pc.Span))
            {
                return Errno.EISDIR;
            }
            if (pc.Length > Linux.NAME_MAX && !NoNegativeDentries)
            {
                return Errno.ENAMETOOLONG;
            }
            if (parent.VFSDentry().IsDead())
            {
                return Errno.ENOENT;
            }
            // Determine whether a file must be created.
            err = StepExistingLocked(ctx, rp, parent, out Dentry? child, out bool followedSymlink);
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
            if (err == Errno.ENOENT && !NoNegativeDentries)
            {
                // Searchability was checked above; now check writability.
                err = parent.Inode().CheckPermissions(ctx, rp.Credentials(), AccessTypes.MayWrite);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = mnt.CheckBeginWrite();
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                endWrites++;
                // Create and open the child.
                err = parent.Inode().NewFile(ctx, pc, opts, out Inode? childI);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                var newChild = new Dentry();
                newChild.Init(this, childI!);
                parent.InsertChild(pc, newChild);
                // Open may block, so unlock Mu. The reference keeps the child alive.
                newChild.IncRef();
                Mu.Unlock();
                unlocked = true;
                err = newChild.Inode().Open(ctx, rp, newChild, opts, out fd);
                newChild.DecRef(ctx);
                if (err != Errno.NOERRNO)
                {
                    fd = null;
                    return err;
                }
                parent.Inode().Watches().Notify(ctx, pc.Span, Linux.IN_CREATE, 0, EventType.PathEvent, false);
                fd!.SetCreated();
                return Errno.NOERRNO;
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            // Open the existing file or follow the symlink.
            if (mustCreate)
            {
                return Errno.EEXIST;
            }
            if (rp.MustBeDir() && !child!.IsDir())
            {
                return Errno.ENOTDIR;
            }
            err = MayOpen(child!, ctx, rp.Credentials(), opts);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (trunc && child!.IsRegular())
            {
                err = mnt.CheckBeginWrite();
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                endWrites++;
            }
            // Open may block, so unlock Mu. The reference keeps the child alive.
            child!.IncRef();
            Mu.Unlock();
            unlocked = true;
            err = child.Inode().Open(ctx, rp, child, opts, out fd);
            child.DecRef(ctx);
            return err;
        }
    }

    /// <inheritdoc/>
    public Errno ReadlinkAt(IContext ctx, ResolvingPath rp, out ByteString target)
    {
        target = default;
        try
        {
            Mu.RLock();
            Errno err = WalkExistingLocked(ctx, rp, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                Mu.RUnlock();
                return err;
            }
            if (!d!.IsSymlink())
            {
                Mu.RUnlock();
                return Errno.EINVAL;
            }
            // Inode.Readlink cannot be called holding filesystem locks.
            d.IncRef();
            try
            {
                Mu.RUnlock();
                return d.Inode().Readlink(ctx, rp.Mount(), out target);
            }
            finally
            {
                d.DecRef(ctx);
            }
        }
        finally
        {
            ProcessDeferredDecRefs(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno RenameAt(IContext ctx, ResolvingPath rp, VirtualDentry oldParentVD, ByteString oldName, RenameOptions opts)
    {
        Mu.Lock();
        try
        {
            return RenameAtLocked(ctx, rp, oldParentVD, oldName, opts);
        }
        finally
        {
            Mu.Unlock();
            ProcessDeferredDecRefs(ctx);
        }
    }

    private Errno RenameAtLocked(IContext ctx, ResolvingPath rp, VirtualDentry oldParentVD, ByteString oldName, RenameOptions opts)
    {
        // Resolve the destination directory first to check that it is on
        // this Mount.
        Errno err = WalkParentDirLocked(ctx, rp, (Dentry)rp.Start().Impl(), out Dentry? dstDir);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        // Only RENAME_NOREPLACE is supported.
        if ((opts.Flags & ~(uint)Linux.RENAME_NOREPLACE) != 0)
        {
            return Errno.EINVAL;
        }
        bool noReplace = (opts.Flags & Linux.RENAME_NOREPLACE) != 0;

        Mount mnt = rp.Mount();
        if (!ReferenceEquals(mnt, oldParentVD.Mount))
        {
            return Errno.EXDEV;
        }
        err = mnt.CheckBeginWrite();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            Inode oldParentDir = ((Dentry)oldParentVD.Dentry.Impl()).Inode();
            if (NoNegativeDentries)
            {
                // As in Linux's do_renameat2, look up both names before checking
                // whether either directory can be modified. CheckCreateLocked
                // checks search permission on dstDir when it looks up the
                // destination.
                err = oldParentDir.CheckPermissions(ctx, rp.Credentials(), AccessTypes.MayExec);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            else
            {
                err = oldParentDir.CheckPermissions(ctx, rp.Credentials(), AccessTypes.MayWrite | AccessTypes.MayExec);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = dstDir!.Inode().CheckPermissions(ctx, rp.Credentials(), AccessTypes.MayWrite | AccessTypes.MayExec);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }

            VfsDentry srcDirVFSD = oldParentVD.Dentry;
            var srcDir = (Dentry)srcDirVFSD.Impl();
            err = RevalidateChildLocked(ctx, rp.VirtualFilesystem(), srcDir, oldName.Span, out Dentry? src);
            if (err != Errno.NOERRNO)
            {
                return err;
            }

            if (!NoNegativeDentries)
            {
                err = CheckDeleteLocked(ctx, rp, src!);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }

            // Can the destination dentry be created?
            Dentry? dst = null;
            var newName = new ByteString(rp.Component);
            if (IsDot(newName.Span) || IsDotDot(newName.Span))
            {
                return noReplace ? Errno.EEXIST : Errno.EBUSY;
            }
            if (!NoNegativeDentries && newName.Length > Linux.NAME_MAX)
            {
                return Errno.ENAMETOOLONG;
            }

            lock (dstDir!.DirMu)
            {
                err = CheckCreateLocked(ctx, rp.Credentials(), newName, dstDir, false);
                if (err == Errno.EEXIST)
                {
                    // A successful revalidation leaves the child in dstDir's children.
                    dst = dstDir.Children?.GetValueOrDefault(newName);
                }
            }
            switch (err)
            {
                case Errno.NOERRNO:
                    // Continue with the rename as a replacement.
                    break;
                case Errno.EEXIST:
                    if (noReplace)
                    {
                        // RENAME_NOREPLACE forbids overwriting an existing node.
                        return Errno.EEXIST;
                    }
                    if (dst is null)
                    {
                        throw new InvalidOperationException($"Child {GoText.Quote(newName.Span)} for parent Dentry disappeared inside atomic section?");
                    }
                    if (NoNegativeDentries)
                    {
                        // vfs_rename succeeds for the same inode before may_delete.
                        if (ReferenceEquals(src!.Inode(), dst.Inode()))
                        {
                            return Errno.NOERRNO;
                        }
                        err = CheckDeleteLocked(ctx, rp, src);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        err = dstDir.Inode().CheckPermissions(ctx, rp.Credentials(), AccessTypes.MayWrite);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                    }
                    err = VfsFns.CheckDeleteSticky(rp.Credentials(), dstDir.Inode().Mode(), dstDir.Inode().UID(), dst.Inode().UID(), dst.Inode().GID());
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    break;
                default:
                    return err;
            }

            if (ReferenceEquals(srcDir, dstDir) && oldName.Equals(newName))
            {
                return Errno.NOERRNO;
            }

            VfsDentry? dstVFSD = dst?.VFSDentry();

            MountNamespace mntns = VfsFns.MountNamespaceFromContext(ctx)!;
            try
            {
                VirtualFilesystem virtfs = rp.VirtualFilesystem();

                // Concurrent renames are excluded by Mu held for writing, so
                // locking both directories cannot deadlock.
                srcDir.DirMu.Enter();
                bool dstLocked = false;
                try
                {
                    if (!ReferenceEquals(srcDir, dstDir))
                    {
                        dstDir.DirMu.Enter();
                        dstLocked = true;
                    }
                    VfsDentry srcVFSD = src!.VFSDentry();
                    err = virtfs.PrepareRenameDentry(mntns, srcVFSD, dstVFSD, out RenameHandle handle);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    err = srcDir.Inode().Rename(ctx, oldName, newName, src.Inode(), dstDir.Inode());
                    if (err != Errno.NOERRNO)
                    {
                        virtfs.AbortRenameDentry(ref handle, srcVFSD, dstVFSD);
                        return err;
                    }
                    virtfs.RenameBegin(ref handle);
                    srcDir.Children?.Remove(oldName);
                    if (!ReferenceEquals(srcDir, dstDir))
                    {
                        DeferDecRef(srcDir); // The child drops its reference on the old parent.
                        dstDir.IncRef();     // The child takes a reference on the new parent.
                    }
                    Fstree.SetParentAndName(this, src, dstDir, newName);
                    dstDir.Children ??= new Dictionary<ByteString, Dentry>(NameComparer.Instance);
                    dstDir.Children.TryGetValue(newName, out Dentry? replaced);
                    dstDir.Children[newName] = src;
                    VfsDentry? replaceVFSD = null;
                    if (replaced is not null)
                    {
                        // Deferred so that Mu and dstDir.DirMu are unlocked by then.
                        DeferDecRef(replaced);
                        replaceVFSD = replaced.VFSDentry();
                        replaced.SetDeleted();
                    }
                    VfsFns.InotifyRename(ctx, src.Inode().Watches(), srcDir.Inode().Watches(), dstDir.Inode().Watches(), oldName.Span, newName.Span, src.IsDir());
                    DeferAll(virtfs.CommitRenameReplaceDentry(ctx, ref handle, srcVFSD, replaceVFSD));
                    return Errno.NOERRNO;
                }
                finally
                {
                    if (dstLocked)
                    {
                        dstDir.DirMu.Exit();
                    }
                    srcDir.DirMu.Exit();
                }
            }
            finally
            {
                mntns.DecRef(ctx);
            }
        }
        finally
        {
            mnt.EndWrite();
        }
    }

    /// <inheritdoc/>
    public Errno RmdirAt(IContext ctx, ResolvingPath rp)
    {
        Mu.Lock();
        try
        {
            Errno err = WalkParentDirLocked(ctx, rp, (Dentry)rp.Start().Impl(), out Dentry? parent);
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
                if (IsDot(nameSpan))
                {
                    return Errno.EINVAL;
                }
                if (IsDotDot(nameSpan))
                {
                    return Errno.ENOTEMPTY;
                }
                err = RevalidateChildLocked(ctx, rp.VirtualFilesystem(), parent!, nameSpan, out Dentry? child);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = CheckDeleteLocked(ctx, rp, child!);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (!child!.IsDir())
                {
                    return Errno.ENOTDIR;
                }
                if (child.Inode().HasChildren())
                {
                    return Errno.ENOTEMPTY;
                }
                VirtualFilesystem virtfs = rp.VirtualFilesystem();
                lock (parent!.DirMu)
                {
                    MountNamespace mntns = VfsFns.MountNamespaceFromContext(ctx)!;
                    try
                    {
                        VfsDentry vfsd = child.VFSDentry();
                        err = virtfs.PrepareDeleteDentry(mntns, vfsd);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        ByteString name = child.Name;
                        err = parent.Inode().RmDir(ctx, name, child.Inode());
                        if (err != Errno.NOERRNO)
                        {
                            virtfs.AbortDeleteDentry(vfsd);
                            return err;
                        }
                        parent.Children?.Remove(name);
                        // Linux sends the parent's IN_DELETE|IN_ISDIR at rmdir()
                        // time but defers the child's IN_DELETE_SELF and IN_IGNORED
                        // until the last reference goes. The removed dentry keeps
                        // one tree reference until it is dropped below, so 1 means
                        // no external references remain. HandleDeletion is
                        // idempotent.
                        if (Volatile.Read(ref child.RefsField) == 1)
                        {
                            child.Inode().Watches().HandleDeletion(ctx);
                        }
                        parent.Inode().Watches().Notify(ctx, name.Span, Linux.IN_DELETE | Linux.IN_ISDIR, 0, EventType.InodeEvent, true);
                        // Deferred so that Mu and parent.DirMu are unlocked by then.
                        DeferDecRef(child);
                        DeferAll(virtfs.CommitDeleteDentry(ctx, vfsd));
                        child.SetDeleted();
                        return Errno.NOERRNO;
                    }
                    finally
                    {
                        mntns.DecRef(ctx);
                    }
                }
            }
            finally
            {
                rp.Mount().EndWrite();
            }
        }
        finally
        {
            Mu.Unlock();
            ProcessDeferredDecRefs(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno SetStatAt(IContext ctx, ResolvingPath rp, SetStatOptions opts)
    {
        Dentry? d;
        try
        {
            Mu.RLock();
            Errno err = WalkExistingLocked(ctx, rp, out d);
            if (err != Errno.NOERRNO)
            {
                Mu.RUnlock();
                return err;
            }
            if (opts.Stat.Mask == 0)
            {
                Mu.RUnlock();
                return Errno.NOERRNO;
            }
            err = d!.Inode().SetStat(ctx, VFSFilesystem(), rp.Credentials(), opts);
            Mu.RUnlock();
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            uint ev = VfsFns.InotifyEventFromStatMask(opts.Stat.Mask);
            if (ev != 0)
            {
                d.InotifyWithParent(ctx, ev, 0, EventType.InodeEvent);
            }
            return Errno.NOERRNO;
        }
        finally
        {
            ProcessDeferredDecRefs(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno StatAt(IContext ctx, ResolvingPath rp, StatOptions opts, out Statx stat)
    {
        Errno err;
        if (rp.Done() && opts.Sync == Linux.AT_STATX_DONT_SYNC)
        {
            err = ((Dentry)rp.Start().Impl()).Inode().Stat(ctx, VFSFilesystem(), opts, out stat);
            if (err != Errno.NOERRNO)
            {
                stat = default;
                return err;
            }
            rp.AddMountRootAttr(rp.Start(), ref stat);
            return Errno.NOERRNO;
        }

        Mu.RLock();
        try
        {
            err = WalkExistingLocked(ctx, rp, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                stat = default;
                return err;
            }
            err = d!.Inode().Stat(ctx, VFSFilesystem(), opts, out stat);
            if (err != Errno.NOERRNO)
            {
                stat = default;
                return err;
            }
            rp.AddMountRootAttr(d.VFSDentry(), ref stat);
            return Errno.NOERRNO;
        }
        finally
        {
            Mu.RUnlock();
            ProcessDeferredDecRefs(ctx);
        }
    }

    /// <inheritdoc/>
    public virtual Errno StatFSAt(IContext ctx, ResolvingPath rp, out Statfs statfs)
    {
        statfs = default;
        Mu.RLock();
        try
        {
            Errno err = WalkExistingLocked(ctx, rp, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return d!.Inode().StatFS(ctx, VFSFilesystem(), out statfs);
        }
        finally
        {
            Mu.RUnlock();
            ProcessDeferredDecRefs(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno SymlinkAt(IContext ctx, ResolvingPath rp, ByteString target)
    {
        if (rp.Done())
        {
            return Errno.EEXIST;
        }
        Mu.Lock();
        try
        {
            Errno err = WalkParentDirLocked(ctx, rp, (Dentry)rp.Start().Impl(), out Dentry? parent);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            lock (parent!.DirMu)
            {
                var pc = new ByteString(rp.Component);
                err = CheckCreateLocked(ctx, rp.Credentials(), pc, parent, false);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (rp.MustBeDir())
                {
                    return Errno.ENOENT;
                }
                err = rp.Mount().CheckBeginWrite();
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                try
                {
                    err = parent.Inode().NewSymlink(ctx, pc, target, out Inode? childI);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    parent.Inode().Watches().Notify(ctx, pc.Span, Linux.IN_CREATE, 0, EventType.InodeEvent, false);
                    var child = new Dentry();
                    child.Init(this, childI!);
                    parent.InsertChildLocked(pc, child);
                    return Errno.NOERRNO;
                }
                finally
                {
                    rp.Mount().EndWrite();
                }
            }
        }
        finally
        {
            Mu.Unlock();
            ProcessDeferredDecRefs(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno UnlinkAt(IContext ctx, ResolvingPath rp)
    {
        Mu.Lock();
        try
        {
            Errno err = WalkExistingLocked(ctx, rp, out Dentry? d);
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
                err = CheckDeleteLocked(ctx, rp, d!);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (d!.IsDir())
                {
                    return Errno.EISDIR;
                }
                VirtualFilesystem virtfs = rp.VirtualFilesystem();
                Dentry parentDentry = d.Parent()!;
                lock (parentDentry.DirMu)
                {
                    MountNamespace mntns = VfsFns.MountNamespaceFromContext(ctx)!;
                    try
                    {
                        VfsDentry vfsd = d.VFSDentry();
                        err = virtfs.PrepareDeleteDentry(mntns, vfsd);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        ByteString name = d.Name;
                        err = parentDentry.Inode().Unlink(ctx, name, d.Inode());
                        if (err != Errno.NOERRNO)
                        {
                            virtfs.AbortDeleteDentry(vfsd);
                            return err;
                        }
                        parentDentry.Children?.Remove(name);
                        VfsFns.InotifyRemoveChild(ctx, d.Inode().Watches(), parentDentry.Inode().Watches(), name.Span);
                        // Deferred so that Mu and parentDentry.DirMu are unlocked by then.
                        DeferDecRef(d);
                        DeferAll(virtfs.CommitDeleteDentry(ctx, vfsd));
                        d.SetDeleted();
                        return Errno.NOERRNO;
                    }
                    finally
                    {
                        mntns.DecRef(ctx);
                    }
                }
            }
            finally
            {
                rp.Mount().EndWrite();
            }
        }
        finally
        {
            Mu.Unlock();
            ProcessDeferredDecRefs(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno BoundEndpointAt(IContext ctx, ResolvingPath rp, BoundEndpointOptions opts, out IBoundEndpoint? bep)
    {
        bep = null;
        Mu.RLock();
        try
        {
            Errno err = WalkExistingLocked(ctx, rp, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = d!.Inode().CheckPermissions(ctx, rp.Credentials(), AccessTypes.MayWrite);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return Errno.ECONNREFUSED;
        }
        finally
        {
            Mu.RUnlock();
            ProcessDeferredDecRefs(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno ListXattrAt(IContext ctx, ResolvingPath rp, ulong size, out List<string>? names)
    {
        names = null;
        Mu.RLock();
        try
        {
            Errno err = WalkExistingLocked(ctx, rp, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (d!.Inode() is IInodeWithXattrs xi)
            {
                Credentials creds = rp.Credentials();
                FileMode mode = d.Inode().Mode();
                KUID kuid = d.Inode().UID();
                err = xi.ListXattr(ctx, size, out List<string>? all);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                var filtered = new List<string>(all?.Count ?? 0);
                if (all is not null)
                {
                    foreach (string name in all)
                    {
                        if (VfsFns.CheckXattrPermissions(creds, AccessTypes.MayRead, mode, kuid, name) == Errno.NOERRNO)
                        {
                            filtered.Add(name);
                        }
                    }
                }
                names = filtered;
                return Errno.NOERRNO;
            }
            // Kernfs does not support extended attributes.
            return Errno.EOPNOTSUPP;
        }
        finally
        {
            Mu.RUnlock();
            ProcessDeferredDecRefs(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno GetXattrAt(IContext ctx, ResolvingPath rp, GetXattrOptions opts, out ByteString value)
    {
        value = default;
        Mu.RLock();
        try
        {
            Errno err = WalkExistingLocked(ctx, rp, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (d!.Inode() is IInodeWithXattrs xi)
            {
                Credentials creds = rp.Credentials();
                FileMode mode = d.Inode().Mode();
                KUID kuid = d.Inode().UID();
                KGID kgid = d.Inode().GID();
                // Linux skips the read permission check only for security.*,
                // system.*, and trusted.* xattrs; see xattr_permission().
                if (VfsFns.XattrReadNeedsFilePermission(opts.Name))
                {
                    err = VfsFns.GenericCheckPermissions(creds, AccessTypes.MayRead, mode, null, kuid, kgid);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                }
                err = VfsFns.CheckXattrPermissions(creds, AccessTypes.MayRead, mode, kuid, opts.Name);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                return xi.GetXattr(ctx, opts, out value);
            }
            // Kernfs does not support extended attributes.
            return Errno.EOPNOTSUPP;
        }
        finally
        {
            Mu.RUnlock();
            ProcessDeferredDecRefs(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno SetXattrAt(IContext ctx, ResolvingPath rp, SetXattrOptions opts)
    {
        Mu.RLock();
        try
        {
            Errno err = WalkExistingLocked(ctx, rp, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (d!.Inode() is IInodeWithXattrs xi)
            {
                err = CheckXattrWrite(rp.Credentials(), d.Inode(), opts.Name);
                return err != Errno.NOERRNO ? err : xi.SetXattr(ctx, opts);
            }
            // Kernfs does not support extended attributes.
            return Errno.EOPNOTSUPP;
        }
        finally
        {
            Mu.RUnlock();
            ProcessDeferredDecRefs(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno RemoveXattrAt(IContext ctx, ResolvingPath rp, string name)
    {
        Mu.RLock();
        try
        {
            Errno err = WalkExistingLocked(ctx, rp, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (d!.Inode() is IInodeWithXattrs xi)
            {
                err = CheckXattrWrite(rp.Credentials(), d.Inode(), name);
                return err != Errno.NOERRNO ? err : xi.RemoveXattr(ctx, name);
            }
            // Kernfs does not support extended attributes.
            return Errno.EOPNOTSUPP;
        }
        finally
        {
            Mu.RUnlock();
            ProcessDeferredDecRefs(ctx);
        }
    }

    private static Errno CheckXattrWrite(Credentials creds, Inode inode, string name)
    {
        FileMode mode = inode.Mode();
        KUID kuid = inode.UID();
        KGID kgid = inode.GID();
        Errno err = VfsFns.GenericCheckPermissions(creds, AccessTypes.MayWrite, mode, null, kuid, kgid);
        return err != Errno.NOERRNO ? err : VfsFns.CheckXattrPermissions(creds, AccessTypes.MayWrite, mode, kuid, name);
    }

    /// <inheritdoc/>
    public Errno GetPosixACLAt(IContext ctx, ResolvingPath rp, ACLType t, out PosixACL? acl)
    {
        acl = null;
        Mu.RLock();
        try
        {
            // Kernfs does not support POSIX ACLs.
            return WalkExistingLocked(ctx, rp, out _);
        }
        finally
        {
            Mu.RUnlock();
            ProcessDeferredDecRefs(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno SetPosixACLAt(IContext ctx, ResolvingPath rp, ACLType t, PosixACL? acl, bool clearSGID, out PosixACL? result, out FileMode mode)
    {
        result = null;
        mode = default;
        Mu.RLock();
        try
        {
            Errno err = WalkExistingLocked(ctx, rp, out _);
            // Kernfs does not support POSIX ACLs.
            return err != Errno.NOERRNO ? err : Errno.EOPNOTSUPP;
        }
        finally
        {
            Mu.RUnlock();
            ProcessDeferredDecRefs(ctx);
        }
    }

    /// <inheritdoc/>
    public virtual Errno PrependPath(IContext ctx, VirtualDentry vfsroot, VirtualDentry vd, ref Fspath.Builder b) =>
        Fstree.PrependPath(this, vfsroot, vd.Mount, (Dentry)vd.Dentry.Impl(), ref b);

    /// <inheritdoc/>
    public bool IsDescendant(VirtualDentry vfsroot, VirtualDentry vd) =>
        Fstree.IsDescendant(this, vfsroot.MountOrNull is null ? null : vfsroot.Dentry, (Dentry)vd.Dentry.Impl());

    /// <inheritdoc/>
    public void WalkAncestors(VfsDentry d, Func<VfsDentry, bool> visit) => Fstree.WalkAncestors(this, (Dentry)d.Impl(), visit);

    private void DeferDecRefVD(IContext ctx, VirtualDentry vd)
    {
        if (vd.Dentry.Impl() is Dentry d && ReferenceEquals(d.Fs, this))
        {
            // Equivalent to vd.DecRef, but the dentry's reference is deferred:
            // Mu may be held, and Dentry.DecRef may take it.
            vd.Mount.DecRef(ctx);
            DeferDecRef(d);
        }
        else
        {
            vd.DecRef(ctx);
        }
    }
}

public sealed partial class Dentry
{
    /// <summary>
    /// Drops the references that Lookup created for inodes whose Keep is
    /// true, recursively. Fs.Mu must be held.
    /// </summary>
    internal void ReleaseKeptDentriesLocked(IContext ctx)
    {
        if (Inode().Keep() && !ReferenceEquals(this, Fs.RootDentry()))
        {
            DecRefLocked(ctx);
        }

        if (IsDir())
        {
            Dentry[] children;
            lock (DirMu)
            {
                children = Children is null ? [] : [.. Children.Values];
            }
            foreach (Dentry child in children)
            {
                child.ReleaseKeptDentriesLocked(ctx);
            }
        }
    }
}
