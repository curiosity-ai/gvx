// Port of pkg/sentry/fsimpl/tmpfs/filesystem.go: vfs.FilesystemImpl for
// tmpfs.
//
// Go defers the DecRef of references returned by the VFS commit calls and
// the unlock of fs.mu; deferred calls run last first, so the port unlocks
// first and then drops the references in finally blocks.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.Vfs;
using FileMode = Gvx.Abi.FileMode;
using FsmetricPkg = Gvx.Sentry.Fsmetric;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Tmpfs;

internal sealed partial class Filesystem
{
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
    public Errno DrainDentryCache(IContext ctx) => Errno.EOPNOTSUPP;

    /// <inheritdoc/>
    public Errno Sync(IContext ctx) => Errno.NOERRNO; // All state is in memory.

    /// <summary>
    /// Resolves rp.Component() to an existing file in d, loosely as
    /// fs/namei.c:walk_component(). Mu must be locked; !rp.Done().
    /// </summary>
    private static Errno StepLocked(IContext ctx, ResolvingPath rp, Dentry d, out Dentry? next, out bool followedSymlink)
    {
        next = null;
        followedSymlink = false;
        if (d.Inode is not Directory dir)
        {
            return Errno.ENOTDIR;
        }
        Errno err = dir.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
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
        if (name.Length > dir.Fs.MaxFilenameLen)
        {
            return Errno.ENAMETOOLONG;
        }
        Dentry? child = dir.LookupChild(name);
        if (child is null)
        {
            return Errno.ENOENT;
        }
        err = rp.CheckMount(ctx, child.Vfsd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (child.Inode is Symlink symlink && rp.ShouldFollowSymlink())
        {
            // Symlink traversal updates access time.
            symlink.TouchAtime(rp.Mount());
            next = d;
            return rp.HandleSymlink(symlink.Target.Span, out followedSymlink);
        }
        rp.Advance();
        next = child;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Resolves all but the last component of rp to an existing directory,
    /// without checking that it is searchable (Go walkParentDirLocked, loosely
    /// fs/namei.c:path_parentat()). Mu must be locked; !rp.Done().
    /// </summary>
    private static Errno WalkParentDirLocked(IContext ctx, ResolvingPath rp, Dentry d, out Directory? dir)
    {
        dir = null;
        while (!rp.Final())
        {
            Errno err = StepLocked(ctx, rp, d, out Dentry? next, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            d = next!;
        }
        if (d.Inode is not Directory pd)
        {
            return Errno.ENOTDIR;
        }
        dir = pd;
        return Errno.NOERRNO;
    }

    /// <summary>Resolves rp to an existing file (Go resolveLocked, loosely fs/namei.c:path_lookupat()). Mu must be locked.</summary>
    private static Errno ResolveLocked(IContext ctx, ResolvingPath rp, out Dentry? result)
    {
        result = null;
        var d = (Dentry)rp.Start().Impl();
        if (rp.Done() && d.Inode is Symlink symlink && rp.ShouldFollowSymlink())
        {
            // A path with a single component still needs its symlink
            // resolved. Symlink traversal updates access time.
            symlink.TouchAtime(rp.Mount());
            Errno err = rp.HandleSymlink(symlink.Target.Span, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        else
        {
            // Walk and resolve as required.
            while (!rp.Done())
            {
                Errno err = StepLocked(ctx, rp, d, out Dentry? next, out _);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                d = next!;
            }
        }
        if (rp.MustBeDir() && !d.Inode!.IsDir())
        {
            return Errno.ENOTDIR;
        }
        result = d;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Checks that creating a file at rp is permitted, then calls create
    /// (Go doCreateAt, loosely fs/namei.c:filename_create() and
    /// done_path_create()). !rp.Done(); the final component is not followed.
    /// </summary>
    private Errno DoCreateAt(IContext ctx, ResolvingPath rp, bool dir, Func<Directory, ByteString, Errno> create)
    {
        Mu.Lock();
        try
        {
            Errno err = WalkParentDirLocked(ctx, rp, (Dentry)rp.Start().Impl(), out Directory? parentDir);
            if (err != Errno.NOERRNO)
            {
                return err;
            }

            // The order of checks matters: searchability, then existence,
            // then mount writability.
            err = parentDir!.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ReadOnlySpan<byte> nameSpan = rp.Component;
            if (IsDot(nameSpan) || IsDotDot(nameSpan))
            {
                return Errno.EEXIST;
            }
            if (nameSpan.Length > MaxFilenameLen)
            {
                return Errno.ENAMETOOLONG;
            }
            if (parentDir.LookupChild(nameSpan) is not null)
            {
                return Errno.EEXIST;
            }
            if (!dir && rp.MustBeDir())
            {
                return Errno.ENOENT;
            }
            // tmpfs never calls VFS.InvalidateDentry(), so a dead parent was deleted.
            if (parentDir.Dentry.Vfsd.IsDead())
            {
                return Errno.ENOENT;
            }
            Mount mnt = rp.Mount();
            err = mnt.CheckBeginWrite();
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                err = parentDir.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                var name = new ByteString(nameSpan);
                err = create(parentDir, name);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                uint ev = Linux.IN_CREATE;
                if (dir)
                {
                    ev |= Linux.IN_ISDIR;
                }
                parentDir.WatchesOrNull?.Notify(ctx, name.Span, ev, 0, EventType.InodeEvent, false);
                parentDir.TouchCMtime();
                return Errno.NOERRNO;
            }
            finally
            {
                mnt.EndWrite();
            }
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <inheritdoc/>
    public Errno AccessAt(IContext ctx, ResolvingPath rp, Credentials creds, AccessTypes ats)
    {
        Mu.RLock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = d!.Inode!.CheckPermissions(creds, ats);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return VfsFns.CheckMountAccess(rp, ats, new FileMode((ushort)d.Inode.Mode));
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <inheritdoc/>
    public Errno GetDentryAt(IContext ctx, ResolvingPath rp, GetDentryOptions opts, out VfsDentry? result)
    {
        result = null;
        Mu.RLock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (opts.CheckSearchable)
            {
                if (!d!.Inode!.IsDir())
                {
                    return Errno.ENOTDIR;
                }
                err = d.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            d!.IncRef();
            result = d.Vfsd;
            return Errno.NOERRNO;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <inheritdoc/>
    public Errno GetParentDentryAt(IContext ctx, ResolvingPath rp, out VfsDentry? result)
    {
        result = null;
        Mu.RLock();
        try
        {
            Errno err = WalkParentDirLocked(ctx, rp, (Dentry)rp.Start().Impl(), out Directory? dir);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            dir!.Dentry.IncRef();
            result = dir.Dentry.Vfsd;
            return Errno.NOERRNO;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <inheritdoc/>
    public Errno LinkAt(IContext ctx, ResolvingPath rp, VirtualDentry vd) =>
        DoCreateAt(ctx, rp, false, (parentDir, name) =>
        {
            if (!ReferenceEquals(rp.Mount(), vd.Mount))
            {
                return Errno.EXDEV;
            }
            var d = (Dentry)vd.Dentry.Impl();
            Inode i = d.Inode!;
            if (i.IsDir())
            {
                return Errno.EPERM;
            }
            Errno err = VfsFns.MayLink(Auth.CredentialsFromContext(ctx), new FileMode((ushort)i.Mode), i.AccessACL, new KUID(i.Uid), new KGID(i.Gid));
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (i.Nlink == 0)
            {
                return Errno.ENOENT;
            }
            if (i.Nlink == Tmpfs.MaxLinks)
            {
                return Errno.EMLINK;
            }
            i.IncLinksLocked();
            i.WatchesOrNull?.Notify(ctx, default, Linux.IN_ATTRIB, 0, EventType.InodeEvent, false);
            parentDir.InsertChildLocked(NewDentry(i), name);
            return Errno.NOERRNO;
        });

    /// <inheritdoc/>
    public Errno MkdirAt(IContext ctx, ResolvingPath rp, MkdirOptions opts) =>
        DoCreateAt(ctx, rp, true, (parentDir, name) =>
        {
            Credentials creds = rp.Credentials();
            if (parentDir.Nlink == Tmpfs.MaxLinks)
            {
                return Errno.EMLINK;
            }
            Errno err = NewDirectory(creds.FilesystemKUID, creds.FilesystemKGID, opts.Mode, parentDir, out Directory? childDir);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            parentDir.IncLinksLocked(); // from child's ".."
            parentDir.IncRef(); // child directory holds a reference to parent
            parentDir.InsertChildLocked(childDir!.Dentry, name);
            return Errno.NOERRNO;
        });

    /// <inheritdoc/>
    public Errno MknodAt(IContext ctx, ResolvingPath rp, MknodOptions opts) =>
        DoCreateAt(ctx, rp, false, (parentDir, name) =>
        {
            Credentials creds = rp.Credentials();
            Inode? childInode;
            Errno err;
            switch (opts.Mode.FileType().Value)
            {
                case Linux.S_IFREG:
                    err = NewRegularFile(creds.FilesystemKUID, creds.FilesystemKGID, opts.Mode, parentDir, out childInode);
                    break;
                case Linux.S_IFIFO:
                    err = NewNamedPipe(creds.FilesystemKUID, creds.FilesystemKGID, opts.Mode, parentDir, out childInode);
                    break;
                case Linux.S_IFBLK:
                case Linux.S_IFCHR:
                    err = NewDeviceFileLocked(creds.FilesystemKUID, creds.FilesystemKGID, opts.Mode, opts.DevMajor, opts.DevMinor, parentDir, out childInode);
                    break;
                case Linux.S_IFSOCK:
                    err = NewSocketFile(creds.FilesystemKUID, creds.FilesystemKGID, opts.Mode, opts.Endpoint, parentDir, out childInode);
                    break;
                default:
                    return Errno.EINVAL;
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            parentDir.InsertChildLocked(NewDentry(childInode!), name);
            return Errno.NOERRNO;
        });

    /// <inheritdoc/>
    public Errno OpenAt(IContext ctx, ResolvingPath rp, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        if ((opts.Flags & Linux.O_TMPFILE) != 0)
        {
            // Not yet supported.
            return Errno.EOPNOTSUPP;
        }

        // Handle O_CREAT and !O_CREAT separately, since the latter does not
        // need Mu for writing.
        Errno err;
        if ((opts.Flags & Linux.O_CREAT) == 0)
        {
            Dentry? d;
            Mu.RLock();
            try
            {
                err = ResolveLocked(ctx, rp, out d);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                d!.IncRef();
            }
            finally
            {
                Mu.RUnlock();
            }
            try
            {
                return d.Open(ctx, rp, opts, false, out fd);
            }
            finally
            {
                d.DecRef(ctx);
            }
        }

        bool mustCreate = (opts.Flags & Linux.O_EXCL) != 0;
        var start = (Dentry)rp.Start().Impl();
        Mu.Lock();
        bool unlocked = false;
        void Unlock()
        {
            if (!unlocked)
            {
                Mu.Unlock();
                unlocked = true;
            }
        }
        Dentry? toDecRef = null;
        try
        {
            if (rp.Done())
            {
                // Reject attempts to open the mount root directory with O_CREAT.
                if (rp.MustBeDir())
                {
                    return Errno.EISDIR;
                }
                if (mustCreate)
                {
                    return Errno.EEXIST;
                }
                start.IncRef();
                toDecRef = start;
                Unlock();
                return start.Open(ctx, rp, opts, false, out fd);
            }
            while (true)
            {
                err = WalkParentDirLocked(ctx, rp, start, out Directory? parentDir);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                // Check for search permission in the parent directory.
                err = parentDir!.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                // Reject attempts to open directories with O_CREAT.
                if (rp.MustBeDir())
                {
                    return Errno.EISDIR;
                }
                var name = new ByteString(rp.Component);
                err = StepLocked(ctx, rp, parentDir.Dentry, out Dentry? child, out bool followedSymlink);
                if (followedSymlink)
                {
                    if (mustCreate)
                    {
                        // EEXIST for an existing symlink opened with O_EXCL.
                        return Errno.EEXIST;
                    }
                    if (err != Errno.NOERRNO)
                    {
                        // The VFS layer handles symlink resolution errors.
                        return err;
                    }
                    start = parentDir.Dentry;
                    continue;
                }
                if (err == Errno.ENOENT)
                {
                    // tmpfs never calls VFS.InvalidateDentry(), so a dead
                    // parent was deleted.
                    if (parentDir.Dentry.Vfsd.IsDead())
                    {
                        return Errno.ENOENT;
                    }
                    // Searchability was checked above; now check writability.
                    err = parentDir.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    Mount mnt = rp.Mount();
                    err = mnt.CheckBeginWrite();
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    try
                    {
                        // Create and open the child.
                        Credentials creds = rp.Credentials();
                        err = NewRegularFile(creds.FilesystemKUID, creds.FilesystemKGID, opts.Mode, parentDir, out Inode? childInode);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        Dentry nc = NewDentry(childInode!);
                        parentDir.InsertChildLocked(nc, name);
                        nc.IncRef();
                        toDecRef = nc;
                        Unlock();
                        err = nc.Open(ctx, rp, opts, true, out FileDescription? nfd);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        nfd!.SetCreated();
                        parentDir.WatchesOrNull?.Notify(ctx, name.Span, Linux.IN_CREATE, 0, EventType.PathEvent, false);
                        parentDir.TouchCMtime();
                        fd = nfd;
                        return Errno.NOERRNO;
                    }
                    finally
                    {
                        mnt.EndWrite();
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
                if (rp.MustBeDir() && !child!.Inode!.IsDir())
                {
                    return Errno.ENOTDIR;
                }
                child!.IncRef();
                toDecRef = child;
                Unlock();
                return child.Open(ctx, rp, opts, false, out fd);
            }
        }
        finally
        {
            // Go defers the DecRef after the unlock, so it runs first.
            toDecRef?.DecRef(ctx);
            Unlock();
        }
    }

    /// <inheritdoc/>
    public Errno ReadlinkAt(IContext ctx, ResolvingPath rp, out ByteString target)
    {
        target = default;
        Mu.RLock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (d!.Inode is not Symlink symlink)
            {
                return Errno.EINVAL;
            }
            symlink.TouchAtime(rp.Mount());
            target = symlink.Target;
            return Errno.NOERRNO;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <inheritdoc/>
    public Errno RenameAt(IContext ctx, ResolvingPath rp, VirtualDentry oldParentVD, ByteString oldName, RenameOptions opts)
    {
        // Resolve newParentDir first to verify that it's on this Mount.
        // References are dropped outside Mu, because forgetting a dead
        // mountpoint could release this filesystem, which takes Mu.
        List<IRefCounter>? toDecRef = null;
        Mu.Lock();
        try
        {
            return RenameLocked(ctx, rp, oldParentVD, oldName, opts, ref toDecRef);
        }
        finally
        {
            Mu.Unlock();
            DecRefAll(ctx, toDecRef);
        }
    }

    private Errno RenameLocked(IContext ctx, ResolvingPath rp, VirtualDentry oldParentVD, ByteString oldName, RenameOptions opts, ref List<IRefCounter>? toDecRef)
    {
        Errno err = WalkParentDirLocked(ctx, rp, (Dentry)rp.Start().Impl(), out Directory? newParentDir);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if ((opts.Flags & ~(uint)(Linux.RENAME_NOREPLACE | Linux.RENAME_EXCHANGE)) != 0)
        {
            // RENAME_WHITEOUT is not supported.
            return Errno.EINVAL;
        }
        if ((opts.Flags & (Linux.RENAME_NOREPLACE | Linux.RENAME_EXCHANGE)) == (Linux.RENAME_NOREPLACE | Linux.RENAME_EXCHANGE))
        {
            return Errno.EINVAL;
        }
        bool exchange = (opts.Flags & Linux.RENAME_EXCHANGE) != 0;

        ReadOnlySpan<byte> newNameSpan = rp.Component;
        if (IsDot(newNameSpan) || IsDotDot(newNameSpan))
        {
            if ((opts.Flags & Linux.RENAME_NOREPLACE) != 0)
            {
                return Errno.EEXIST;
            }
            return Errno.EBUSY;
        }
        if (newNameSpan.Length > MaxFilenameLen)
        {
            return Errno.ENAMETOOLONG;
        }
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
            var newName = new ByteString(newNameSpan);
            var oldParentDir = (Directory)((Dentry)oldParentVD.Dentry.Impl()).Inode!;
            Credentials creds = rp.Credentials();
            err = oldParentDir.CheckPermissions(creds, AccessTypes.MayWrite | AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            Dentry? renamed = oldParentDir.LookupChild(oldName.Span);
            if (renamed is null)
            {
                return Errno.ENOENT;
            }
            err = oldParentDir.MayDelete(creds, renamed);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            // If renamed is a mount point, the mount point is renamed, so
            // rp.CheckMount() is not needed.
            if (renamed.Inode!.IsDir())
            {
                if (ReferenceEquals(renamed, newParentDir!.Dentry) || Fstree.IsAncestorDentry(this, renamed, newParentDir.Dentry))
                {
                    return Errno.EINVAL;
                }
                if (oldParentDir != newParentDir)
                {
                    // Writability is needed to change renamed's "..".
                    err = renamed.Inode.CheckPermissions(creds, AccessTypes.MayWrite);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                }
            }
            else if (!exchange && (opts.MustBeDir || rp.MustBeDir()))
            {
                return Errno.ENOTDIR;
            }

            err = newParentDir!.CheckPermissions(creds, AccessTypes.MayWrite | AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            Dentry? replaced = newParentDir.LookupChild(newNameSpan);
            if (replaced is not null)
            {
                if ((opts.Flags & Linux.RENAME_NOREPLACE) != 0)
                {
                    return Errno.EEXIST;
                }
                err = newParentDir.MayDelete(creds, replaced);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (exchange)
                {
                    // The exchanged files may differ in type and a directory
                    // may be non-empty, but exchanging a file with an
                    // ancestor would disconnect the ancestor from the tree.
                    if (Fstree.IsAncestorDentry(this, replaced, renamed))
                    {
                        return Errno.EINVAL;
                    }
                    if (rp.MustBeDir() && !replaced.Inode!.IsDir())
                    {
                        return Errno.ENOTDIR;
                    }
                    if (opts.MustBeDir && !renamed.Inode.IsDir())
                    {
                        return Errno.ENOTDIR;
                    }
                    if (oldParentDir != newParentDir)
                    {
                        if (replaced.Inode!.IsDir())
                        {
                            // Writability is needed to change replaced's "..".
                            err = replaced.Inode.CheckPermissions(creds, AccessTypes.MayWrite);
                            if (err != Errno.NOERRNO)
                            {
                                return err;
                            }
                            if (!renamed.Inode.IsDir() && oldParentDir.Nlink == Tmpfs.MaxLinks)
                            {
                                return Errno.EMLINK;
                            }
                        }
                        else if (renamed.Inode.IsDir() && newParentDir.Nlink == Tmpfs.MaxLinks)
                        {
                            return Errno.EMLINK;
                        }
                    }
                }
                else if (replaced.Inode is Directory replacedDir)
                {
                    if (!renamed.Inode.IsDir())
                    {
                        return Errno.EISDIR;
                    }
                    if (replacedDir.ChildMap is { Count: not 0 })
                    {
                        return Errno.ENOTEMPTY;
                    }
                }
                else
                {
                    if (rp.MustBeDir())
                    {
                        return Errno.ENOTDIR;
                    }
                    if (renamed.Inode.IsDir())
                    {
                        return Errno.ENOTDIR;
                    }
                }
            }
            else
            {
                if (exchange)
                {
                    // RENAME_EXCHANGE requires that the target exist.
                    return Errno.ENOENT;
                }
                if (renamed.Inode.IsDir() && newParentDir.Nlink == Tmpfs.MaxLinks)
                {
                    return Errno.EMLINK;
                }
            }
            // tmpfs never calls VFS.InvalidateDentry(), so dead parents were deleted.
            if (oldParentDir.Dentry.Vfsd.IsDead() || newParentDir.Dentry.Vfsd.IsDead())
            {
                return Errno.ENOENT;
            }

            // Linux checks this earlier; doing it here assumes applications
            // do not rely on no-op renames succeeding where others fail.
            if (ReferenceEquals(renamed, replaced))
            {
                return Errno.NOERRNO;
            }
            VirtualFilesystem vfsObj = rp.VirtualFilesystem();
            MountNamespace mntns = VfsFns.MountNamespaceFromContext(ctx)!;
            try
            {
                VfsDentry? replacedVFSD = replaced?.Vfsd;
                err = vfsObj.PrepareRenameDentry(mntns, renamed.Vfsd, replacedVFSD, out RenameHandle handle);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                vfsObj.RenameBegin(ref handle);
                if (exchange)
                {
                    oldParentDir.RemoveChildLocked(renamed);
                    newParentDir.RemoveChildLocked(replaced!);
                    newParentDir.InsertChildLocked(renamed, newName);
                    oldParentDir.InsertChildLocked(replaced!, oldName);
                    vfsObj.CommitRenameExchangeDentry(ref handle, renamed.Vfsd, replacedVFSD!);
                    if (oldParentDir != newParentDir)
                    {
                        // If exactly one file is a directory, its ".." entry
                        // and its reference on its parent move.
                        if (renamed.Inode.IsDir() && !replaced!.Inode!.IsDir())
                        {
                            oldParentDir.DecLinksLocked(ctx);
                            newParentDir.IncLinksLocked();
                            oldParentDir.DecRef(ctx);
                            newParentDir.IncRef();
                        }
                        else if (!renamed.Inode.IsDir() && replaced!.Inode!.IsDir())
                        {
                            newParentDir.DecLinksLocked(ctx);
                            oldParentDir.IncLinksLocked();
                            newParentDir.DecRef(ctx);
                            oldParentDir.IncRef();
                        }
                        newParentDir.TouchCMtime();
                    }
                    oldParentDir.TouchCMtime();
                    renamed.Inode.TouchCtime();
                    replaced!.Inode!.TouchCtime();
                    VfsFns.InotifyRename(ctx, renamed.Inode.WatchesOrNull, oldParentDir.WatchesOrNull, newParentDir.WatchesOrNull, oldName.Span, newName.Span, renamed.Inode.IsDir());
                    VfsFns.InotifyRename(ctx, replaced.Inode.WatchesOrNull, newParentDir.WatchesOrNull, oldParentDir.WatchesOrNull, newName.Span, oldName.Span, replaced.Inode.IsDir());
                    return Errno.NOERRNO;
                }
                if (replaced is not null)
                {
                    newParentDir.RemoveChildLocked(replaced);
                    if (replaced.Inode!.IsDir())
                    {
                        // Remove links for replaced/. and replaced/..
                        replaced.Inode.DecLinksLocked(ctx);
                        newParentDir.DecLinksLocked(ctx);
                    }
                    replaced.Inode.DecLinksLocked(ctx);
                }
                oldParentDir.RemoveChildLocked(renamed);
                newParentDir.InsertChildLocked(renamed, newName);
                toDecRef = vfsObj.CommitRenameReplaceDentry(ctx, ref handle, renamed.Vfsd, replacedVFSD);
                oldParentDir.TouchCMtime();
                if (oldParentDir != newParentDir)
                {
                    if (renamed.Inode.IsDir())
                    {
                        // Move the link for renamed's ".." entry.
                        oldParentDir.DecLinksLocked(ctx);
                        newParentDir.IncLinksLocked();
                        // Move renamed's reference to its parent.
                        oldParentDir.DecRef(ctx);
                        newParentDir.IncRef();
                    }
                    newParentDir.TouchCMtime();
                }
                renamed.Inode.TouchCtime();
                VfsFns.InotifyRename(ctx, renamed.Inode.WatchesOrNull, oldParentDir.WatchesOrNull, newParentDir.WatchesOrNull, oldName.Span, newName.Span, renamed.Inode.IsDir());
                return Errno.NOERRNO;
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
        List<IRefCounter>? toDecRef = null;
        Mu.Lock();
        try
        {
            return RmdirLocked(ctx, rp, ref toDecRef);
        }
        finally
        {
            Mu.Unlock();
            DecRefAll(ctx, toDecRef);
        }
    }

    private static Errno RmdirLocked(IContext ctx, ResolvingPath rp, ref List<IRefCounter>? toDecRef)
    {
        Errno err = WalkParentDirLocked(ctx, rp, (Dentry)rp.Start().Impl(), out Directory? parentDir);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = parentDir!.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite | AccessTypes.MayExec);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ReadOnlySpan<byte> name = rp.Component;
        if (IsDot(name))
        {
            return Errno.EINVAL;
        }
        if (IsDotDot(name))
        {
            return Errno.ENOTEMPTY;
        }
        Dentry? child = parentDir.LookupChild(name);
        if (child is null)
        {
            return Errno.ENOENT;
        }
        err = parentDir.MayDelete(rp.Credentials(), child);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (child.Inode is not Directory childDir)
        {
            return Errno.ENOTDIR;
        }
        if (childDir.ChildMap is { Count: not 0 })
        {
            return Errno.ENOTEMPTY;
        }
        Mount mnt = rp.Mount();
        err = mnt.CheckBeginWrite();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            VirtualFilesystem vfsObj = rp.VirtualFilesystem();
            MountNamespace mntns = VfsFns.MountNamespaceFromContext(ctx)!;
            try
            {
                err = vfsObj.PrepareDeleteDentry(mntns, child.Vfsd);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                ByteString childName = child.Name;
                parentDir.RemoveChildLocked(child);
                // Linux sends the parent's IN_DELETE|IN_ISDIR at rmdir()
                // time but defers the child's IN_DELETE_SELF/IN_IGNORED to
                // the last reference, which DecLinksLocked may drop now, so
                // notify the parent after it.
                childDir.DecLinksLocked(ctx); // link for child/.
                childDir.DecLinksLocked(ctx); // link for child
                parentDir.DecLinksLocked(ctx); // link for child/..
                parentDir.WatchesOrNull?.Notify(ctx, childName.Span, Linux.IN_DELETE | Linux.IN_ISDIR, 0, EventType.InodeEvent, true);
                toDecRef = vfsObj.CommitDeleteDentry(ctx, child.Vfsd);
                parentDir.TouchCMtime();
                return Errno.NOERRNO;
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
    public Errno SetStatAt(IContext ctx, ResolvingPath rp, SetStatOptions opts)
    {
        Dentry? d;
        Errno err;
        Mu.RLock();
        try
        {
            err = ResolveLocked(ctx, rp, out d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = d!.Inode!.SetStat(ctx, rp.Credentials(), ref opts);
        }
        finally
        {
            Mu.RUnlock();
        }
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

    /// <inheritdoc/>
    public Errno StatAt(IContext ctx, ResolvingPath rp, StatOptions opts, out Statx stat)
    {
        stat = default;
        Dentry d;
        if (rp.Done())
        {
            d = (Dentry)rp.Start().Impl();
        }
        else
        {
            Mu.RLock();
            try
            {
                Errno err = ResolveLocked(ctx, rp, out Dentry? r);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                d = r!;
            }
            finally
            {
                Mu.RUnlock();
            }
        }
        d.Inode!.StatTo(ref stat);
        rp.AddMountRootAttr(d.Vfsd, ref stat);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno StatFSAt(IContext ctx, ResolvingPath rp, out Statfs statfs)
    {
        statfs = default;
        Mu.RLock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            statfs = StatFS();
            return Errno.NOERRNO;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <inheritdoc/>
    public Errno SymlinkAt(IContext ctx, ResolvingPath rp, ByteString target) =>
        DoCreateAt(ctx, rp, false, (parentDir, name) =>
        {
            // Linux allocates a page to store targets of at least
            // shortSymlinkLen bytes; simulate that accounting. See
            // mm/shmem.c:shmem_symlink().
            if (target.Length >= Tmpfs.ShortSymlinkLen && !AccountPages(1))
            {
                return Errno.ENOSPC;
            }
            Credentials creds = rp.Credentials();
            Errno err = NewSymlink(creds.FilesystemKUID, creds.FilesystemKGID, new FileMode(0x1FF), target, parentDir, out Inode? childInode);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            parentDir.InsertChildLocked(NewDentry(childInode!), name);
            return Errno.NOERRNO;
        });

    /// <inheritdoc/>
    public Errno UnlinkAt(IContext ctx, ResolvingPath rp)
    {
        List<IRefCounter>? toDecRef = null;
        Mu.Lock();
        try
        {
            return UnlinkLocked(ctx, rp, ref toDecRef);
        }
        finally
        {
            Mu.Unlock();
            DecRefAll(ctx, toDecRef);
        }
    }

    private static Errno UnlinkLocked(IContext ctx, ResolvingPath rp, ref List<IRefCounter>? toDecRef)
    {
        Errno err = WalkParentDirLocked(ctx, rp, (Dentry)rp.Start().Impl(), out Directory? parentDir);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = parentDir!.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite | AccessTypes.MayExec);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ReadOnlySpan<byte> name = rp.Component;
        if (IsDot(name) || IsDotDot(name))
        {
            return Errno.EISDIR;
        }
        Dentry? child = parentDir.LookupChild(name);
        if (child is null)
        {
            return Errno.ENOENT;
        }
        err = parentDir.MayDelete(rp.Credentials(), child);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (child.Inode!.IsDir())
        {
            return Errno.EISDIR;
        }
        if (rp.MustBeDir())
        {
            return Errno.ENOTDIR;
        }
        Mount mnt = rp.Mount();
        err = mnt.CheckBeginWrite();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            VirtualFilesystem vfsObj = rp.VirtualFilesystem();
            MountNamespace mntns = VfsFns.MountNamespaceFromContext(ctx)!;
            try
            {
                err = vfsObj.PrepareDeleteDentry(mntns, child.Vfsd);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                // Generate inotify events before the link count drops, or the
                // watches may be dropped before the events are added.
                VfsFns.InotifyRemoveChild(ctx, child.Inode.WatchesOrNull, parentDir.WatchesOrNull, name);
                parentDir.RemoveChildLocked(child);
                child.Inode.DecLinksLocked(ctx);
                toDecRef = vfsObj.CommitDeleteDentry(ctx, child.Vfsd);
                parentDir.TouchCMtime();
                return Errno.NOERRNO;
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
    public Errno BoundEndpointAt(IContext ctx, ResolvingPath rp, BoundEndpointOptions opts, out IBoundEndpoint? bep)
    {
        bep = null;
        Mu.RLock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = d!.Inode!.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (d.Inode is SocketFile { Ep: { } ep })
            {
                bep = ep;
                return Errno.NOERRNO;
            }
            return Errno.ECONNREFUSED;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <inheritdoc/>
    public Errno ListXattrAt(IContext ctx, ResolvingPath rp, ulong size, out List<string>? names)
    {
        names = null;
        Mu.RLock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return d!.Inode!.ListXattr(rp.Credentials(), size, out names);
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <inheritdoc/>
    public Errno GetXattrAt(IContext ctx, ResolvingPath rp, GetXattrOptions opts, out ByteString value)
    {
        value = default;
        Mu.RLock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return d!.Inode!.GetXattr(rp.Credentials(), opts, out value);
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <inheritdoc/>
    public Errno SetXattrAt(IContext ctx, ResolvingPath rp, SetXattrOptions opts)
    {
        Dentry? d;
        Errno err;
        Mu.RLock();
        try
        {
            err = ResolveLocked(ctx, rp, out d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = d!.Inode!.SetXattr(rp.Credentials(), ref opts);
        }
        finally
        {
            Mu.RUnlock();
        }
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        d.InotifyWithParent(ctx, Linux.IN_ATTRIB, 0, EventType.InodeEvent);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno RemoveXattrAt(IContext ctx, ResolvingPath rp, string name)
    {
        Dentry? d;
        Errno err;
        Mu.RLock();
        try
        {
            err = ResolveLocked(ctx, rp, out d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = d!.Inode!.RemoveXattr(rp.Credentials(), name);
        }
        finally
        {
            Mu.RUnlock();
        }
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        d.InotifyWithParent(ctx, Linux.IN_ATTRIB, 0, EventType.InodeEvent);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno GetPosixACLAt(IContext ctx, ResolvingPath rp, ACLType t, out PosixACL? acl)
    {
        acl = null;
        Mu.RLock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            switch (t)
            {
                case ACLType.AccessACL:
                    acl = d!.Inode!.AccessACL;
                    return Errno.NOERRNO;
                case ACLType.DefaultACL:
                    acl = d!.Inode!.DefaultACL;
                    return Errno.NOERRNO;
            }
            return Errno.EINVAL;
        }
        finally
        {
            Mu.RUnlock();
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
            Errno err = ResolveLocked(ctx, rp, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return d!.Inode!.SetPosixACL(rp.Credentials(), t, acl, clearSGID, out result, out mode);
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <inheritdoc/>
    public Errno PrependPath(IContext ctx, VirtualDentry vfsroot, VirtualDentry vd, ref Fspath.Builder b)
    {
        var d = (Dentry)vd.Dentry.Impl();
        if (d.Parent is null)
        {
            ByteString name;
            AncestryMu.Lock();
            name = d.Name;
            AncestryMu.Unlock();
            if (!name.IsEmpty)
            {
                // A file from newUnlinkedRegularFileDescription(). Linux's
                // fs/d_path.c:simple_dname() names it "/" + name with a
                // " (deleted)" suffix.
                byte[] comp = new byte[name.Length + 1];
                comp[0] = (byte)'/';
                name.Span.CopyTo(comp.AsSpan(1));
                b.PrependComponent(comp);
                b.AppendString(" (deleted)"u8);
                return VfsFns.PrependPathSyntheticError;
            }
        }
        return Fstree.PrependPath(this, vfsroot, vd.Mount, d, ref b);
    }

    /// <inheritdoc/>
    public bool IsDescendant(VirtualDentry vfsroot, VirtualDentry vd) =>
        Fstree.IsDescendant(this, vfsroot.Dentry, (Dentry)vd.Dentry.Impl());

    /// <inheritdoc/>
    public void WalkAncestors(VfsDentry d, Func<VfsDentry, bool> visit) => Fstree.WalkAncestors(this, (Dentry)d.Impl(), visit);
}

internal static class DentryOpen
{
    /// <summary>
    /// Opens the file of d (Go dentry.open). The caller holds no locks,
    /// since opening a pipe may block.
    /// </summary>
    public static Errno Open(this Dentry d, IContext ctx, ResolvingPath rp, OpenOptions opts, bool afterCreate, out FileDescription? fd)
    {
        fd = null;
        Inode inode = d.Inode!;
        AccessTypes ats = VfsFns.AccessTypesForOpenFlags(opts);
        if (opts.FileExec && inode is not RegularFile && inode is not Symlink)
        {
            // Only regular files may be executed; reject before the open can
            // block, as fs/namei.c:may_open() does. Symlinks produce ELOOP
            // below.
            return Errno.EACCES;
        }
        Errno err;
        if (!afterCreate)
        {
            err = inode.CheckPermissions(rp.Credentials(), ats);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (ats.MayWrite())
            {
                // Reject writes to a file being executed, as
                // fs/namei.c:may_open() and fs/open.c:handle_truncate() do.
                // This covers O_TRUNC, which counts as MayWrite.
                err = inode.WriteCountObj.CheckWrite();
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
        }
        switch (inode)
        {
            case RegularFile impl:
                {
                    var rfd = new RegularFileFD(d, inode.Locks);
                    Mount mnt = rp.Mount();
                    err = rfd.Vfsfd.Init(rfd, opts.Flags, rp.Credentials(), mnt, d.Vfsd, new FileDescriptionOptions { AllowDirectIO = true });
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    if (!afterCreate && (opts.Flags & Linux.O_TRUNC) != 0)
                    {
                        err = mnt.CheckBeginWrite();
                        if (err != Errno.NOERRNO)
                        {
                            rfd.Vfsfd.DecRef(ctx);
                            return err;
                        }
                        // Truncate updates mtime and ctime itself.
                        err = impl.Truncate(0);
                        mnt.EndWrite();
                        if (err != Errno.NOERRNO)
                        {
                            rfd.Vfsfd.DecRef(ctx);
                            return err;
                        }
                    }
                    if (rfd.Vfsfd.IsWritable())
                    {
                        FsmetricPkg.TmpfsOpensW.Increment();
                    }
                    else if (rfd.Vfsfd.IsReadable())
                    {
                        FsmetricPkg.TmpfsOpensRO.Increment();
                    }
                    fd = rfd.Vfsfd;
                    return Errno.NOERRNO;
                }
            case Directory:
                {
                    // Directories can't be opened with O_CREAT or writably.
                    if ((opts.Flags & Linux.O_CREAT) != 0)
                    {
                        return Errno.EISDIR;
                    }
                    if ((ats & AccessTypes.MayWrite) != 0)
                    {
                        return Errno.EISDIR;
                    }
                    if ((opts.Flags & Linux.O_DIRECT) != 0)
                    {
                        return Errno.EINVAL;
                    }
                    var dfd = new DirectoryFD(d, inode.Locks);
                    err = dfd.Vfsfd.Init(dfd, opts.Flags, rp.Credentials(), rp.Mount(), d.Vfsd, new FileDescriptionOptions { AllowDirectIO = true });
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    fd = dfd.Vfsfd;
                    return Errno.NOERRNO;
                }
            case Symlink:
                // Symlinks open only with O_PATH, which the VFS layer handles.
                return Errno.ELOOP;
            case NamedPipe np:
                return np.Pipe.Open(ctx, rp.Mount(), d.Vfsd, opts.Flags, inode.Locks, out fd);
            case DeviceFile df:
                return rp.VirtualFilesystem().OpenDeviceSpecialFile(ctx, rp.Mount(), d.Vfsd, df.Kind, df.Major, df.Minor, opts, out fd);
            case SocketFile:
                return Errno.ENXIO;
            default:
                throw new InvalidOperationException($"unknown inode type: {inode.GetType()}");
        }
    }
}
