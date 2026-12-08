// Port of pkg/sentry/fsimpl/erofs/filesystem.go: vfs.FilesystemImpl for
// EROFS. Go defers DecRefs, which run last first at return; the port drops
// references in finally blocks in the same order.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.Vfs;
using ErofsFormat = Gvx.Erofs.ErofsFormat;
using FileMode = Gvx.Abi.FileMode;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Erofs;

public sealed partial class Filesystem
{
    private static bool IsDot(ReadOnlySpan<byte> name) => name.Length == 1 && name[0] == '.';

    private static bool IsDotDot(ReadOnlySpan<byte> name) => name.Length == 2 && name[0] == '.' && name[1] == '.';

    /// <summary>
    /// Resolves rp.Component() to an existing file in d and returns it with
    /// a reference (Go step, loosely fs/namei.c:walk_component()). !rp.Done().
    /// </summary>
    private static Errno Step(IContext ctx, ResolvingPath rp, Dentry d, out Dentry? next, out bool followedSymlink)
    {
        next = null;
        followedSymlink = false;
        if (!d.Inode.Ino.IsDir())
        {
            return Errno.ENOTDIR;
        }
        Errno err = d.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ReadOnlySpan<byte> name = rp.Component;
        if (IsDot(name))
        {
            rp.Advance();
            d.IncRef();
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
                d.IncRef();
                next = d;
                return Errno.NOERRNO;
            }
            err = rp.CheckMount(ctx, parent.Vfsd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            rp.Advance();
            parent.IncRef();
            next = parent;
            return Errno.NOERRNO;
        }
        if (name.Length > ErofsFormat.MaxNameLen)
        {
            return Errno.ENAMETOOLONG;
        }
        err = d.Lookup(ctx, name, out Dentry? child);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = rp.CheckMount(ctx, child!.Vfsd);
        if (err != Errno.NOERRNO)
        {
            child.DecRef(ctx);
            return err;
        }
        if (child.Inode.Ino.IsSymlink() && rp.ShouldFollowSymlink())
        {
            err = child.Inode.Ino.Readlink(out ReadOnlySpan<byte> target);
            // The target borrows the image, which outlives the dentry.
            child.DecRef(ctx);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = rp.HandleSymlink(target, out followedSymlink);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            d.IncRef();
            next = d;
            return Errno.NOERRNO;
        }
        rp.Advance();
        next = child;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Resolves all but the last component of rp to an existing directory and
    /// returns it with a reference, without checking that it is searchable
    /// (Go walkParentDir, loosely fs/namei.c:path_parentat()). !rp.Done().
    /// </summary>
    private static Errno WalkParentDir(IContext ctx, ResolvingPath rp, Dentry d, out Dentry? dir)
    {
        dir = null;
        d.IncRef();
        while (!rp.Final())
        {
            Errno err = Step(ctx, rp, d, out Dentry? next, out _);
            d.DecRef(ctx);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            d = next!;
        }
        if (!d.Inode.Ino.IsDir())
        {
            d.DecRef(ctx);
            return Errno.ENOTDIR;
        }
        dir = d;
        return Errno.NOERRNO;
    }

    /// <summary>Resolves rp to an existing file with a reference (Go resolve, loosely fs/namei.c:path_lookupat()).</summary>
    private static Errno Resolve(IContext ctx, ResolvingPath rp, out Dentry? result)
    {
        result = null;
        var d = (Dentry)rp.Start().Impl();
        d.IncRef();
        while (!rp.Done())
        {
            Errno err = Step(ctx, rp, d, out Dentry? next, out _);
            d.DecRef(ctx);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            d = next!;
        }
        if (rp.MustBeDir() && !d.Inode.Ino.IsDir())
        {
            d.DecRef(ctx);
            return Errno.ENOTDIR;
        }
        result = d;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Checks that creating a file at rp is permitted (Go doCreateAt, loosely
    /// fs/namei.c:filename_create() and done_path_create()). !rp.Done().
    /// </summary>
    private static Errno DoCreateAt(IContext ctx, ResolvingPath rp, bool dir)
    {
        Errno err = WalkParentDir(ctx, rp, (Dentry)rp.Start().Impl(), out Dentry? parentDir);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            // The order of checks matters: searchability, then existence,
            // then mount writability.
            err = parentDir!.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ReadOnlySpan<byte> name = rp.Component;
            if (IsDot(name) || IsDotDot(name))
            {
                return Errno.EEXIST;
            }
            if (name.Length > ErofsFormat.MaxNameLen)
            {
                return Errno.ENAMETOOLONG;
            }
            err = parentDir.Lookup(ctx, name, out Dentry? child);
            if (err == Errno.NOERRNO)
            {
                child!.DecRef(ctx);
                return Errno.EEXIST;
            }
            if (err != Errno.ENOENT)
            {
                return err;
            }
            if (!dir && rp.MustBeDir())
            {
                return Errno.ENOENT;
            }
            return Errno.EROFS;
        }
        finally
        {
            parentDir!.DecRef(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno DrainDentryCache(IContext ctx) => Errno.EOPNOTSUPP;

    /// <inheritdoc/>
    public Errno Sync(IContext ctx) => Errno.NOERRNO;

    /// <inheritdoc/>
    public Errno AccessAt(IContext ctx, ResolvingPath rp, Credentials creds, AccessTypes ats)
    {
        Errno err = Resolve(ctx, rp, out Dentry? d);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = VfsFns.CheckMountAccess(rp, ats, new FileMode(d!.Inode.Ino.Mode()));
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (ats.MayWrite())
            {
                return Errno.EROFS;
            }
            return d.Inode.CheckPermissions(creds, ats);
        }
        finally
        {
            d!.DecRef(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno GetDentryAt(IContext ctx, ResolvingPath rp, GetDentryOptions opts, out VfsDentry? result)
    {
        result = null;
        Errno err = Resolve(ctx, rp, out Dentry? d);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (opts.CheckSearchable)
        {
            if (!d!.Inode.Ino.IsDir())
            {
                d.DecRef(ctx);
                return Errno.ENOTDIR;
            }
            err = d.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                d.DecRef(ctx);
                return err;
            }
        }
        result = d!.Vfsd;
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno GetParentDentryAt(IContext ctx, ResolvingPath rp, out VfsDentry? result)
    {
        result = null;
        Errno err = WalkParentDir(ctx, rp, (Dentry)rp.Start().Impl(), out Dentry? dir);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        result = dir!.Vfsd;
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno LinkAt(IContext ctx, ResolvingPath rp, VirtualDentry vd) => DoCreateAt(ctx, rp, false);

    /// <inheritdoc/>
    public Errno MkdirAt(IContext ctx, ResolvingPath rp, MkdirOptions opts) => DoCreateAt(ctx, rp, true);

    /// <inheritdoc/>
    public Errno MknodAt(IContext ctx, ResolvingPath rp, MknodOptions opts) => DoCreateAt(ctx, rp, false);

    /// <inheritdoc/>
    public Errno OpenAt(IContext ctx, ResolvingPath rp, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        if ((opts.Flags & Linux.O_TMPFILE) != 0)
        {
            return Errno.EOPNOTSUPP;
        }

        Errno err;
        if ((opts.Flags & Linux.O_CREAT) == 0)
        {
            err = Resolve(ctx, rp, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = d!.Open(ctx, rp, opts, out fd);
            d.DecRef(ctx);
            return err;
        }

        bool mustCreate = (opts.Flags & Linux.O_EXCL) != 0;
        var start = (Dentry)rp.Start().Impl();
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
            return start.Open(ctx, rp, opts, out fd);
        }
        // Go defers a DecRef for every parent and child it walks; they run
        // last first when OpenAt returns.
        var deferred = new List<Dentry>(4);
        try
        {
            while (true)
            {
                err = WalkParentDir(ctx, rp, start, out Dentry? parentDir);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                deferred.Add(parentDir!);
                // Check for search permission in the parent directory.
                err = parentDir!.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                // Reject attempts to open directories with O_CREAT.
                if (rp.MustBeDir())
                {
                    return Errno.EISDIR;
                }
                err = Step(ctx, rp, parentDir, out Dentry? child, out bool followedSymlink);
                if (child is not null)
                {
                    deferred.Add(child);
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
                        // The VFS layer handles symlink resolution errors.
                        return err;
                    }
                    start = parentDir;
                    continue;
                }
                if (err == Errno.ENOENT)
                {
                    return Errno.EROFS;
                }
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (mustCreate)
                {
                    return Errno.EEXIST;
                }
                if (rp.MustBeDir() && !child!.Inode.Ino.IsDir())
                {
                    return Errno.ENOTDIR;
                }
                return child!.Open(ctx, rp, opts, out fd);
            }
        }
        finally
        {
            for (int i = deferred.Count - 1; i >= 0; i--)
            {
                deferred[i].DecRef(ctx);
            }
        }
    }

    /// <inheritdoc/>
    public Errno ReadlinkAt(IContext ctx, ResolvingPath rp, out ByteString target)
    {
        target = default;
        Errno err = Resolve(ctx, rp, out Dentry? d);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = d!.Inode.Ino.Readlink(out ReadOnlySpan<byte> t);
            if (err == Errno.NOERRNO)
            {
                target = new ByteString(t);
            }
            return err;
        }
        finally
        {
            d!.DecRef(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno RenameAt(IContext ctx, ResolvingPath rp, VirtualDentry oldParentVD, ByteString oldName, RenameOptions opts)
    {
        // Resolve newParent first to verify that it's on this Mount.
        Errno err = WalkParentDir(ctx, rp, (Dentry)rp.Start().Impl(), out Dentry? newParentDir);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if (rp.Component.Length > ErofsFormat.MaxNameLen)
            {
                return Errno.ENAMETOOLONG;
            }
            if (!ReferenceEquals(rp.Mount(), oldParentVD.Mount))
            {
                return Errno.EXDEV;
            }
            err = newParentDir!.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite | AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            var oldParentDir = (Dentry)oldParentVD.Dentry.Impl();
            err = oldParentDir.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite | AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return Errno.EROFS;
        }
        finally
        {
            newParentDir!.DecRef(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno RmdirAt(IContext ctx, ResolvingPath rp)
    {
        Errno err = WalkParentDir(ctx, rp, (Dentry)rp.Start().Impl(), out Dentry? parentDir);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = parentDir!.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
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
            return Errno.EROFS;
        }
        finally
        {
            parentDir!.DecRef(ctx);
        }
    }

    /// <summary>Resolves rp, drops the reference, and returns EROFS or the resolution error.</summary>
    private static Errno ResolveThenEROFS(IContext ctx, ResolvingPath rp)
    {
        Errno err = Resolve(ctx, rp, out Dentry? d);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        d!.DecRef(ctx);
        return Errno.EROFS;
    }

    /// <inheritdoc/>
    public Errno SetStatAt(IContext ctx, ResolvingPath rp, SetStatOptions opts) => ResolveThenEROFS(ctx, rp);

    /// <inheritdoc/>
    public Errno StatAt(IContext ctx, ResolvingPath rp, StatOptions opts, out Statx stat)
    {
        stat = default;
        Errno err = Resolve(ctx, rp, out Dentry? d);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        d!.Inode.StatTo(ref stat);
        rp.AddMountRootAttr(d.Vfsd, ref stat);
        d.DecRef(ctx);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno StatFSAt(IContext ctx, ResolvingPath rp, out Statfs statfs)
    {
        statfs = default;
        Errno err = Resolve(ctx, rp, out Dentry? d);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        d!.DecRef(ctx);
        statfs = StatFS();
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno SymlinkAt(IContext ctx, ResolvingPath rp, ByteString target) => DoCreateAt(ctx, rp, false);

    /// <inheritdoc/>
    public Errno UnlinkAt(IContext ctx, ResolvingPath rp)
    {
        Errno err = WalkParentDir(ctx, rp, (Dentry)rp.Start().Impl(), out Dentry? parentDir);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = parentDir!.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ReadOnlySpan<byte> name = rp.Component;
            if (IsDot(name) || IsDotDot(name))
            {
                return Errno.EISDIR;
            }
            return Errno.EROFS;
        }
        finally
        {
            parentDir!.DecRef(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno BoundEndpointAt(IContext ctx, ResolvingPath rp, BoundEndpointOptions opts, out IBoundEndpoint? bep)
    {
        bep = null;
        Errno err = Resolve(ctx, rp, out Dentry? d);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = d!.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return Errno.ECONNREFUSED;
        }
        finally
        {
            d!.DecRef(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno ListXattrAt(IContext ctx, ResolvingPath rp, ulong size, out List<string>? names)
    {
        names = null;
        Errno err = Resolve(ctx, rp, out Dentry? d);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return d!.Inode.ListXattr(rp.Credentials(), size, out names);
        }
        finally
        {
            d!.DecRef(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno GetXattrAt(IContext ctx, ResolvingPath rp, GetXattrOptions opts, out ByteString value)
    {
        value = default;
        Errno err = Resolve(ctx, rp, out Dentry? d);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return d!.Inode.GetXattr(rp.Credentials(), opts, out value);
        }
        finally
        {
            d!.DecRef(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno SetXattrAt(IContext ctx, ResolvingPath rp, SetXattrOptions opts) => ResolveThenEROFS(ctx, rp);

    /// <inheritdoc/>
    public Errno RemoveXattrAt(IContext ctx, ResolvingPath rp, string name) => ResolveThenEROFS(ctx, rp);

    /// <inheritdoc/>
    public Errno GetPosixACLAt(IContext ctx, ResolvingPath rp, ACLType t, out PosixACL? acl)
    {
        acl = null;
        Errno err = Resolve(ctx, rp, out Dentry? d);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        d!.DecRef(ctx);
        // erofs does not support POSIX ACLs.
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno SetPosixACLAt(IContext ctx, ResolvingPath rp, ACLType t, PosixACL? acl, bool clearSGID, out PosixACL? result, out FileMode mode)
    {
        result = null;
        mode = default;
        Errno err = Resolve(ctx, rp, out Dentry? d);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        d!.DecRef(ctx);
        // erofs does not support POSIX ACLs.
        return Errno.EOPNOTSUPP;
    }

    /// <inheritdoc/>
    public Errno PrependPath(IContext ctx, VirtualDentry vfsroot, VirtualDentry vd, ref Fspath.Builder b) =>
        Fstree.PrependPath(this, vfsroot, vd.Mount, (Dentry)vd.Dentry.Impl(), ref b);

    /// <inheritdoc/>
    public bool IsDescendant(VirtualDentry vfsroot, VirtualDentry vd) =>
        Fstree.IsDescendant(this, vfsroot.Dentry, (Dentry)vd.Dentry.Impl());

    /// <inheritdoc/>
    public void WalkAncestors(VfsDentry d, Func<VfsDentry, bool> visit) => Fstree.WalkAncestors(this, (Dentry)d.Impl(), visit);
}
