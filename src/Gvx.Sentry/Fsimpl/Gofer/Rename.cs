// Port of filesystem.RenameAt from pkg/sentry/fsimpl/gofer/filesystem.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Gofer;

internal sealed partial class Filesystem
{
    /// <inheritdoc/>
    public Errno RenameAt(IContext ctx, ResolvingPath rp, VirtualDentry oldParentVD, ByteString oldName, RenameOptions opts)
    {
        // Resolve newParent first to verify that it's on this Mount.
        DropList? ds = null;
        RenameMu.Lock();
        // DecRef outside of RenameMu, since forgetting a dead mountpoint could
        // release this filesystem, which takes RenameMu.
        List<IRefCounter>? toDecRef = null;
        try
        {
            try
            {
                return RenameAtLocked(ctx, rp, oldParentVD, oldName, opts, ref ds, ref toDecRef);
            }
            finally
            {
                RenameMuUnlockAndCheckCaching(ctx, ref ds);
            }
        }
        finally
        {
            DecRefAll(ctx, toDecRef);
        }
    }

    private Errno RenameAtLocked(IContext ctx, ResolvingPath rp, VirtualDentry oldParentVD, ByteString oldName, RenameOptions opts, ref DropList? ds, ref List<IRefCounter>? toDecRef)
    {
        Errno err = WalkParentDirLocked(ctx, rp, (Dentry)rp.Start().Impl(), ref ds, out Dentry? newParentOut);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Dentry newParent = newParentOut!;

        // Supported flags: RENAME_NOREPLACE and RENAME_EXCHANGE, not both.
        if ((opts.Flags & ~(uint)(Linux.RENAME_NOREPLACE | Linux.RENAME_EXCHANGE)) != 0)
        {
            return Errno.EINVAL;
        }
        if ((opts.Flags & (Linux.RENAME_EXCHANGE | Linux.RENAME_NOREPLACE)) == (Linux.RENAME_EXCHANGE | Linux.RENAME_NOREPLACE))
        {
            return Errno.EINVAL;
        }
        if (Opts.Interop == InteropMode.InteropModeShared && (opts.Flags & Linux.RENAME_NOREPLACE) != 0)
        {
            // Requires 9P support to synchronize with other remote users.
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
        if (newNameSpan.Length > Gofer.MaxFilenameLen)
        {
            return Errno.ENAMETOOLONG;
        }
        var newName = new ByteString(newNameSpan);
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
            var oldParent = (Dentry)oldParentVD.Dentry.Impl();
            if (!oldParent.Inode.CachedMetadataAuthoritative())
            {
                err = oldParent.Inode.UpdateMetadata(ctx);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            Credentials creds = rp.Credentials();
            err = oldParent.CheckPermissions(creds, AccessTypes.MayWrite | AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                return err;
            }

            VirtualFilesystem vfsObj = rp.VirtualFilesystem();
            err = RevalidateOne(ctx, vfsObj, newParent, newName, ref ds);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = RevalidateOne(ctx, vfsObj, oldParent, oldName, ref ds);
            if (err != Errno.NOERRNO)
            {
                return err;
            }

            // A dentry for the renamed file is needed since, if it's a
            // directory, we need to check for write permission on it.
            oldParent.OpMu.Lock();
            try
            {
                err = GetChildLocked(ctx, oldParent, oldName, ref ds, out Dentry? renamedOut);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                Dentry renamed = renamedOut!;
                err = oldParent.MayDelete(creds, renamed);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (renamed.IsDir())
                {
                    if (renamed == newParent || Fstree.IsAncestorDentry(this, renamed, newParent))
                    {
                        return Errno.EINVAL;
                    }
                    if (oldParent != newParent)
                    {
                        err = renamed.CheckPermissions(creds, AccessTypes.MayWrite);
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

                bool newParentLocked = false;
                if (oldParent != newParent)
                {
                    err = newParent.CheckPermissions(creds, AccessTypes.MayWrite | AccessTypes.MayExec);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    newParent.OpMu.Lock();
                    newParentLocked = true;
                }
                try
                {
                    return RenameAtOpLocked(ctx, rp, vfsObj, creds, opts, exchange, oldParent, oldName, newParent, newName, renamed, ref ds, ref toDecRef);
                }
                finally
                {
                    if (newParentLocked)
                    {
                        newParent.OpMu.Unlock();
                    }
                }
            }
            finally
            {
                oldParent.OpMu.Unlock();
            }
        }
        finally
        {
            mnt.EndWrite();
        }
    }

    private Errno RenameAtOpLocked(IContext ctx, ResolvingPath rp, VirtualFilesystem vfsObj, Credentials creds, RenameOptions opts, bool exchange, Dentry oldParent, ByteString oldName, Dentry newParent, ByteString newName, Dentry renamed, ref DropList? ds, ref List<IRefCounter>? toDecRef)
    {
        if (oldParent.IsDeleted() || newParent.IsDeleted())
        {
            return Errno.ENOENT;
        }
        Errno err = GetChildLocked(ctx, newParent, newName, ref ds, out Dentry? replaced);
        if (err != Errno.NOERRNO && err != Errno.ENOENT)
        {
            return err;
        }
        VfsDentry? replacedVFSD = null;
        if (replaced is not null)
        {
            if ((opts.Flags & Linux.RENAME_NOREPLACE) != 0)
            {
                return Errno.EEXIST;
            }
            err = newParent.MayDelete(creds, replaced);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            replacedVFSD = replaced.Vfsd;
            if (exchange)
            {
                // The exchanged files may differ in type, and an exchanged
                // directory may be non-empty; but exchanging a file with an
                // ancestor directory would disconnect the latter.
                if (Fstree.IsAncestorDentry(this, replaced, renamed))
                {
                    return Errno.EINVAL;
                }
                if (rp.MustBeDir() && !replaced.IsDir())
                {
                    return Errno.ENOTDIR;
                }
                if (opts.MustBeDir && !renamed.IsDir())
                {
                    return Errno.ENOTDIR;
                }
                if (oldParent != newParent && replaced.IsDir())
                {
                    // Writability is needed to change replaced's "..".
                    err = replaced.CheckPermissions(creds, AccessTypes.MayWrite);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                }
            }
            else if (replaced.IsDir())
            {
                if (!renamed.IsDir())
                {
                    return Errno.EISDIR;
                }
                if (Fstree.IsAncestorDentry(this, replaced, renamed))
                {
                    return Errno.ENOTEMPTY;
                }
            }
            else if (rp.MustBeDir() || renamed.IsDir())
            {
                return Errno.ENOTDIR;
            }
        }
        else if (exchange)
        {
            // RENAME_EXCHANGE requires that the target file exist.
            return Errno.ENOENT;
        }

        if (oldParent == newParent && oldName.Equals(newName))
        {
            return Errno.NOERRNO;
        }
        MountNamespace mntns = VfsFns.MountNamespaceFromContext(ctx)!;
        try
        {
            err = vfsObj.PrepareRenameDentry(mntns, renamed.Vfsd, replacedVFSD, out RenameHandle handle);
            if (err != Errno.NOERRNO)
            {
                return err;
            }

            // Update the remote filesystem.
            if (!renamed.Inode.IsSynthetic())
            {
                err = oldParent.Inode.Rename(ctx, oldName, newParent, newName, opts.Flags);
                if (err != Errno.NOERRNO)
                {
                    vfsObj.AbortRenameDentry(ref handle, renamed.Vfsd, replacedVFSD);
                    return err;
                }
            }
            else if (replaced is not null && !replaced.Inode.IsSynthetic() && !exchange)
            {
                // Replacing a real file with a synthetic one: unlink the former.
                uint flags = replaced.IsDir() ? (uint)Linux.AT_REMOVEDIR : 0;
                err = newParent.Inode.Unlink(ctx, newName, flags);
                if (err != Errno.NOERRNO)
                {
                    vfsObj.AbortRenameDentry(ref handle, renamed.Vfsd, replacedVFSD);
                    return err;
                }
            }

            // Update the dentry tree.
            newParent.ChildrenMu.Enter();
            bool oldLocked = false;
            try
            {
                if (oldParent != newParent)
                {
                    oldParent.ChildrenMu.Enter();
                    oldLocked = true;
                }

                vfsObj.RenameBegin(ref handle);
                if (exchange)
                {
                    if (oldParent != newParent)
                    {
                        if (replaced!.Inode.IsSynthetic() && !renamed.Inode.IsSynthetic())
                        {
                            newParent.SyntheticChildren--;
                            oldParent.SyntheticChildren++;
                        }
                        else if (!replaced.Inode.IsSynthetic() && renamed.Inode.IsSynthetic())
                        {
                            newParent.SyntheticChildren++;
                            oldParent.SyntheticChildren--;
                        }
                    }
                    Fstree.SetParentAndName(this, renamed, newParent, newName);
                    Fstree.SetParentAndName(this, replaced!, oldParent, oldName);
                    newParent.Children![newName] = renamed;
                    oldParent.Children![oldName] = replaced;
                    vfsObj.CommitRenameExchangeDentry(ref handle, renamed.Vfsd, replacedVFSD!);

                    // Update metadata.
                    if (renamed.Inode.CachedMetadataAuthoritative())
                    {
                        renamed.TouchCtime();
                    }
                    if (replaced!.Inode.CachedMetadataAuthoritative())
                    {
                        replaced.TouchCtime();
                    }
                    if (oldParent.Inode.CachedMetadataAuthoritative())
                    {
                        oldParent.ClearDirentsLocked();
                        oldParent.TouchCMtime();
                    }
                    if (oldParent != newParent)
                    {
                        if (newParent.Inode.CachedMetadataAuthoritative())
                        {
                            newParent.ClearDirentsLocked();
                            newParent.TouchCMtime();
                        }
                        // If exactly one exchanged file is a directory, its
                        // ".." moves from one parent to the other.
                        if (renamed.IsDir() && !replaced.IsDir())
                        {
                            if (oldParent.Inode.CachedMetadataAuthoritative())
                            {
                                oldParent.DecLinks();
                            }
                            if (newParent.Inode.CachedMetadataAuthoritative())
                            {
                                newParent.IncLinks();
                            }
                        }
                        else if (!renamed.IsDir() && replaced.IsDir())
                        {
                            if (newParent.Inode.CachedMetadataAuthoritative())
                            {
                                newParent.DecLinks();
                            }
                            if (oldParent.Inode.CachedMetadataAuthoritative())
                            {
                                oldParent.IncLinks();
                            }
                        }
                    }
                    // Send notifications for both dentries.
                    IContext nctx = Dentry.WithCheckCachingList(ctx, ref ds);
                    VfsFns.InotifyRename(nctx, renamed.Inode.Watches, oldParent.Inode.Watches, newParent.Inode.Watches, oldName, newName, renamed.IsDir());
                    VfsFns.InotifyRename(nctx, replaced.Inode.Watches, newParent.Inode.Watches, oldParent.Inode.Watches, newName, oldName, replaced.IsDir());
                    return Errno.NOERRNO;
                }
                if (replaced is not null)
                {
                    replaced.SetDeleted();
                    // Drop the extra reference described by Dentry.Refs.
                    if (replaced.Inode.IsSynthetic())
                    {
                        newParent.SyntheticChildren--;
                        replaced.DecRefNoCaching();
                    }
                    else if (replaced.Inode.Endpoint is not null)
                    {
                        replaced.DecRefNoCaching();
                    }
                    DropList.Append(ref ds, replaced);
                    // Remove the replaced entry from its parent's cache.
                    newParent.Children!.Remove(newName);
                }
                oldParent.CacheNegativeLookupLocked(oldName);
                if (renamed.Inode.IsSynthetic())
                {
                    oldParent.SyntheticChildren--;
                    newParent.SyntheticChildren++;
                }
                // OpMu is held for writing, so no child with this name can
                // have appeared.
                newParent.CacheNewChildLocked(renamed, newName);
                oldParent.DecRefNoCaching();
                if (oldParent != newParent)
                {
                    DropList.Append(ref ds, newParent);
                    DropList.Append(ref ds, oldParent);
                }
                toDecRef = vfsObj.CommitRenameReplaceDentry(ctx, ref handle, renamed.Vfsd, replacedVFSD);

                // Update metadata.
                if (renamed.Inode.CachedMetadataAuthoritative())
                {
                    renamed.TouchCtime();
                }
                if (oldParent.Inode.CachedMetadataAuthoritative())
                {
                    oldParent.ClearDirentsLocked();
                    oldParent.TouchCMtime();
                    if (renamed.IsDir())
                    {
                        oldParent.DecLinks();
                    }
                }
                if (newParent.Inode.CachedMetadataAuthoritative())
                {
                    newParent.ClearDirentsLocked();
                    newParent.TouchCMtime();
                    if (renamed.IsDir() && (replaced is null || !replaced.IsDir()))
                    {
                        // Increase the link count if we did not replace
                        // another directory.
                        newParent.IncLinks();
                    }
                }
                VfsFns.InotifyRename(Dentry.WithCheckCachingList(ctx, ref ds), renamed.Inode.Watches, oldParent.Inode.Watches, newParent.Inode.Watches, oldName, newName, renamed.IsDir());
                return Errno.NOERRNO;
            }
            finally
            {
                if (oldLocked)
                {
                    oldParent.ChildrenMu.Exit();
                }
                newParent.ChildrenMu.Exit();
            }
        }
        finally
        {
            mntns.DecRef(ctx);
        }
    }
}
