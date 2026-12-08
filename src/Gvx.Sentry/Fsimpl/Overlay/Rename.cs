// Port of RenameAt and the xattr and ACL methods of
// pkg/sentry/fsimpl/overlay/filesystem.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using FileMode = Gvx.Abi.FileMode;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Overlay;

internal sealed partial class Filesystem
{
    private static readonly byte[] s_opaqueYes = "y"u8.ToArray();

    /// <inheritdoc/>
    public Errno RenameAt(IContext ctx, ResolvingPath rp, VirtualDentry oldParentVD, ByteString oldName, RenameOptions opts)
    {
        DropList? ds = null;
        List<IRefCounter>? toDecRef = null;
        RenameMu.Lock();
        try
        {
            try
            {
                return RenameAtLocked(ctx, rp, oldParentVD, oldName, opts, ref ds, ref toDecRef);
            }
            finally
            {
                RenameMuUnlockAndCheckDrop(ctx, ref ds);
            }
        }
        finally
        {
            // DecRef outside RenameMu: forgetting a dead mount point may
            // release this filesystem.
            DecRefAll(ctx, toDecRef);
        }
    }

    private Errno RenameAtLocked(IContext ctx, ResolvingPath rp, VirtualDentry oldParentVD, ByteString oldName, RenameOptions opts, ref DropList? ds, ref List<IRefCounter>? toDecRef)
    {
        // Resolve newParent first to check that it is on this mount.
        Errno err = WalkParentDirLocked(ctx, rp, (Dentry)rp.Start().Impl(), ref ds, out Dentry? newParentOut);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Dentry newParent = newParentOut!;
        if ((opts.Flags & ~(Linux.RENAME_NOREPLACE | Linux.RENAME_EXCHANGE)) != 0)
        {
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
            return (opts.Flags & Linux.RENAME_NOREPLACE) != 0 ? Errno.EEXIST : Errno.EBUSY;
        }
        if ((ulong)newNameSpan.Length > MaxFilenameLen)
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
            Credentials creds = rp.Credentials();
            err = oldParent.CheckPermissions(creds, AccessTypes.MayWrite | AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            // A dentry for the renamed file is needed to check write
            // permission on directories.
            oldParent.DirMu.Lock();
            try
            {
                return RenameAtDirLocked(ctx, rp, oldParent, oldName, newParent, newName, exchange, opts, creds, ref ds, ref toDecRef);
            }
            finally
            {
                oldParent.DirMu.Unlock();
            }
        }
        finally
        {
            mnt.EndWrite();
        }
    }

    private Errno RenameAtDirLocked(IContext ctx, ResolvingPath rp, Dentry oldParent, ByteString oldName, Dentry newParent, ByteString newName,
        bool exchange, RenameOptions opts, Credentials creds, ref DropList? ds, ref List<IRefCounter>? toDecRef)
    {
        Errno err = GetChildLocked(ctx, oldParent, oldName.Span, ref ds, out Dentry? renamedOut, out _);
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
            if (ReferenceEquals(renamed, newParent) || Fstree.IsAncestorDentry(this, renamed, newParent))
            {
                return Errno.EINVAL;
            }
            if (!ReferenceEquals(oldParent, newParent))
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

        bool lockedNew = false;
        if (!ReferenceEquals(oldParent, newParent))
        {
            err = newParent.CheckPermissions(creds, AccessTypes.MayWrite | AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            newParent.DirMu.Lock();
            lockedNew = true;
        }
        try
        {
            return RenameAtBothLocked(ctx, rp, oldParent, oldName, newParent, newName, renamed, exchange, opts, creds, ref ds, ref toDecRef);
        }
        finally
        {
            if (lockedNew)
            {
                newParent.DirMu.Unlock();
            }
        }
    }

    private Errno RenameAtBothLocked(IContext ctx, ResolvingPath rp, Dentry oldParent, ByteString oldName, Dentry newParent, ByteString newName,
        Dentry renamed, bool exchange, RenameOptions opts, Credentials creds, ref DropList? ds, ref List<IRefCounter>? toDecRef)
    {
        if (oldParent.Vfsd.IsDead() || newParent.Vfsd.IsDead())
        {
            return Errno.ENOENT;
        }
        Errno err = GetChildLocked(ctx, newParent, newName.Span, ref ds, out Dentry? replaced, out LookupLayer replacedLayer);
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
                // The files may differ in type and a directory may be
                // non-empty, but exchanging a file with an ancestor would
                // disconnect the latter.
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
                if (!ReferenceEquals(oldParent, newParent) && replaced.IsDir())
                {
                    // Changing replaced's ".." needs write permission.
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
                // replaced must be empty too; checked below.
            }
            else if (rp.MustBeDir() || renamed.IsDir())
            {
                return Errno.ENOTDIR;
            }
        }
        else if (exchange)
        {
            // RENAME_EXCHANGE needs the target to exist.
            return Errno.ENOENT;
        }

        if (ReferenceEquals(oldParent, newParent) && oldName == newName)
        {
            return Errno.NOERRNO;
        }
        VirtualFilesystem vfsObj = rp.VirtualFilesystem();
        MountNamespace mntns = VfsFns.MountNamespaceFromContext(ctx)!;
        bool lockedReplacedDir = false;
        bool lockedReplacedCopy = false;
        try
        {
            // Check errors in the order of Linux's ovl_rename_start() and
            // ovl_rename_upper(), before copying descendants up.
            Errno earlyErr = Errno.NOERRNO;
            List<KeyValuePair<ByteString, bool>>? whiteouts = null;
            if (!CanMove(renamed) || (exchange && !CanMove(replaced!)))
            {
                earlyErr = Errno.EXDEV;
            }
            else if (!exchange && replaced is not null && replaced.IsDir())
            {
                // replaced must be empty, apart from whiteouts.
                replaced.DirMu.Lock();
                lockedReplacedDir = true;
                earlyErr = replaced.CollectWhiteoutsForRmdirLocked(ctx, out whiteouts);
            }
            // A moved directory must be markable opaque. This follows the
            // emptiness check, as in Linux's ovl_rename_upper().
            if (earlyErr == Errno.NOERRNO && (!CanMoveInto(renamed, newParent) || (exchange && !CanMoveInto(replaced!, oldParent))))
            {
                earlyErr = Errno.EXDEV;
            }
            if (earlyErr != Errno.NOERRNO)
            {
                // A mount point gets EBUSY before these errors, as in Linux's
                // vfs_rename(). PrepareRenameDentry checks again below.
                err = vfsObj.PrepareRenameDentry(mntns, renamed.Vfsd, replacedVFSD, out RenameHandle h);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                vfsObj.AbortRenameDentry(ref h, renamed.Vfsd, replacedVFSD);
                return earlyErr;
            }

            // renamed and its descendants must be copied up before the
            // rename on the upper layer.
            err = renamed.CopyUpLocked(ctx);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (renamed.IsDir())
            {
                err = renamed.CopyUpDescendantsLocked(ctx, ref ds);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            // newParent must be copied up to contain renamed on the upper layer.
            err = newParent.CopyUpLocked(ctx);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (exchange)
            {
                // replaced moves on the upper layer too.
                err = replaced!.CopyUpLocked(ctx);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (replaced.IsDir())
                {
                    replaced.DirMu.Lock();
                    try
                    {
                        err = replaced.CopyUpDescendantsLocked(ctx, ref ds);
                    }
                    finally
                    {
                        replaced.DirMu.Unlock();
                    }
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                }
            }
            else if (replaced is not null)
            {
                // Serialize with copy-up of replaced, out of caution.
                replaced.CopyMu.RLock();
                lockedReplacedCopy = true;
            }

            err = vfsObj.PrepareRenameDentry(mntns, renamed.Vfsd, replacedVFSD, out RenameHandle handle);
            if (err != Errno.NOERRNO)
            {
                return err;
            }

            bool needRecreateWhiteouts = false;
            // Mark a pure upper directory opaque before the rename, as Linux's
            // ovl_rename_upper() does. Merge directories are marked after it.
            if (renamed.IsDir() && renamed.LowerVDs.Length == 0 && newParent.LowerVDs.Length > 0)
            {
                err = CheckSetOpaque(ctx, vfsObj, oldParent.UpperVD, oldName);
                if (err != Errno.NOERRNO)
                {
                    vfsObj.AbortRenameDentry(ref handle, renamed.Vfsd, replacedVFSD);
                    return err;
                }
            }
            // With RENAME_EXCHANGE, replaced moves into oldParent. A failure
            // leaves renamed opaque, which is harmless since it is pure upper.
            if (exchange && replaced!.IsDir() && replaced.LowerVDs.Length == 0 && oldParent.LowerVDs.Length > 0)
            {
                err = CheckSetOpaque(ctx, vfsObj, newParent.UpperVD, newName);
                if (err != Errno.NOERRNO)
                {
                    vfsObj.AbortRenameDentry(ref handle, renamed.Vfsd, replacedVFSD);
                    return err;
                }
            }

            if (!exchange && renamed.IsDir())
            {
                if (replacedLayer == LookupLayer.Upper)
                {
                    // Remove the whiteouts of the directory being replaced.
                    needRecreateWhiteouts = true;
                    foreach (var (whiteoutName, whiteoutUpper) in whiteouts!)
                    {
                        if (!whiteoutUpper)
                        {
                            continue;
                        }
                        var wpop = Pop(replaced!.UpperVD, whiteoutName.Span);
                        err = vfsObj.UnlinkAt(ctx, Creds, ref wpop);
                        if (err != Errno.NOERRNO)
                        {
                            vfsObj.AbortRenameDentry(ref handle, renamed.Vfsd, replacedVFSD);
                            RecreateWhiteouts(ctx, vfsObj, replaced, whiteouts, "RenameAt");
                            return err;
                        }
                    }
                }
                else if (replacedLayer == LookupLayer.UpperWhiteout)
                {
                    // Remove the whiteout, or the upper rename fails with ENOTDIR.
                    var npop = Pop(newParent.UpperVD, newName.Span);
                    err = vfsObj.UnlinkAt(ctx, Creds, ref npop);
                    if (err != Errno.NOERRNO)
                    {
                        vfsObj.AbortRenameDentry(ref handle, renamed.Vfsd, replacedVFSD);
                        return err;
                    }
                }
            }

            // replaced is null if RENAME_NOREPLACE is set. Other filesystems
            // do not know whiteouts and may fail with EEXIST on one.
            RenameOptions uopts = opts;
            uopts.Flags &= ~(uint)Linux.RENAME_NOREPLACE;
            // Few gVisor filesystems support RENAME_WHITEOUT, so rename and
            // then create the whiteout at the origin. Caller permissions were
            // checked above; like Linux's ovl_rename(), use Creds.
            var oldpop = Pop(oldParent.UpperVD, oldName.Span);
            var newpop = Pop(newParent.UpperVD, newName.Span);
            err = vfsObj.RenameAt(ctx, Creds, ref oldpop, ref newpop, uopts);
            if (err != Errno.NOERRNO)
            {
                vfsObj.AbortRenameDentry(ref handle, renamed.Vfsd, replacedVFSD);
                if (needRecreateWhiteouts)
                {
                    RecreateWhiteouts(ctx, vfsObj, replaced!, whiteouts, "RenameAt");
                }
                return err;
            }

            if (exchange)
            {
                // renamed is at newpop and replaced at oldpop. Commit and
                // update the tree; errors are no longer recoverable.
                vfsObj.RenameBegin(ref handle);
                Fstree.SetParentAndName(this, renamed, newParent, newName);
                Fstree.SetParentAndName(this, replaced!, oldParent, oldName);
                // The parent references are exchanged too, so counts stay.
                oldParent.Children![oldName] = replaced!;
                newParent.Children![newName] = renamed;
                oldParent.Dirents = null;
                newParent.Dirents = null;
                vfsObj.CommitRenameExchangeDentry(ref handle, renamed.Vfsd, replacedVFSD!);

                // Without redirect_dir, moved merge directories must be opaque
                // so lower layers do not merge into the destination.
                if (renamed.IsDir() && renamed.LowerVDs.Length > 0 && newParent.LowerVDs.Length > 0)
                {
                    var p = Pop(newParent.UpperVD, newName.Span);
                    err = vfsObj.SetXattrAt(ctx, Creds, ref p, new SetXattrOptions { Name = XattrOpaque, Value = s_opaqueYes });
                    if (err != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException($"unrecoverable overlayfs inconsistency: failed to make exchanged directory opaque: {err.Message()}");
                    }
                }
                if (replaced!.IsDir() && replaced.LowerVDs.Length > 0 && oldParent.LowerVDs.Length > 0)
                {
                    var p = Pop(oldParent.UpperVD, oldName.Span);
                    err = vfsObj.SetXattrAt(ctx, Creds, ref p, new SetXattrOptions { Name = XattrOpaque, Value = s_opaqueYes });
                    if (err != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException($"unrecoverable overlayfs inconsistency: failed to make exchanged directory opaque: {err.Message()}");
                    }
                }

                IContext nctx = WithDropList(ctx, ref ds);
                VfsFns.InotifyRename(nctx, renamed.WatchesOrNull, oldParent.WatchesOrNull, newParent.WatchesOrNull, oldName.Span, newName.Span, renamed.IsDir());
                VfsFns.InotifyRename(nctx, replaced.WatchesOrNull, newParent.WatchesOrNull, oldParent.WatchesOrNull, newName.Span, oldName.Span, replaced.IsDir());
                return Errno.NOERRNO;
            }

            // renamed is at newpop and anything replaced is gone. Commit and
            // update the tree; errors are no longer recoverable.
            vfsObj.RenameBegin(ref handle);
            oldParent.Children!.Remove(oldName);
            if (replaced is not null)
            {
                // The lower dentries of replaced are unreachable now; let
                // their filesystems release them (b/237573779).
                foreach (VirtualDentry replaceLower in replaced.LowerVDs)
                {
                    replaceLower.Dentry.MarkEvictable();
                }
                Append(ref ds, replaced);
            }
            if (!ReferenceEquals(oldParent, newParent))
            {
                newParent.Dirents = null;
                // oldParentVD holds a reference, so this is not the last one.
                oldParent.DecRef(ctx);
                Append(ref ds, oldParent);
                newParent.IncRef();
            }
            Fstree.SetParentAndName(this, renamed, newParent, newName);
            newParent.Children ??= new Dictionary<ByteString, Dentry>(Kernfs.NameComparer.Instance);
            newParent.Children[newName] = renamed;
            oldParent.Dirents = null;
            toDecRef = vfsObj.CommitRenameReplaceDentry(ctx, ref handle, renamed.Vfsd, replacedVFSD);

            // Without the renamed file on lower layers of oldParent, no
            // whiteout is needed at the origin.
            Errno lerr = LookupLayerOnlyLocked(ctx, oldParent, oldName.Span, out LookupLayer newChildLayer);
            if (lerr != Errno.NOERRNO || newChildLayer != LookupLayer.None)
            {
                var opop = Pop(oldParent.UpperVD, oldName.Span);
                err = Overlay.CreateWhiteout(ctx, vfsObj, Creds, ref opop);
                if (err != Errno.NOERRNO)
                {
                    throw new InvalidOperationException($"unrecoverable overlayfs inconsistency: failed to create whiteout at origin after RenameAt: {err.Message()}");
                }
            }
            // As with RENAME_EXCHANGE, a moved merge directory becomes opaque.
            if (renamed.IsDir() && renamed.LowerVDs.Length > 0 && newParent.LowerVDs.Length > 0)
            {
                var p = Pop(newParent.UpperVD, newName.Span);
                err = vfsObj.SetXattrAt(ctx, Creds, ref p, new SetXattrOptions { Name = XattrOpaque, Value = s_opaqueYes });
                if (err != Errno.NOERRNO)
                {
                    throw new InvalidOperationException($"unrecoverable overlayfs inconsistency: failed to make renamed directory opaque: {err.Message()}");
                }
            }

            VfsFns.InotifyRename(WithDropList(ctx, ref ds), renamed.WatchesOrNull, oldParent.WatchesOrNull, newParent.WatchesOrNull, oldName.Span, newName.Span, renamed.IsDir());
            return Errno.NOERRNO;
        }
        finally
        {
            if (lockedReplacedCopy)
            {
                replaced!.CopyMu.RUnlock();
            }
            if (lockedReplacedDir)
            {
                replaced!.DirMu.Unlock();
            }
            mntns.DecRef(ctx);
        }
    }

    // Returns false for a merge or lower directory in noxattr mode, which
    // gVisor cannot move without opaque markers (Go canMove, Linux's
    // ovl_can_move()). RenameMu is locked.
    private bool CanMove(Dentry d) => !Noxattr || !d.IsDir() || d.LowerVDs.Length == 0;

    // Returns false for a directory that needs an unsettable opaque marker
    // to move into newParent (Go canMoveInto). RenameMu is locked.
    private bool CanMoveInto(Dentry d, Dentry newParent) =>
        !Noxattr || NoxattrInconclusive || !d.IsDir() || newParent.LowerVDs.Length == 0;

    // Marks the directory at name in parentVD opaque before a rename (Go
    // checkSetOpaque, like Linux's ovl_set_opaque_xerr() with -EXDEV).
    // RenameMu is locked for writing.
    private Errno CheckSetOpaque(IContext ctx, VirtualFilesystem vfsObj, VirtualDentry parentVD, ByteString name)
    {
        var pop = Pop(parentVD, name.Span);
        Errno err = vfsObj.SetXattrAt(ctx, Creds, ref pop, new SetXattrOptions { Name = XattrOpaque, Value = s_opaqueYes });
        if (err == Errno.EOPNOTSUPP)
        {
            Log.Warningf($"cannot set {XattrOpaque} xattr on upper");
            Noxattr = true;
            NoxattrInconclusive = false;
            return Errno.EXDEV;
        }
        if (err == Errno.EPERM || err == Errno.EACCES)
        {
            var gpop = Pop(parentVD, name.Span);
            Errno getErr = vfsObj.GetXattrAt(ctx, Creds, ref gpop, new GetXattrOptions { Name = XattrOpaque, Size = 1 }, out ByteString val);
            if (getErr == Errno.NOERRNO && val.Span.SequenceEqual("y"u8))
            {
                return Errno.NOERRNO;
            }
        }
        return err;
    }

    // Reports whether name configures the overlay.
    public bool IsOverlayXattr(string name) => name.StartsWith(XattrPrefix, StringComparison.Ordinal);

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
            return ListXattr(ctx, d!, rp.Credentials(), out names);
        }
        finally
        {
            RenameMuRUnlockAndCheckDrop(ctx, ref ds);
        }
    }

    public Errno ListXattr(IContext ctx, Dentry d, Credentials creds, out List<string>? names)
    {
        var pop = Pop(d.TopLayer());
        // A bounded size makes FUSE return names; the syscall layer checks size.
        Errno err = Vfsfs.VirtualFilesystem().ListXattrAt(ctx, Creds, ref pop, Linux.XATTR_LIST_MAX, out names);
        if (err != Errno.NOERRNO)
        {
            names = null;
            return err;
        }
        // Hide overlay attributes, and trusted.* from unprivileged callers.
        bool canListTrusted = creds.HasRootCapability(Linux.CAP_SYS_ADMIN);
        names?.RemoveAll(name => IsOverlayXattr(name) || (!canListTrusted && name.StartsWith(Linux.XATTR_TRUSTED_PREFIX, StringComparison.Ordinal)));
        return Errno.NOERRNO;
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
            return GetXattr(ctx, d!, rp.Credentials(), opts, out value);
        }
        finally
        {
            RenameMuRUnlockAndCheckDrop(ctx, ref ds);
        }
    }

    public Errno GetXattr(IContext ctx, Dentry d, Credentials creds, in GetXattrOptions opts, out ByteString value)
    {
        value = default;
        if (opts.Name.StartsWith(Linux.XATTR_SYSTEM_PREFIX, StringComparison.Ordinal))
        {
            // POSIX ACL xattrs.
            Errno aerr = VfsFns.ACLGetXattr(creds, opts, new FileMode((ushort)d.Mode), d.AccessACL, d.DefaultACL, out byte[] v);
            value = aerr == Errno.NOERRNO ? ByteString.FromOwned(v) : default;
            return aerr;
        }
        Errno err = d.CheckXattrPermissions(creds, opts.Name, AccessTypes.MayRead);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // Overlay attributes are hidden (ovl_own_xattr_get()).
        if (IsOverlayXattr(opts.Name))
        {
            return Errno.EOPNOTSUPP;
        }
        // As Linux's ovl_other_xattr_get().
        var pop = Pop(d.TopLayer());
        return Vfsfs.VirtualFilesystem().GetXattrAt(ctx, creds, ref pop, opts, out value);
    }

    /// <inheritdoc/>
    public Errno SetXattrAt(IContext ctx, ResolvingPath rp, SetXattrOptions opts)
    {
        DropList? ds = null;
        RenameMu.RLock();
        Errno err = ResolveLocked(ctx, rp, ref ds, out Dentry? d);
        if (err != Errno.NOERRNO)
        {
            RenameMuRUnlockAndCheckDrop(ctx, ref ds);
            return err;
        }
        err = SetXattrLocked(ctx, d!, rp.Mount(), rp.Credentials(), opts);
        if (err == Errno.NOERRNO)
        {
            d!.InotifyWithParent(WithDropList(ctx, ref ds), Linux.IN_ATTRIB, 0, EventType.InodeEvent);
        }
        RenameMuRUnlockAndCheckDrop(ctx, ref ds);
        return err;
    }

    // RenameMu is locked; d.CopyMu is unlocked.
    public Errno SetXattrLocked(IContext ctx, Dentry d, Mount mnt, Credentials creds, in SetXattrOptions opts)
    {
        // POSIX ACLs are handled separately.
        if (opts.Name.StartsWith(Linux.XATTR_SYSTEM_PREFIX, StringComparison.Ordinal))
        {
            Errno aerr = VfsFns.ACLSetXattr(creds, opts, new FileMode((ushort)d.Mode), new KUID(d.Uid), out PosixACL? acl, out ACLType aclType);
            if (aerr != Errno.NOERRNO)
            {
                return aerr;
            }
            return SetPosixACLLocked(ctx, d, creds, mnt, aclType, acl, true, out _, out _);
        }
        Errno err = d.CheckXattrPermissions(creds, opts.Name, AccessTypes.MayWrite);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // Overlay attributes cannot be set (ovl_own_xattr_set()).
        if (IsOverlayXattr(opts.Name))
        {
            return Errno.EOPNOTSUPP;
        }
        // As Linux's ovl_other_xattr_set().
        err = mnt.CheckBeginWrite();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = d.CopyUpLocked(ctx);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            // The caller's credentials, since some xattrs check and translate
            // ids and user namespaces.
            var pop = Pop(d.UpperVD);
            return Vfsfs.VirtualFilesystem().SetXattrAt(ctx, d.ScratchXattrUpperCreds(creds, opts.Name), ref pop, opts);
        }
        finally
        {
            mnt.EndWrite();
        }
    }

    /// <inheritdoc/>
    public Errno RemoveXattrAt(IContext ctx, ResolvingPath rp, string name)
    {
        DropList? ds = null;
        RenameMu.RLock();
        Errno err = ResolveLocked(ctx, rp, ref ds, out Dentry? d);
        if (err != Errno.NOERRNO)
        {
            RenameMuRUnlockAndCheckDrop(ctx, ref ds);
            return err;
        }
        err = RemoveXattrLocked(ctx, d!, rp.Mount(), rp.Credentials(), name);
        if (err == Errno.NOERRNO)
        {
            d!.InotifyWithParent(WithDropList(ctx, ref ds), Linux.IN_ATTRIB, 0, EventType.InodeEvent);
        }
        RenameMuRUnlockAndCheckDrop(ctx, ref ds);
        return err;
    }

    // RenameMu is locked; d.CopyMu is unlocked.
    public Errno RemoveXattrLocked(IContext ctx, Dentry d, Mount mnt, Credentials creds, string name)
    {
        if (name.StartsWith(Linux.XATTR_SYSTEM_PREFIX, StringComparison.Ordinal))
        {
            Errno aerr = VfsFns.ACLRemoveXattr(creds, name, new FileMode((ushort)d.Mode), new KUID(d.Uid), out ACLType aclType);
            if (aerr != Errno.NOERRNO)
            {
                return aerr;
            }
            return SetPosixACLLocked(ctx, d, creds, mnt, aclType, null, true, out _, out _);
        }
        Errno err = d.CheckXattrPermissions(creds, name, AccessTypes.MayWrite);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // Like SetXattrAt; Linux passes removal to xattr_handler->set.
        if (IsOverlayXattr(name))
        {
            return Errno.EOPNOTSUPP;
        }
        err = mnt.CheckBeginWrite();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = d.CopyUpLocked(ctx);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            var pop = Pop(d.UpperVD);
            return Vfsfs.VirtualFilesystem().RemoveXattrAt(ctx, d.ScratchXattrUpperCreds(creds, name), ref pop, name);
        }
        finally
        {
            mnt.EndWrite();
        }
    }

    /// <inheritdoc/>
    public Errno GetPosixACLAt(IContext ctx, ResolvingPath rp, ACLType t, out PosixACL? acl)
    {
        acl = null;
        DropList? ds = null;
        RenameMu.RLock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, ref ds, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return GetPosixACLLocked(d!, t, out acl);
        }
        finally
        {
            RenameMuRUnlockAndCheckDrop(ctx, ref ds);
        }
    }

    public static Errno GetPosixACLLocked(Dentry d, ACLType t, out PosixACL? acl)
    {
        switch (t)
        {
            case ACLType.AccessACL:
                acl = d.AccessACL;
                return Errno.NOERRNO;
            case ACLType.DefaultACL:
                acl = d.DefaultACL;
                return Errno.NOERRNO;
            default:
                acl = null;
                return Errno.EINVAL;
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
            Errno err = ResolveLocked(ctx, rp, ref ds, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return SetPosixACLLocked(ctx, d!, rp.Credentials(), rp.Mount(), t, acl, clearSGID, out result, out mode);
        }
        finally
        {
            RenameMuRUnlockAndCheckDrop(ctx, ref ds);
        }
    }

    // RenameMu is locked; d.CopyMu is unlocked.
    public Errno SetPosixACLLocked(IContext ctx, Dentry d, Credentials creds, Mount mnt, ACLType t, PosixACL? acl, bool clearSGID, out PosixACL? result, out FileMode mode)
    {
        result = null;
        mode = default;
        // Clearing a missing ACL of a lower file does not copy it up.
        Errno err = GetPosixACLLocked(d, t, out PosixACL? oldACL);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // CopyMu guards UpperVD. A copy-up before CopyUpLocked below would
        // have no effect.
        d.CopyMu.RLock();
        bool copiedUp = d.UpperVD.Ok();
        d.CopyMu.RUnlock();
        if (acl is null && oldACL is null && !copiedUp)
        {
            if (t == ACLType.DefaultACL && !new FileMode((ushort)d.Mode).IsDir())
            {
                return Errno.NOERRNO;
            }
            // ENODATA as Linux.
            return Errno.ENODATA;
        }

        err = mnt.CheckBeginWrite();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = d.CopyUpLocked(ctx);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            VirtualFilesystem vfsObj = Vfsfs.VirtualFilesystem();
            // Set the ACL on the upper layer first.
            d.CopyMu.Lock();
            try
            {
                var upperPop = Pop(d.UpperVD);
                err = vfsObj.SetPosixACLAt(ctx, creds, ref upperPop, t, acl, clearSGID, out PosixACL? newACL, out FileMode newMode);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                // Then update the dentry.
                switch (t)
                {
                    case ACLType.AccessACL:
                        d.AccessACL = newACL;
                        d.Mode = newMode.Value;
                        break;
                    case ACLType.DefaultACL:
                        d.DefaultACL = newACL;
                        break;
                }
                result = newACL;
                mode = newMode;
                return Errno.NOERRNO;
            }
            finally
            {
                d.CopyMu.Unlock();
            }
        }
        finally
        {
            mnt.EndWrite();
        }
    }
}
