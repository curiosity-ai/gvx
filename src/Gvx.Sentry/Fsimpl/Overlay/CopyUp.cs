// Port of pkg/sentry/fsimpl/overlay/copy_up.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using FileMode = Gvx.Abi.FileMode;

namespace Gvx.Sentry.Fsimpl.Overlay;

internal sealed partial class Dentry
{
    // Ensures that the dentry exists on the upper layer (Go copyUpLocked).
    // RenameMu is locked.
    public Errno CopyUpLocked(IContext ctx) => CopyUpMaybeSyntheticMountpointLocked(ctx, false, false, false);

    // CopyUpLocked for an open with O_TRUNC, which skips the data (Go
    // copyUpForTruncateLocked, Linux's ovl_copy_up_flags()).
    public Errno CopyUpForTruncateLocked(IContext ctx) => CopyUpMaybeSyntheticMountpointLocked(ctx, false, true, false);

    // CopyUpLocked for a write. It may unlock RenameMu while copying data
    // but returns with it locked for reading (Go copyUpForWriteLocked). The
    // caller holds a reference.
    public Errno CopyUpForWriteLocked(IContext ctx) => CopyUpMaybeSyntheticMountpointLocked(ctx, false, false, true);

    public Errno CopyUpMaybeSyntheticMountpointLocked(IContext ctx, bool forSyntheticMountpoint, bool skipData, bool mayUnlockRenameMu)
    {
        // Fast path.
        if (IsCopiedUp())
        {
            return Errno.NOERRNO;
        }
        // Some VFS operations read credentials from the context.
        ctx = Auth.ContextWithCredentials(ctx, Fs.Creds);
        if (!CanBeCopiedUp())
        {
            return Errno.EPERM;
        }
        // Copy the parent directory up first.
        Dentry? parent = Parent;
        if (parent is null)
        {
            // A filesystem root without an upper layer.
            return Errno.EROFS;
        }
        Errno err = parent.CopyUpMaybeSyntheticMountpointLocked(ctx, forSyntheticMountpoint, false, false);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        CopyMu.Lock();
        // RenameMu may be unlocked while copying data; it is locked again on
        // exit.
        bool renameMuUnlocked = false;
        try
        {
            return CopyUpCopyMuLocked(ctx, parent, forSyntheticMountpoint, skipData, mayUnlockRenameMu, ref renameMuUnlocked);
        }
        finally
        {
            CopyMu.Unlock();
            if (renameMuUnlocked)
            {
                Fs.RenameMu.RLock();
            }
        }
    }

    private Errno CopyUpCopyMuLocked(IContext ctx, Dentry parent, bool forSyntheticMountpoint, bool skipData, bool mayUnlockRenameMu, ref bool renameMuUnlocked)
    {
        if (UpperVD.Ok())
        {
            // Another copy-up won the race.
            return Errno.NOERRNO;
        }
        if (Vfsd.IsDead())
        {
            // A deletion won the race.
            return Errno.ENOENT;
        }

        // Settable timestamps of the lower file.
        VirtualFilesystem vfsObj = Fs.Vfsfs.VirtualFilesystem();
        const uint timestampsMask = Linux.STATX_ATIME | Linux.STATX_MTIME;
        var oldpop = new PathOperation { Root = LowerVDs[0], Start = LowerVDs[0] };
        Errno err = vfsObj.StatAt(ctx, Fs.Creds, ref oldpop, new StatOptions { Mask = timestampsMask }, out Statx oldStat);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        uint ftype = Mode & Linux.S_IFMT;
        // Mappings of memory-mapped regular files move to this Mappable.
        MMapOpts? mmapOpts = null;
        FileDescription? oldFD = null;
        FileDescription? newFD = null;
        try
        {
            switch (ftype)
            {
                case Linux.S_IFREG:
                {
                    oldpop = new PathOperation { Root = LowerVDs[0], Start = LowerVDs[0] };
                    var oopts = new OpenOptions { Flags = Linux.O_RDONLY };
                    err = vfsObj.OpenAt(ctx, Fs.Creds, ref oldpop, ref oopts, out oldFD);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    var newpop = NewPop(parent);
                    // Mode is readable because CopyMu is locked.
                    var nopts = new OpenOptions { Flags = Linux.O_WRONLY | Linux.O_CREAT | Linux.O_EXCL, Mode = new FileMode((ushort)(Mode & ~Linux.S_IFMT)) };
                    err = vfsObj.OpenAt(ctx, Fs.Creds, ref newpop, ref nopts, out newFD);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    if (!skipData)
                    {
                        // Free RenameMu while copying data.
                        if (mayUnlockRenameMu)
                        {
                            Fs.RenameMu.RUnlock();
                            renameMuUnlocked = true;
                        }
                        err = CopyRegularFileData(ctx, newFD!, oldFD!);
                        if (err != Errno.NOERRNO)
                        {
                            CleanupUndoCopyUp(ctx, vfsObj, parent, ftype);
                            return err;
                        }
                    }
                    if (WrappedMappable is not null)
                    {
                        // The lower file may be mapped; map the upper file instead.
                        mmapOpts = new MMapOpts { Perms = AccessType.ReadWrite, MaxPerms = AccessType.ReadWrite };
                        err = newFD!.ConfigureMMap(ctx, mmapOpts);
                        if (err != Errno.NOERRNO)
                        {
                            CleanupUndoCopyUp(ctx, vfsObj, parent, ftype);
                            return err;
                        }
                        mmapOpts.MappingIdentity?.DecRef(ctx);
                        // Switch Mappables only at the end of copy-up; see below.
                    }
                    err = newFD!.SetStat(ctx, new SetStatOptions
                    {
                        Stat = new Statx
                        {
                            Mask = Linux.STATX_UID | Linux.STATX_GID | (oldStat.Mask & timestampsMask) | Linux.STATX_MODE,
                            UID = Uid,
                            GID = Gid,
                            Atime = oldStat.Atime,
                            Mtime = oldStat.Mtime,
                            // Copying data cleared the setid bits; set the mode again.
                            Mode = (ushort)(Mode & ~Linux.S_IFMT),
                        },
                    });
                    if (err != Errno.NOERRNO)
                    {
                        CleanupUndoCopyUp(ctx, vfsObj, parent, ftype);
                        return err;
                    }
                    PosixACL? acl = AccessACL;
                    err = newFD.SetPosixACL(ctx, ACLType.AccessACL, acl, false, out PosixACL? newACL, out FileMode newMode);
                    if (err == Errno.NOERRNO)
                    {
                        AccessACL = newACL;
                        Mode = newMode.Value;
                    }
                    else if (!(acl is null && err == Errno.EOPNOTSUPP))
                    {
                        CleanupUndoCopyUp(ctx, vfsObj, parent, ftype);
                        return err;
                    }
                    // A nil ACL tolerates EOPNOTSUPP: without ACL support all
                    // files have an implicit nil ACL.
                    UpperVD = newFD.VirtualDentry();
                    UpperVD.IncRef();
                    break;
                }

                case Linux.S_IFDIR:
                {
                    var newpop = NewPop(parent);
                    var mopts = new MkdirOptions { Mode = new FileMode((ushort)(Mode & ~Linux.S_IFMT)), ForSyntheticMountpoint = forSyntheticMountpoint };
                    err = vfsObj.MkdirAt(ctx, Fs.Creds, ref newpop, ref mopts);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    newpop = NewPop(parent);
                    err = vfsObj.SetStatAt(ctx, Fs.Creds, ref newpop, new SetStatOptions
                    {
                        Stat = new Statx
                        {
                            Mask = Linux.STATX_UID | Linux.STATX_GID | (oldStat.Mask & timestampsMask) | Linux.STATX_MODE,
                            UID = Uid,
                            GID = Gid,
                            Atime = oldStat.Atime,
                            Mtime = oldStat.Mtime,
                            // MkdirAt strips the setgid bit; set the mode again.
                            Mode = (ushort)(Mode & ~Linux.S_IFMT),
                        },
                    });
                    if (err != Errno.NOERRNO)
                    {
                        CleanupUndoCopyUp(ctx, vfsObj, parent, ftype);
                        return err;
                    }
                    PosixACL? acl = AccessACL;
                    newpop = NewPop(parent);
                    err = vfsObj.SetPosixACLAt(ctx, Fs.Creds, ref newpop, ACLType.AccessACL, acl, false, out PosixACL? newACL, out FileMode newMode);
                    if (err == Errno.NOERRNO)
                    {
                        AccessACL = newACL;
                        Mode = newMode.Value;
                    }
                    else if (!(acl is null && err == Errno.EOPNOTSUPP))
                    {
                        CleanupUndoCopyUp(ctx, vfsObj, parent, ftype);
                        return err;
                    }
                    PosixACL? defaultACL = DefaultACL;
                    newpop = NewPop(parent);
                    err = vfsObj.SetPosixACLAt(ctx, Fs.Creds, ref newpop, ACLType.DefaultACL, defaultACL, false, out PosixACL? newDefaultACL, out _);
                    if (err == Errno.NOERRNO)
                    {
                        DefaultACL = newDefaultACL;
                    }
                    else if (!(defaultACL is null && err == Errno.EOPNOTSUPP))
                    {
                        CleanupUndoCopyUp(ctx, vfsObj, parent, ftype);
                        return err;
                    }
                    newpop = NewPop(parent);
                    err = vfsObj.GetDentryAt(ctx, Fs.Creds, ref newpop, default, out VirtualDentry upperVD);
                    if (err != Errno.NOERRNO)
                    {
                        CleanupUndoCopyUp(ctx, vfsObj, parent, ftype);
                        return err;
                    }
                    UpperVD = upperVD;
                    break;
                }

                case Linux.S_IFLNK:
                {
                    oldpop = new PathOperation { Root = LowerVDs[0], Start = LowerVDs[0] };
                    err = vfsObj.ReadlinkAt(ctx, Fs.Creds, ref oldpop, out ByteString target);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    var newpop = NewPop(parent);
                    err = vfsObj.SymlinkAt(ctx, Fs.Creds, ref newpop, target);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    newpop = NewPop(parent);
                    err = vfsObj.SetStatAt(ctx, Fs.Creds, ref newpop, new SetStatOptions
                    {
                        Stat = new Statx
                        {
                            Mask = Linux.STATX_MODE | Linux.STATX_UID | Linux.STATX_GID | (oldStat.Mask & timestampsMask),
                            Mode = (ushort)Mode,
                            UID = Uid,
                            GID = Gid,
                            Atime = oldStat.Atime,
                            Mtime = oldStat.Mtime,
                        },
                    });
                    if (err != Errno.NOERRNO)
                    {
                        CleanupUndoCopyUp(ctx, vfsObj, parent, ftype);
                        return err;
                    }
                    // Symlinks cannot have POSIX ACLs.
                    newpop = NewPop(parent);
                    err = vfsObj.GetDentryAt(ctx, Fs.Creds, ref newpop, default, out VirtualDentry upperVD);
                    if (err != Errno.NOERRNO)
                    {
                        CleanupUndoCopyUp(ctx, vfsObj, parent, ftype);
                        return err;
                    }
                    UpperVD = upperVD;
                    break;
                }

                case Linux.S_IFBLK:
                case Linux.S_IFCHR:
                {
                    var newpop = NewPop(parent);
                    err = vfsObj.MknodAt(ctx, Fs.Creds, ref newpop, new MknodOptions
                    {
                        Mode = new FileMode((ushort)Mode),
                        DevMajor = oldStat.RdevMajor,
                        DevMinor = oldStat.RdevMinor,
                    });
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    newpop = NewPop(parent);
                    err = vfsObj.SetStatAt(ctx, Fs.Creds, ref newpop, new SetStatOptions
                    {
                        Stat = new Statx
                        {
                            Mask = Linux.STATX_MODE | Linux.STATX_UID | Linux.STATX_GID | (oldStat.Mask & timestampsMask),
                            Mode = (ushort)Mode,
                            UID = Uid,
                            GID = Gid,
                            Atime = oldStat.Atime,
                            Mtime = oldStat.Mtime,
                        },
                    });
                    if (err != Errno.NOERRNO)
                    {
                        CleanupUndoCopyUp(ctx, vfsObj, parent, ftype);
                        return err;
                    }
                    PosixACL? acl = AccessACL;
                    newpop = NewPop(parent);
                    err = vfsObj.SetPosixACLAt(ctx, Fs.Creds, ref newpop, ACLType.AccessACL, acl, false, out PosixACL? newACL, out FileMode newMode);
                    if (err == Errno.NOERRNO)
                    {
                        AccessACL = newACL;
                        Mode = newMode.Value;
                    }
                    else if (!(acl is null && err == Errno.EOPNOTSUPP))
                    {
                        CleanupUndoCopyUp(ctx, vfsObj, parent, ftype);
                        return err;
                    }
                    newpop = NewPop(parent);
                    err = vfsObj.GetDentryAt(ctx, Fs.Creds, ref newpop, default, out VirtualDentry upperVD);
                    if (err != Errno.NOERRNO)
                    {
                        CleanupUndoCopyUp(ctx, vfsObj, parent, ftype);
                        return err;
                    }
                    UpperVD = upperVD;
                    break;
                }

                default:
                    throw new InvalidOperationException($"unexpected file type {Convert.ToString(ftype, 8)}");
            }
            return FinishCopyUpLocked(ctx, vfsObj, parent, ftype, mmapOpts, skipData);
        }
        finally
        {
            // Go defers these to the end of copy-up.
            newFD?.DecRef(ctx);
            oldFD?.DecRef(ctx);
        }
    }

    private Errno FinishCopyUpLocked(IContext ctx, VirtualFilesystem vfsObj, Dentry parent, uint ftype, MMapOpts? mmapOpts, bool skipData)
    {
        Errno err = CopyXattrsLocked(ctx);
        if (err != Errno.NOERRNO)
        {
            CleanupUndoCopyUp(ctx, vfsObj, parent, ftype);
            return err;
        }

        // Non-directories take the upper file's device and inode numbers;
        // directories keep the overlay's.
        if (ftype != Linux.S_IFDIR)
        {
            var upop = new PathOperation { Root = UpperVD, Start = UpperVD };
            err = vfsObj.StatAt(ctx, Fs.Creds, ref upop, new StatOptions { Mask = Linux.STATX_INO }, out Statx upperStat);
            if (err != Errno.NOERRNO)
            {
                CleanupUndoCopyUp(ctx, vfsObj, parent, ftype);
                return err;
            }
            if ((upperStat.Mask & Linux.STATX_INO) == 0)
            {
                CleanupUndoCopyUp(ctx, vfsObj, parent, ftype);
                return Errno.EREMOTE;
            }
            DevMajor = upperStat.DevMajor;
            DevMinor = upperStat.DevMinor;
            Ino = upperStat.Ino;

            // The overlay cannot reach lower non-directories after copy-up;
            // let their filesystems release them.
            foreach (VirtualDentry lowerDentry in LowerVDs)
            {
                lowerDentry.Dentry.MarkEvictable();
            }
        }

        if (mmapOpts?.Mappable is not null)
        {
            err = SwitchMappable(ctx, mmapOpts.Mappable, skipData);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }

        // Go shares the Landlock object of the lower file with the upper one
        // here; Landlock is not ported.
        Volatile.Write(ref CopiedUp, 1);
        return Errno.NOERRNO;
    }

    // The upper path of the dentry while it is copied up.
    private PathOperation NewPop(Dentry parent) =>
        new() { Root = parent.UpperVD, Start = parent.UpperVD, Path = Fspath.Path.Parse(Name.Span) };

    // Removes the upper file after a failed copy-up.
    private void CleanupUndoCopyUp(IContext ctx, VirtualFilesystem vfsObj, Dentry parent, uint ftype)
    {
        var newpop = NewPop(parent);
        Errno err = ftype == Linux.S_IFDIR ? vfsObj.RmdirAt(ctx, Fs.Creds, ref newpop) : vfsObj.UnlinkAt(ctx, Fs.Creds, ref newpop);
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"unrecoverable overlayfs inconsistency: failed to delete upper layer file after copy-up error: {err.Message()}");
        }
        if (UpperVD.Ok())
        {
            UpperVD.DecRef(ctx);
            UpperVD = default;
        }
    }

    // Moves the mappings of the lower file to the upper Mappable.
    private Errno SwitchMappable(IContext ctx, IMappable upperMappable, bool skipData)
    {
        lock (MapsMu)
        {
            // Add the mappings to the new Mappable, remembering them for
            // removal on failure.
            var allAdded = new List<(MappableRange Range, MappingsOfRange Added)>();
            for (var seg = LowerMappings.FirstSegment(); seg.Ok; seg = seg.NextSegment())
            {
                var added = new MappingsOfRange();
                foreach (MappingOfRange m in seg.Value!)
                {
                    Errno err = upperMappable.AddMapping(ctx, m.MappingSpace, m.AddrRange, seg.Start, m.Writable);
                    if (err != Errno.NOERRNO)
                    {
                        foreach (MappingOfRange a in added)
                        {
                            upperMappable.RemoveMapping(ctx, a.MappingSpace, a.AddrRange, seg.Start, a.Writable);
                        }
                        foreach (var (mr, mappings) in allAdded)
                        {
                            foreach (MappingOfRange a in mappings)
                            {
                                upperMappable.RemoveMapping(ctx, a.MappingSpace, a.AddrRange, mr.Start, a.Writable);
                            }
                        }
                        return err;
                    }
                    added.Add(m);
                }
                allAdded.Add((new MappableRange(seg.Start, seg.End), added));
            }

            // Switch Mappables at the end of copy-up: before invalidating
            // translations of the old one, with DataMu locked while changing
            // WrappedMappable but unlocked for invalidation, and only once
            // copy-up is sure to succeed.
            DataMu.Lock();
            IMappable lowerMappable = WrappedMappable!;
            WrappedMappable = upperMappable;
            DataMu.Unlock();
            // Without data, the upper file is empty, so the open's truncation
            // does not invalidate private copies of lower pages.
            LowerMappings.InvalidateAll(new InvalidateOpts { InvalidatePrivate = skipData });

            // Remove the mappings from the old Mappable.
            for (var seg = LowerMappings.FirstSegment(); seg.Ok; seg = seg.NextSegment())
            {
                foreach (MappingOfRange m in seg.Value!)
                {
                    lowerMappable.RemoveMapping(ctx, m.MappingSpace, m.AddrRange, seg.Start, m.Writable);
                }
            }
            LowerMappings.RemoveAll();
            return Errno.NOERRNO;
        }
    }

    // Reports whether a failure to copy the xattr must abort copy-up (Go
    // mustCopyXattr, loosely Linux's ovl_must_copy_xattr()).
    private static bool MustCopyXattr(string name) => name == Linux.XATTR_SECURITY_CAPABILITY;

    // Copies the lower file's xattrs, except overlay and ACL ones, to the
    // upper file (Go copyXattrsLocked). CopyMu is locked for writing.
    private Errno CopyXattrsLocked(IContext ctx)
    {
        VirtualFilesystem vfsObj = Fs.Vfsfs.VirtualFilesystem();
        var lowerPop = new PathOperation { Root = LowerVDs[0], Start = LowerVDs[0] };
        Errno err = vfsObj.ListXattrAt(ctx, Fs.Creds, ref lowerPop, 0, out List<string>? lowerXattrs);
        if (err != Errno.NOERRNO)
        {
            if (err == Errno.EOPNOTSUPP)
            {
                // Nothing is known about lowerXattrs.
                return Errno.NOERRNO;
            }
            Log.Infof($"failed to copy up xattrs because ListXattrAt failed: {err.Message()}");
            return err;
        }
        foreach (string name in lowerXattrs ?? [])
        {
            // Overlay attributes stay below.
            if (Fs.IsOverlayXattr(name))
            {
                continue;
            }
            // POSIX ACLs are copied separately.
            if (name is Linux.XATTR_NAME_POSIX_ACL_ACCESS or Linux.XATTR_NAME_POSIX_ACL_DEFAULT)
            {
                continue;
            }
            lowerPop = new PathOperation { Root = LowerVDs[0], Start = LowerVDs[0] };
            err = vfsObj.GetXattrAt(ctx, Fs.Creds, ref lowerPop, new GetXattrOptions { Name = name, Size = 0 }, out ByteString value);
            if (err != Errno.NOERRNO)
            {
                Log.Infof($"failed to copy up {GoText.Quote(name)} xattr because GetXattrAt failed: {err.Message()}");
                return err;
            }
            var upperPop = new PathOperation { Root = UpperVD, Start = UpperVD };
            err = vfsObj.SetXattrAt(ctx, Fs.Creds, ref upperPop, new SetXattrOptions { Name = name, Value = value.Span.ToArray() });
            if (err != Errno.NOERRNO)
            {
                Log.Infof($"failed to copy up {GoText.Quote(name)} xattr because SetXattrAt failed: {err.Message()}");
                if (err == Errno.EOPNOTSUPP && !MustCopyXattr(name))
                {
                    continue;
                }
                return err;
            }
        }
        return Errno.NOERRNO;
    }

    // Copies all descendants of the directory up (Go copyUpDescendantsLocked).
    // RenameMu is locked; DirMu is locked; IsDir().
    public Errno CopyUpDescendantsLocked(IContext ctx, ref DropList? ds)
    {
        Errno err = GetDirentsLocked(ctx, out List<Dirent>? dirents);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        foreach (Dirent dirent in dirents!)
        {
            if (IsDotOrDotDot(dirent.Name))
            {
                continue;
            }
            err = Fs.GetChildLocked(ctx, this, dirent.Name.Span, ref ds, out Dentry? child, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = child!.CopyUpLocked(ctx);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (child.IsDir())
            {
                // Parents lock before children, so this cannot deadlock.
                child.DirMu.Lock();
                try
                {
                    err = child.CopyUpDescendantsLocked(ctx, ref ds);
                }
                finally
                {
                    child.DirMu.Unlock();
                }
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
        }
        return Errno.NOERRNO;
    }

    // Copies the data of a regular file (Go vfs.CopyRegularFileData).
    private static Errno CopyRegularFileData(IContext ctx, FileDescription dstFD, FileDescription srcFD)
    {
        byte[] buf = new byte[32 * 1024]; // arbitrary buffer size
        while (true)
        {
            Errno readErr = srcFD.Read(ctx, IOSequence.OfBytes(buf), default, out long readN);
            if (readErr != Errno.NOERRNO && readErr != GoErr.EOF)
            {
                return readErr;
            }
            IOSequence src = IOSequence.OfBytes(buf).TakeFirst(readN);
            while (src.NumBytes != 0)
            {
                Errno writeErr = dstFD.Write(ctx, src, default, out long writeN);
                src = src.DropFirst(writeN);
                if (writeErr != Errno.NOERRNO)
                {
                    return writeErr;
                }
            }
            if (readErr == GoErr.EOF)
            {
                return Errno.NOERRNO;
            }
        }
    }
}
