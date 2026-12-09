// Port of pkg/sentry/fsimpl/ext4lite/namespace.go, the path walk of
// filesystem.go, symlink.go, and tmpfile.go.

using Gvx.Abi;
using Gvx.Refs;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.Vfs;
using FileMode = Gvx.Abi.FileMode;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsPkg = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

/// <summary>One reversible step of a rename (Go: renameStep).</summary>
internal record struct RenameStep(Func<Ext4Error?> Do, Action Undo);

internal sealed partial class Ext4Inode
{
    /// <summary>The owner of a new child: the parent's group when the parent has set-group-ID.</summary>
    public (KUID Uid, KGID Gid, bool Inherit) NewOwner(Credentials creds)
    {
        (FileMode mode, _, KGID gid) = Owner();
        if (((uint)mode & Linux.ModeSetGID) != 0)
        {
            return (creds.FilesystemKUID, gid, true);
        }
        return (creds.FilesystemKUID, creds.FilesystemKGID, false);
    }
}

internal sealed partial class Ext4Filesystem
{
    private static bool IsDot(ReadOnlySpan<byte> n) => n.Length == 1 && n[0] == '.';

    private static bool IsDotDot(ReadOnlySpan<byte> n) => n.Length == 2 && n[0] == '.' && n[1] == '.';

    /// <summary>Resolves one component of rp in d.</summary>
    private Errno StepLocked(IContext ctx, ResolvingPath rp, Ext4Dentry d, out Ext4Dentry? next, out bool followed)
    {
        next = null;
        followed = false;
        if (!d.Inode.IsDir())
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
            next = d;
            return Errno.NOERRNO;
        }
        if (IsDotDot(name))
        {
            err = rp.CheckRoot(ctx, d.Vfsd, out bool isRoot);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (isRoot || d.Parent is null)
            {
                rp.Advance();
                next = d;
                return Errno.NOERRNO;
            }
            Ext4Dentry parent = d.Parent;
            err = rp.CheckMount(ctx, parent.Vfsd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            rp.Advance();
            next = parent;
            return Errno.NOERRNO;
        }
        if (name.Length > Ext4lite.MaxNameLen)
        {
            return Errno.ENAMETOOLONG;
        }
        err = LookupChildLocked(d, name, out Ext4Dentry? child);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = rp.CheckMount(ctx, child!.Vfsd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (child.Inode.IsSymlink() && rp.ShouldFollowSymlink())
        {
            err = child.Inode.SymlinkTarget(out ByteString target);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = rp.HandleSymlink(target.Span, out followed);
            next = d;
            return err;
        }
        rp.Advance();
        next = child;
        return Errno.NOERRNO;
    }

    private Errno WalkParentDirLocked(IContext ctx, ResolvingPath rp, Ext4Dentry d, out Ext4Dentry? parent)
    {
        parent = null;
        while (!rp.Final())
        {
            Errno err = StepLocked(ctx, rp, d, out Ext4Dentry? next, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            d = next!;
        }
        if (!d.Inode.IsDir())
        {
            return Errno.ENOTDIR;
        }
        parent = d;
        return Errno.NOERRNO;
    }

    private Errno ResolveLocked(IContext ctx, ResolvingPath rp, out Ext4Dentry? result)
    {
        result = null;
        var d = (Ext4Dentry)rp.Start().Impl();
        Errno err;
        if (d.Inode.IsSymlink() && rp.Done() && rp.ShouldFollowSymlink())
        {
            err = d.Inode.SymlinkTarget(out ByteString target);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = rp.HandleSymlink(target.Span, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        else
        {
            while (!rp.Done())
            {
                err = StepLocked(ctx, rp, d, out Ext4Dentry? next, out _);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                d = next!;
            }
        }
        if (rp.MustBeDir() && !d.Inode.IsDir())
        {
            return Errno.ENOTDIR;
        }
        result = d;
        return Errno.NOERRNO;
    }

    public Errno AccessAt(IContext ctx, ResolvingPath rp, Credentials creds, AccessTypes ats)
    {
        Lock(ctx);
        try
        {
            Errno err = ResolveLocked(ctx, rp, out Ext4Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = d!.Inode.CheckPermissions(creds, ats);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (ats.MayWrite() && ReadOnly)
            {
                return Errno.EROFS;
            }
            (FileMode mode, _, _) = d.Inode.Owner();
            return VfsPkg.CheckMountAccess(rp, ats, mode);
        }
        finally
        {
            Unlock(ctx);
        }
    }

    public Errno GetDentryAt(IContext ctx, ResolvingPath rp, GetDentryOptions opts, out VfsDentry? vd)
    {
        vd = null;
        Lock(ctx);
        try
        {
            Errno err = ResolveLocked(ctx, rp, out Ext4Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (opts.CheckSearchable)
            {
                if (!d!.Inode.IsDir())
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
            vd = d.Vfsd;
            return Errno.NOERRNO;
        }
        finally
        {
            Unlock(ctx);
        }
    }

    public Errno GetParentDentryAt(IContext ctx, ResolvingPath rp, out VfsDentry? vd)
    {
        vd = null;
        Lock(ctx);
        try
        {
            Errno err = WalkParentDirLocked(ctx, rp, (Ext4Dentry)rp.Start().Impl(), out Ext4Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            d!.IncRef();
            vd = d.Vfsd;
            return Errno.NOERRNO;
        }
        finally
        {
            Unlock(ctx);
        }
    }

    public Errno StatAt(IContext ctx, ResolvingPath rp, StatOptions opts, out Statx stat)
    {
        stat = default;
        Lock(ctx);
        Errno err = ResolveLocked(ctx, rp, out Ext4Dentry? d);
        if (err != Errno.NOERRNO)
        {
            Unlock(ctx);
            return err;
        }
        stat = d!.Inode.Statx();
        Unlock(ctx);
        rp.AddMountRootAttr(d.Vfsd, ref stat);
        return Errno.NOERRNO;
    }

    public Errno StatFSAt(IContext ctx, ResolvingPath rp, out Statfs statfs)
    {
        statfs = default;
        Lock(ctx);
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
            Unlock(ctx);
        }
    }

    public Statfs StatFS()
    {
        StatfsInfo info = V!.Statfs();
        return new Statfs
        {
            Type = Linux.EXT_SUPER_MAGIC,
            BlockSize = Ext4lite.BlockSize,
            FragmentSize = Ext4lite.BlockSize,
            Blocks = info.Blocks,
            BlocksFree = info.Bfree,
            BlocksAvailable = info.Bfree,
            Files = info.Files,
            FilesFree = info.Ffree,
            NameLength = Ext4lite.MaxNameLen,
        };
    }

    public Errno GetPosixACLAt(IContext ctx, ResolvingPath rp, ACLType t, out PosixACL? acl)
    {
        acl = null;
        Lock(ctx);
        try
        {
            return ResolveLocked(ctx, rp, out _);
        }
        finally
        {
            Unlock(ctx);
        }
    }

    public Errno SetPosixACLAt(IContext ctx, ResolvingPath rp, ACLType t, PosixACL? acl, bool clearSGID, out PosixACL? result, out FileMode mode)
    {
        result = null;
        mode = 0;
        return Errno.EOPNOTSUPP;
    }

    public Errno BoundEndpointAt(IContext ctx, ResolvingPath rp, BoundEndpointOptions opts, out IBoundEndpoint? bep)
    {
        bep = null;
        Lock(ctx);
        try
        {
            Errno err = ResolveLocked(ctx, rp, out Ext4Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = d!.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (d.Inode.Kind != Ext4lite.ModeSocket || d.Inode.Ep is null)
            {
                return Errno.ECONNREFUSED;
            }
            bep = d.Inode.Ep;
            return Errno.NOERRNO;
        }
        finally
        {
            Unlock(ctx);
        }
    }

    public Errno PrependPath(IContext ctx, VirtualDentry vfsroot, VirtualDentry vd, ref Fspath.Builder b)
    {
        AncestryMu.RLock();
        try
        {
            Mount? mnt = vd.Mount;
            var d = (Ext4Dentry)vd.Dentry!.Impl();
            while (true)
            {
                if (mnt == vfsroot.Mount && d.Vfsd == vfsroot.Dentry)
                {
                    return VfsPkg.PrependPathAtVFSRootError;
                }
                if (mnt is not null && d.Vfsd == mnt.Root())
                {
                    return Errno.NOERRNO;
                }
                if (d.Parent is null)
                {
                    return VfsPkg.PrependPathAtNonMountRootError;
                }
                b.PrependComponent(d.Name.Span);
                d = d.Parent;
            }
        }
        finally
        {
            AncestryMu.RUnlock();
        }
    }

    public bool IsDescendant(VirtualDentry vfsroot, VirtualDentry vd)
    {
        if (vfsroot.Mount != vd.Mount)
        {
            return false;
        }
        AncestryMu.RLock();
        try
        {
            return IsAncestorLocked((Ext4Dentry)vfsroot.Dentry!.Impl(), (Ext4Dentry)vd.Dentry!.Impl());
        }
        finally
        {
            AncestryMu.RUnlock();
        }
    }

    public void WalkAncestors(VfsDentry d, Func<VfsDentry, bool> visit)
    {
        AncestryMu.RLock();
        try
        {
            for (Ext4Dentry? cur = (Ext4Dentry)d.Impl(); cur is not null; cur = cur.Parent)
            {
                if (!visit(cur.Vfsd))
                {
                    return;
                }
            }
        }
        finally
        {
            AncestryMu.RUnlock();
        }
    }

    private static bool IsAncestorLocked(Ext4Dentry anc, Ext4Dentry? d)
    {
        for (; d is not null; d = d.Parent)
        {
            if (d == anc)
            {
                return true;
            }
        }
        return false;
    }

    public string MountOptions() => "";

    /// <summary>Creates a child node, links it into parent, and returns its inode.</summary>
    private Ext4Error? NewChildLocked(Ext4Dentry parent, ByteString name, ushort mode, KUID uid, KGID gid, uint rdev, Func<Node, Ext4Error?>? init, AllocPolicy policy, out Ext4Inode? ino)
    {
        ino = null;
        Ext4Error? err = V!.NewNodePolicy(mode, uid.Value, gid.Value, rdev, Now(), policy, out Node? n);
        if (err is not null)
        {
            return Ext4lite.ToWriteOpErr(err);
        }
        Ext4Error? Fail(Ext4Error e)
        {
            n!.Mu.Lock();
            n.Links = 0;
            n.Mu.Unlock();
            V.PutNode(n);
            return Ext4lite.ToWriteOpErr(e);
        }
        if (init is not null)
        {
            err = init(n!);
            if (err is not null)
            {
                return Fail(err);
            }
        }
        bool isDir = (mode & Ext4lite.ModeTypeMask) == Ext4lite.ModeDir;
        n!.Mu.Lock();
        n.Links = isDir ? 2u : 1u;
        n.MarkDirtyLocked();
        n.Mu.Unlock();
        err = parent.N.AddEntryPolicy(name, n.Ino, n.FileType(), policy);
        if (err is not null)
        {
            return Fail(err);
        }
        Tstamp now = Now();
        parent.Inode.Mutate(p =>
        {
            if (isDir)
            {
                p.Links++;
            }
            p.Mtime = now;
            p.Ctime = now;
        });
        ino = InodeForNodeLocked(n);
        return null;
    }

    private delegate Ext4Error? CreateFn(Ext4Dentry parent, ByteString name, AllocPolicy policy, out Ext4Inode? ino);

    private Errno DoCreateAt(IContext ctx, ResolvingPath rp, bool dir, CreateFn create)
    {
        Lock(ctx);
        try
        {
            Errno err = WalkParentDirLocked(ctx, rp, (Ext4Dentry)rp.Start().Impl(), out Ext4Dentry? parent);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = parent!.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ReadOnlySpan<byte> nameSpan = rp.Component;
            if (IsDot(nameSpan) || IsDotDot(nameSpan))
            {
                return Errno.EEXIST;
            }
            if (nameSpan.Length > Ext4lite.MaxNameLen)
            {
                return Errno.ENAMETOOLONG;
            }
            err = LookupChildLocked(parent, nameSpan, out _);
            if (err == Errno.NOERRNO)
            {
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
            if (parent.Dead)
            {
                return Errno.ENOENT;
            }
            var name = new ByteString(nameSpan);
            Ext4Inode? ino = null;
            err = WriteOp(rp.Mount(), policy =>
            {
                Errno perr = parent.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite);
                if (perr != Errno.NOERRNO)
                {
                    return Ext4Error.Of(perr);
                }
                return create(parent, name, policy, out ino);
            });
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            NewDentryLocked(parent, name, ino!);
            uint ev = Linux.IN_CREATE;
            if (dir)
            {
                ev |= Linux.IN_ISDIR;
            }
            parent.Inode.Watches.Notify(ctx, name.Span, ev, 0, EventType.InodeEvent, false);
            return Errno.NOERRNO;
        }
        finally
        {
            Unlock(ctx);
        }
    }

    public Errno LinkAt(IContext ctx, ResolvingPath rp, VirtualDentry vd) =>
        DoCreateAt(ctx, rp, false, (Ext4Dentry parent, ByteString name, AllocPolicy policy, out Ext4Inode? ino) =>
        {
            ino = null;
            if (rp.Mount() != vd.Mount)
            {
                return Ext4lite.L(Errno.EXDEV);
            }
            var src = (Ext4Dentry)vd.Dentry!.Impl();
            Ext4Inode si = src.Inode;
            if (si.IsDir())
            {
                return Ext4lite.L(Errno.EPERM);
            }
            NodeAttr a = si.Attr();
            if (a.Links == 0 && !si.TmpLinkable)
            {
                return Ext4lite.L(Errno.ENOENT);
            }
            if (a.Links >= Ext4lite.MaxLinks)
            {
                return Ext4lite.L(Errno.EMLINK);
            }
            Errno perr = VfsPkg.MayLink(rp.Credentials(), (FileMode)a.Mode, null, new KUID(a.Uid), new KGID(a.Gid));
            if (perr != Errno.NOERRNO)
            {
                return Ext4Error.Of(perr);
            }
            Ext4Error? err = parent.N.AddEntryPolicy(name, si.Ino, Ext4lite.FileTypeOfMode(si.Kind), policy);
            if (err is not null)
            {
                return Ext4lite.ToWriteOpErr(err);
            }
            si.AddLinks(1);
            si.TmpLinkable = false;
            parent.Inode.TouchMCtime();
            si.Watches.Notify(ctx, default, Linux.IN_ATTRIB, 0, EventType.InodeEvent, false);
            ino = si;
            return null;
        });

    public Errno MkdirAt(IContext ctx, ResolvingPath rp, MkdirOptions opts) =>
        DoCreateAt(ctx, rp, true, (Ext4Dentry parent, ByteString name, AllocPolicy policy, out Ext4Inode? ino) =>
        {
            ino = null;
            if (parent.Inode.Attr().Links >= Ext4lite.MaxLinks)
            {
                return Ext4lite.L(Errno.EMLINK);
            }
            (KUID uid, KGID gid, bool inherit) = parent.Inode.NewOwner(rp.Credentials());
            ushort mode = (ushort)(Ext4lite.ModeDir | ((uint)opts.Mode & 0xFFF /* 07777 */));
            if (inherit)
            {
                mode |= unchecked((ushort)Linux.S_ISGID);
            }
            uint parentIno = parent.Inode.Ino;
            return NewChildLocked(parent, name, mode, uid, gid, 0, n => n.InitDirPolicy(parentIno, policy), policy, out ino);
        });

    public Errno MknodAt(IContext ctx, ResolvingPath rp, MknodOptions opts) =>
        DoCreateAt(ctx, rp, false, (Ext4Dentry parent, ByteString name, AllocPolicy policy, out Ext4Inode? ino) =>
        {
            ino = null;
            (KUID uid, KGID gid, _) = parent.Inode.NewOwner(rp.Credentials());
            ushort perm = (ushort)((uint)opts.Mode & 0xFFF);
            ushort kind;
            uint rdev = 0;
            switch ((uint)opts.Mode & Linux.S_IFMT)
            {
                case Linux.S_IFREG:
                case 0:
                    kind = Ext4lite.ModeRegular;
                    break;
                case Linux.S_IFIFO:
                    kind = Ext4lite.ModeFIFO;
                    break;
                case Linux.S_IFSOCK:
                    kind = Ext4lite.ModeSocket;
                    break;
                case Linux.S_IFCHR:
                case Linux.S_IFBLK:
                    if (opts.DevMajor > 0xfff || opts.DevMinor > 0xfffff)
                    {
                        return Ext4lite.L(Errno.EINVAL);
                    }
                    kind = ((uint)opts.Mode & Linux.S_IFMT) == Linux.S_IFBLK ? Ext4lite.ModeBlock : Ext4lite.ModeChar;
                    rdev = Ext4lite.EncodeRdev(opts.DevMajor, opts.DevMinor);
                    break;
                default:
                    return Ext4lite.L(Errno.EINVAL);
            }
            Ext4Error? err = NewChildLocked(parent, name, (ushort)(kind | perm), uid, gid, rdev, null, policy, out ino);
            if (err is not null)
            {
                return err;
            }
            if (kind == Ext4lite.ModeSocket)
            {
                ino!.Ep = opts.Endpoint;
            }
            return null;
        });

    public Errno SymlinkAt(IContext ctx, ResolvingPath rp, ByteString target) =>
        DoCreateAt(ctx, rp, false, (Ext4Dentry parent, ByteString name, AllocPolicy policy, out Ext4Inode? ino) =>
        {
            ino = null;
            if (target.Length == 0)
            {
                return Ext4lite.L(Errno.ENOENT);
            }
            if ((ulong)target.Length > Ext4lite.MaxSymlinkTarget)
            {
                return Ext4lite.L(Errno.ENAMETOOLONG);
            }
            (KUID uid, KGID gid, _) = parent.Inode.NewOwner(rp.Credentials());
            return NewChildLocked(parent, name, (ushort)(Ext4lite.ModeSymlink | 0x1FF /* 0777 */), uid, gid, 0, n => n.WriteAtPolicy(target.Span, 0, policy, out _), policy, out ino);
        });

    public Errno ReadlinkAt(IContext ctx, ResolvingPath rp, out ByteString target)
    {
        target = default;
        bool atimeOff = AtimeOff(rp.Mount());
        Lock(ctx);
        try
        {
            Errno err = ResolveLocked(ctx, rp, out Ext4Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (!d!.Inode.IsSymlink())
            {
                return Errno.EINVAL;
            }
            if (!atimeOff)
            {
                d.Inode.SetAtime(rp.Mount());
            }
            return d.Inode.SymlinkTarget(out target);
        }
        finally
        {
            Unlock(ctx);
        }
    }

    private static Errno MayDelete(Credentials creds, Ext4Inode parent, Ext4Inode child)
    {
        Errno err = parent.CheckPermissions(creds, AccessTypes.MayWrite | AccessTypes.MayExec);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        (FileMode pmode, KUID puid, _) = parent.Owner();
        (_, KUID cuid, KGID cgid) = child.Owner();
        return VfsPkg.CheckDeleteSticky(creds, pmode, puid, cuid, cgid);
    }

    public Errno UnlinkAt(IContext ctx, ResolvingPath rp) => RemoveAt(ctx, rp, false);

    public Errno RmdirAt(IContext ctx, ResolvingPath rp) => RemoveAt(ctx, rp, true);

    private Errno RemoveAt(IContext ctx, ResolvingPath rp, bool rmdir)
    {
        Lock(ctx);
        try
        {
            Errno err = WalkParentDirLocked(ctx, rp, (Ext4Dentry)rp.Start().Impl(), out Ext4Dentry? parent);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            Credentials creds = rp.Credentials();
            ReadOnlySpan<byte> nameSpan = rp.Component;
            if (nameSpan.Length > Ext4lite.MaxNameLen)
            {
                return Errno.ENAMETOOLONG;
            }
            err = parent!.Inode.CheckPermissions(creds, AccessTypes.MayWrite | AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (rmdir)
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
            err = LookupChildLocked(parent, name.Span, out Ext4Dentry? child);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = MayDelete(creds, parent.Inode, child!.Inode);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (rmdir)
            {
                if (!child.Inode.IsDir())
                {
                    return Errno.ENOTDIR;
                }
                Ext4Error? eerr = child.N.IsEmptyDir(out bool empty);
                if (eerr is not null)
                {
                    return Ext4Error.ToLinuxErr(eerr);
                }
                if (!empty)
                {
                    return Errno.ENOTEMPTY;
                }
            }
            else
            {
                if (child.Inode.IsDir())
                {
                    return Errno.EISDIR;
                }
                if (rp.MustBeDir())
                {
                    return Errno.ENOTDIR;
                }
            }
            Mount mnt = rp.Mount();
            err = BeginWrite(mnt);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            MountNamespace? mntns = VfsPkg.MountNamespaceFromContext(ctx);
            try
            {
                VirtualFilesystem vfsObj = rp.VirtualFilesystem();
                err = vfsObj.PrepareDeleteDentry(mntns!, child.Vfsd);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                Ext4Error? rerr = parent.N.RemoveEntry(name.Span);
                if (rerr is not null)
                {
                    vfsObj.AbortDeleteDentry(child.Vfsd);
                    return Ext4Error.ToLinuxErr(rerr);
                }
                if (rmdir)
                {
                    child.Inode.Mutate(n => n.Links = 0);
                    Tstamp now = Now();
                    parent.Inode.Mutate(n =>
                    {
                        if (n.Links > 0)
                        {
                            n.Links--;
                        }
                        n.Mtime = now;
                        n.Ctime = now;
                    });
                    parent.Inode.Watches.Notify(ctx, name.Span, Linux.IN_DELETE | Linux.IN_ISDIR, 0, EventType.InodeEvent, true);
                }
                else
                {
                    child.Inode.AddLinks(-1);
                    parent.Inode.TouchMCtime();
                    VfsPkg.InotifyRemoveChild(ctx, child.Inode.Watches, parent.Inode.Watches, name.Span);
                }
                DetachLocked(ctx, child);
                DeferDecRef(vfsObj.CommitDeleteDentry(ctx, child.Vfsd));
                return Errno.NOERRNO;
            }
            finally
            {
                mntns?.DecRef(ctx);
                EndWrite(mnt);
            }
        }
        finally
        {
            Unlock(ctx);
        }
    }

    private static Ext4Error? RunSteps(List<RenameStep> steps)
    {
        for (int i = 0; i < steps.Count; i++)
        {
            Ext4Error? err = steps[i].Do();
            if (err is not null)
            {
                for (int j = i - 1; j >= 0; j--)
                {
                    steps[j].Undo();
                }
                return Ext4lite.ToWriteOpErr(err);
            }
        }
        return null;
    }

    public Errno RenameAt(IContext ctx, ResolvingPath rp, VirtualDentry oldParentVD, ByteString oldName, RenameOptions opts)
    {
        Lock(ctx);
        try
        {
            Errno err = WalkParentDirLocked(ctx, rp, (Ext4Dentry)rp.Start().Impl(), out Ext4Dentry? newParent);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if ((opts.Flags & ~(Linux.RENAME_NOREPLACE | Linux.RENAME_EXCHANGE)) != 0)
            {
                return Errno.EINVAL;
            }
            if ((opts.Flags & (Linux.RENAME_NOREPLACE | Linux.RENAME_EXCHANGE)) == (Linux.RENAME_NOREPLACE | Linux.RENAME_EXCHANGE))
            {
                return Errno.EINVAL;
            }
            bool exchange = (opts.Flags & Linux.RENAME_EXCHANGE) != 0;
            var newName = new ByteString(rp.Component);
            if (IsDot(newName.Span) || IsDotDot(newName.Span))
            {
                return (opts.Flags & Linux.RENAME_NOREPLACE) != 0 ? Errno.EEXIST : Errno.EBUSY;
            }
            if (newName.Length > Ext4lite.MaxNameLen || oldName.Length > Ext4lite.MaxNameLen)
            {
                return Errno.ENAMETOOLONG;
            }
            Mount mnt = rp.Mount();
            if (mnt != oldParentVD.Mount)
            {
                return Errno.EXDEV;
            }
            return WriteOp(mnt, policy => RenameOp(ctx, rp, oldParentVD, oldName, opts, newParent!, newName, exchange, policy));
        }
        finally
        {
            Unlock(ctx);
        }
    }

    private Ext4Error? RenameOp(IContext ctx, ResolvingPath rp, VirtualDentry oldParentVD, ByteString oldName, RenameOptions opts, Ext4Dentry newParent, ByteString newName, bool exchange, AllocPolicy policy)
    {
        Credentials creds = rp.Credentials();
        var oldParent = (Ext4Dentry)oldParentVD.Dentry!.Impl();
        Errno err = oldParent.Inode.CheckPermissions(creds, AccessTypes.MayWrite | AccessTypes.MayExec);
        if (err != Errno.NOERRNO)
        {
            return Ext4Error.Of(err);
        }
        err = LookupChildLocked(oldParent, oldName.Span, out Ext4Dentry? renamed);
        if (err != Errno.NOERRNO)
        {
            return Ext4Error.Of(err);
        }
        err = MayDelete(creds, oldParent.Inode, renamed!.Inode);
        if (err != Errno.NOERRNO)
        {
            return Ext4Error.Of(err);
        }
        if (renamed.Inode.IsDir())
        {
            if (IsAncestorLocked(renamed, newParent))
            {
                return Ext4lite.L(Errno.EINVAL);
            }
            if (oldParent != newParent)
            {
                err = renamed.Inode.CheckPermissions(creds, AccessTypes.MayWrite);
                if (err != Errno.NOERRNO)
                {
                    return Ext4Error.Of(err);
                }
            }
        }
        else if (!exchange && (opts.MustBeDir || rp.MustBeDir()))
        {
            return Ext4lite.L(Errno.ENOTDIR);
        }
        err = newParent.Inode.CheckPermissions(creds, AccessTypes.MayWrite | AccessTypes.MayExec);
        if (err != Errno.NOERRNO)
        {
            return Ext4Error.Of(err);
        }
        err = LookupChildLocked(newParent, newName.Span, out Ext4Dentry? replaced);
        if (err != Errno.NOERRNO)
        {
            if (err != Errno.ENOENT)
            {
                return Ext4Error.Of(err);
            }
            replaced = null;
        }
        bool crossDir = oldParent != newParent;
        if (replaced is null && exchange)
        {
            return Ext4lite.L(Errno.ENOENT);
        }
        if (replaced is null)
        {
            if (renamed.Inode.IsDir() && crossDir && newParent.Inode.Attr().Links >= Ext4lite.MaxLinks)
            {
                return Ext4lite.L(Errno.EMLINK);
            }
        }
        else if ((opts.Flags & Linux.RENAME_NOREPLACE) != 0)
        {
            return Ext4lite.L(Errno.EEXIST);
        }
        else
        {
            err = MayDelete(creds, newParent.Inode, replaced.Inode);
            if (err != Errno.NOERRNO)
            {
                return Ext4Error.Of(err);
            }
            err = CheckReplaceLocked(creds, rp, opts, renamed, replaced, oldParent, newParent, exchange);
            if (err != Errno.NOERRNO)
            {
                return Ext4Error.Of(err);
            }
        }
        if (newParent.Dead)
        {
            return Ext4lite.L(Errno.ENOENT);
        }
        if (replaced is not null && (renamed == replaced || (renamed.Inode == replaced.Inode && !renamed.Inode.IsDir())))
        {
            return null;
        }
        VirtualFilesystem vfsObj = rp.VirtualFilesystem();
        MountNamespace? mntns = VfsPkg.MountNamespaceFromContext(ctx);
        try
        {
            VfsDentry? replacedVFSD = replaced?.Vfsd;
            err = vfsObj.PrepareRenameDentry(mntns!, renamed.Vfsd, replacedVFSD, out RenameHandle handle);
            if (err != Errno.NOERRNO)
            {
                return Ext4Error.Of(err);
            }
            vfsObj.RenameBegin(ref handle);
            Ext4Error? merr = exchange
                ? ExchangeEntries(oldParent, oldName, renamed, newParent, newName, replaced!)
                : MoveEntries(oldParent, oldName, renamed, newParent, newName, replaced, policy);
            if (merr is not null)
            {
                vfsObj.AbortRenameDentry(ref handle, renamed.Vfsd, replacedVFSD);
                return merr;
            }
            if (exchange)
            {
                AdjustExchangeLinks(oldParent, newParent, renamed, replaced!);
                ExchangeDentriesLocked(ctx, renamed, replaced!);
                vfsObj.CommitRenameExchangeDentry(ref handle, renamed.Vfsd, replacedVFSD!);
                replaced!.Inode.TouchCtime();
                VfsPkg.InotifyRename(ctx, renamed.Inode.Watches, oldParent.Inode.Watches, newParent.Inode.Watches, oldName.Span, newName.Span, renamed.Inode.IsDir());
                VfsPkg.InotifyRename(ctx, replaced.Inode.Watches, newParent.Inode.Watches, oldParent.Inode.Watches, newName.Span, oldName.Span, replaced.Inode.IsDir());
            }
            else
            {
                if (replaced is not null)
                {
                    if (replaced.Inode.IsDir())
                    {
                        replaced.Inode.Mutate(n => n.Links = 0);
                        newParent.Inode.AddLinks(-1);
                    }
                    else
                    {
                        replaced.Inode.AddLinks(-1);
                    }
                    DetachLocked(ctx, replaced);
                }
                if (renamed.Inode.IsDir() && crossDir)
                {
                    oldParent.Inode.AddLinks(-1);
                    newParent.Inode.AddLinks(1);
                }
                MoveLocked(ctx, renamed, newParent, newName);
                DeferDecRef(vfsObj.CommitRenameReplaceDentry(ctx, ref handle, renamed.Vfsd, replacedVFSD));
                VfsPkg.InotifyRename(ctx, renamed.Inode.Watches, oldParent.Inode.Watches, newParent.Inode.Watches, oldName.Span, newName.Span, renamed.Inode.IsDir());
            }
            oldParent.Inode.TouchMCtime();
            if (crossDir)
            {
                newParent.Inode.TouchMCtime();
            }
            renamed.Inode.TouchCtime();
            return null;
        }
        finally
        {
            mntns?.DecRef(ctx);
        }
    }

    private static Errno CheckReplaceLocked(Credentials creds, ResolvingPath rp, RenameOptions opts, Ext4Dentry renamed, Ext4Dentry replaced, Ext4Dentry oldParent, Ext4Dentry newParent, bool exchange)
    {
        bool crossDir = oldParent != newParent;
        if (exchange)
        {
            if (IsAncestorLocked(replaced, renamed))
            {
                return Errno.EINVAL;
            }
            if (rp.MustBeDir() && !replaced.Inode.IsDir())
            {
                return Errno.ENOTDIR;
            }
            if (opts.MustBeDir && !renamed.Inode.IsDir())
            {
                return Errno.ENOTDIR;
            }
            if (!crossDir)
            {
                return Errno.NOERRNO;
            }
            if (replaced.Inode.IsDir())
            {
                Errno err = replaced.Inode.CheckPermissions(creds, AccessTypes.MayWrite);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (!renamed.Inode.IsDir() && oldParent.Inode.Attr().Links >= Ext4lite.MaxLinks)
                {
                    return Errno.EMLINK;
                }
            }
            else if (renamed.Inode.IsDir() && newParent.Inode.Attr().Links >= Ext4lite.MaxLinks)
            {
                return Errno.EMLINK;
            }
            return Errno.NOERRNO;
        }
        if (replaced.Inode.IsDir())
        {
            if (!renamed.Inode.IsDir())
            {
                return Errno.EISDIR;
            }
            Ext4Error? err = replaced.N.IsEmptyDir(out bool empty);
            if (err is not null)
            {
                return Ext4Error.ToLinuxErr(err);
            }
            return empty ? Errno.NOERRNO : Errno.ENOTEMPTY;
        }
        if (rp.MustBeDir() || renamed.Inode.IsDir())
        {
            return Errno.ENOTDIR;
        }
        return Errno.NOERRNO;
    }

    private static Ext4Error? MoveEntries(Ext4Dentry oldParent, ByteString oldName, Ext4Dentry renamed, Ext4Dentry newParent, ByteString newName, Ext4Dentry? replaced, AllocPolicy policy)
    {
        Ext4Inode ri = renamed.Inode;
        byte rft = Ext4lite.FileTypeOfMode(ri.Kind);
        var steps = new List<RenameStep>();
        if (ri.IsDir() && oldParent != newParent)
        {
            steps.Add(new RenameStep(() => ri.N!.SetParent(newParent.Inode.Ino), () => _ = ri.N!.SetParent(oldParent.Inode.Ino)));
        }
        if (replaced is not null)
        {
            Ext4Inode pi = replaced.Inode;
            byte pft = Ext4lite.FileTypeOfMode(pi.Kind);
            steps.Add(new RenameStep(() => newParent.N.ReplaceEntry(newName.Span, ri.Ino, rft), () => _ = newParent.N.ReplaceEntry(newName.Span, pi.Ino, pft)));
        }
        else
        {
            steps.Add(new RenameStep(() => newParent.N.AddEntryPolicy(newName, ri.Ino, rft, policy), () => _ = newParent.N.RemoveEntry(newName.Span)));
        }
        steps.Add(new RenameStep(() => oldParent.N.RemoveEntry(oldName.Span), () => _ = oldParent.N.AddEntry(oldName, ri.Ino, rft)));
        return RunSteps(steps);
    }

    private static Ext4Error? ExchangeEntries(Ext4Dentry oldParent, ByteString oldName, Ext4Dentry renamed, Ext4Dentry newParent, ByteString newName, Ext4Dentry replaced)
    {
        Ext4Inode ri = renamed.Inode;
        Ext4Inode pi = replaced.Inode;
        byte rft = Ext4lite.FileTypeOfMode(ri.Kind);
        byte pft = Ext4lite.FileTypeOfMode(pi.Kind);
        var steps = new List<RenameStep>();
        if (oldParent != newParent)
        {
            if (ri.IsDir())
            {
                steps.Add(new RenameStep(() => ri.N!.SetParent(newParent.Inode.Ino), () => _ = ri.N!.SetParent(oldParent.Inode.Ino)));
            }
            if (pi.IsDir())
            {
                steps.Add(new RenameStep(() => pi.N!.SetParent(oldParent.Inode.Ino), () => _ = pi.N!.SetParent(newParent.Inode.Ino)));
            }
        }
        steps.Add(new RenameStep(() => oldParent.N.ReplaceEntry(oldName.Span, pi.Ino, pft), () => _ = oldParent.N.ReplaceEntry(oldName.Span, ri.Ino, rft)));
        steps.Add(new RenameStep(() => newParent.N.ReplaceEntry(newName.Span, ri.Ino, rft), () => _ = newParent.N.ReplaceEntry(newName.Span, pi.Ino, pft)));
        return RunSteps(steps);
    }

    private static void AdjustExchangeLinks(Ext4Dentry oldParent, Ext4Dentry newParent, Ext4Dentry renamed, Ext4Dentry replaced)
    {
        if (oldParent == newParent)
        {
            return;
        }
        if (renamed.Inode.IsDir() && !replaced.Inode.IsDir())
        {
            oldParent.Inode.AddLinks(-1);
            newParent.Inode.AddLinks(1);
        }
        else if (!renamed.Inode.IsDir() && replaced.Inode.IsDir())
        {
            newParent.Inode.AddLinks(-1);
            oldParent.Inode.AddLinks(1);
        }
    }

    private void ExchangeDentriesLocked(IContext ctx, Ext4Dentry a, Ext4Dentry b)
    {
        Ext4Dentry pa = a.Parent!;
        ByteString na = a.Name;
        Ext4Dentry pb = b.Parent!;
        ByteString nb = b.Name;
        if (pa.Children is { } ca && ca.TryGetValue(na, out Ext4Dentry? x) && x == a)
        {
            ca.Remove(na);
        }
        if (pb.Children is { } cb && cb.TryGetValue(nb, out Ext4Dentry? y) && y == b)
        {
            cb.Remove(nb);
        }
        pa.Children ??= new Dictionary<ByteString, Ext4Dentry>(Kernfs.NameComparer.Instance);
        pb.Children ??= new Dictionary<ByteString, Ext4Dentry>(Kernfs.NameComparer.Instance);
        pb.Children[nb] = a;
        pa.Children[na] = b;
        pa.IncRef();
        pb.IncRef();
        AncestryMu.Lock();
        a.Parent = pb;
        a.Name = nb;
        b.Parent = pa;
        b.Name = na;
        AncestryMu.Unlock();
        pa.DecRefLocked(ctx);
        pb.DecRefLocked(ctx);
    }

    /// <summary>Opens an unnamed regular file in the directory rp names (O_TMPFILE).</summary>
    private Errno OpenTmpfile(IContext ctx, ResolvingPath rp, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        Lock(ctx);
        bool unlocked = false;
        void DoUnlock()
        {
            if (!unlocked)
            {
                Unlock(ctx);
                unlocked = true;
            }
        }
        try
        {
            Errno err = ResolveLocked(ctx, rp, out Ext4Dentry? parent);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (!parent!.Inode.IsDir())
            {
                return Errno.ENOTDIR;
            }
            Credentials creds = rp.Credentials();
            err = parent.Inode.CheckPermissions(creds, AccessTypes.MayWrite | AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (parent.Dead)
            {
                return Errno.ENOENT;
            }
            Ext4Inode? ino = null;
            err = WriteOp(rp.Mount(), policy =>
            {
                (KUID uid, KGID gid, _) = parent.Inode.NewOwner(creds);
                Ext4Error? e = V!.NewNodePolicy((ushort)(Ext4lite.ModeRegular | ((uint)opts.Mode & 0xFFF)), uid.Value, gid.Value, 0, Now(), policy, out Node? n);
                if (e is not null)
                {
                    return Ext4lite.ToWriteOpErr(e);
                }
                ino = InodeForNodeLocked(n!);
                return null;
            });
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ino!.TmpLinkable = (opts.Flags & Linux.O_EXCL) == 0;
            Ext4Dentry d = NewDentryLocked(null, default, ino);
            d.Dead = true;
            DoUnlock();
            try
            {
                List<IRefCounter>? refs = rp.VirtualFilesystem().InvalidateDentry(ctx, d.Vfsd);
                if (refs is not null)
                {
                    foreach (IRefCounter r in refs)
                    {
                        r.DecRef(ctx);
                    }
                }
                opts.Flags &= unchecked((uint)~(Linux.O_TMPFILE | Linux.O_DIRECTORY | Linux.O_EXCL));
                return d.Open(ctx, rp, opts, true, out fd);
            }
            finally
            {
                d.DecRef(ctx);
            }
        }
        finally
        {
            DoUnlock();
        }
    }
}

public static partial class Ext4lite
{
    internal static uint EncodeRdev(uint major, uint minor) => minor & 0xff | major << 8 | (minor & ~0xffu) << 12;

    internal static (uint Major, uint Minor) DecodeRdev(uint rdev) => (rdev >> 8 & 0xfff, rdev & 0xff | rdev >> 12 & 0xfff00);
}
