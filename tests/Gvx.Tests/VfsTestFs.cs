// Twin of oracle/golden_vfs_fs.go: vtfs, a small in-memory filesystem that
// drives Gvx.Sentry.Vfs the way tmpfs does. Keep both files in step.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using FileMode = Gvx.Abi.FileMode;
using Lock = System.Threading.Lock;

namespace Gvx.Tests;

internal sealed class VtFSType : IFilesystemType
{
    public string Name() => "vtfs";

    public void Release(IContext ctx)
    {
    }

    public Errno GetFilesystem(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, string source, GetFilesystemOptions opts, out Filesystem? fs, out Dentry? root)
    {
        fs = null;
        root = null;
        Errno err = vfsObj.GetAnonBlockDevMinor(out uint minor);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var vt = new VtFilesystem(minor, source, opts.Data ?? "");
        vt.Vfsfs.Init(vfsObj, this, vt);
        VtDentry r = vt.NewDentry(vt.NewInode(new FileMode((ushort)(Linux.ModeDirectory | 0x1ED /* 0755 */)), creds));
        r.Inode.Nlink = 2;
        fs = vt.Vfsfs;
        root = r.Vfsd;
        return Errno.NOERRNO;
    }
}

internal sealed class VtInode
{
    public VtFilesystem Fs = null!;
    public ulong Ino;
    public FileMode Mode;
    public KUID Uid;
    public KGID Gid;
    public uint Nlink;
    public Dictionary<ByteString, VtDentry>? Children;
    public ByteString Target;
    public byte[] Data = [];
    public readonly Watches Watches = new();
    public readonly FileLocks Locks = new();

    public bool IsDir() => Mode.IsDir();

    public Errno CheckPermissions(Credentials creds, AccessTypes ats) => Vfs.GenericCheckPermissions(creds, ats, Mode, null, Uid, Gid);

    public Errno SetStat(IContext ctx, Credentials creds, ref SetStatOptions opts)
    {
        if (opts.Stat.Mask == 0)
        {
            return Errno.NOERRNO;
        }
        if ((opts.Stat.Mask & ~(uint)(Linux.STATX_MODE | Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_SIZE)) != 0)
        {
            return Errno.EPERM;
        }
        Errno err = Vfs.CheckSetStat(Context.Background(), creds, ref opts, Mode, null, Uid, Gid);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if ((opts.Stat.Mask & Linux.STATX_SIZE) != 0)
        {
            if (Mode.FileType().Value != Linux.ModeRegular)
            {
                return Errno.EINVAL;
            }
            var n = new byte[opts.Stat.Size];
            Data.AsSpan(0, Math.Min(Data.Length, n.Length)).CopyTo(n);
            Data = n;
        }
        if ((opts.Stat.Mask & Linux.STATX_MODE) != 0)
        {
            Mode = new FileMode((ushort)(Mode.FileType().Value | (opts.Stat.Mode & ~Linux.S_IFMT)));
        }
        if ((opts.Stat.Mask & Linux.STATX_UID) != 0)
        {
            Uid = new KUID(opts.Stat.UID);
        }
        if ((opts.Stat.Mask & Linux.STATX_GID) != 0)
        {
            Gid = new KGID(opts.Stat.GID);
        }
        return Errno.NOERRNO;
    }

    public void StatTo(ref Statx stat)
    {
        stat.Mask = Linux.STATX_TYPE | Linux.STATX_MODE | Linux.STATX_NLINK | Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_INO | Linux.STATX_SIZE;
        stat.Blksize = 4096;
        stat.Nlink = Nlink;
        stat.UID = Uid.Value;
        stat.GID = Gid.Value;
        stat.Mode = Mode.Value;
        stat.Ino = Ino;
        stat.Size = (ulong)Data.Length;
        if (Mode.FileType().Value == Linux.ModeSymlink)
        {
            stat.Size = (ulong)Target.Length;
        }
        stat.DevMajor = Linux.UNNAMED_MAJOR;
        stat.DevMinor = Fs.DevMinor;
    }
}

internal sealed class VtDentry : IDentryImpl
{
    public readonly Dentry Vfsd = new();
    public VtDentry? Parent;
    public ByteString Name;
    public VtInode Inode;

    public VtDentry(VtInode i)
    {
        Inode = i;
        Vfsd.Init(this);
    }

    public void IncRef()
    {
    }

    public bool TryIncRef() => true;

    public void DecRef(IContext ctx)
    {
    }

    public Watches? Watches() => Inode.Watches;

    public void OnZeroWatches(IContext ctx)
    {
    }

    public void InotifyWithParent(IContext ctx, uint events, uint cookie, EventType et)
    {
        if (Inode.IsDir())
        {
            events |= Linux.IN_ISDIR;
        }
        bool deleted = Vfsd.IsDead();
        Parent?.Inode.Watches.Notify(ctx, Name.Span, events, cookie, et, deleted);
        Inode.Watches.Notify(ctx, default, events, cookie, et, deleted);
    }

    public Errno Open(IContext ctx, ResolvingPath rp, in OpenOptions opts, bool afterCreate, out FileDescription? fd)
    {
        fd = null;
        AccessTypes ats = Vfs.AccessTypesForOpenFlags(opts);
        if (!afterCreate)
        {
            Errno err = Inode.CheckPermissions(rp.Credentials(), ats);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        switch (Inode.Mode.FileType().Value)
        {
            case Linux.ModeRegular:
            {
                var r = new VtRegularFD(Inode);
                Errno err = r.Vfsfd.Init(r, opts.Flags, rp.Credentials(), rp.Mount(), Vfsd, new FileDescriptionOptions { AllowDirectIO = true });
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (!afterCreate && (opts.Flags & Linux.O_TRUNC) != 0)
                {
                    Inode.Data = [];
                }
                fd = r.Vfsfd;
                return Errno.NOERRNO;
            }
            case Linux.ModeDirectory:
            {
                if ((opts.Flags & Linux.O_CREAT) != 0 || (ats & AccessTypes.MayWrite) != 0)
                {
                    return Errno.EISDIR;
                }
                var d = new VtDirFD(this);
                Errno err = d.Vfsfd.Init(d, opts.Flags, rp.Credentials(), rp.Mount(), Vfsd, new FileDescriptionOptions { AllowDirectIO = true });
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                fd = d.Vfsfd;
                return Errno.NOERRNO;
            }
            case Linux.ModeSymlink:
                return Errno.ELOOP;
            default:
                return Errno.ENXIO;
        }
    }
}

internal sealed class VtFilesystem(uint devMinor, string source, string mopts) : IFilesystemImpl, IMountSourceProvider
{
    public readonly Filesystem Vfsfs = new();
    public readonly Lock Mu = new();
    public readonly uint DevMinor = devMinor;
    private ulong _nextIno;

    public VtInode NewInode(FileMode mode, Credentials creds)
    {
        var i = new VtInode { Fs = this, Ino = ++_nextIno, Mode = mode, Uid = creds.FilesystemKUID, Gid = creds.FilesystemKGID, Nlink = 1 };
        if (mode.IsDir())
        {
            i.Children = new Dictionary<ByteString, VtDentry>(NameComparer.Instance);
        }
        return i;
    }

    public VtDentry NewDentry(VtInode i) => new(i);

    public string MountSource() => source;

    public void Release(IContext ctx) => Vfsfs.VirtualFilesystem().PutAnonBlockDevMinor(DevMinor);

    public Errno Sync(IContext ctx) => Errno.NOERRNO;

    public Errno DrainDentryCache(IContext ctx) => Errno.EOPNOTSUPP;

    public string MountOptions() => mopts;

    private static bool IsSymlink(VtInode i) => i.Mode.FileType().Value == Linux.ModeSymlink;

    public static Errno Step(IContext ctx, ResolvingPath rp, VtDentry d, out VtDentry? next, out bool followed)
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
        if (name.SequenceEqual("."u8))
        {
            rp.Advance();
            next = d;
            return Errno.NOERRNO;
        }
        if (name.SequenceEqual(".."u8))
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
            err = rp.CheckMount(ctx, d.Parent.Vfsd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            rp.Advance();
            next = d.Parent;
            return Errno.NOERRNO;
        }
        if (name.Length > Linux.NAME_MAX)
        {
            return Errno.ENAMETOOLONG;
        }
        if (!d.Inode.Children!.GetAlternateLookup<ReadOnlySpan<byte>>().TryGetValue(name, out VtDentry? child))
        {
            return Errno.ENOENT;
        }
        err = rp.CheckMount(ctx, child.Vfsd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (IsSymlink(child.Inode) && rp.ShouldFollowSymlink())
        {
            next = d;
            return rp.HandleSymlink(child.Inode.Target.Span, out followed);
        }
        rp.Advance();
        next = child;
        return Errno.NOERRNO;
    }

    public static Errno WalkParent(IContext ctx, ResolvingPath rp, VtDentry d, out VtDentry? parent)
    {
        parent = null;
        while (!rp.Final())
        {
            Errno err = Step(ctx, rp, d, out VtDentry? next, out _);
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

    public static Errno Resolve(IContext ctx, ResolvingPath rp, out VtDentry? result)
    {
        result = null;
        var d = (VtDentry)rp.Start().Impl();
        if (rp.Done() && IsSymlink(d.Inode) && rp.ShouldFollowSymlink())
        {
            Errno err = rp.HandleSymlink(d.Inode.Target.Span, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        else
        {
            while (!rp.Done())
            {
                Errno err = Step(ctx, rp, d, out VtDentry? next, out _);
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

    private static void InsertChild(VtDentry parent, VtDentry child, ByteString name)
    {
        child.Parent = parent;
        child.Name = name;
        parent.Inode.Children![name] = child;
    }

    private Errno DoCreate(IContext ctx, ResolvingPath rp, bool dir, Func<VtDentry, ByteString, Errno> create)
    {
        lock (Mu)
        {
            Errno err = WalkParent(ctx, rp, (VtDentry)rp.Start().Impl(), out VtDentry? parent);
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
            if (nameSpan.SequenceEqual("."u8) || nameSpan.SequenceEqual(".."u8))
            {
                return Errno.EEXIST;
            }
            if (nameSpan.Length > Linux.NAME_MAX)
            {
                return Errno.ENAMETOOLONG;
            }
            var name = new ByteString(nameSpan);
            if (parent.Inode.Children!.ContainsKey(name))
            {
                return Errno.EEXIST;
            }
            if (!dir && rp.MustBeDir())
            {
                return Errno.ENOENT;
            }
            if (parent.Vfsd.IsDead())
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
                err = parent.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = create(parent, name);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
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
                mnt.EndWrite();
            }
        }
    }

    public Errno AccessAt(IContext ctx, ResolvingPath rp, Credentials creds, AccessTypes ats)
    {
        lock (Mu)
        {
            Errno err = Resolve(ctx, rp, out VtDentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = d!.Inode.CheckPermissions(creds, ats);
            return err != Errno.NOERRNO ? err : Vfs.CheckMountAccess(rp, ats, d.Inode.Mode);
        }
    }

    public Errno GetDentryAt(IContext ctx, ResolvingPath rp, GetDentryOptions opts, out Dentry? result)
    {
        result = null;
        lock (Mu)
        {
            Errno err = Resolve(ctx, rp, out VtDentry? d);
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
            result = d.Vfsd;
            return Errno.NOERRNO;
        }
    }

    public Errno GetParentDentryAt(IContext ctx, ResolvingPath rp, out Dentry? result)
    {
        result = null;
        lock (Mu)
        {
            Errno err = WalkParent(ctx, rp, (VtDentry)rp.Start().Impl(), out VtDentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            d!.IncRef();
            result = d.Vfsd;
            return Errno.NOERRNO;
        }
    }

    public Errno LinkAt(IContext ctx, ResolvingPath rp, VirtualDentry vd) => DoCreate(ctx, rp, false, (parent, name) =>
    {
        if (!ReferenceEquals(rp.Mount(), vd.Mount))
        {
            return Errno.EXDEV;
        }
        VtInode i = ((VtDentry)vd.Dentry.Impl()).Inode;
        if (i.IsDir())
        {
            return Errno.EPERM;
        }
        Errno err = Vfs.MayLink(rp.Credentials(), i.Mode, null, i.Uid, i.Gid);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (i.Nlink == 0)
        {
            return Errno.ENOENT;
        }
        i.Nlink++;
        i.Watches.Notify(ctx, default, Linux.IN_ATTRIB, 0, EventType.InodeEvent, false);
        InsertChild(parent, NewDentry(i), name);
        return Errno.NOERRNO;
    });

    public Errno MkdirAt(IContext ctx, ResolvingPath rp, MkdirOptions opts) => DoCreate(ctx, rp, true, (parent, name) =>
    {
        VtDentry child = NewDentry(NewInode(new FileMode((ushort)(Linux.ModeDirectory | opts.Mode.Value)), rp.Credentials()));
        child.Inode.Nlink = 2;
        parent.Inode.Nlink++;
        InsertChild(parent, child, name);
        return Errno.NOERRNO;
    });

    public Errno MknodAt(IContext ctx, ResolvingPath rp, MknodOptions opts) => DoCreate(ctx, rp, false, (parent, name) =>
    {
        switch ((uint)opts.Mode.FileType().Value)
        {
            case Linux.S_IFREG or Linux.S_IFIFO or Linux.S_IFSOCK or Linux.S_IFCHR or Linux.S_IFBLK:
                break;
            default:
                return Errno.EINVAL;
        }
        InsertChild(parent, NewDentry(NewInode(opts.Mode, rp.Credentials())), name);
        return Errno.NOERRNO;
    });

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
            VtDentry? d;
            lock (Mu)
            {
                err = Resolve(ctx, rp, out d);
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return d!.Open(ctx, rp, opts, false, out fd);
        }
        bool mustCreate = (opts.Flags & Linux.O_EXCL) != 0;
        var start = (VtDentry)rp.Start().Impl();
        Mu.Enter();
        bool unlocked = false;
        void Unlock()
        {
            if (!unlocked)
            {
                Mu.Exit();
                unlocked = true;
            }
        }
        try
        {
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
                Unlock();
                return start.Open(ctx, rp, opts, false, out fd);
            }
            while (true)
            {
                err = WalkParent(ctx, rp, start, out VtDentry? parent);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = parent!.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (rp.MustBeDir())
                {
                    return Errno.EISDIR;
                }
                var name = new ByteString(rp.Component);
                err = Step(ctx, rp, parent, out VtDentry? child, out bool followed);
                if (followed)
                {
                    if (mustCreate)
                    {
                        return Errno.EEXIST;
                    }
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    start = parent;
                    continue;
                }
                if (err == Errno.ENOENT)
                {
                    if (parent.Vfsd.IsDead())
                    {
                        return Errno.ENOENT;
                    }
                    err = parent.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite);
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
                        VtDentry c = NewDentry(NewInode(new FileMode((ushort)(Linux.ModeRegular | opts.Mode.Value)), rp.Credentials()));
                        InsertChild(parent, c, name);
                        Unlock();
                        err = c.Open(ctx, rp, opts, true, out fd);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        fd!.SetCreated();
                        parent.Inode.Watches.Notify(ctx, name.Span, Linux.IN_CREATE, 0, EventType.PathEvent, false);
                        return Errno.NOERRNO;
                    }
                    finally
                    {
                        rp.Mount().EndWrite();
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
                if (rp.MustBeDir() && !child!.Inode.IsDir())
                {
                    return Errno.ENOTDIR;
                }
                Unlock();
                return child!.Open(ctx, rp, opts, false, out fd);
            }
        }
        finally
        {
            Unlock();
        }
    }

    public Errno ReadlinkAt(IContext ctx, ResolvingPath rp, out ByteString target)
    {
        target = default;
        lock (Mu)
        {
            Errno err = Resolve(ctx, rp, out VtDentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (!IsSymlink(d!.Inode))
            {
                return Errno.EINVAL;
            }
            target = d.Inode.Target;
            return Errno.NOERRNO;
        }
    }

    private static bool IsAncestor(VtDentry d, VtDentry? d2)
    {
        if (ReferenceEquals(d, d2))
        {
            return false;
        }
        while (d2 is not null && !ReferenceEquals(d2, d))
        {
            d2 = d2.Parent;
        }
        return d2 is not null;
    }

    public Errno RenameAt(IContext ctx, ResolvingPath rp, VirtualDentry oldParentVD, ByteString oldName, RenameOptions opts)
    {
        lock (Mu)
        {
            Errno err = WalkParent(ctx, rp, (VtDentry)rp.Start().Impl(), out VtDentry? newParent);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if ((opts.Flags & ~(uint)Linux.RENAME_NOREPLACE) != 0)
            {
                return Errno.EINVAL;
            }
            var newName = new ByteString(rp.Component);
            if (newName.Equals("."u8) || newName.Equals(".."u8))
            {
                return (opts.Flags & Linux.RENAME_NOREPLACE) != 0 ? Errno.EEXIST : Errno.EBUSY;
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
                var oldParent = (VtDentry)oldParentVD.Dentry.Impl();
                err = oldParent.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite | AccessTypes.MayExec);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (!oldParent.Inode.Children!.TryGetValue(oldName, out VtDentry? renamed))
                {
                    return Errno.ENOENT;
                }
                if (renamed.Inode.IsDir())
                {
                    if (ReferenceEquals(renamed, newParent) || IsAncestor(renamed, newParent))
                    {
                        return Errno.EINVAL;
                    }
                }
                else if (opts.MustBeDir || rp.MustBeDir())
                {
                    return Errno.ENOTDIR;
                }
                err = newParent!.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite | AccessTypes.MayExec);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (newParent.Inode.Children!.TryGetValue(newName, out VtDentry? replaced))
                {
                    if ((opts.Flags & Linux.RENAME_NOREPLACE) != 0)
                    {
                        return Errno.EEXIST;
                    }
                    if (replaced.Inode.IsDir())
                    {
                        if (!renamed.Inode.IsDir())
                        {
                            return Errno.EISDIR;
                        }
                        if (replaced.Inode.Children!.Count != 0)
                        {
                            return Errno.ENOTEMPTY;
                        }
                    }
                    else if (rp.MustBeDir() || renamed.Inode.IsDir())
                    {
                        return Errno.ENOTDIR;
                    }
                }
                if (ReferenceEquals(renamed, replaced))
                {
                    return Errno.NOERRNO;
                }
                VirtualFilesystem vfsObj = rp.VirtualFilesystem();
                MountNamespace mntns = Vfs.MountNamespaceFromContext(ctx)!;
                try
                {
                    err = vfsObj.PrepareRenameDentry(mntns, renamed.Vfsd, replaced?.Vfsd, out RenameHandle handle);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    vfsObj.RenameBegin(ref handle);
                    if (replaced is not null)
                    {
                        newParent.Inode.Children.Remove(newName);
                        replaced.Inode.Nlink--;
                    }
                    oldParent.Inode.Children.Remove(oldName);
                    InsertChild(newParent, renamed, newName);
                    var toDecRef = vfsObj.CommitRenameReplaceDentry(ctx, ref handle, renamed.Vfsd, replaced?.Vfsd);
                    if (toDecRef is not null)
                    {
                        foreach (var r in toDecRef)
                        {
                            r.DecRef(ctx);
                        }
                    }
                    Vfs.InotifyRename(ctx, renamed.Inode.Watches, oldParent.Inode.Watches, newParent.Inode.Watches, oldName.Span, newName.Span, renamed.Inode.IsDir());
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
    }

    public Errno RmdirAt(IContext ctx, ResolvingPath rp)
    {
        lock (Mu)
        {
            Errno err = WalkParent(ctx, rp, (VtDentry)rp.Start().Impl(), out VtDentry? parent);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = parent!.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite | AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            var name = new ByteString(rp.Component);
            if (name.Equals("."u8))
            {
                return Errno.EINVAL;
            }
            if (name.Equals(".."u8))
            {
                return Errno.ENOTEMPTY;
            }
            if (!parent.Inode.Children!.TryGetValue(name, out VtDentry? child))
            {
                return Errno.ENOENT;
            }
            if (!child.Inode.IsDir())
            {
                return Errno.ENOTDIR;
            }
            if (child.Inode.Children!.Count != 0)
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
                MountNamespace mntns = Vfs.MountNamespaceFromContext(ctx)!;
                try
                {
                    err = vfsObj.PrepareDeleteDentry(mntns, child.Vfsd);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    parent.Inode.Children.Remove(name);
                    child.Inode.Nlink = 0;
                    parent.Inode.Nlink--;
                    parent.Inode.Watches.Notify(ctx, name.Span, Linux.IN_DELETE | Linux.IN_ISDIR, 0, EventType.InodeEvent, true);
                    child.Inode.Watches.HandleDeletion(ctx);
                    DecRefAll(ctx, vfsObj.CommitDeleteDentry(ctx, child.Vfsd));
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
    }

    private static void DecRefAll(IContext ctx, List<Refs.IRefCounter>? l)
    {
        if (l is null)
        {
            return;
        }
        foreach (var r in l)
        {
            r.DecRef(ctx);
        }
    }

    public Errno UnlinkAt(IContext ctx, ResolvingPath rp)
    {
        lock (Mu)
        {
            Errno err = WalkParent(ctx, rp, (VtDentry)rp.Start().Impl(), out VtDentry? parent);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = parent!.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite | AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            var name = new ByteString(rp.Component);
            if (name.Equals("."u8) || name.Equals(".."u8))
            {
                return Errno.EISDIR;
            }
            if (!parent.Inode.Children!.TryGetValue(name, out VtDentry? child))
            {
                return Errno.ENOENT;
            }
            if (child.Inode.IsDir())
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
                MountNamespace mntns = Vfs.MountNamespaceFromContext(ctx)!;
                try
                {
                    err = vfsObj.PrepareDeleteDentry(mntns, child.Vfsd);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    parent.Inode.Children.Remove(name);
                    child.Inode.Nlink--;
                    Vfs.InotifyRemoveChild(ctx, child.Inode.Watches, parent.Inode.Watches, name.Span);
                    if (child.Inode.Nlink == 0)
                    {
                        child.Inode.Watches.HandleDeletion(ctx);
                    }
                    DecRefAll(ctx, vfsObj.CommitDeleteDentry(ctx, child.Vfsd));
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
    }

    public Errno SetStatAt(IContext ctx, ResolvingPath rp, SetStatOptions opts)
    {
        VtDentry? d;
        Errno err;
        lock (Mu)
        {
            err = Resolve(ctx, rp, out d);
            if (err == Errno.NOERRNO)
            {
                err = d!.Inode.SetStat(ctx, rp.Credentials(), ref opts);
            }
        }
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        uint ev = Vfs.InotifyEventFromStatMask(opts.Stat.Mask);
        if (ev != 0)
        {
            d!.InotifyWithParent(ctx, ev, 0, EventType.InodeEvent);
        }
        return Errno.NOERRNO;
    }

    public Errno StatAt(IContext ctx, ResolvingPath rp, StatOptions opts, out Statx stat)
    {
        stat = default;
        lock (Mu)
        {
            Errno err = Resolve(ctx, rp, out VtDentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            d!.Inode.StatTo(ref stat);
            rp.AddMountRootAttr(d.Vfsd, ref stat);
            return Errno.NOERRNO;
        }
    }

    public Errno StatFSAt(IContext ctx, ResolvingPath rp, out Statfs statfs)
    {
        statfs = default;
        lock (Mu)
        {
            Errno err = Resolve(ctx, rp, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            statfs = Vfs.GenericStatFS(0x5654);
            return Errno.NOERRNO;
        }
    }

    public Errno SymlinkAt(IContext ctx, ResolvingPath rp, ByteString target) => DoCreate(ctx, rp, false, (parent, name) =>
    {
        VtDentry child = NewDentry(NewInode(new FileMode((ushort)(Linux.ModeSymlink | 0x1FF /* 0777 */)), rp.Credentials()));
        child.Inode.Target = target;
        InsertChild(parent, child, name);
        return Errno.NOERRNO;
    });

    private Errno ResolveOnly(IContext ctx, ResolvingPath rp)
    {
        lock (Mu)
        {
            return Resolve(ctx, rp, out _);
        }
    }

    public Errno ListXattrAt(IContext ctx, ResolvingPath rp, ulong size, out List<string>? names)
    {
        names = null;
        Errno err = ResolveOnly(ctx, rp);
        return err != Errno.NOERRNO ? err : Errno.EOPNOTSUPP;
    }

    public Errno GetXattrAt(IContext ctx, ResolvingPath rp, GetXattrOptions opts, out ByteString value)
    {
        value = default;
        Errno err = ResolveOnly(ctx, rp);
        return err != Errno.NOERRNO ? err : Errno.EOPNOTSUPP;
    }

    public Errno SetXattrAt(IContext ctx, ResolvingPath rp, SetXattrOptions opts)
    {
        Errno err = ResolveOnly(ctx, rp);
        return err != Errno.NOERRNO ? err : Errno.EOPNOTSUPP;
    }

    public Errno RemoveXattrAt(IContext ctx, ResolvingPath rp, string name)
    {
        Errno err = ResolveOnly(ctx, rp);
        return err != Errno.NOERRNO ? err : Errno.EOPNOTSUPP;
    }

    public Errno GetPosixACLAt(IContext ctx, ResolvingPath rp, ACLType t, out PosixACL? acl)
    {
        acl = null;
        return ResolveOnly(ctx, rp);
    }

    public Errno SetPosixACLAt(IContext ctx, ResolvingPath rp, ACLType t, PosixACL? acl, bool clearSGID, out PosixACL? result, out FileMode mode)
    {
        result = null;
        mode = default;
        Errno err = ResolveOnly(ctx, rp);
        return err != Errno.NOERRNO ? err : Errno.EOPNOTSUPP;
    }

    public Errno BoundEndpointAt(IContext ctx, ResolvingPath rp, BoundEndpointOptions opts, out IBoundEndpoint? bep)
    {
        bep = null;
        Errno err = ResolveOnly(ctx, rp);
        return err != Errno.NOERRNO ? err : Errno.ECONNREFUSED;
    }

    public Errno PrependPath(IContext ctx, VirtualDentry vfsroot, VirtualDentry vd, ref Fspath.Builder b)
    {
        lock (Mu)
        {
            Mount? mnt = vd.Mount;
            var d = (VtDentry)vd.Dentry.Impl();
            while (true)
            {
                if (ReferenceEquals(mnt, vfsroot.Mount) && ReferenceEquals(d.Vfsd, vfsroot.Dentry))
                {
                    return Vfs.PrependPathAtVFSRootError;
                }
                if (mnt is not null && ReferenceEquals(d.Vfsd, mnt.Root()))
                {
                    return Errno.NOERRNO;
                }
                if (d.Parent is null)
                {
                    return Vfs.PrependPathAtNonMountRootError;
                }
                b.PrependComponent(d.Name.Span);
                d = d.Parent;
            }
        }
    }

    public bool IsDescendant(VirtualDentry vfsroot, VirtualDentry vd)
    {
        VtDentry? d = (VtDentry)vd.Dentry.Impl();
        Dentry? root = vfsroot.Dentry;
        while (d is not null && !ReferenceEquals(d.Vfsd, root))
        {
            d = d.Parent;
        }
        return d is not null;
    }

    public void WalkAncestors(Dentry vd, Func<Dentry, bool> visit)
    {
        for (VtDentry? d = (VtDentry)vd.Impl(); d is not null; d = d.Parent)
        {
            if (!visit(d.Vfsd))
            {
                return;
            }
        }
    }
}

internal sealed class VtRegularFD : FileDescriptionImpl
{
    public readonly FileDescription Vfsfd = new();
    private readonly VtInode _inode;
    private long _off;

    public VtRegularFD(VtInode inode)
    {
        _inode = inode;
        InitLocks(inode.Locks);
    }

    public override void Release(IContext ctx)
    {
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        lock (_inode.Fs.Mu)
        {
            _inode.StatTo(ref stat);
        }
        return Errno.NOERRNO;
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts)
    {
        lock (_inode.Fs.Mu)
        {
            return _inode.SetStat(ctx, Auth.CredentialsFromContext(ctx), ref opts);
        }
    }

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        if (offset < 0)
        {
            return Errno.EINVAL;
        }
        lock (_inode.Fs.Mu)
        {
            if (offset >= _inode.Data.Length)
            {
                return GoErr.EOF;
            }
            Errno err = dst.CopyOut(ctx, _inode.Data.AsSpan((int)offset), out int c);
            n = c;
            return err;
        }
    }

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        Errno err = PRead(ctx, dst, _off, opts, out n);
        _off += n;
        return err;
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = 0;
        if (offset < 0)
        {
            return Errno.EINVAL;
        }
        lock (_inode.Fs.Mu)
        {
            if ((Vfsfd.StatusFlags() & Linux.O_APPEND) != 0)
            {
                offset = _inode.Data.Length;
            }
            var buf = new byte[src.NumBytes];
            Errno err = src.CopyIn(ctx, buf, out int c);
            long end = offset + c;
            if (end > _inode.Data.Length)
            {
                var nd = new byte[end];
                _inode.Data.CopyTo(nd, 0);
                _inode.Data = nd;
            }
            buf.AsSpan(0, c).CopyTo(_inode.Data.AsSpan((int)offset));
            n = c;
            return err;
        }
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        if ((Vfsfd.StatusFlags() & Linux.O_APPEND) != 0)
        {
            lock (_inode.Fs.Mu)
            {
                _off = _inode.Data.Length;
            }
        }
        Errno err = PWrite(ctx, src, _off, opts, out n);
        _off += n;
        return err;
    }

    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        result = 0;
        switch (whence)
        {
            case Linux.SEEK_SET:
                break;
            case Linux.SEEK_CUR:
                offset += _off;
                break;
            case Linux.SEEK_END:
                lock (_inode.Fs.Mu)
                {
                    offset += _inode.Data.Length;
                }
                break;
            default:
                return Errno.EINVAL;
        }
        if (offset < 0)
        {
            return Errno.EINVAL;
        }
        _off = offset;
        result = offset;
        return Errno.NOERRNO;
    }
}

internal sealed class VtDirFD : DirectoryFileDescriptionImpl
{
    public readonly FileDescription Vfsfd = new();
    private readonly VtDentry _dentry;
    private long _off;

    public VtDirFD(VtDentry d)
    {
        _dentry = d;
        InitLocks(d.Inode.Locks);
    }

    public override void Release(IContext ctx)
    {
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        lock (_dentry.Inode.Fs.Mu)
        {
            _dentry.Inode.StatTo(ref stat);
        }
        return Errno.NOERRNO;
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts)
    {
        lock (_dentry.Inode.Fs.Mu)
        {
            return _dentry.Inode.SetStat(ctx, Auth.CredentialsFromContext(ctx), ref opts);
        }
    }

    public override Errno IterDirents(IContext ctx, IIterDirentsCallback cb)
    {
        var ents = new List<Dirent>();
        lock (_dentry.Inode.Fs.Mu)
        {
            VtDentry d = _dentry;
            VtDentry parent = d.Parent ?? d;
            ents.Add(new Dirent { Name = ByteString.FromString("."), Type = Linux.DT_DIR, Ino = d.Inode.Ino });
            ents.Add(new Dirent { Name = ByteString.FromString(".."), Type = Linux.DT_DIR, Ino = parent.Inode.Ino });
            var names = d.Inode.Children!.Keys.ToList();
            names.Sort();
            foreach (ByteString name in names)
            {
                VtDentry c = d.Inode.Children[name];
                ents.Add(new Dirent { Name = name, Type = c.Inode.Mode.DirentType(), Ino = c.Inode.Ino });
            }
        }
        while (_off < ents.Count)
        {
            Dirent e = ents[(int)_off];
            e.NextOff = _off + 1;
            Errno err = cb.Handle(e);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            _off++;
        }
        return Errno.NOERRNO;
    }

    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        result = 0;
        if (whence != Linux.SEEK_SET || offset < 0)
        {
            return Errno.EINVAL;
        }
        _off = offset;
        result = offset;
        return Errno.NOERRNO;
    }
}

internal sealed class VtEventFD : FileDescriptionImpl
{
    public readonly FileDescription Vfsfd = new();
    private readonly Queue _q = new();
    private readonly Lock _mu = new();
    private EventMask _ready;

    public override void Release(IContext ctx)
    {
    }

    public override bool Epollable() => true;

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();

    public override EventMask Readiness(EventMask mask)
    {
        lock (_mu)
        {
            return _ready & mask;
        }
    }

    public override Errno EventRegister(Waiter.Entry e)
    {
        _q.EventRegister(e);
        return Errno.NOERRNO;
    }

    public override void EventUnregister(Waiter.Entry e) => _q.EventUnregister(e);

    public void SetReady(EventMask m)
    {
        lock (_mu)
        {
            _ready = m;
        }
        if (m != 0)
        {
            _q.Notify(m);
        }
    }
}

internal sealed class VtDynFD : DynamicBytesFileDescriptionImpl
{
    public readonly FileDescription Vfsfd = new();

    public override void Release(IContext ctx)
    {
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();
}

internal sealed class VtGen(string data) : IWritableDynamicBytesSource
{
    private int _calls;
    private readonly List<byte> _wrote = [];

    public Errno Generate(IContext ctx, System.Buffers.ArrayBufferWriter<byte> buf)
    {
        _calls++;
        System.Buffers.BuffersExtensions.Write(buf, System.Text.Encoding.UTF8.GetBytes($"gen {_calls} {data}"));
        System.Buffers.BuffersExtensions.Write(buf, _wrote.ToArray().AsSpan());
        System.Buffers.BuffersExtensions.Write(buf, "\n"u8);
        return Errno.NOERRNO;
    }

    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        var b = new byte[src.NumBytes];
        Errno err = src.CopyIn(ctx, b, out int c);
        _wrote.AddRange(b.AsSpan(0, c).ToArray());
        n = c;
        return err;
    }
}

/// <summary>Compares names and looks them up by span without allocating.</summary>
internal sealed class NameComparer : IEqualityComparer<ByteString>, IAlternateEqualityComparer<ReadOnlySpan<byte>, ByteString>
{
    public static readonly NameComparer Instance = new();

    public bool Equals(ByteString x, ByteString y) => x.Equals(y);

    public int GetHashCode(ByteString obj) => GetHashCode(obj.Span);

    public bool Equals(ReadOnlySpan<byte> alternate, ByteString other) => alternate.SequenceEqual(other.Span);

    public int GetHashCode(ReadOnlySpan<byte> alternate)
    {
        // Names are short; a multiplicative hash is cheaper than HashCode.AddBytes.
        uint h = 2166136261;
        foreach (byte b in alternate)
        {
            h = (h ^ b) * 16777619;
        }
        return (int)h;
    }

    public ByteString Create(ReadOnlySpan<byte> alternate) => new(alternate);
}
