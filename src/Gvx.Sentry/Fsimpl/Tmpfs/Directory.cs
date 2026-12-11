// Port of pkg/sentry/fsimpl/tmpfs/directory.go, symlink.go, named_pipe.go,
// socket_file.go, device_file.go, and the file description helpers in
// tmpfs.go. dentry_list.go becomes the ListNext and ListPrev links of
// Dentry.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Kernfs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Kernel.Pipe;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using FileMode = Gvx.Abi.FileMode;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Tmpfs;

/// <summary>A tmpfs directory (Go tmpfs.directory). A directory has exactly one dentry.</summary>
internal sealed partial class Directory : Inode
{
    public readonly Dentry Dentry;

    // ChildMap maps child names to their dentries. Protected by Filesystem.Mu.
    public Dictionary<ByteString, Dentry>? ChildMap;

    private long _numChildren;

    // IterMu protects the child list: child dentries and iterator dentries.
    public readonly System.Threading.Lock IterMu = new();
    private Dentry? _head;
    private Dentry? _tail;

    public Directory() => Dentry = new Dentry(this);

    public long NumChildren => Volatile.Read(ref _numChildren);

    /// <summary>Looks up a child by name. Filesystem.Mu must be held.</summary>
    public Dentry? LookupChild(ReadOnlySpan<byte> name) =>
        ChildMap is { } m && m.GetAlternateLookup<ReadOnlySpan<byte>>().TryGetValue(name, out Dentry? c) ? c : null;

    public void InsertChildLocked(Dentry child, ByteString name)
    {
        Fstree.SetParentAndName(Fs, child, Dentry, name);
        ChildMap ??= new Dictionary<ByteString, Dentry>(NameComparer.Instance);
        ChildMap[name] = child;
        Interlocked.Increment(ref _numChildren);
        lock (IterMu)
        {
            PushBack(child);
        }
    }

    public void RemoveChildLocked(Dentry child)
    {
        ChildMap!.Remove(child.Name);
        Interlocked.Decrement(ref _numChildren);
        lock (IterMu)
        {
            ListRemove(child);
        }
    }

    public Errno MayDelete(Credentials creds, Dentry child) =>
        VfsFns.CheckDeleteSticky(creds, new FileMode((ushort)Mode), new KUID(Uid), new KUID(child.Inode!.Uid), new KGID(child.Inode.Gid));

    // ---- dentryList (IterMu must be held) ----

    public Dentry? Front() => _head;

    public void PushBack(Dentry e)
    {
        e.ListNext = null;
        e.ListPrev = _tail;
        if (_tail is not null)
        {
            _tail.ListNext = e;
        }
        else
        {
            _head = e;
        }
        _tail = e;
    }

    public void InsertBefore(Dentry b, Dentry e)
    {
        Dentry? a = b.ListPrev;
        e.ListNext = b;
        e.ListPrev = a;
        b.ListPrev = e;
        if (a is not null)
        {
            a.ListNext = e;
        }
        else
        {
            _head = e;
        }
    }

    public void ListRemove(Dentry e)
    {
        Dentry? prev = e.ListPrev, next = e.ListNext;
        if (prev is not null)
        {
            prev.ListNext = next;
        }
        else if (_head == e)
        {
            _head = next;
        }
        if (next is not null)
        {
            next.ListPrev = prev;
        }
        else if (_tail == e)
        {
            _tail = prev;
        }
        e.ListNext = null;
        e.ListPrev = null;
    }

    protected override void OnLastRef(IContext ctx)
    {
        // Release the reference that child directories hold on their parent.
        Dentry.Parent?.Inode!.DecRef(ctx);
    }

    protected override void StatTypeTo(ref Statx stat)
    {
        stat.Size = Tmpfs.DirentSize * (2 + (ulong)NumChildren);
        // stat.Blocks is 0.
    }

    public override byte DirentType() => Linux.DT_DIR;
}

/// <summary>A tmpfs symbolic link (Go tmpfs.symlink).</summary>
internal sealed partial class Symlink(ByteString target) : Inode
{
    public readonly ByteString Target = target;

    protected override void OnLastRef(IContext ctx)
    {
        if (Target.Length >= Tmpfs.ShortSymlinkLen)
        {
            Fs.UnaccountPages(1);
        }
    }

    protected override void StatTypeTo(ref Statx stat) => stat.Size = (ulong)Target.Length;

    public override byte DirentType() => Linux.DT_LNK;
}

/// <summary>A tmpfs FIFO (Go tmpfs.namedPipe).</summary>
internal sealed partial class NamedPipe : Inode
{
    public readonly VFSPipe Pipe;

    public NamedPipe()
        : this(new VFSPipe(true, Kernel.Pipe.Pipe.DefaultPipeSize))
    {
    }

    // A restored named pipe.
    private NamedPipe(VFSPipe pipe) => Pipe = pipe;

    protected override void StatTypeTo(ref Statx stat)
    {
        // stat.Size and stat.Blocks are 0.
    }

    public override byte DirentType() => Linux.DT_FIFO;
}

/// <summary>A tmpfs socket file (Go tmpfs.socketFile).</summary>
internal sealed partial class SocketFile(IBoundEndpoint? ep) : Inode
{
    public readonly IBoundEndpoint? Ep = ep;

    protected override void StatTypeTo(ref Statx stat)
    {
        // stat.Size and stat.Blocks are 0.
    }

    public override byte DirentType() => Linux.DT_SOCK;
}

/// <summary>A tmpfs block or character device file (Go tmpfs.deviceFile).</summary>
internal sealed partial class DeviceFile(DeviceKind kind, uint major, uint minor) : Inode
{
    public readonly DeviceKind Kind = kind;
    public readonly uint Major = major;
    public readonly uint Minor = minor;

    protected override void StatTypeTo(ref Statx stat)
    {
        // stat.Size and stat.Blocks are 0.
        stat.RdevMajor = Major;
        stat.RdevMinor = Minor;
    }

    public override byte DirentType() => Kind switch
    {
        DeviceKind.BlockDevice => Linux.DT_BLK,
        DeviceKind.CharDevice => Linux.DT_CHR,
        _ => throw new InvalidOperationException($"unknown vfs.DeviceKind: {Kind.String()}"),
    };

    /// <summary>Reports whether the mode and numbers describe an overlay whiteout (Go isOvlWhiteoutDev).</summary>
    public static bool IsOvlWhiteoutDev(FileMode mode, uint major, uint minor) =>
        mode.FileType().Value == Linux.S_IFCHR &&
        mode.Permissions().Value == Linux.WHITEOUT_MODE &&
        Linux.MakeDeviceID((ushort)major, minor) == Linux.WHITEOUT_DEV;
}

internal sealed partial class Filesystem
{
    public Errno NewDirectory(KUID kuid, KGID kgid, FileMode mode, Directory? parentDir, out Directory? dir)
    {
        var d = new Directory();
        Errno err = d.Init(this, kuid, kgid, new FileMode((ushort)(Linux.S_IFDIR | mode.Value)), parentDir);
        if (err != Errno.NOERRNO)
        {
            dir = null;
            return err;
        }
        d.SetNlink(2); // from "." and the parent directory, or ".." for a root
        dir = d;
        return Errno.NOERRNO;
    }

    public Errno NewSymlink(KUID kuid, KGID kgid, FileMode mode, ByteString target, Directory? parentDir, out Inode? inode)
    {
        var link = new Symlink(target);
        Errno err = link.Init(this, kuid, kgid, new FileMode((ushort)(Linux.S_IFLNK | mode.Value)), parentDir);
        if (err != Errno.NOERRNO)
        {
            inode = null;
            return err;
        }
        link.SetNlink(1); // from the parent directory
        inode = link;
        return Errno.NOERRNO;
    }

    public Errno NewNamedPipe(KUID kuid, KGID kgid, FileMode mode, Directory? parentDir, out Inode? inode)
    {
        var file = new NamedPipe();
        Errno err = file.Init(this, kuid, kgid, new FileMode((ushort)(Linux.S_IFIFO | mode.Value)), parentDir);
        if (err != Errno.NOERRNO)
        {
            inode = null;
            return err;
        }
        file.SetNlink(1); // Only the parent has a link.
        inode = file;
        return Errno.NOERRNO;
    }

    public Errno NewSocketFile(KUID kuid, KGID kgid, FileMode mode, IBoundEndpoint? ep, Directory? parentDir, out Inode? inode)
    {
        var file = new SocketFile(ep);
        Errno err = file.Init(this, kuid, kgid, mode, parentDir);
        if (err != Errno.NOERRNO)
        {
            inode = null;
            return err;
        }
        file.SetNlink(1); // from the parent directory
        inode = file;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Creates a device file. Overlay whiteouts share one inode per
    /// filesystem, which acts like a hard link. Mu must be locked.
    /// </summary>
    public Errno NewDeviceFileLocked(KUID kuid, KGID kgid, FileMode mode, uint major, uint minor, Directory? parentDir, out Inode? inode)
    {
        bool ovlWhiteout = DeviceFile.IsOvlWhiteoutDev(mode, major, minor);
        if (ovlWhiteout && OvlWhiteout is not null)
        {
            OvlWhiteout.IncLinksLocked();
            inode = OvlWhiteout;
            return Errno.NOERRNO;
        }
        DeviceKind kind = mode.FileType().Value switch
        {
            Linux.S_IFBLK => DeviceKind.BlockDevice,
            Linux.S_IFCHR => DeviceKind.CharDevice,
            _ => throw new InvalidOperationException($"invalid file type for device file: {mode}"),
        };
        var file = new DeviceFile(kind, major, minor);
        Errno err = file.Init(this, kuid, kgid, mode, parentDir);
        if (err != Errno.NOERRNO)
        {
            inode = null;
            return err;
        }
        file.SetNlink(1); // from the parent directory
        if (ovlWhiteout)
        {
            OvlWhiteout = file;
            // An extra link is held by fs, so nlink doesn't fall to 0.
            file.IncLinksLocked();
        }
        inode = file;
        return Errno.NOERRNO;
    }
}

/// <summary>
/// The base of tmpfs file descriptions (Go tmpfs.fileDescription). It
/// embeds the VFS file description and caches the dentry.
/// </summary>
internal abstract partial class TmpfsFD : FileDescriptionImpl
{
    public readonly FileDescription Vfsfd = new();

    protected TmpfsFD(Dentry d, FileLocks locks)
    {
        D = d;
        InitLocks(locks);
    }

    public Dentry D { get; }

    public Inode Inode => D.Inode!;

    public Filesystem Filesystem() => (Filesystem)Vfsfd.Mount().Filesystem().Impl();

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        Inode.StatTo(ref stat);
        return Errno.NOERRNO;
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => Inode.SetStat(ctx, AuthPkg.CredentialsFromContext(ctx), ref opts);

    public override Errno StatFS(IContext ctx, out Statfs statfs)
    {
        statfs = Filesystem().StatFS();
        return Errno.NOERRNO;
    }

    public override Errno ListXattr(IContext ctx, ulong size, out List<string>? names) => Inode.ListXattr(AuthPkg.CredentialsFromContext(ctx), size, out names);

    public override Errno GetXattr(IContext ctx, GetXattrOptions opts, out ByteString value) => Inode.GetXattr(AuthPkg.CredentialsFromContext(ctx), opts, out value);

    public override Errno SetXattr(IContext ctx, SetXattrOptions opts) => Inode.SetXattr(AuthPkg.CredentialsFromContext(ctx), ref opts);

    public override Errno RemoveXattr(IContext ctx, string name) => Inode.RemoveXattr(AuthPkg.CredentialsFromContext(ctx), name);

    public override Errno GetPosixACL(IContext ctx, ACLType t, out PosixACL? acl)
    {
        switch (t)
        {
            case ACLType.AccessACL:
                acl = Inode.AccessACL;
                return Errno.NOERRNO;
            case ACLType.DefaultACL:
                acl = Inode.DefaultACL;
                return Errno.NOERRNO;
            default:
                acl = null;
                return Errno.EOPNOTSUPP;
        }
    }

    public override Errno SetPosixACL(IContext ctx, ACLType t, PosixACL? acl, bool clearSGID, out PosixACL? result, out FileMode mode) =>
        Inode.SetPosixACL(AuthPkg.CredentialsFromContext(ctx), t, acl, clearSGID, out result, out mode);

    // All filesystem state is in memory.
    public override Errno Sync(IContext ctx, SyncOptions opts) => Errno.NOERRNO;
}

/// <summary>A directory file description (Go tmpfs.directoryFD), with the directory defaults.</summary>
internal sealed partial class DirectoryFD(Dentry d, FileLocks locks) : TmpfsFD(d, locks)
{
    // Iter is this description's position in the child list, and Off its
    // offset. Protected by Directory.IterMu.
    private Dentry? _iter;
    private long _off;

    public override void Release(IContext ctx)
    {
        if (_iter is not null)
        {
            var dir = (Directory)Inode;
            lock (dir.IterMu)
            {
                dir.ListRemove(_iter);
            }
            _iter = null;
        }
    }

    public override Errno IterDirents(IContext ctx, IIterDirentsCallback cb)
    {
        Filesystem fs = Filesystem();
        var dir = (Directory)Inode;

        // fs.Mu is required to read Dentry.Parent and Dentry.Name.
        fs.Mu.RLock();
        try
        {
            lock (dir.IterMu)
            {
                Inode.TouchAtime(Vfsfd.Mount());
                Errno err;
                if (_off == 0)
                {
                    err = cb.Handle(new Dirent { Name = s_dot, Type = Linux.DT_DIR, Ino = dir.Ino, NextOff = 1 });
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    _off++;
                }
                if (_off == 1)
                {
                    Inode parentInode = (dir.Dentry.Parent ?? dir.Dentry).Inode!;
                    err = cb.Handle(new Dirent { Name = s_dotDot, Type = parentInode.DirentType(), Ino = parentInode.Ino, NextOff = 2 });
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    _off++;
                }

                Dentry? child;
                if (_iter is null)
                {
                    // Start iteration at the beginning of dir.
                    child = dir.Front();
                    _iter = new Dentry(null);
                }
                else
                {
                    // Continue iteration from where we left off.
                    child = _iter.ListNext;
                    dir.ListRemove(_iter);
                }
                while (child is not null)
                {
                    // Skip other directoryFD iterators.
                    if (child.Inode is not null)
                    {
                        err = cb.Handle(new Dirent { Name = child.Name, Type = child.Inode.DirentType(), Ino = child.Inode.Ino, NextOff = _off + 1 });
                        if (err != Errno.NOERRNO)
                        {
                            dir.InsertBefore(child, _iter);
                            return err;
                        }
                        _off++;
                    }
                    child = child.ListNext;
                }
                dir.PushBack(_iter);
                return Errno.NOERRNO;
            }
        }
        finally
        {
            fs.Mu.RUnlock();
        }
    }

    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        result = 0;
        var dir = (Directory)Inode;
        lock (dir.IterMu)
        {
            switch (whence)
            {
                case Linux.SEEK_SET:
                    // Use offset as given.
                    break;
                case Linux.SEEK_CUR:
                    offset += _off;
                    break;
                default:
                    return Errno.EINVAL;
            }
            if (offset < 0)
            {
                return Errno.EINVAL;
            }

            // If the offset isn't changing, don't seek even if doing so might
            // reposition the iterator. Compare fs/libfs.c:dcache_dir_lseek().
            if (_off == offset)
            {
                result = offset;
                return Errno.NOERRNO;
            }
            _off = offset;
            // Compensate for "." and "..".
            long remChildren = offset >= 2 ? offset - 2 : 0;

            // Ensure that the iterator exists and is not in the child list.
            if (_iter is null)
            {
                _iter = new Dentry(null);
            }
            else
            {
                dir.ListRemove(_iter);
            }
            // Insert the iterator before the remChildren'th child, or at
            // the end if there are fewer children.
            Dentry? child = dir.Front();
            while (child is not null)
            {
                // Skip other directoryFD iterators.
                if (child.Inode is not null)
                {
                    if (remChildren == 0)
                    {
                        dir.InsertBefore(child, _iter);
                        result = offset;
                        return Errno.NOERRNO;
                    }
                    remChildren--;
                }
                child = child.ListNext;
            }
            dir.PushBack(_iter);
            result = offset;
            return Errno.NOERRNO;
        }
    }

    // DirectoryFileDescriptionDefaultImpl.
    public override Errno Allocate(IContext ctx, ulong mode, ulong offset, ulong length) => Errno.EISDIR;

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        return Errno.EISDIR;
    }

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        n = 0;
        return Errno.EISDIR;
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.EISDIR;
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.EISDIR;
    }

    private static readonly ByteString s_dot = ByteString.FromString(".");
    private static readonly ByteString s_dotDot = ByteString.FromString("..");
}

/// <summary>Generic dentry tree helpers over tmpfs dentries (Go fstree.go).</summary>
internal static class Fstree
{
    public static void SetParentAndName(Filesystem fs, Dentry d, Dentry newParent, ByteString newName)
    {
        fs.AncestryMu.Lock();
        try
        {
            d.Parent = newParent;
            d.Name = newName;
        }
        finally
        {
            fs.AncestryMu.Unlock();
        }
    }

    public static bool IsAncestorDentry(Filesystem fs, Dentry d, Dentry d2) =>
        !ReferenceEquals(d, d2) && IsDescendant(fs, d.Vfsd, d2);

    public static bool IsDescendant(Filesystem fs, Vfs.Dentry? vfsroot, Dentry? d)
    {
        fs.AncestryMu.RLock();
        try
        {
            while (d is not null && !ReferenceEquals(d.Vfsd, vfsroot))
            {
                d = d.Parent;
            }
            return d is not null;
        }
        finally
        {
            fs.AncestryMu.RUnlock();
        }
    }

    public static void WalkAncestors(Filesystem fs, Dentry? d, Func<Vfs.Dentry, bool> visit)
    {
        fs.AncestryMu.RLock();
        try
        {
            for (; d is not null; d = d.Parent)
            {
                if (!visit(d.Vfsd))
                {
                    return;
                }
            }
        }
        finally
        {
            fs.AncestryMu.RUnlock();
        }
    }

    public static Errno PrependPath(Filesystem fs, VirtualDentry vfsroot, Mount? mnt, Dentry d, ref Fspath.Builder b)
    {
        Mount? rootMnt = vfsroot.MountOrNull;
        Vfs.Dentry? rootD = rootMnt is null ? null : vfsroot.Dentry;
        fs.AncestryMu.RLock();
        try
        {
            while (true)
            {
                if (ReferenceEquals(mnt, rootMnt) && ReferenceEquals(d.Vfsd, rootD))
                {
                    return VfsFns.PrependPathAtVFSRootError;
                }
                if (mnt is not null && ReferenceEquals(d.Vfsd, mnt.Root()))
                {
                    return Errno.NOERRNO;
                }
                Dentry? parent = d.Parent;
                if (parent is null)
                {
                    return VfsFns.PrependPathAtNonMountRootError;
                }
                b.PrependComponent(d.Name.Span);
                d = parent;
            }
        }
        finally
        {
            fs.AncestryMu.RUnlock();
        }
    }
}
