// Port of pkg/sentry/vfs/anonfs.go and opath.go.

using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Usermem;
using FileMode = Gvx.Abi.FileMode;

namespace Gvx.Sentry.Vfs;

public sealed partial class VirtualFilesystem
{
    /// <summary>
    /// Returns a VirtualDentry with the given synthetic name that is not
    /// reachable from any path (Go NewAnonVirtualDentry). Takes a reference.
    /// </summary>
    public VirtualDentry NewAnonVirtualDentry(string name)
    {
        var d = new AnonDentry(name);
        _anonMount.IncRef();
        return new VirtualDentry(_anonMount, d.Vfsd);
    }
}

internal sealed class AnonFilesystemType : IFilesystemType
{
    public Errno GetFilesystem(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, string source, GetFilesystemOptions opts, out Filesystem? fs, out Dentry? root) =>
        throw new InvalidOperationException("cannot instaniate an anon filesystem");

    public string Name() => "none";

    public void Release(IContext ctx)
    {
    }
}

internal sealed partial class AnonDentry : IDentryImpl
{
    public readonly Dentry Vfsd = new();
    public readonly string Name;
    private readonly Watches _watches = new();

    public AnonDentry(string name)
    {
        Name = name;
        Vfsd.Init(this);
    }

    public void IncRef()
    {
    }

    public bool TryIncRef() => true;

    public void DecRef(IContext ctx)
    {
    }

    public void InotifyWithParent(IContext ctx, uint events, uint cookie, EventType et) =>
        _watches.Notify(ctx, default, events, cookie, et, false);

    public Watches? Watches() => _watches;

    public void OnZeroWatches(IContext ctx)
    {
    }
}

/// <summary>The filesystem behind anonymous files such as epoll and inotify (Go anonFilesystem).</summary>
internal sealed partial class AnonFilesystem(uint devMinor) : IFilesystemImpl
{
    private const ushort AnonFileMode = 0x180 /* 0600 */; // no type is correct
    private static readonly KUID s_anonFileUID = Auth.RootKUID;
    private static readonly KGID s_anonFileGID = Auth.RootKGID;

    public readonly Filesystem Vfsfs = new();

    private static uint BlockSize() => (uint)HostArch.PageSize;

    private static bool NotDir(ResolvingPath rp) => !rp.Done() || rp.MustBeDir();

    public void Release(IContext ctx)
    {
    }

    public Errno DrainDentryCache(IContext ctx) => Errno.EOPNOTSUPP;

    public Errno Sync(IContext ctx) => Errno.NOERRNO;

    public Errno AccessAt(IContext ctx, ResolvingPath rp, Credentials creds, AccessTypes ats) =>
        NotDir(rp) ? Errno.ENOTDIR : Vfs.GenericCheckPermissions(creds, ats, AnonFileMode, null, s_anonFileUID, s_anonFileGID);

    public Errno GetDentryAt(IContext ctx, ResolvingPath rp, GetDentryOptions opts, out Dentry? d)
    {
        d = null;
        if (NotDir(rp) || opts.CheckSearchable)
        {
            return Errno.ENOTDIR;
        }
        d = rp.Start();
        return Errno.NOERRNO;
    }

    public Errno GetParentDentryAt(IContext ctx, ResolvingPath rp, out Dentry? d)
    {
        d = null;
        if (!rp.Final())
        {
            return Errno.ENOTDIR;
        }
        d = rp.Start();
        return Errno.NOERRNO;
    }

    public Errno LinkAt(IContext ctx, ResolvingPath rp, VirtualDentry vd) => rp.Final() ? Errno.EPERM : Errno.ENOTDIR;

    public Errno MkdirAt(IContext ctx, ResolvingPath rp, MkdirOptions opts) => rp.Final() ? Errno.EPERM : Errno.ENOTDIR;

    public Errno MknodAt(IContext ctx, ResolvingPath rp, MknodOptions opts) => rp.Final() ? Errno.EPERM : Errno.ENOTDIR;

    public Errno OpenAt(IContext ctx, ResolvingPath rp, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        return NotDir(rp) ? Errno.ENOTDIR : Errno.ENODEV;
    }

    public Errno ReadlinkAt(IContext ctx, ResolvingPath rp, out ByteString target)
    {
        target = default;
        return NotDir(rp) ? Errno.ENOTDIR : Errno.EINVAL;
    }

    public Errno RenameAt(IContext ctx, ResolvingPath rp, VirtualDentry oldParentVD, ByteString oldName, RenameOptions opts) =>
        rp.Final() ? Errno.EPERM : Errno.ENOTDIR;

    public Errno RmdirAt(IContext ctx, ResolvingPath rp) => rp.Final() ? Errno.EPERM : Errno.ENOTDIR;

    public Errno SetStatAt(IContext ctx, ResolvingPath rp, SetStatOptions opts) => NotDir(rp) ? Errno.ENOTDIR : Errno.NOERRNO;

    public Errno StatAt(IContext ctx, ResolvingPath rp, StatOptions opts, out Statx stat)
    {
        stat = default;
        if (NotDir(rp))
        {
            return Errno.ENOTDIR;
        }
        stat = new Statx
        {
            Mask = Linux.STATX_TYPE | Linux.STATX_MODE | Linux.STATX_NLINK | Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_INO | Linux.STATX_SIZE | Linux.STATX_BLOCKS,
            Blksize = BlockSize(),
            Nlink = 1,
            UID = s_anonFileUID.Value,
            GID = s_anonFileGID.Value,
            Mode = AnonFileMode,
            Ino = 1,
            Size = 0,
            Blocks = 0,
            DevMajor = Linux.UNNAMED_MAJOR,
            DevMinor = devMinor,
        };
        return Errno.NOERRNO;
    }

    public Errno StatFSAt(IContext ctx, ResolvingPath rp, out Statfs statfs)
    {
        statfs = default;
        if (NotDir(rp))
        {
            return Errno.ENOTDIR;
        }
        statfs = new Statfs { Type = Linux.ANON_INODE_FS_MAGIC, BlockSize = BlockSize() };
        return Errno.NOERRNO;
    }

    public Errno SymlinkAt(IContext ctx, ResolvingPath rp, ByteString target) => rp.Final() ? Errno.EPERM : Errno.ENOTDIR;

    public Errno UnlinkAt(IContext ctx, ResolvingPath rp) => rp.Final() ? Errno.EPERM : Errno.ENOTDIR;

    public Errno BoundEndpointAt(IContext ctx, ResolvingPath rp, BoundEndpointOptions opts, out IBoundEndpoint? bep)
    {
        bep = null;
        if (!rp.Final())
        {
            return Errno.ENOTDIR;
        }
        Errno err = Vfs.GenericCheckPermissions(rp.Credentials(), AccessTypes.MayWrite, AnonFileMode, null, s_anonFileUID, s_anonFileGID);
        return err != Errno.NOERRNO ? err : Errno.ECONNREFUSED;
    }

    public Errno ListXattrAt(IContext ctx, ResolvingPath rp, ulong size, out List<string>? names)
    {
        names = null;
        return NotDir(rp) ? Errno.ENOTDIR : Errno.NOERRNO;
    }

    public Errno GetXattrAt(IContext ctx, ResolvingPath rp, GetXattrOptions opts, out ByteString value)
    {
        value = default;
        return NotDir(rp) ? Errno.ENOTDIR : Errno.EOPNOTSUPP;
    }

    public Errno SetXattrAt(IContext ctx, ResolvingPath rp, SetXattrOptions opts) => NotDir(rp) ? Errno.ENOTDIR : Errno.EPERM;

    public Errno RemoveXattrAt(IContext ctx, ResolvingPath rp, string name) => NotDir(rp) ? Errno.ENOTDIR : Errno.EPERM;

    public Errno GetPosixACLAt(IContext ctx, ResolvingPath rp, ACLType t, out PosixACL? acl)
    {
        acl = null;
        return NotDir(rp) ? Errno.ENOTDIR : Errno.NOERRNO;
    }

    public Errno SetPosixACLAt(IContext ctx, ResolvingPath rp, ACLType t, PosixACL? acl, bool clearSGID, out PosixACL? result, out FileMode mode)
    {
        result = null;
        mode = default;
        return NotDir(rp) ? Errno.ENOTDIR : Errno.EOPNOTSUPP;
    }

    public bool IsDescendant(VirtualDentry vfsroot, VirtualDentry vd) => vfsroot == vd;

    public void WalkAncestors(Dentry d, Func<Dentry, bool> visit) => visit(d);

    public Errno PrependPath(IContext ctx, VirtualDentry vfsroot, VirtualDentry vd, ref Fspath.Builder b)
    {
        b.PrependComponent(Encoding.UTF8.GetBytes("anon_inode:" + ((AnonDentry)vd.Dentry.Impl()).Name));
        return Vfs.PrependPathSyntheticError;
    }

    public string MountOptions() => "";
}

/// <summary>A file opened with O_PATH (Go opathFD).</summary>
internal sealed partial class OPathFD : FileDescriptionImpl
{
    public readonly FileDescription Vfsfd = new();

    public override void Release(IContext ctx)
    {
    }

    public override Errno Allocate(IContext ctx, ulong mode, ulong offset, ulong length) => Errno.EBADF;

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        return Errno.EBADF;
    }

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        n = 0;
        return Errno.EBADF;
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.EBADF;
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.EBADF;
    }

    public override Errno Ioctl(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result)
    {
        result = 0;
        return Errno.EBADF;
    }

    public override Errno IterDirents(IContext ctx, IIterDirentsCallback cb) => Errno.EBADF;

    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        result = 0;
        return Errno.EBADF;
    }

    public override Errno ConfigureMMap(IContext ctx, MMapOpts opts) => Errno.EBADF;

    public override Errno ListXattr(IContext ctx, ulong size, out List<string>? names)
    {
        names = null;
        return Errno.EBADF;
    }

    public override Errno GetXattr(IContext ctx, GetXattrOptions opts, out ByteString value)
    {
        value = default;
        return Errno.EBADF;
    }

    public override Errno SetXattr(IContext ctx, SetXattrOptions opts) => Errno.EBADF;

    public override Errno RemoveXattr(IContext ctx, string name) => Errno.EBADF;

    public override Errno GetPosixACL(IContext ctx, ACLType t, out PosixACL? acl)
    {
        acl = null;
        return Errno.EBADF;
    }

    public override Errno Sync(IContext ctx, SyncOptions opts) => Errno.EBADF;

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => Errno.EBADF;

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        VirtualDentry vd = Vfsfd.VirtualDentry();
        ResolvingPath rp = vd.Mount.Vfs.GetResolvingPathAt(Auth.CredentialsFromContext(ctx), vd);
        Errno err = vd.Mount.Fs.Impl().StatAt(ctx, rp, opts, out stat);
        rp.Release(ctx);
        return err;
    }

    public override Errno StatFS(IContext ctx, out Statfs statfs)
    {
        VirtualDentry vd = Vfsfd.VirtualDentry();
        ResolvingPath rp = vd.Mount.Vfs.GetResolvingPathAt(Auth.CredentialsFromContext(ctx), vd);
        Errno err = vd.Mount.Fs.Impl().StatFSAt(ctx, rp, out statfs);
        rp.Release(ctx);
        return err;
    }

    // BadLockFD.
    public override bool SupportsLocks() => false;

    public override Errno LockBSD(IContext ctx, object uid, int ownerPID, Fsimpl.LockType t, bool block) => BadLockFD.Lock();

    public override Errno UnlockBSD(IContext ctx, object uid) => BadLockFD.Lock();

    public override Errno LockPOSIX(IContext ctx, object uid, int ownerPID, Fsimpl.LockType t, Segment.Range<ulong> r, bool block) => BadLockFD.Lock();

    public override Errno UnlockPOSIX(IContext ctx, object uid, Segment.Range<ulong> r) => BadLockFD.Lock();

    public override Errno TestPOSIX(IContext ctx, object uid, Fsimpl.LockType t, Segment.Range<ulong> r, out Flock flock) => BadLockFD.Test(out flock);
}

public sealed partial class VirtualFilesystem
{
    private Errno OpenOPathFD(IContext ctx, Credentials creds, ref PathOperation pop, uint flags, out FileDescription? result)
    {
        result = null;
        Errno err = GetDentryAt(ctx, creds, ref pop, default, out VirtualDentry vd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if ((flags & Linux.O_DIRECTORY) != 0)
            {
                var spop = new PathOperation { Root = vd, Start = vd };
                err = StatAt(ctx, creds, ref spop, new StatOptions { Mask = Linux.STATX_MODE }, out Statx stat);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if ((stat.Mode & Linux.S_IFMT) != Linux.S_IFDIR)
                {
                    return Errno.ENOTDIR;
                }
            }
            var fd = new OPathFD();
            err = fd.Vfsfd.Init(fd, flags, creds, vd.Mount, vd.Dentry, default);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            result = fd.Vfsfd;
            return Errno.NOERRNO;
        }
        finally
        {
            vd.DecRef(ctx);
        }
    }
}
