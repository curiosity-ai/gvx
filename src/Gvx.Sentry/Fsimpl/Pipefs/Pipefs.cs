// Port of pkg/sentry/fsimpl/pipefs/pipefs.go: the filesystem behind
// Kernel.PipeMount, which backs anonymous pipes.

using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Kernel.Pipe;
using Gvx.Sentry.Vfs;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using FileMode = Gvx.Abi.FileMode;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KFilesystem = Gvx.Sentry.Fsimpl.Kernfs.Filesystem;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using KtimeFns = Gvx.Sentry.Ktime.Ktime;
using PipeImpl = Gvx.Sentry.Kernel.Pipe.Pipe;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Pipefs;

/// <summary>Package-level functions of pipefs.</summary>
public static class Pipefs
{
    /// <summary>Sets up and returns a new pipefs filesystem (Go NewFilesystem).</summary>
    public static Errno NewFilesystem(VirtualFilesystem vfsObj, out VfsFilesystem? fs)
    {
        fs = null;
        Errno err = vfsObj.GetAnonBlockDevMinor(out uint devMinor);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var pfs = new PipefsFilesystem(devMinor);
        pfs.VFSFilesystem().Init(vfsObj, PipefsFilesystemType.Instance, pfs);
        fs = pfs.VFSFilesystem();
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Returns the read and write ends of a new pipe, as for pipe(2) and
    /// pipe2(2) (Go NewConnectedPipeFDs). mnt.Filesystem() must come from
    /// NewFilesystem.
    /// </summary>
    public static Errno NewConnectedPipeFDs(IContext ctx, Mount mnt, uint flags, out FileDescription? r, out FileDescription? w)
    {
        var fs = (PipefsFilesystem)mnt.Filesystem().Impl();
        var inode = new PipefsInode(ctx, fs);
        var d = new KDentry();
        d.Init(fs, inode);
        try
        {
            return inode.Pipe.ReaderWriterPair(ctx, mnt, d.VFSDentry(), flags, out r, out w);
        }
        finally
        {
            d.DecRef(ctx);
        }
    }
}

internal sealed partial class PipefsFilesystemType : IFilesystemType
{
    public static readonly PipefsFilesystemType Instance = new();

    public string Name() => "pipefs";

    public void Release(IContext ctx)
    {
    }

    public Errno GetFilesystem(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, string source, GetFilesystemOptions opts, out VfsFilesystem? fs, out Dentry? root) =>
        throw new InvalidOperationException("pipefs.filesystemType.GetFilesystem should never be called");
}

internal sealed partial class PipefsFilesystem(uint devMinor) : KFilesystem
{
    public readonly uint DevMinor = devMinor;

    public override void Release(IContext ctx)
    {
        VFSFilesystem().VirtualFilesystem().PutAnonBlockDevMinor(DevMinor);
        base.Release(ctx);
    }

    public override Errno PrependPath(IContext ctx, VirtualDentry vfsroot, VirtualDentry vd, ref Fspath.Builder b)
    {
        var inode = (PipefsInode)((KDentry)vd.Dentry.Impl()).Inode();
        b.PrependComponent(Encoding.UTF8.GetBytes(string.Create(CultureInfo.InvariantCulture, $"pipe:[{inode.PipeIno}]")));
        return VfsFns.PrependPathSyntheticError;
    }

    public override string MountOptions() => "";
}

/// <summary>
/// A pipe inode (Go pipefs.inode): anonymous, not a directory, with no-op
/// references. It keeps its own owner and a single creation time.
/// </summary>
internal sealed partial class PipefsInode : KInode
{
    private const ushort PipeMode = (ushort)(0x180 /* 0600 */ | Linux.S_IFIFO);

    private readonly FileLocks _locks = new();
    private readonly System.Threading.Lock _attrMu = new();
    private KUID _uid;
    private KGID _gid;

    // The creation time, used for atime, mtime, and ctime.
    private readonly long _ctime;

    public readonly VFSPipe Pipe;
    public readonly ulong PipeIno;

    public PipefsInode(IContext ctx, PipefsFilesystem fs)
    {
        Credentials creds = AuthPkg.CredentialsFromContext(ctx);
        Pipe = new VFSPipe(false, PipeImpl.DefaultPipeSize);
        PipeIno = fs.NextIno();
        _uid = creds.FilesystemKUID;
        _gid = creds.FilesystemKGID;
        _ctime = KtimeFns.NowFromContext(ctx).Nanoseconds();
    }

    public override bool Anonymous() => true;

    public override Errno CheckPermissions(IContext ctx, Credentials creds, AccessTypes ats)
    {
        lock (_attrMu)
        {
            return VfsFns.GenericCheckPermissions(creds, ats, new FileMode(PipeMode), null, _uid, _gid);
        }
    }

    public override FileMode Mode() => new(PipeMode);

    public override KUID UID()
    {
        lock (_attrMu)
        {
            return _uid;
        }
    }

    public override KGID GID()
    {
        lock (_attrMu)
        {
            return _gid;
        }
    }

    public override Errno Stat(IContext ctx, VfsFilesystem vfsfs, StatOptions opts, out Statx stat)
    {
        StatxTimestamp ts = Linux.NsecToStatxTimestamp(_ctime);
        lock (_attrMu)
        {
            stat = new Statx
            {
                Mask = Linux.STATX_TYPE | Linux.STATX_MODE | Linux.STATX_NLINK | Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_ATIME | Linux.STATX_MTIME | Linux.STATX_CTIME | Linux.STATX_INO | Linux.STATX_SIZE | Linux.STATX_BLOCKS,
                Blksize = (uint)HostArch.PageSize,
                Nlink = 1,
                UID = _uid.Value,
                GID = _gid.Value,
                Mode = PipeMode,
                Ino = PipeIno,
                Size = 0,
                Blocks = 0,
                Atime = ts,
                Ctime = ts,
                Mtime = ts,
                DevMajor = Linux.UNNAMED_MAJOR,
                DevMinor = ((PipefsFilesystem)vfsfs.Impl()).DevMinor,
            };
        }
        return Errno.NOERRNO;
    }

    public override Errno SetStat(IContext ctx, VfsFilesystem vfsfs, Credentials creds, SetStatOptions opts)
    {
        if ((opts.Stat.Mask & ~(uint)(Linux.STATX_UID | Linux.STATX_GID)) != 0)
        {
            return Errno.EPERM;
        }
        lock (_attrMu)
        {
            Errno err = VfsFns.CheckSetStat(ctx, creds, ref opts, new FileMode(PipeMode), null, _uid, _gid);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if ((opts.Stat.Mask & Linux.STATX_UID) != 0)
            {
                _uid = new KUID(opts.Stat.UID);
            }
            if ((opts.Stat.Mask & Linux.STATX_GID) != 0)
            {
                _gid = new KGID(opts.Stat.GID);
            }
        }
        return Errno.NOERRNO;
    }

    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry d, OpenOptions opts, out FileDescription? fd)
    {
        uint flags = opts.Flags & (uint)(Linux.O_ACCMODE | Linux.O_CREAT | Linux.O_EXCL | Linux.O_TRUNC |
            Linux.O_DIRECTORY | Linux.O_NOFOLLOW | Linux.O_NONBLOCK | Linux.O_NOCTTY);
        return Pipe.Open(ctx, rp.Mount(), d.VFSDentry(), flags, _locks, out fd);
    }

    public override Errno StatFS(IContext ctx, VfsFilesystem fs, out Statfs statfs)
    {
        statfs = VfsFns.GenericStatFS(Linux.PIPEFS_MAGIC);
        return Errno.NOERRNO;
    }
}
