// Port of pkg/sentry/fsimpl/nsfs/nsfs.go and inode_refs.go.
//
// nsfs backs Kernel.NsfsMount: each inode stands for a namespace, and its
// reference count keeps the namespace alive.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using FileMode = Gvx.Abi.FileMode;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KFilesystem = Gvx.Sentry.Fsimpl.Kernfs.Filesystem;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsFns = Gvx.Sentry.Vfs.Vfs;
using VD = Gvx.Sentry.Vfs.VirtualDentry;

namespace Gvx.Sentry.Fsimpl.Nsfs;

/// <summary>Package-level functions of nsfs.</summary>
public static class Nsfs
{
    /// <summary>Sets up and returns a new nsfs filesystem (Go NewFilesystem).</summary>
    public static Errno NewFilesystem(VirtualFilesystem vfsObj, out VfsFilesystem? fs)
    {
        fs = null;
        Errno err = vfsObj.GetAnonBlockDevMinor(out uint devMinor);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var nfs = new NsfsFilesystem(devMinor);
        nfs.VFSFilesystem().Init(vfsObj, NsfsFilesystemType.Instance, nfs);
        fs = nfs.VFSFilesystem();
        return Errno.NOERRNO;
    }

    /// <summary>Creates a new nsfs inode for ns on mnt, with one reference (Go NewInode).</summary>
    public static Inode NewInode(IContext ctx, Mount mnt, INamespace ns)
    {
        var fs = (NsfsFilesystem)mnt.Filesystem().Impl();
        Credentials creds = Auth.CredentialsFromContext(ctx);
        var i = new Inode(ns, mnt);
        i.InitAttrs(ctx, creds, Linux.UNNAMED_MAJOR, fs.DevMinor, fs.NextIno(), Inode.NsfsMode);
        i.InitRefs();
        return i;
    }
}

internal sealed partial class NsfsFilesystemType : IFilesystemType
{
    public static readonly NsfsFilesystemType Instance = new();

    public string Name() => "nsfs";

    public void Release(IContext ctx)
    {
    }

    public Errno GetFilesystem(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, string source, GetFilesystemOptions opts, out VfsFilesystem? fs, out VfsDentry? root) =>
        throw new InvalidOperationException("nsfs.filesystemType.GetFilesystem should never be called");
}

internal sealed partial class NsfsFilesystem(uint devMinor) : KFilesystem, INamespaceFilesystem
{
    public readonly uint DevMinor = devMinor;

    public override void Release(IContext ctx)
    {
        VFSFilesystem().VirtualFilesystem().PutAnonBlockDevMinor(DevMinor);
        base.Release(ctx);
    }

    public override string MountOptions() => "";

    public INamespace? DentryNamespace(VfsDentry d)
    {
        if (d.Impl() is not KDentry kd)
        {
            return null;
        }
        return kd.Inode() is Inode inode ? inode.Namespace() : null;
    }
}

/// <summary>An nsfs inode (Go nsfs.Inode).</summary>
public sealed partial class Inode : KInode, ICheckedObject, ITryRefCounter
{
    /// <summary>The mode of every nsfs inode.</summary>
    internal static readonly FileMode NsfsMode = new((ushort)(Linux.S_IFREG | Linux.ModeUserRead | Linux.ModeGroupRead | Linux.ModeOtherRead));

    private AtomicRefCount _refs;
    internal readonly FileLocks Locks = new();
    private readonly INamespace _namespace;
    private readonly Mount _mnt;

    internal Inode(INamespace ns, Mount mnt)
    {
        _namespace = ns;
        _mnt = mnt;
    }

    internal void InitRefs() => _refs.InitRefs(this);

    /// <summary>The current reference count.</summary>
    public long ReadRefs() => _refs.ReadRefs();

    public override void IncRef() => _refs.IncRef(this);

    public override bool TryIncRef() => _refs.TryIncRef(this);

    /// <summary>Drops a reference; the last one destroys the namespace.</summary>
    public override void DecRef(IContext ctx)
    {
        if (_refs.DecRef(this))
        {
            _namespace.Destroy(ctx);
        }
    }

    public string RefType() => "nsfs.Inode";

    public string LeakMessage() => AtomicRefCount.LeakMessage(this, _refs.ReadRefs());

    public bool LogRefs() => false;

    public override bool Keep() => false;

    public override bool Anonymous() => true;

    /// <summary>The namespace of the inode.</summary>
    public INamespace Namespace() => _namespace;

    /// <summary>The name that readlink of /proc/pid/ns files returns, such as "net:[4026531840]".</summary>
    public string Name() => $"{_namespace.Type()}:[{Ino()}]";

    /// <summary>Returns a VirtualDentry for the inode, holding a reference.</summary>
    public VD VirtualDentry()
    {
        var dentry = new KDentry();
        Mount mnt = _mnt;
        var fs = (NsfsFilesystem)mnt.Filesystem().Impl();
        IncRef();
        mnt.IncRef();
        dentry.Init(fs, this);
        return new VD(mnt, dentry.VFSDentry());
    }

    public override FileMode Mode() => NsfsMode;

    /// <summary>Linux marks nsfs inodes S_IMMUTABLE, so attribute changes fail.</summary>
    public override Errno SetStat(IContext ctx, VfsFilesystem fs, Credentials creds, SetStatOptions opts) => Errno.EPERM;

    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        var nfd = new NamespaceFD(this);
        IncRef();
        Errno err = nfd.Vfsfd.Init(nfd, opts.Flags, rp.Credentials(), rp.Mount(), d.VFSDentry(), default);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = nfd.Vfsfd;
        return Errno.NOERRNO;
    }

    public override Errno StatFS(IContext ctx, VfsFilesystem fs, out Statfs statfs)
    {
        statfs = VfsFns.GenericStatFS(Linux.NSFS_MAGIC);
        return Errno.NOERRNO;
    }
}

/// <summary>A synthetic file for a namespace in /proc/[pid]/ns/* (Go namespaceFD).</summary>
internal sealed class NamespaceFD : FileDescriptionImpl
{
    public readonly FileDescription Vfsfd = new();
    private readonly Inode _inode;

    public NamespaceFD(Inode inode)
    {
        _inode = inode;
        InitLocks(inode.Locks);
    }

    public override Errno Ioctl(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result)
    {
        if (args[1].Uint() != Linux.NS_GET_NSTYPE)
        {
            return base.Ioctl(ctx, uio, sysno, args, out result);
        }
        // NS_GET_NSTYPE returns the clone flag of the namespace type and
        // ignores args[2].
        result = 0;
        switch (_inode.Namespace().Type())
        {
            case "cgroup":
                result = Linux.CLONE_NEWCGROUP;
                return Errno.NOERRNO;
            case "ipc":
                result = Linux.CLONE_NEWIPC;
                return Errno.NOERRNO;
            case "mnt":
                result = Linux.CLONE_NEWNS;
                return Errno.NOERRNO;
            case "net":
                result = Linux.CLONE_NEWNET;
                return Errno.NOERRNO;
            case "pid":
                result = Linux.CLONE_NEWPID;
                return Errno.NOERRNO;
            case "user":
                result = Linux.CLONE_NEWUSER;
                return Errno.NOERRNO;
            case "uts":
                result = Linux.CLONE_NEWUTS;
                return Errno.NOERRNO;
            default:
                return Errno.ENOTTY;
        }
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat) =>
        _inode.Stat(ctx, Vfsfd.VirtualDentry().Mount.Filesystem(), opts, out stat);

    public override Errno SetStat(IContext ctx, SetStatOptions opts) =>
        _inode.SetStat(ctx, Vfsfd.VirtualDentry().Mount.Filesystem(), Auth.CredentialsFromContext(ctx), opts);

    public override void Release(IContext ctx) => _inode.DecRef(ctx);
}
