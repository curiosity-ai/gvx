// Port of pkg/sentry/fsimpl/mqfs: mqfs.go, registry.go, queue.go, root.go,
// and root_inode_refs.go. The filesystem backs POSIX message queues; each
// IPC namespace has one, behind its mq.Registry.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Fsimpl.Kernfs;
using Gvx.Sentry.Kernel.Auth;
using IpcContextID = Gvx.Sentry.Kernel.Ipc.ContextID;
using MqAccess = Gvx.Sentry.Kernel.Mq.AccessType;
using MqRegistry = Gvx.Sentry.Kernel.Mq.Registry;
using Gvx.Sentry.Kernel.Mq;
using Gvx.Sentry.Vfs;
using Gvx.Waiter;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using FileMode = Gvx.Abi.FileMode;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KFilesystem = Gvx.Sentry.Fsimpl.Kernfs.Filesystem;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using MqQueue = Gvx.Sentry.Kernel.Mq.Queue;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Mqfs;

/// <summary>Package constants of mqfs.</summary>
public static class Mqfs
{
    /// <summary>The user-visible filesystem name.</summary>
    public const string Name = "mqueue";

    internal const ulong MaxCachedDentries = 1000;
}

/// <summary>
/// The parts of kernel.IPCNamespace that mqfs needs (Go mqfs.ipcNamespace).
/// The context value under Ipc.IpcContextID.CtxIPCNamespace implements it.
/// </summary>
public interface IIpcNamespace
{
    /// <summary>The POSIX message queue registry, or null.</summary>
    MqRegistry? PosixQueues();

    /// <summary>Drops a reference on the namespace.</summary>
    void DecRef(IContext ctx);
}

/// <summary>The mqueue filesystem type (Go mqfs.FilesystemType).</summary>
public sealed partial class FilesystemType : IFilesystemType
{
    /// <inheritdoc/>
    public string Name() => Mqfs.Name;

    /// <inheritdoc/>
    public void Release(IContext ctx)
    {
    }

    /// <summary>
    /// Returns the filesystem and root of the IPC namespace of ctx. mqfs
    /// exists once per IPC namespace, so every mount shares it.
    /// </summary>
    public Errno GetFilesystem(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, string source, GetFilesystemOptions opts, out VfsFilesystem? fs, out VfsDentry? root)
    {
        if (ctx.Value(IpcContextID.CtxIPCNamespace) is not IIpcNamespace i)
        {
            throw new VfsException("mqfs.FilesystemType.GetFilesystem: ipc namespace doesn't exist", Errno.EINVAL);
        }
        try
        {
            MqRegistry registry = i.PosixQueues()
                ?? throw new VfsException("mqfs.FilesystemType.GetFilesystem: ipc namespace doesn't have a POSIX registry", Errno.EINVAL);
            var impl = (RegistryImpl)registry.Impl();
            impl.Fs.VFSFilesystem().IncRef();
            impl.Root.IncRef();
            fs = impl.Fs.VFSFilesystem();
            root = impl.Root.VFSDentry();
            return Errno.NOERRNO;
        }
        finally
        {
            i.DecRef(ctx);
        }
    }
}

internal sealed partial class MqFilesystem(uint devMinor) : KFilesystem
{
    public readonly uint DevMinor = devMinor;

    public override void Release(IContext ctx)
    {
        VFSFilesystem().VirtualFilesystem().PutAnonBlockDevMinor(DevMinor);
        base.Release(ctx);
    }

    public override string MountOptions() => "";

    /// <summary>Returns a new queue inode (Go filesystem.newQueueInode).</summary>
    public QueueInode NewQueueInode(IContext ctx, Credentials creds, MqQueue q, FileMode perm)
    {
        var inode = new QueueInode(q);
        inode.Init(ctx, creds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), q, perm);
        return inode;
    }

    /// <summary>Returns a new root inode (Go filesystem.newRootInode).</summary>
    public RootInode NewRootInode(IContext ctx, Credentials creds)
    {
        var inode = new RootInode();
        inode.InitAttrs(ctx, creds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), new FileMode((ushort)(Linux.ModeDirectory | Linux.ModeSticky | 0x1FF /* 0777 */)));
        inode.Children.Init(new OrderedChildrenOptions { Writable = true });
        inode.InitRefs();
        return inode;
    }
}

/// <summary>
/// Implements mq.RegistryImpl over the message queue filesystem (Go
/// mqfs.RegistryImpl). It is not thread-safe; the containing mq.Registry
/// serializes calls.
/// </summary>
public sealed partial class RegistryImpl : IRegistryImpl
{
    // The root dentry. The registry holds a reference until Destroy.
    internal readonly KDentry Root;
    internal readonly MqFilesystem Fs;
    private readonly Mount _mount;

    private RegistryImpl(KDentry root, MqFilesystem fs, Mount mount)
    {
        Root = root;
        Fs = fs;
        _mount = mount;
    }

    /// <summary>Returns a new RegistryImpl, which holds a reference on its root (Go NewRegistryImpl).</summary>
    public static Errno NewRegistryImpl(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, out RegistryImpl? impl)
    {
        impl = null;
        Errno err = vfsObj.GetAnonBlockDevMinor(out uint devMinor);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var fs = new MqFilesystem(devMinor) { MaxCachedDentries = Mqfs.MaxCachedDentries };
        fs.VFSFilesystem().Init(vfsObj, new FilesystemType(), fs);
        VfsFilesystem vfsfs = fs.VFSFilesystem();
        try
        {
            // The dentry starts with one reference, which moves to fs.
            var dentry = new KDentry();
            dentry.InitRoot(fs, fs.NewRootInode(ctx, creds));
            // NewDisconnectedMount takes references on dentry and vfsfs, which
            // move to the mount. vfsfs started with one; the finally drops it.
            Mount mount = vfsObj.NewDisconnectedMount(vfsfs, dentry.VFSDentry(), new MountOptions { LandlockUnnameable = true });
            impl = new RegistryImpl(dentry, fs, mount);
            return Errno.NOERRNO;
        }
        finally
        {
            vfsfs.DecRef(ctx);
        }
    }

    private RootInode RootInode() => (RootInode)Root.Inode();

    /// <inheritdoc/>
    public Errno Get(IContext ctx, string name, MqAccess access, bool block, uint flags, out FileDescription? fd, out bool exists)
    {
        fd = null;
        exists = false;
        if (RootInode().Lookup(ctx, ByteString.FromString(name).Span, out KInode? inode) != Errno.NOERRNO)
        {
            return Errno.NOERRNO;
        }
        var qInode = (QueueInode)inode!;
        Errno err = qInode.CheckPermissions(ctx, AuthPkg.CredentialsFromContext(ctx), Perm(access));
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = NewFD(ctx, qInode.Queue, qInode, access, block, flags, out fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        exists = true;
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno New(IContext ctx, string name, MqQueue q, MqAccess access, bool block, FileMode perm, uint flags, out FileDescription? fd)
    {
        fd = null;
        RootInode root = RootInode();
        QueueInode qInode = Fs.NewQueueInode(ctx, AuthPkg.CredentialsFromContext(ctx), q, perm);
        Errno err = root.Children.Insert(ByteString.FromString(name), qInode);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return NewFD(ctx, q, qInode, access, block, flags, out fd);
    }

    /// <inheritdoc/>
    public Errno Unlink(IContext ctx, string name)
    {
        Credentials creds = AuthPkg.CredentialsFromContext(ctx);
        RootInode root = RootInode();
        Errno err = root.CheckPermissions(ctx, creds, AccessTypes.MayWrite | AccessTypes.MayExec);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ByteString bname = ByteString.FromString(name);
        err = root.Lookup(ctx, bname.Span, out KInode? inode);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = VfsFns.CheckDeleteSticky(creds, root.Mode(), root.UID(), inode!.UID(), inode.GID());
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return root.Unlink(ctx, bname, inode);
        }
        finally
        {
            inode!.DecRef(ctx);
        }
    }

    /// <inheritdoc/>
    public void Destroy(IContext ctx)
    {
        Root.DecRef(ctx);
        _mount.DecRef(ctx);
    }

    // Returns a new file description for q through inode.
    private Errno NewFD(IContext ctx, MqQueue q, QueueInode inode, MqAccess access, bool block, uint flags, out FileDescription? fd)
    {
        fd = null;
        Credentials creds = AuthPkg.CredentialsFromContext(ctx);
        // Landlock does not check access to queues opened by name, so a task
        // restricted by Landlock may not open them.
        if (creds.LandlockDomain is not null)
        {
            return Errno.EACCES;
        }
        Errno err = Views.NewView(q, access, block, out IView? view);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var dentry = new KDentry();
        dentry.Init(Fs, inode);
        try
        {
            var qfd = new QueueFD(view!);
            err = qfd.Init(_mount, dentry, inode.Queue, inode.Locks(), flags, creds);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            fd = qfd.Vfsfd;
            return Errno.NOERRNO;
        }
        finally
        {
            dentry.DecRef(ctx);
        }
    }

    // Returns the permissions that access needs.
    private static AccessTypes Perm(MqAccess access) => access switch
    {
        MqAccess.ReadWrite => AccessTypes.MayRead | AccessTypes.MayWrite,
        MqAccess.WriteOnly => AccessTypes.MayWrite,
        MqAccess.ReadOnly => AccessTypes.MayRead,
        _ => 0, // Cannot happen; see NewView.
    };
}

/// <summary>The inode of a message queue, /dev/mqueue/[name] (Go mqfs.queueInode).</summary>
internal sealed class QueueInode(MqQueue queue) : DynamicBytesFile
{
    /// <summary>The queue behind this inode.</summary>
    public readonly MqQueue Queue = queue;

    /// <summary>
    /// Keeps dentries of queues: inodes that the root returns exist in the
    /// filesystem and name queues, so they are not temporary.
    /// </summary>
    public override bool Keep() => true;
}

/// <summary>
/// A file description of a message queue (Go mqfs.queueFD). It reads like a
/// DynamicBytesFD and adds the queue's readiness and close behavior.
/// </summary>
internal sealed class QueueFD(IView queue) : DynamicBytesFileDescriptionImpl
{
    public readonly FileDescription Vfsfd = new();
    private KInode _inode = null!;

    // A view into the queue behind this fd.
    private readonly IView _queue = queue;

    public Errno Init(Mount m, KDentry d, IDynamicBytesSource data, FileLocks locks, uint flags, Credentials creds)
    {
        InitLocks(locks);
        Errno err = Vfsfd.Init(this, flags, creds, m, d.VFSDentry(), new FileDescriptionOptions());
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        _inode = d.Inode();
        Init(Vfsfd, data);
        return Errno.NOERRNO;
    }

    public override void Release(IContext ctx)
    {
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat) =>
        _inode.Stat(ctx, Vfsfd.VirtualDentry().Mount.Filesystem(), opts, out stat);

    /// <summary>DynamicBytesFiles are immutable.</summary>
    public override Errno SetStat(IContext ctx, SetStatOptions opts) => Errno.EPERM;

    /// <summary>Drops the caller's notification registration, as ipc/mqueue.c:mqueue_flush_file does.</summary>
    public override Errno OnClose(IContext ctx)
    {
        _queue.Flush(ctx);
        return Errno.NOERRNO;
    }

    /// <summary>The readiness of the queue, as ipc/mqueue.c:mqueue_poll_file reports it.</summary>
    public override EventMask Readiness(EventMask mask) => _queue.Readiness(mask);

    public override Errno EventRegister(Entry e) => _queue.EventRegister(e);

    public override void EventUnregister(Entry e) => _queue.EventUnregister(e);

    public override bool Epollable() => true;
}

/// <summary>The inode of the root directory, /dev/mqueue (Go mqfs.rootInode).</summary>
internal sealed partial class RootInode : OrderedChildrenInode, ICheckedObject
{
    private AtomicRefCount _refs;
    private readonly FileLocks _locks = new();

    public void InitRefs() => _refs.InitRefs(this);

    public long ReadRefs() => _refs.ReadRefs();

    public override void IncRef() => _refs.IncRef(this);

    public override bool TryIncRef() => _refs.TryIncRef(this);

    public override void DecRef(IContext ctx)
    {
        if (_refs.DecRef(this))
        {
            Children.Destroy(ctx);
        }
    }

    public override bool Anonymous() => true;

    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        Errno err = GenericDirectoryFD.NewGenericDirectoryFD(rp.Mount(), d, rp.Credentials(), Children, _locks, opts,
            new GenericDirectoryFDOptions { SeekEnd = SeekEndConfig.SeekEndZero }, out GenericDirectoryFD? gfd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = gfd!.VFSFileDescription();
        return Errno.NOERRNO;
    }

    /// <summary>Queues may be unlinked but not renamed.</summary>
    public override Errno Rename(IContext ctx, ByteString oldname, ByteString newname, KInode child, KInode dstDir) => Errno.EPERM;

    /// <summary>The root's attributes cannot change.</summary>
    public override Errno SetStat(IContext ctx, VfsFilesystem fs, Credentials creds, SetStatOptions opts) => Errno.EPERM;

    public override Errno StatFS(IContext ctx, VfsFilesystem fs, out Statfs statfs)
    {
        statfs = VfsFns.GenericStatFS(Linux.MQUEUE_MAGIC);
        return Errno.NOERRNO;
    }

    public string RefType() => "mqfs.rootInode";

    public string LeakMessage() => AtomicRefCount.LeakMessage(this, _refs.ReadRefs());

    public bool LogRefs() => false;
}
