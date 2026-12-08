// Port of pkg/sentry/vfs/namespace.go, mount_namespace_refs.go, and
// context.go.

using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Kernel.Auth;

namespace Gvx.Sentry.Vfs;

/// <summary>A Linux mount namespace (Go vfs.MountNamespace).</summary>
public sealed partial class MountNamespace : INamespace, IRefCounter
{
    /// <summary>The namespace ID.</summary>
    public readonly ulong ID;

    /// <summary>The reference counter, usually an nsfs inode.</summary>
    public ITryRefCounter Refs = null!;

    /// <summary>The user namespace that owns this namespace.</summary>
    public readonly UserNamespace Owner;

    private readonly VirtualFilesystem _vfs;

    // RootMount is the namespace's root mount. Protected by mountMu.
    internal Mount? RootMount;

    // Mountpoints counts the mounts at each dentry in the namespace.
    internal readonly Dictionary<Dentry, uint> Mountpoints = [];

    // Mounts is the number of mounts in the namespace.
    internal uint Mounts;

    // Pending is the number of mounts being added by an operation.
    internal uint Pending;

    internal readonly bool Anon;

    internal ulong OriginatorID;

    /// <summary>Notified when the mount table changes.</summary>
    public readonly DynamicBytesPoller Poller = new();

    internal MountNamespace(VirtualFilesystem vfs, UserNamespace owner, bool anon)
    {
        ID = (ulong)Interlocked.Increment(ref vfs.LastMountNamespaceID);
        _vfs = vfs;
        Owner = owner;
        Anon = anon;
    }

    internal bool CanMountNSFile(MountNamespace ns) => !ns.Anon && ID < ns.ID;

    /// <summary>Releases the namespace's mounts.</summary>
    public void Destroy(IContext ctx)
    {
        VirtualFilesystem vfs = _vfs;
        vfs.LockMounts();
        if (RootMount is not null)
        {
            vfs.UmountTreeLocked(RootMount, new UmountRecursiveOptions { DisconnectHierarchy = true });
        }
        vfs.UnlockMounts(ctx);
    }

    /// <summary>Returns "mnt".</summary>
    public string Type() => "mnt";

    /// <summary>The owner user namespace.</summary>
    public UserNamespace UserNamespace() => Owner;

    public void IncRef() => Refs.IncRef();

    public void DecRef(IContext ctx) => Refs.DecRef(ctx);

    public bool TryIncRef() => Refs.TryIncRef();

    /// <summary>Reports whether the namespace is anonymous (open_tree).</summary>
    public bool IsAnon() => Anon;

    /// <summary>Returns the namespace root with a reference, following mounts stacked on it.</summary>
    public VirtualDentry Root(IContext ctx)
    {
        if (RootMount is null)
        {
            return default;
        }
        VirtualFilesystem vfs = RootMount.Fs.VirtualFilesystem();
        var vd = new VirtualDentry(RootMount, RootMount.RootDentry);
        vd.IncRef();
        if (!vd.Dentry.IsMounted())
        {
            return vd;
        }
        Mount? m = vfs.GetMountAt(ctx, vd.Mount, vd.Dentry);
        if (m is null)
        {
            return vd;
        }
        vd.DecRef(ctx);
        vd = new VirtualDentry(m, m.RootDentry);
        vd.Dentry.IncRef();
        return vd;
    }

    internal Errno CheckMountCount(IContext ctx, Mount mnt)
    {
        ulong mountMax = (ulong)Volatile.Read(ref mnt.Vfs.MountMax);
        ulong cur = Mounts;
        if (cur > mountMax)
        {
            return Errno.ENOSPC;
        }
        ulong pending = Pending;
        if (cur + pending > mountMax)
        {
            return Errno.ENOSPC;
        }
        uint mnts = mnt.CountSubmountsLocked();
        if (cur + pending + mnts > mountMax)
        {
            return Errno.ENOSPC;
        }
        Pending += mnts;
        return Errno.NOERRNO;
    }

    internal bool AnonCanBeOperatedOn(MountNamespace by) => Anon && (OriginatorID == 0 || OriginatorID == by.ID);
}

/// <summary>Methods that Go defines on a possibly nil *MountNamespace.</summary>
public static class MountNamespaceExtensions
{
    /// <summary>Notifies pollers of a mount table change; a no-op on null.</summary>
    public static void Notify(this MountNamespace? mntns) => mntns?.Poller.Notify();
}

/// <summary>A Linux namespace (Go vfs.Namespace).</summary>
public interface INamespace
{
    string Type();

    void Destroy(IContext ctx);

    UserNamespace UserNamespace();
}

/// <summary>Filesystems whose dentries may represent namespaces (Go NamespaceFilesystem).</summary>
public interface INamespaceFilesystem
{
    INamespace? DentryNamespace(Dentry d);
}

/// <summary>Returns nsfs inodes for namespaces (Go NamespaceInodeGetter).</summary>
public interface INamespaceInodeGetter
{
    ITryRefCounter GetNamespaceInode(IContext ctx, INamespace ns);
}

/// <summary>The default reference counter of a MountNamespace without nsfs (Go namespaceDefaultRefs).</summary>
internal sealed class NamespaceDefaultRefs(MountNamespace owner) : ITryRefCounter, ICheckedObject
{
    private AtomicRefCount _refs;

    public void InitRefs() => _refs.InitRefs(this);

    public void IncRef() => _refs.IncRef(this);

    public bool TryIncRef() => _refs.TryIncRef(this);

    public void DecRef(IContext ctx)
    {
        if (_refs.DecRef(this))
        {
            owner.Destroy(ctx);
        }
    }

    public string RefType() => "vfs.MountNamespace";

    public string LeakMessage() => AtomicRefCount.LeakMessage(this, _refs.ReadRefs());

    public bool LogRefs() => false;
}

public sealed partial class VirtualFilesystem
{
    internal static MountNamespace? IsMountNSFile(VirtualDentry vd)
    {
        if (vd.Mount.Fs.Impl() is not INamespaceFilesystem nsfs)
        {
            return null;
        }
        return nsfs.DentryNamespace(vd.Dentry) as MountNamespace;
    }

    internal static bool MntNSLoop(IContext ctx, VirtualDentry vd)
    {
        MountNamespace? ns = IsMountNSFile(vd);
        if (ns is null)
        {
            return false;
        }
        MountNamespace? mntns = Vfs.MountNamespaceFromContext(ctx);
        if (mntns is null)
        {
            return false;
        }
        bool loop = !mntns.CanMountNSFile(ns);
        mntns.DecRef(ctx);
        return loop;
    }

    /// <summary>Creates a mount namespace whose root is a new filesystem of the named type.</summary>
    public Errno NewMountNamespace(IContext ctx, Credentials creds, string source, string fsTypeName, in MountOptions opts, INamespaceInodeGetter? nsfs, out MountNamespace? mntns)
    {
        mntns = null;
        RegisteredFilesystemType? rft = GetFilesystemType(fsTypeName);
        if (rft is null)
        {
            Log.Warningf($"Unknown filesystem type: {fsTypeName}");
            return Errno.ENODEV;
        }
        Errno err = rft.FsType.GetFilesystem(ctx, this, creds, source, opts.GetFilesystemOptions, out Filesystem? fs, out Dentry? root);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        mntns = NewMountNamespaceFrom(ctx, creds, fs!, root, opts, nsfs, false);
        return Errno.NOERRNO;
    }

    /// <summary>Creates a mount namespace rooted at a new Mount of fs. Consumes the references on fs and root.</summary>
    public MountNamespace NewMountNamespaceFrom(IContext ctx, Credentials creds, Filesystem fs, Dentry? root, in MountOptions opts, INamespaceInodeGetter? nsfs, bool anon)
    {
        var mntns = new MountNamespace(this, creds.UserNamespace, anon);
        if (nsfs is null)
        {
            var refs = new NamespaceDefaultRefs(mntns);
            refs.InitRefs();
            mntns.Refs = refs;
        }
        else
        {
            mntns.Refs = nsfs.GetNamespaceInode(ctx, mntns);
        }
        mntns.RootMount = new Mount(this, fs, root, mntns, opts);
        return mntns;
    }

    private void UpdateRootAndCWD(ref VirtualDentry root, ref VirtualDentry cwd, Mount src, Mount dst)
    {
        if (ReferenceEquals(root.MountOrNull, src))
        {
            DelayDecRef(root.Mount);
            root = new VirtualDentry(dst, root.DentryOrNull);
            dst.IncRef();
        }
        if (ReferenceEquals(cwd.MountOrNull, src))
        {
            DelayDecRef(cwd.Mount);
            cwd = new VirtualDentry(dst, cwd.DentryOrNull);
            dst.IncRef();
        }
    }

    /// <summary>
    /// Clones ns into a new namespace owned by uns, moving root and cwd to the
    /// clones of their mounts (CLONE_NEWNS).
    /// </summary>
    public Errno CloneMountNamespace(IContext ctx, UserNamespace uns, MountNamespace ns, ref VirtualDentry root, ref VirtualDentry cwd, INamespaceInodeGetter nsfs, out MountNamespace? result)
    {
        result = null;
        var newns = new MountNamespace(this, uns, false);
        newns.Refs = nsfs.GetNamespaceInode(ctx, newns);
        LockMounts();
        try
        {
            int cloneType = ReferenceEquals(ns.Owner, newns.Owner) ? 0 : SharedToFollowerClone;
            VirtualDentry r = root, c = cwd;
            Errno err = CloneMountTree(ctx, ns.RootMount!, ns.RootMount!.RootDentry, cloneType,
                (_, src, dst) => UpdateRootAndCWD(ref r, ref c, src, dst), out Mount? newRoot);
            root = r;
            cwd = c;
            if (err != Errno.NOERRNO)
            {
                newns.DecRef(ctx);
                return err;
            }
            newns.RootMount = newRoot;
            newRoot!.Ns = newns;
            CommitChildren(ctx, newRoot);
            if (!ReferenceEquals(ns.Owner, newns.Owner))
            {
                LockMountTree(newRoot);
            }
            result = newns;
            return Errno.NOERRNO;
        }
        finally
        {
            UnlockMounts(ctx);
        }
    }

    /// <summary>Clones the tree at fromVd into a new anonymous namespace (open_tree(OPEN_TREE_CLONE)).</summary>
    public Errno CloneTreeToAnonNS(IContext ctx, MountNamespace taskMountNs, VirtualDentry fromVd, INamespaceInodeGetter nsfs, bool recursive, out MountNamespace? result)
    {
        result = null;
        var newNs = new MountNamespace(this, taskMountNs.Owner, true);
        newNs.Refs = nsfs.GetNamespaceInode(ctx, newNs);
        bool cleanup = true;
        try
        {
            Mount fromMnt = fromVd.Mount;
            LockMounts();
            try
            {
                if (fromMnt.Ns is not null)
                {
                    newNs.OriginatorID = fromMnt.Ns.Anon ? fromMnt.Ns.OriginatorID : fromMnt.Ns.ID;
                }
                string fsName = fromMnt.Filesystem().FilesystemType().Name();
                if (fromMnt.Umounted)
                {
                    return Errno.EINVAL;
                }
                if (!ReferenceEquals(fromMnt.Ns, taskMountNs) && (fromMnt.Ns is null || !fromMnt.Ns.AnonCanBeOperatedOn(taskMountNs)) && fsName != NsfsName)
                {
                    return Errno.EINVAL;
                }
                if (!recursive && MountHasLockedChildren(fromMnt, fromVd))
                {
                    return Errno.EINVAL;
                }
                Errno err;
                Mount? newRoot;
                if (recursive)
                {
                    err = CloneMountTree(ctx, fromMnt, fromVd.Dentry, CopyMntNSFile, null, out newRoot);
                }
                else
                {
                    err = CloneMount(fromMnt, fromVd.Dentry, null, 0, out newRoot);
                }
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                newNs.RootMount = newRoot;
                newRoot!.Ns = newNs;
                CommitChildren(ctx, newRoot);
                cleanup = false;
                result = newNs;
                return Errno.NOERRNO;
            }
            finally
            {
                UnlockMounts(ctx);
            }
        }
        finally
        {
            if (cleanup)
            {
                newNs.DecRef(ctx);
            }
        }
    }
}

/// <summary>Context keys of package vfs (Go contextID).</summary>
public enum VfsContextID
{
    CtxMountNamespace,
    CtxRoot,
    CtxWorkingDirectory,
    CtxRestoreFilesystemFDMap,
}

public static partial class Vfs
{
    /// <summary>Boxed context keys, so lookups do not allocate.</summary>
    public static readonly object CtxMountNamespace = VfsContextID.CtxMountNamespace;

    /// <summary>The context key of the VFS root.</summary>
    public static readonly object CtxRoot = VfsContextID.CtxRoot;

    /// <summary>The context key of the working directory.</summary>
    public static readonly object CtxWorkingDirectory = VfsContextID.CtxWorkingDirectory;

    /// <summary>The context key of the restore FD map.</summary>
    public static readonly object CtxRestoreFilesystemFDMap = VfsContextID.CtxRestoreFilesystemFDMap;

    /// <summary>Returns the mount namespace of ctx with a reference, or null.</summary>
    public static MountNamespace? MountNamespaceFromContext(IContext ctx) => ctx.Value(CtxMountNamespace) as MountNamespace;

    /// <summary>Returns the VFS root of ctx with a reference, or an empty VirtualDentry.</summary>
    public static VirtualDentry RootFromContext(IContext ctx) => ctx.Value(CtxRoot) is VirtualDentry vd ? vd : default;

    /// <summary>Returns the working directory of ctx with a reference, or an empty VirtualDentry.</summary>
    public static VirtualDentry WorkingDirectoryFromContext(IContext ctx) => ctx.Value(CtxWorkingDirectory) is VirtualDentry vd ? vd : default;

    /// <summary>Returns ctx with mntns as its mount namespace. Lookups take a reference.</summary>
    public static IContext WithMountNamespace(IContext ctx, MountNamespace mntns) => new MountNamespaceContext(ctx, mntns);

    /// <summary>Returns ctx with root as its VFS root. Lookups take a reference.</summary>
    public static IContext WithRoot(IContext ctx, VirtualDentry root) => new RootContext(ctx, root);

    private sealed class MountNamespaceContext(IContext parent, MountNamespace mntns) : ContextWrapper(parent)
    {
        public override object? Value(object key)
        {
            if (Equals(key, CtxMountNamespace))
            {
                mntns.IncRef();
                return mntns;
            }
            return Parent.Value(key);
        }
    }

    private sealed class RootContext(IContext parent, VirtualDentry root) : ContextWrapper(parent)
    {
        public override object? Value(object key)
        {
            if (Equals(key, CtxRoot))
            {
                root.IncRef();
                return root;
            }
            if (Equals(key, CtxWorkingDirectory))
            {
                return default(VirtualDentry);
            }
            return Parent.Value(key);
        }
    }
}

/// <summary>A context that forwards blocking to a parent and overrides Value.</summary>
public abstract class ContextWrapper(IContext parent) : IContext
{
    /// <summary>The wrapped context.</summary>
    protected IContext Parent => parent;

    public abstract object? Value(object key);

    public void Interrupt() => parent.Interrupt();

    public bool Interrupted() => parent.Interrupted();

    public bool Killed() => parent.Killed();

    public bool BlockOn(Waiter.IWaitable w, Waiter.EventMask mask) => parent.BlockOn(w, mask);

    public Errno Block(Sync.Notification c) => parent.Block(c);

    public Errno BlockWithTimeout(Sync.Notification c, bool haveTimeout, long timeoutNs, out long remainingNs) =>
        parent.BlockWithTimeout(c, haveTimeout, timeoutNs, out remainingNs);

    public bool BlockWithTimeoutOn(Waiter.IWaitable w, Waiter.EventMask mask, long timeoutNs, out long remainingNs) =>
        parent.BlockWithTimeoutOn(w, mask, timeoutNs, out remainingNs);

    public void UninterruptibleSleepStart() => parent.UninterruptibleSleepStart();

    public void UninterruptibleSleepFinish() => parent.UninterruptibleSleepFinish();
}
