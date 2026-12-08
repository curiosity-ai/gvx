// Port of pkg/sentry/vfs/mount.go (Mount and its methods), mount_ring.go,
// mount_list.go, and mount_unsafe.go (mount keys).
//
// Go keeps Mount.children in a map whose iteration order is random. The port
// keeps insertion order. Go callers whose results depend on that order are
// noted in docs/port/divergences.md.

using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Ilist;
using Gvx.Refs;
using Gvx.Sentry.Kernel.Auth;
using FileMode = Gvx.Abi.FileMode;

namespace Gvx.Sentry.Vfs;

/// <summary>Options for creating a Mount (Go vfs.MountOptions).</summary>
public struct MountOptions
{
    public MountFlags Flags;
    public bool ReadOnly;
    public GetFilesystemOptions GetFilesystemOptions;
    public bool Locked;
    public bool Internal;
    public bool LandlockUnnameable;
    internal bool LockReadOnly;
}

/// <summary>Flags that a less privileged mount namespace cannot clear (Go mountLockFlags).</summary>
internal struct MountLockFlags
{
    public bool ReadOnly;
    public bool NoExec;
    public bool NoDev;
    public bool NoSUID;
}

/// <summary>Links Mounts into a leader's follower list.</summary>
internal struct FollowerLinker : ILinker<Mount>
{
    public static ref Entry<Mount> Links(Mount elem) => ref elem.FollowerEntry;
}

/// <summary>
/// A replacement of a Dentry (Mount.Key.Point) from one Filesystem
/// (Mount.Key.Parent.Fs) with a Dentry (Root) from another (Fs)
/// (Go vfs.Mount).
/// </summary>
public sealed partial class Mount : IRefCounter, ICheckedObject
{
    internal readonly VirtualFilesystem Vfs;
    internal readonly Filesystem Fs;
    internal readonly Dentry? RootDentry;

    /// <summary>The mount ID, immutable.</summary>
    public readonly ulong ID;

    // Flags is protected by VirtualFilesystem.mountMu.
    internal MountFlags Flags;

    // The key: parent mount and mount point, read with Volatile.
    private Mount? _parent;
    private Dentry? _point;

    internal MountNamespace? Ns;

    // The reference count. The MSB is set when the mount was eagerly
    // umounted, which blocks TryIncMountedRef.
    internal long RefCount;

    internal Dictionary<Mount, byte>? Children;

    internal bool IsShared;

    // The peer group ring.
    internal Mount SharedNext;
    internal Mount SharedPrev;

    internal Ilist.List<Mount, FollowerLinker> FollowerList;
    internal Entry<Mount> FollowerEntry;

    internal Mount? Leader;
    internal uint GroupID;
    internal bool Umounted;
    internal bool Locked;
    internal readonly bool Internal;
    internal readonly bool LandlockUnnameable;
    internal MountLockFlags LockedFlags;

    // Writers is negative when the mount is read-only.
    private long _writers;

    internal Mount(VirtualFilesystem vfs, Filesystem fs, Dentry? root, MountNamespace? mntns, in MountOptions opts)
    {
        ID = (ulong)Interlocked.Increment(ref vfs.LastMountID);
        Flags = opts.Flags;
        Vfs = vfs;
        Fs = fs;
        RootDentry = root;
        Ns = mntns;
        Locked = opts.Locked;
        Internal = opts.Internal;
        IsShared = false;
        RefCount = 1;
        LandlockUnnameable = opts.LandlockUnnameable;
        if (opts.ReadOnly)
        {
            SetReadOnlyLocked(true);
        }
        if (opts.LockReadOnly)
        {
            LockedFlags.ReadOnly = true;
        }
        SharedNext = this;
        SharedPrev = this;
        Refs.Refs.Register(this);
    }

    // mount_unsafe.go: the key.

    internal Mount? ParentRaw => Volatile.Read(ref _parent);

    internal Dentry? PointRaw => Volatile.Read(ref _point);

    internal Mount? Parent() => Volatile.Read(ref _parent);

    internal Dentry Point() => Volatile.Read(ref _point)!;

    internal VirtualDentry GetKey() => new(Parent(), Volatile.Read(ref _point));

    internal void SetKey(VirtualDentry vd)
    {
        Volatile.Write(ref _parent, vd.MountOrNull);
        Volatile.Write(ref _point, vd.DentryOrNull);
    }

    // mount_ring.go: the peer group ring.

    internal void SharedAdd(Mount m)
    {
        Mount next = SharedNext;
        next.SharedPrev = m;
        m.SharedNext = next;
        m.SharedPrev = this;
        SharedNext = m;
    }

    internal void SharedRemove()
    {
        Mount next = SharedNext, prev = SharedPrev;
        next.SharedPrev = prev;
        prev.SharedNext = next;
        SharedNext = this;
        SharedPrev = this;
    }

    internal bool SharedEmpty() => ReferenceEquals(SharedNext, this);

    /// <summary>Returns a copy of the mount's options.</summary>
    public MountOptions Options()
    {
        Vfs.LockMounts();
        try
        {
            return new MountOptions { Flags = Flags, ReadOnly = ReadOnlyLocked() };
        }
        finally
        {
            Vfs.UnlockMounts(Context.Background());
        }
    }

    internal bool CanChangeLockedFlags(in MountOptions opts)
    {
        MountLockFlags l = LockedFlags;
        if (l.ReadOnly && !opts.ReadOnly)
        {
            return false;
        }
        if (l.NoExec && !opts.Flags.NoExec)
        {
            return false;
        }
        if (l.NoDev && !opts.Flags.NoDev)
        {
            return false;
        }
        return !(l.NoSUID && !opts.Flags.NoSUID);
    }

    internal Errno SetMountOptions(in MountOptions opts)
    {
        Errno err = SetReadOnlyLocked(opts.ReadOnly);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Flags = opts.Flags;
        return Errno.NOERRNO;
    }

    /// <summary>Returns the ST_* flags of the mount (Go MountFlags).</summary>
    public ulong MountFlags()
    {
        Vfs.LockMounts();
        try
        {
            ulong flags = 0;
            if (Flags.NoExec)
            {
                flags |= Linux.ST_NOEXEC;
            }
            if (Flags.NoATime)
            {
                flags |= Linux.ST_NOATIME;
            }
            if (Flags.NoDev)
            {
                flags |= Linux.ST_NODEV;
            }
            if (Flags.NoSUID)
            {
                flags |= Linux.ST_NOSUID;
            }
            if (ReadOnlyLocked())
            {
                flags |= Linux.ST_RDONLY;
            }
            return flags;
        }
        finally
        {
            Vfs.UnlockMounts(Context.Background());
        }
    }

    internal bool IsFollower() => Leader is not null;

    internal bool NeverConnected() => Ns is null;

    internal Mount? CoveringMount()
    {
        if (Children is null || Children.Count != 1)
        {
            return null;
        }
        Mount child = Children.Keys.First();
        return ReferenceEquals(child.Point(), RootDentry) ? child : null;
    }

    internal bool TryIncMountedRef()
    {
        while (true)
        {
            long r = Volatile.Read(ref RefCount);
            if (r <= 0)
            {
                return false;
            }
            if (Interlocked.CompareExchange(ref RefCount, r + 1, r) == r)
            {
                return true;
            }
        }
    }

    /// <summary>Takes a reference.</summary>
    public void IncRef() => Interlocked.Increment(ref RefCount);

    /// <summary>Drops a reference. The last one destroys the mount.</summary>
    public void DecRef(IContext ctx)
    {
        long r = Interlocked.Decrement(ref RefCount);
        if ((r & long.MaxValue) == 0)
        {
            Refs.Refs.Unregister(this);
            Destroy(ctx);
        }
    }

    private void Destroy(IContext ctx)
    {
        Vfs.LockMounts();
        try
        {
            if (Parent() is not null)
            {
                Vfs.Mounts.Seq.BeginWrite();
                VirtualDentry vd = Vfs.DisconnectLocked(this);
                if (vd.Ok())
                {
                    Vfs.DelayDecRef(vd);
                }
                Vfs.Mounts.Seq.EndWrite();
            }
            if (Children is { Count: > 0 })
            {
                Vfs.Mounts.Seq.BeginWrite();
                foreach (Mount child in Children.Keys)
                {
                    VirtualDentry childKey = Vfs.DisconnectLocked(child);
                    Vfs.DelayDecRef(childKey.Dentry);
                    Vfs.DelayDecRef(child);
                }
                Vfs.Mounts.Seq.EndWrite();
            }
            if (RootDentry is not null)
            {
                Vfs.DelayDecRef(RootDentry);
            }
            Vfs.DelayDecRef(Fs);
        }
        finally
        {
            Vfs.UnlockMounts(ctx);
        }
    }

    public string RefType() => "vfs.Mount";

    public string LeakMessage() => $"[vfs.Mount {Refs.Refs.Ptr(this)}] reference count of {Volatile.Read(ref RefCount)} instead of 0";

    public bool LogRefs() => false;

    /// <summary>Begins a write; fails with EROFS on a read-only mount.</summary>
    public Errno CheckBeginWrite()
    {
        if (Interlocked.Increment(ref _writers) < 0)
        {
            Interlocked.Decrement(ref _writers);
            return Errno.EROFS;
        }
        return Errno.NOERRNO;
    }

    /// <summary>Ends a write begun by CheckBeginWrite.</summary>
    public void EndWrite() => Interlocked.Decrement(ref _writers);

    internal Errno SetReadOnlyLocked(bool ro)
    {
        bool oldRO = Volatile.Read(ref _writers) < 0;
        if (oldRO == ro)
        {
            return Errno.NOERRNO;
        }
        if (ro)
        {
            return Interlocked.CompareExchange(ref _writers, long.MinValue, 0) == 0 ? Errno.NOERRNO : Errno.EBUSY;
        }
        Interlocked.Add(ref _writers, long.MinValue);
        return Errno.NOERRNO;
    }

    /// <summary>Reports whether the mount is read-only.</summary>
    public bool ReadOnly()
    {
        Vfs.LockMounts();
        try
        {
            return Volatile.Read(ref _writers) < 0;
        }
        finally
        {
            Vfs.UnlockMounts(Context.Background());
        }
    }

    /// <summary>Reports whether the mount is read-only. Requires mountMu.</summary>
    public bool ReadOnlyLocked() => Volatile.Read(ref _writers) < 0;

    /// <summary>The mounted filesystem.</summary>
    public Filesystem Filesystem() => Fs;

    /// <summary>The root dentry of the mount.</summary>
    public Dentry Root() => RootDentry!;

    internal List<Mount> SubmountsLocked()
    {
        var mounts = new List<Mount>();
        AppendSubmounts(mounts);
        return mounts;
    }

    private void AppendSubmounts(List<Mount> mounts)
    {
        mounts.Add(this);
        if (Children is not null)
        {
            foreach (Mount m in Children.Keys)
            {
                m.AppendSubmounts(mounts);
            }
        }
    }

    internal uint CountSubmountsLocked()
    {
        uint n = 1;
        if (Children is not null)
        {
            foreach (Mount m in Children.Keys)
            {
                n += m.CountSubmountsLocked();
            }
        }
        return n;
    }

    /// <summary>Reports whether Landlock rules may name the mount.</summary>
    public bool LandlockNameable() => !Internal && !LandlockUnnameable;

    /// <summary>Reports whether the mount is internal.</summary>
    public bool IsInternal() => Internal;

    internal void AddChild(Mount m) => (Children ??= []).TryAdd(m, 0);
}

/// <summary>Dentries that report whether they hide anything when mounted over (Go MountVisibilityDentry).</summary>
public interface IMountVisibilityDentry
{
    bool IsFilesystemRoot();

    bool IsEmptyDir();
}

/// <summary>Options for umountTreeLocked (Go umountRecursiveOptions).</summary>
internal struct UmountRecursiveOptions
{
    public bool Eager;
    public bool DisconnectHierarchy;
    public bool Propagate;
}

public sealed partial class VirtualFilesystem
{
    /// <summary>The default maximum number of mounts in a mount namespace.</summary>
    public const int DefaultMountMax = 10000;

    private const string NsfsName = "nsfs";
    private const string CgroupFsName = "cgroup";
    private const string Cgroup2FsName = "cgroup2";
    private const string ProcFsName = "proc";
    private const string SysFsName = "sysfs";

    internal bool ValidInMountNS(IContext ctx, Mount mnt)
    {
        MountNamespace? mntns = Vfs.MountNamespaceFromContext(ctx);
        if (mntns is not null)
        {
            DelayDecRef(mntns);
            return ReferenceEquals(mnt.Ns, mntns) && !mnt.Umounted;
        }
        return false;
    }

    /// <summary>Creates a Filesystem of the named type (Go NewFilesystem).</summary>
    public Errno NewFilesystem(IContext ctx, Credentials creds, string source, string fsTypeName, in MountOptions opts, out Filesystem? fs, out Dentry? root)
    {
        fs = null;
        root = null;
        RegisteredFilesystemType? rft = GetFilesystemType(fsTypeName);
        if (rft is null)
        {
            return Errno.ENODEV;
        }
        if (!opts.GetFilesystemOptions.InternalMount && !rft.Opts.AllowUserMount)
        {
            return Errno.ENODEV;
        }
        return rft.FsType.GetFilesystem(ctx, this, creds, source, opts.GetFilesystemOptions, out fs, out root);
    }

    /// <summary>Returns a Mount of fs that is not connected to any namespace. Takes references on fs and root.</summary>
    public Mount NewDisconnectedMount(Filesystem fs, Dentry? root, in MountOptions opts)
    {
        fs.IncRef();
        root?.IncRef();
        return new Mount(this, fs, root, null, opts);
    }

    /// <summary>Creates a filesystem and returns a disconnected Mount of it.</summary>
    public Errno MountDisconnected(IContext ctx, Credentials creds, string source, string fsTypeName, in MountOptions opts, out Mount? mnt)
    {
        mnt = null;
        Errno err = NewFilesystem(ctx, creds, source, fsTypeName, opts, out Filesystem? fs, out Dentry? root);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        mnt = new Mount(this, fs!, root, null, opts);
        return Errno.NOERRNO;
    }

    // attachTreeLocked attaches mnt at mp. mp.Dentry.Mu must be locked; the
    // reference on mp is consumed.
    private Errno AttachTreeLocked(IContext ctx, Mount mnt, VirtualDentry mp, bool tryMove)
    {
        bool cleanupNeeded = true;
        try
        {
            if (mp.Mount.NeverConnected())
            {
                return Errno.EINVAL;
            }
            try
            {
                Errno err = mp.Mount.Ns!.CheckMountCount(ctx, mnt);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                Dictionary<Mount, byte>? propMnts = null;
                if (mp.Mount.IsShared)
                {
                    err = AllocMountGroupIDs(mnt, true);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    err = DoPropagation(ctx, mnt, mp, out propMnts);
                    if (err != Errno.NOERRNO)
                    {
                        foreach (Mount pmnt in propMnts!.Keys)
                        {
                            if (!pmnt.Parent()!.NeverConnected())
                            {
                                pmnt.Parent()!.Ns!.Pending -= pmnt.CountSubmountsLocked();
                            }
                            AbortUncommitedMount(ctx, pmnt);
                        }
                        return err;
                    }
                }
                cleanupNeeded = false;
                if (mp.Mount.IsShared)
                {
                    foreach (Mount m in mnt.SubmountsLocked())
                    {
                        m.IsShared = true;
                    }
                }
                Mounts.Seq.BeginWrite();
                if (tryMove)
                {
                    if (mnt.Parent() is not null)
                    {
                        VirtualDentry oldMp = DisconnectLocked(mnt);
                        DelayDecRef(oldMp);
                        DelayDecRef(mnt);
                    }
                    else if (mnt.Ns is { Anon: true } && ReferenceEquals(mnt.Ns.RootMount, mnt))
                    {
                        mnt.Ns.RootMount = null;
                        DelayDecRef(mnt);
                    }
                    MigrateChildrenNs(mnt, mp.Mount.Ns);
                }
                ConnectLocked(mnt, mp, mp.Mount.Ns);
                Mounts.Seq.EndWrite();
                mp.Dentry.Mu.Exit();
                CommitChildren(ctx, mnt);

                UserNamespace? owner = null;
                MountNamespace? ctxNs = Vfs.MountNamespaceFromContext(ctx);
                if (ctxNs is not null)
                {
                    owner = ctxNs.Owner;
                    ctxNs.DecRef(ctx);
                }
                var notifiedNS = new HashSet<MountNamespace> { mp.Mount.Ns };
                mp.Mount.Ns.Notify();
                if (propMnts is not null)
                {
                    foreach (Mount pmnt in propMnts.Keys)
                    {
                        CommitMount(ctx, pmnt);
                        if (!ReferenceEquals(pmnt.Parent()!.Ns!.Owner, owner))
                        {
                            LockMountTree(pmnt);
                        }
                        pmnt.Locked = false;
                        if (notifiedNS.Add(pmnt.Parent()!.Ns!))
                        {
                            pmnt.Parent()!.Ns!.Notify();
                        }
                    }
                }
                return Errno.NOERRNO;
            }
            finally
            {
                mp.Mount.Ns!.Pending = 0;
            }
        }
        finally
        {
            if (cleanupNeeded)
            {
                CleanupGroupIDs(mnt.SubmountsLocked());
                mp.Dentry.Mu.Exit();
                DelayDecRef(mp);
            }
        }
    }

    private static void LockMountTree(Mount mnt)
    {
        foreach (Mount m in mnt.SubmountsLocked())
        {
            m.LockedFlags.ReadOnly = m.LockedFlags.ReadOnly || m.ReadOnlyLocked();
            m.LockedFlags.NoExec = m.LockedFlags.NoExec || m.Flags.NoExec;
            m.LockedFlags.NoDev = m.LockedFlags.NoDev || m.Flags.NoDev;
            m.LockedFlags.NoSUID = m.LockedFlags.NoSUID || m.Flags.NoSUID;
            m.Locked = true;
        }
    }

    private static bool MountHasLockedChildren(Mount mnt, VirtualDentry vd)
    {
        if (mnt.Children is null)
        {
            return false;
        }
        foreach (Mount child in mnt.Children.Keys)
        {
            VirtualDentry mp = child.GetKey();
            if (!mp.Mount.Fs.Impl().IsDescendant(vd, mp))
            {
                continue;
            }
            if (child.Locked)
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Checks that vd may be cloned with open_tree(OPEN_TREE_CLONE).</summary>
    public Errno CheckClonePrivateMount(IContext ctx, Credentials creds, VirtualDentry vd)
    {
        LockMounts();
        try
        {
            Mount mnt = vd.Mount;
            if (!ValidInMountNS(ctx, mnt) && (mnt.Umounted || mnt.Ns is null || !mnt.Ns.Anon || !ReferenceEquals(mnt, mnt.Ns.RootMount)))
            {
                return Errno.EINVAL;
            }
            if (!creds.HasCapabilityIn(new Capability(Linux.CAP_SYS_ADMIN), mnt.Ns!.Owner))
            {
                return Errno.EPERM;
            }
            return MountHasLockedChildren(mnt, vd) ? Errno.EINVAL : Errno.NOERRNO;
        }
        finally
        {
            UnlockMounts(ctx);
        }
    }

    /// <summary>Connects mnt at the path target.</summary>
    public Errno ConnectMountAt(IContext ctx, Credentials creds, Mount mnt, ref PathOperation target)
    {
        var getOpts = new GetDentryOptions();
        Errno err = GetDentryAt(ctx, creds, ref target, getOpts, out VirtualDentry vd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        LockMounts();
        try
        {
            err = LockMountpoint(vd, out VirtualDentry mp);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (mp.Mount.NeverConnected() || mp.Mount.Umounted)
            {
                mp.Dentry.Mu.Exit();
                DelayDecRef(mp);
                return Errno.EINVAL;
            }
            if (ReferenceEquals(mp.Dentry, mnt.RootDentry))
            {
                mp.Dentry.Mu.Exit();
                DelayDecRef(mp);
                return Errno.EBUSY;
            }
            return AttachTreeLocked(ctx, mnt, mp, false);
        }
        finally
        {
            UnlockMounts(ctx);
        }
    }

    /// <summary>Moves the mount at source to target (move_mount(2)).</summary>
    public Errno MoveMountAt(IContext ctx, Credentials creds, MountNamespace taskMountNs, ref PathOperation source, ref PathOperation target)
    {
        Errno err = GetDentryAt(ctx, creds, ref source, default, out VirtualDentry sourceVd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            Mount sourceMnt = sourceVd.Mount;
            if (!ReferenceEquals(sourceVd.Dentry, sourceMnt.RootDentry))
            {
                return Errno.EINVAL;
            }
            var spop = new PathOperation { Root = sourceVd, Start = sourceVd };
            err = StatAt(ctx, creds, ref spop, new StatOptions { Mask = Linux.STATX_MODE }, out Statx sourceStat);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = GetDentryAt(ctx, creds, ref target, default, out VirtualDentry targetVd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            bool targetCleanup = true;
            try
            {
                var tpop = new PathOperation { Root = targetVd, Start = targetVd };
                err = StatAt(ctx, creds, ref tpop, new StatOptions { Mask = Linux.STATX_MODE }, out Statx targetStat);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (new FileMode(sourceStat.Mode).IsDir() != new FileMode(targetStat.Mode).IsDir())
                {
                    return Errno.EINVAL;
                }
                LockMounts();
                try
                {
                    targetCleanup = false;
                    err = LockMountpoint(targetVd, out VirtualDentry mp);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    bool mpCleanup = true;
                    try
                    {
                        if (ValidInMountNS(ctx, sourceMnt))
                        {
                            if (sourceMnt.Locked || sourceMnt.Parent() is null || sourceMnt.Parent()!.IsShared)
                            {
                                return Errno.EINVAL;
                            }
                            if (!ValidInMountNS(ctx, mp.Mount))
                            {
                                return Errno.EINVAL;
                            }
                        }
                        else
                        {
                            if (sourceMnt.Umounted || sourceMnt.Ns is null || !sourceMnt.Ns.Anon || !ReferenceEquals(sourceMnt, sourceMnt.Ns.RootMount))
                            {
                                return Errno.EINVAL;
                            }
                            if (ReferenceEquals(sourceMnt.Ns, mp.Mount.Ns) || mp.Mount.Ns is null)
                            {
                                return Errno.EINVAL;
                            }
                            if (!ValidInMountNS(ctx, mp.Mount))
                            {
                                if (mp.Mount.Umounted || !mp.Mount.Ns.AnonCanBeOperatedOn(taskMountNs))
                                {
                                    return Errno.EINVAL;
                                }
                            }
                        }
                        for (Mount? p = mp.Mount; p is not null; p = p.Parent())
                        {
                            if (ReferenceEquals(p, sourceMnt))
                            {
                                return Errno.ELOOP;
                            }
                        }
                        mpCleanup = false;
                        return AttachTreeLocked(ctx, sourceVd.Mount, mp, tryMove: true);
                    }
                    finally
                    {
                        if (mpCleanup)
                        {
                            mp.Dentry.Mu.Exit();
                            DelayDecRef(mp);
                        }
                    }
                }
                finally
                {
                    UnlockMounts(ctx);
                }
            }
            finally
            {
                if (targetCleanup)
                {
                    targetVd.DecRef(ctx);
                }
            }
        }
        finally
        {
            sourceVd.DecRef(ctx);
        }
    }

    // LockMountpoint locks the top of the mount stack at vd, consuming the
    // reference on vd and returning one on the result.
    private Errno LockMountpoint(VirtualDentry vd, out VirtualDentry result)
    {
        vd.Dentry.Mu.Enter();
        while (true)
        {
            if (vd.Mount.Umounted || vd.Dentry.Dead)
            {
                vd.Dentry.Mu.Exit();
                DelayDecRef(vd);
                result = default;
                return Errno.ENOENT;
            }
            if (!vd.Dentry.IsMounted())
            {
                break;
            }
            Mount? nextmnt = Mounts.Lookup(vd.Mount, vd.Dentry);
            if (nextmnt is null || !nextmnt.TryIncMountedRef())
            {
                break;
            }
            nextmnt.RootDentry!.IncRef();
            vd.Dentry.Mu.Exit();
            DelayDecRef(vd);
            vd = new VirtualDentry(nextmnt, nextmnt.RootDentry);
            vd.Dentry.Mu.Enter();
        }
        result = vd;
        return Errno.NOERRNO;
    }

    /// <summary>Returns a new Mount that shares mnt's filesystem, rooted at root.</summary>
    public Errno CloneMountAt(Mount mnt, Dentry root, MountOptions? mopts, out Mount? clone)
    {
        LockMounts();
        try
        {
            return CloneMount(mnt, root, mopts, MakeSharedClone, out clone);
        }
        finally
        {
            UnlockMounts(Context.Background());
        }
    }

    private Errno CloneMount(Mount mnt, Dentry? root, MountOptions? mopts, int cloneType, out Mount? result)
    {
        MountOptions opts = mopts ?? new MountOptions { Flags = mnt.Flags, ReadOnly = mnt.ReadOnlyLocked() };
        if (opts.Internal || opts.LandlockUnnameable)
        {
            opts.Internal = false;
            opts.LandlockUnnameable = false;
        }
        Mount clone = NewDisconnectedMount(mnt.Fs, root, opts);
        clone.GroupID = (cloneType & (MakeFollowerClone | MakePrivateClone | SharedToFollowerClone)) != 0 ? 0 : mnt.GroupID;
        if ((cloneType & MakeSharedClone) != 0 && clone.GroupID == 0)
        {
            Errno err = AllocateGroupID(clone);
            if (err != Errno.NOERRNO)
            {
                DelayDecRef(clone);
                result = null;
                return err;
            }
        }
        clone.IsShared = mnt.IsShared;
        clone.Locked = mnt.Locked;
        clone.LockedFlags = mnt.LockedFlags;
        if ((cloneType & MakeFollowerClone) != 0 || ((cloneType & SharedToFollowerClone) != 0 && mnt.IsShared))
        {
            mnt.FollowerList.PushFront(clone);
            clone.Leader = mnt;
            clone.IsShared = false;
        }
        else if ((cloneType & MakePrivateClone) == 0)
        {
            if ((cloneType & MakeSharedClone) != 0 || mnt.IsShared)
            {
                mnt.SharedAdd(clone);
            }
            if (mnt.IsFollower())
            {
                mnt.Leader!.FollowerList.InsertAfter(mnt, clone);
            }
            clone.Leader = mnt.Leader;
        }
        else
        {
            clone.IsShared = false;
        }
        if ((cloneType & MakeSharedClone) != 0)
        {
            clone.IsShared = true;
        }
        result = clone;
        return Errno.NOERRNO;
    }

    private Errno CloneMountTree(IContext ctx, Mount mnt, Dentry? root, int cloneType, Action<IContext, Mount, Mount>? cloneFunc, out Mount? result)
    {
        result = null;
        MountNamespace? ctxNS = null;
        if ((cloneType & CopyMntNSFile) == 0)
        {
            if (IsMountNSFile(new VirtualDentry(mnt, root)) is not null)
            {
                return Errno.EINVAL;
            }
        }
        else if ((ctxNS = Vfs.MountNamespaceFromContext(ctx)) is not null)
        {
            DelayDecRef(ctxNS);
        }
        Errno err = CloneMount(mnt, root, null, cloneType, out Mount? clone);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        cloneFunc?.Invoke(ctx, mnt, clone!);
        var queue = new List<(Mount Prev, Mount Parent)> { (mnt, clone!) };
        while (queue.Count != 0)
        {
            var p = queue[^1];
            queue.RemoveAt(queue.Count - 1);
            if (p.Prev.Children is null)
            {
                continue;
            }
            foreach (Mount c in p.Prev.Children.Keys)
            {
                if (c.Umounted)
                {
                    continue;
                }
                VirtualDentry cmp = c.GetKey();
                if (ReferenceEquals(p.Prev, mnt) && !cmp.Mount.Fs.Impl().IsDescendant(new VirtualDentry(mnt, root), cmp))
                {
                    continue;
                }
                MountNamespace? ns = IsMountNSFile(new VirtualDentry(c, c.RootDentry));
                if (ns is not null)
                {
                    if ((cloneType & CopyMntNSFile) == 0)
                    {
                        continue;
                    }
                    if (ctxNS is not null && !ctxNS.CanMountNSFile(ns))
                    {
                        AbortUncommitedMount(ctx, clone!);
                        return Errno.EINVAL;
                    }
                }
                err = CloneMount(c, c.RootDentry, null, cloneType, out Mount? m);
                if (err != Errno.NOERRNO)
                {
                    AbortUncommitedMount(ctx, clone!);
                    return err;
                }
                var mp = new VirtualDentry(p.Parent, c.Point());
                mp.IncRef();
                m!.SetKey(mp);
                p.Parent.AddChild(m);
                if (c.Children is { Count: > 0 })
                {
                    queue.Add((c, m));
                }
                cloneFunc?.Invoke(ctx, c, m);
            }
        }
        result = clone;
        return Errno.NOERRNO;
    }

    /// <summary>Bind-mounts source at target (mount --bind, optionally recursive).</summary>
    public Errno BindAt(IContext ctx, Credentials creds, ref PathOperation source, ref PathOperation target, bool recursive)
    {
        Errno err = GetDentryAt(ctx, creds, ref source, default, out VirtualDentry sourceVd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = GetDentryAt(ctx, creds, ref target, default, out VirtualDentry targetVd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                if (MntNSLoop(ctx, sourceVd))
                {
                    return Errno.EINVAL;
                }
                var spop = new PathOperation { Root = sourceVd, Start = sourceVd };
                err = StatAt(ctx, creds, ref spop, new StatOptions { Mask = Linux.STATX_MODE }, out Statx sourceStat);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                var tpop = new PathOperation { Root = targetVd, Start = targetVd };
                err = StatAt(ctx, creds, ref tpop, new StatOptions { Mask = Linux.STATX_MODE }, out Statx targetStat);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (new FileMode(sourceStat.Mode).IsDir() != new FileMode(targetStat.Mode).IsDir())
                {
                    return Errno.ENOTDIR;
                }
                LockMounts();
                try
                {
                    targetVd.IncRef(); // consumed by LockMountpoint
                    err = LockMountpoint(targetVd, out VirtualDentry mp);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    bool cleanup = true;
                    try
                    {
                        if (sourceVd.Mount.Umounted)
                        {
                            return Errno.EINVAL;
                        }
                        string fsName = sourceVd.Mount.Fs.FilesystemType().Name();
                        bool sourceInMountNS = ValidInMountNS(ctx, sourceVd.Mount);
                        if (!sourceInMountNS && fsName != NsfsName && (recursive || (fsName != CgroupFsName && fsName != Cgroup2FsName)))
                        {
                            return Errno.EINVAL;
                        }
                        if (!ValidInMountNS(ctx, mp.Mount))
                        {
                            return Errno.EINVAL;
                        }
                        Mount? clone;
                        if (recursive && sourceInMountNS)
                        {
                            err = CloneMountTree(ctx, sourceVd.Mount, sourceVd.Dentry, CopyMntNSFile, null, out clone);
                        }
                        else
                        {
                            if (MountHasLockedChildren(sourceVd.Mount, sourceVd))
                            {
                                return Errno.EINVAL;
                            }
                            err = CloneMount(sourceVd.Mount, sourceVd.Dentry, null, 0, out clone);
                        }
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        cleanup = false;
                        DelayDecRef(clone!);
                        clone!.Locked = false;
                        err = AttachTreeLocked(ctx, clone, mp, false);
                        if (err != Errno.NOERRNO)
                        {
                            SetPropagation(clone, Linux.MS_PRIVATE);
                            AbortUncomittedChildren(ctx, clone);
                            return err;
                        }
                        return Errno.NOERRNO;
                    }
                    finally
                    {
                        if (cleanup)
                        {
                            mp.Dentry.Mu.Exit();
                            DelayDecRef(mp);
                        }
                    }
                }
                finally
                {
                    UnlockMounts(ctx);
                }
            }
            finally
            {
                targetVd.DecRef(ctx);
            }
        }
        finally
        {
            sourceVd.DecRef(ctx);
        }
    }

    /// <summary>Changes the options of the mount at pop.</summary>
    public Errno RemountAt(IContext ctx, Credentials creds, ref PathOperation pop, MountOptions? opts)
    {
        Errno err = GetMountpoint(ctx, creds, ref pop, out VirtualDentry vd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            LockMounts();
            try
            {
                Mount mnt = vd.Mount;
                if (!ValidInMountNS(ctx, mnt))
                {
                    return Errno.EINVAL;
                }
                if (opts is not { } o)
                {
                    return Errno.EINVAL;
                }
                if (!mnt.CanChangeLockedFlags(o))
                {
                    return Errno.EPERM;
                }
                err = mnt.SetMountOptions(o);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                mnt.Ns.Notify();
                return Errno.NOERRNO;
            }
            finally
            {
                UnlockMounts(ctx);
            }
        }
        finally
        {
            vd.DecRef(ctx);
        }
    }

    /// <summary>Creates a filesystem and mounts it at target. Returns the Mount without a reference.</summary>
    public Errno MountAt(IContext ctx, Credentials creds, string source, ref PathOperation target, string fsTypeName, in MountOptions opts, out Mount? result)
    {
        result = null;
        Errno err = NewFilesystem(ctx, creds, source, fsTypeName, opts, out Filesystem? fs, out Dentry? root);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        MountOptions checkedOpts = opts;
        if (MountTooRevealing(ctx, fs!.FilesystemType().Name(), ref checkedOpts))
        {
            root!.DecRef(ctx);
            fs.DecRef(ctx);
            return Errno.EPERM;
        }
        var mnt = new Mount(this, fs, root, null, checkedOpts);
        try
        {
            err = ConnectMountAt(ctx, creds, mnt, ref target);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            result = mnt;
            return Errno.NOERRNO;
        }
        finally
        {
            mnt.DecRef(ctx);
        }
    }

    /// <summary>Reports whether mounting proc or sysfs would reveal hidden content (Go MountTooRevealing).</summary>
    public bool MountTooRevealing(IContext ctx, string fsTypeName, ref MountOptions opts)
    {
        string name = fsTypeName;
        if (name != ProcFsName && name != SysFsName)
        {
            return false;
        }
        MountNamespace? mntns = Vfs.MountNamespaceFromContext(ctx);
        if (mntns is null)
        {
            return false;
        }
        if (ReferenceEquals(mntns.Owner, mntns.Owner.Root()))
        {
            mntns.DecRef(ctx);
            return false;
        }
        LockMounts();
        try
        {
            DelayDecRef(mntns);
            bool readOnlyVisible = false;
            foreach (Mount m in mntns.RootMount!.SubmountsLocked())
            {
                if (m.Fs.FilesystemType().Name() != name)
                {
                    continue;
                }
                if (m.RootDentry!.Impl() is not IMountVisibilityDentry impl || !impl.IsFilesystemRoot())
                {
                    continue;
                }
                if (m.LockedFlags.ReadOnly && !opts.ReadOnly)
                {
                    continue;
                }
                if (MountHidesContent(m))
                {
                    continue;
                }
                if (!m.LockedFlags.ReadOnly)
                {
                    return false;
                }
                readOnlyVisible = true;
            }
            if (readOnlyVisible)
            {
                opts.LockReadOnly = true;
                return false;
            }
            return true;
        }
        finally
        {
            UnlockMounts(ctx);
        }
    }

    private static bool MountHidesContent(Mount mnt)
    {
        if (mnt.Children is null)
        {
            return false;
        }
        foreach (Mount child in mnt.Children.Keys)
        {
            if (!child.Locked)
            {
                continue;
            }
            if (child.Point().Impl() is not IMountVisibilityDentry impl || !impl.IsEmptyDir())
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Unmounts the mount at pop (umount2(2)).</summary>
    public Errno UmountAt(IContext ctx, Credentials creds, ref PathOperation pop, in UmountOptions opts)
    {
        if ((opts.Flags & ~(uint)(Linux.MNT_FORCE | Linux.MNT_DETACH)) != 0)
        {
            return Errno.EINVAL;
        }
        // Go returns EPERM when the caller does have CAP_SYS_ADMIN; kept as is.
        if ((opts.Flags & Linux.MNT_FORCE) != 0 && creds.HasRootCapability(new Capability(Linux.CAP_SYS_ADMIN)))
        {
            return Errno.EPERM;
        }
        Errno err = GetMountpoint(ctx, creds, ref pop, out VirtualDentry vd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            LockMounts();
            try
            {
                if (vd.Mount.Locked)
                {
                    return Errno.EINVAL;
                }
                if (!ValidInMountNS(ctx, vd.Mount))
                {
                    return Errno.EINVAL;
                }
                if (ReferenceEquals(vd.Mount, vd.Mount.Ns!.RootMount))
                {
                    return Errno.EINVAL;
                }
                if ((opts.Flags & Linux.MNT_DETACH) == 0 && ArePropMountsBusy(vd.Mount))
                {
                    return Errno.EBUSY;
                }
                UmountTreeLocked(vd.Mount, new UmountRecursiveOptions
                {
                    Eager = (opts.Flags & Linux.MNT_DETACH) == 0,
                    DisconnectHierarchy = true,
                    Propagate = true,
                });
                return Errno.NOERRNO;
            }
            finally
            {
                UnlockMounts(ctx);
            }
        }
        finally
        {
            vd.DecRef(ctx);
        }
    }

    private static bool MountHasExpectedRefs(Mount mnt, long callerRefs)
    {
        long expectedRefs = callerRefs;
        if (!mnt.Umounted)
        {
            expectedRefs++;
        }
        if (mnt.CoveringMount() is not null)
        {
            expectedRefs++;
        }
        return (Volatile.Read(ref mnt.RefCount) & long.MaxValue) == expectedRefs;
    }

    private static bool ShouldUmount(Mount mnt, in UmountRecursiveOptions opts)
    {
        if (opts.Eager || mnt.Parent() is null || !mnt.Parent()!.Umounted)
        {
            return true;
        }
        if (!opts.DisconnectHierarchy)
        {
            return false;
        }
        return !mnt.Locked;
    }

    internal void UmountTreeLocked(Mount mnt, UmountRecursiveOptions opts)
    {
        if (opts.Propagate)
        {
            UnlockPropagationMounts(mnt);
        }
        List<Mount> umountMnts = mnt.SubmountsLocked();
        var affectedNS = new List<MountNamespace?>();
        foreach (Mount m in umountMnts)
        {
            AddUnique(affectedNS, m.Ns);
        }
        foreach (Mount m in umountMnts)
        {
            Umount(m);
        }
        if (opts.Propagate)
        {
            List<Mount> propMnts = PropagateUmount(umountMnts);
            foreach (Mount m in propMnts)
            {
                AddUnique(affectedNS, m.Ns);
            }
            umountMnts.AddRange(propMnts);
        }
        Mounts.Seq.BeginWrite();
        foreach (Mount m in umountMnts)
        {
            if (opts.Eager)
            {
                while (true)
                {
                    long refs = Volatile.Read(ref m.RefCount);
                    if (refs < 0)
                    {
                        break;
                    }
                    if (Interlocked.CompareExchange(ref m.RefCount, refs | long.MinValue, refs) == refs)
                    {
                        break;
                    }
                }
            }
            if (m.Parent() is not null)
            {
                if (ShouldUmount(m, opts))
                {
                    VirtualDentry oldKey = DisconnectLocked(m);
                    DelayDecRef(oldKey);
                }
                else
                {
                    m.IncRef();
                    Mount parent = m.Parent()!;
                    parent.AddChild(m);
                    DelayDecRef(parent);
                }
            }
            SetPropagation(m, Linux.MS_PRIVATE);
        }
        Mounts.Seq.EndWrite();
        foreach (MountNamespace? ns in affectedNS)
        {
            ns.Notify();
        }

        static void AddUnique(List<MountNamespace?> l, MountNamespace? ns)
        {
            foreach (MountNamespace? x in l)
            {
                if (ReferenceEquals(x, ns))
                {
                    return;
                }
            }
            l.Add(ns);
        }
    }

    private void Umount(Mount mnt)
    {
        if (!mnt.Umounted)
        {
            mnt.Umounted = true;
            DelayDecRef(mnt);
        }
        mnt.Parent()?.Children?.Remove(mnt);
    }

    private void ChangeMountpoint(Mount mnt, VirtualDentry mp)
    {
        mp.Dentry.Mu.Enter();
        DelayDecRef(DisconnectLocked(mnt));
        DelayDecRef(mnt);
        mp.IncRef();
        ConnectLocked(mnt, mp, mp.Mount.Ns!);
        mp.Dentry.Mu.Exit();
        mp.Mount.Ns.Notify();
    }

    private static void MigrateChildrenNs(Mount mnt, MountNamespace newNs)
    {
        if (mnt.Children is null)
        {
            return;
        }
        foreach (Mount c in mnt.Children.Keys)
        {
            VirtualDentry vd = c.GetKey();
            MountNamespace oldNs = c.Ns!;
            oldNs.Mountpoints[vd.Dentry]--;
            oldNs.Mounts--;
            if (oldNs.Mountpoints[vd.Dentry] == 0)
            {
                oldNs.Mountpoints.Remove(vd.Dentry);
            }
            c.Ns = newNs;
            CollectionsMarshalIncrement(newNs.Mountpoints, vd.Dentry);
            newNs.Mounts++;
            MigrateChildrenNs(c, newNs);
        }
    }

    private static void CollectionsMarshalIncrement(Dictionary<Dentry, uint> d, Dentry key)
    {
        ref uint v = ref System.Runtime.InteropServices.CollectionsMarshal.GetValueRefOrAddDefault(d, key, out _);
        v++;
    }

    // ConnectLocked makes vd the mount point of mnt, consuming a reference on vd.
    internal void ConnectLocked(Mount mnt, VirtualDentry vd, MountNamespace mntns)
    {
        mnt.IncRef(); // dropped by Umount()
        mnt.SetKey(vd);
        vd.Mount.AddChild(mnt);
        Interlocked.Increment(ref vd.Dentry.Mounts);
        mnt.Ns = mntns;
        CollectionsMarshalIncrement(mntns.Mountpoints, vd.Dentry);
        mntns.Mounts++;
        Mounts.InsertSeqed(mnt);
        if (!_mountpoints.TryGetValue(vd.Dentry, out var vfsmpmounts))
        {
            vfsmpmounts = [];
            _mountpoints[vd.Dentry] = vfsmpmounts;
        }
        vfsmpmounts[mnt] = 0;
        MaybeResolveMountPromise(vd);
    }

    // DisconnectLocked clears the mount point of mnt and returns it with the
    // reference the caller must drop.
    internal VirtualDentry DisconnectLocked(Mount mnt)
    {
        VirtualDentry vd = mnt.GetKey();
        vd.Mount.Children?.Remove(mnt);
        Interlocked.Decrement(ref vd.Dentry.Mounts);
        MountNamespace ns = mnt.Ns!;
        ns.Mountpoints[vd.Dentry]--;
        ns.Mounts--;
        if (ns.Mountpoints[vd.Dentry] == 0)
        {
            ns.Mountpoints.Remove(vd.Dentry);
        }
        Mounts.RemoveSeqed(mnt);
        mnt.SetKey(default);
        if (_mountpoints.TryGetValue(vd.Dentry, out var vfsmpmounts))
        {
            vfsmpmounts.Remove(mnt);
            if (vfsmpmounts.Count == 0)
            {
                _mountpoints.Remove(vd.Dentry);
            }
        }
        return vd;
    }

    // GetMountAt returns the last Mount in the stack mounted at (mnt, d), with
    // a reference, or null if nothing is mounted there.
    internal Mount? GetMountAt(IContext ctx, Mount mnt, Dentry d)
    {
        Mount? next;
        do
        {
            next = Mounts.Lookup(mnt, d);
            if (next is null)
            {
                return null;
            }
        }
        while (!next.TryIncMountedRef());
        mnt = next;
        d = next.RootDentry!;
        while (d.IsMounted())
        {
            next = Mounts.Lookup(mnt, d);
            if (next is null)
            {
                break;
            }
            if (!next.TryIncMountedRef())
            {
                continue;
            }
            mnt.DecRef(ctx);
            mnt = next;
            d = next.RootDentry!;
        }
        return mnt;
    }

    private Errno GetMountpoint(IContext ctx, Credentials creds, ref PathOperation pop, out VirtualDentry result)
    {
        Errno err = GetDentryAt(ctx, creds, ref pop, default, out VirtualDentry vd);
        result = default;
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (vd.Dentry.IsMounted())
        {
            Mount? mnt = GetMountAt(ctx, vd.Mount, vd.Dentry);
            if (mnt is not null)
            {
                vd.Mount.DecRef(ctx);
                vd = new VirtualDentry(mnt, vd.Dentry);
            }
        }
        else if (!ReferenceEquals(vd.Dentry, vd.Mount.RootDentry))
        {
            vd.DecRef(ctx);
            return Errno.EINVAL;
        }
        result = vd;
        return Errno.NOERRNO;
    }

    // GetMountpointAt returns the mount point of the topmost mount that mnt is
    // stacked on, below vfsroot, with a reference; or an empty VirtualDentry.
    internal VirtualDentry GetMountpointAt(IContext ctx, Mount mnt, VirtualDentry vfsroot, DeferredDecRefs? deferred)
    {
        Mount? parent;
        Dentry? point;
        while (true)
        {
            Sync.SeqCountEpoch epoch = Mounts.Seq.BeginRead();
            parent = mnt.Parent();
            point = mnt.PointRaw;
            if (!Mounts.Seq.ReadOk(epoch))
            {
                continue;
            }
            if (parent is null)
            {
                return default;
            }
            if (!parent.TryIncMountedRef())
            {
                continue;
            }
            if (!point!.TryIncRef())
            {
                DeferredDecRefs.DecRef(deferred, ctx, parent);
                continue;
            }
            if (!Mounts.Seq.ReadOk(epoch))
            {
                DeferredDecRefs.DecRef(deferred, ctx, point);
                DeferredDecRefs.DecRef(deferred, ctx, parent);
                continue;
            }
            break;
        }
        mnt = parent;
        Dentry d = point;
        while (ReferenceEquals(d, mnt.RootDentry) && (!ReferenceEquals(mnt, vfsroot.MountOrNull) || !ReferenceEquals(d, vfsroot.DentryOrNull)))
        {
            Mount? p2;
            Dentry? pt2;
            bool done = false;
            while (true)
            {
                Sync.SeqCountEpoch epoch = Mounts.Seq.BeginRead();
                p2 = mnt.Parent();
                pt2 = mnt.PointRaw;
                if (!Mounts.Seq.ReadOk(epoch))
                {
                    continue;
                }
                if (p2 is null)
                {
                    done = true;
                    break;
                }
                if (!p2.TryIncMountedRef())
                {
                    continue;
                }
                if (!pt2!.TryIncRef())
                {
                    DeferredDecRefs.DecRef(deferred, ctx, p2);
                    continue;
                }
                if (!Mounts.Seq.ReadOk(epoch))
                {
                    DeferredDecRefs.DecRef(deferred, ctx, pt2);
                    DeferredDecRefs.DecRef(deferred, ctx, p2);
                    continue;
                }
                break;
            }
            if (done)
            {
                break;
            }
            DeferredDecRefs.DecRef(deferred, ctx, d);
            DeferredDecRefs.DecRef(deferred, ctx, mnt);
            mnt = p2!;
            d = pt2!;
        }
        return new VirtualDentry(mnt, d);
    }

    /// <summary>
    /// Makes newRootPop the root of the current mount namespace and moves the
    /// old root to putOldPop (pivot_root(2)). Returns references on both roots.
    /// </summary>
    public Errno PivotRoot(IContext ctx, Credentials creds, ref PathOperation newRootPop, ref PathOperation putOldPop, out VirtualDentry newRootOut, out VirtualDentry oldRootOut)
    {
        newRootOut = default;
        oldRootOut = default;
        Errno err = GetDentryAt(ctx, creds, ref newRootPop, new GetDentryOptions { CheckSearchable = true }, out VirtualDentry newRoot);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        VirtualDentry oldRoot = default;
        try
        {
            oldRoot = Vfs.RootFromContext(ctx);
            newRootOut = newRoot;
            oldRootOut = oldRoot;
            err = GetDentryAt(ctx, creds, ref putOldPop, new GetDentryOptions { CheckSearchable = true }, out VirtualDentry putOldVd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            LockMounts();
            try
            {
                err = LockMountpoint(putOldVd, out VirtualDentry putOld);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                DelayDecRef(putOld);
                bool cleanup = true;
                try
                {
                    if (ReferenceEquals(newRoot.Mount, oldRoot.Mount) || ReferenceEquals(putOld.Mount, oldRoot.Mount))
                    {
                        return Errno.EBUSY;
                    }
                    if (!ReferenceEquals(newRoot.Mount.RootDentry, newRoot.Dentry) || newRoot.Mount.Locked ||
                        !IsPathReachable(ctx, newRoot, putOld) || !IsPathReachable(ctx, oldRoot, newRoot) ||
                        !ReferenceEquals(oldRoot.Mount.RootDentry, oldRoot.Dentry) ||
                        !ValidInMountNS(ctx, oldRoot.Mount) || !ValidInMountNS(ctx, newRoot.Mount) ||
                        oldRoot.Mount.Parent() is null || newRoot.Mount.Parent() is null ||
                        newRoot.Mount.IsShared || newRoot.Mount.Parent()!.IsShared ||
                        (ReferenceEquals(putOld.Mount.RootDentry, putOld.Dentry) && putOld.Mount.IsShared))
                    {
                        return Errno.EINVAL;
                    }
                    cleanup = false;
                    Mounts.Seq.BeginWrite();
                    VirtualDentry mp = DisconnectLocked(newRoot.Mount);
                    DelayDecRef(mp);
                    VirtualDentry rootMp = DisconnectLocked(oldRoot.Mount);
                    if (oldRoot.Mount.Locked)
                    {
                        newRoot.Mount.Locked = true;
                        oldRoot.Mount.Locked = false;
                    }
                    putOld.IncRef();
                    ConnectLocked(oldRoot.Mount, putOld, putOld.Mount.Ns!);
                    putOld.Dentry.Mu.Exit();
                    rootMp.Dentry.Mu.Enter();
                    ConnectLocked(newRoot.Mount, rootMp, rootMp.Mount.Ns!);
                    rootMp.Dentry.Mu.Exit();
                    Mounts.Seq.EndWrite();
                    DelayDecRef(newRoot.Mount);
                    DelayDecRef(oldRoot.Mount);
                    newRoot.IncRef();
                    oldRoot.IncRef();
                    return Errno.NOERRNO;
                }
                finally
                {
                    if (cleanup)
                    {
                        putOld.Dentry.Mu.Exit();
                    }
                }
            }
            finally
            {
                UnlockMounts(ctx);
            }
        }
        finally
        {
            newRoot.DecRef(ctx);
            if (oldRoot.Ok())
            {
                oldRoot.DecRef(ctx);
            }
        }
    }

    /// <summary>Sets the read-only state of mnt.</summary>
    public Errno SetMountReadOnly(Mount mnt, bool ro)
    {
        LockMounts();
        try
        {
            return mnt.SetReadOnlyLocked(ro);
        }
        finally
        {
            UnlockMounts(Context.Background());
        }
    }

    /// <summary>Writes /proc/[pid]/mounts content for mounts visible from taskRootDir.</summary>
    public Errno GenerateProcMounts(IContext ctx, VirtualDentry taskRootDir, StringBuilder buf)
    {
        List<Mount> mounts = CollectMounts(ctx, taskRootDir);
        try
        {
            foreach (Mount mnt in mounts)
            {
                if (ctx.Interrupted())
                {
                    return Errno.EINTR;
                }
                var mntRootVD = new VirtualDentry(mnt, mnt.RootDentry);
                Errno err = PathnameReachable(ctx, taskRootDir, mntRootVD, out ByteString path);
                if (err != Errno.NOERRNO)
                {
                    Log.Warningf($"VFS.GenerateProcMounts: error getting pathname for mount root: {err.Message()}");
                    continue;
                }
                if (path.IsEmpty)
                {
                    continue;
                }
                MountPromise? mp = GetMountPromise(mntRootVD);
                if (mp is not null && !mp.Resolved)
                {
                    buf.Append("none ").Append(path.ToString()).Append(" promise promise 0 0\n");
                    continue;
                }
                buf.Append(MountSource(mnt)).Append(' ').Append(path.ToString()).Append(' ')
                    .Append(mnt.Fs.FilesystemType().Name()).Append(' ').Append(OptsString(mnt, includeFsOpts: true)).Append(" 0 0\n");
            }
            return Errno.NOERRNO;
        }
        finally
        {
            foreach (Mount mnt in mounts)
            {
                mnt.DecRef(ctx);
            }
        }
    }

    private List<Mount> CollectMounts(IContext ctx, VirtualDentry taskRootDir)
    {
        LockMounts();
        List<Mount> mounts = taskRootDir.Mount.SubmountsLocked();
        foreach (Mount m in mounts)
        {
            m.IncRef();
        }
        UnlockMounts(ctx);
        // Go sorts with sort.Slice; IDs are unique, so tie order is not visible.
        mounts.Sort((a, b) => a.ID.CompareTo(b.ID));
        return mounts;
    }

    private static string OptsString(Mount mnt, bool includeFsOpts)
    {
        MountOptions mntOpts = mnt.Options();
        string opts = mntOpts.ReadOnly ? "ro" : "rw";
        if (mntOpts.Flags.NoSUID)
        {
            opts += ",nosuid";
        }
        if (mntOpts.Flags.NoDev)
        {
            opts += ",nodev";
        }
        if (mntOpts.Flags.NoExec)
        {
            opts += ",noexec";
        }
        if (mntOpts.Flags.NoATime)
        {
            opts += ",noatime";
        }
        if (includeFsOpts)
        {
            string mopts = mnt.Fs.Impl().MountOptions();
            if (mopts.Length != 0)
            {
                opts += "," + mopts;
            }
        }
        return opts;
    }

    /// <summary>Writes /proc/[pid]/mountinfo content for mounts visible from taskRootDir.</summary>
    public Errno GenerateProcMountInfo(IContext ctx, VirtualDentry taskRootDir, StringBuilder buf)
    {
        List<Mount> mounts = CollectMounts(ctx, taskRootDir);
        try
        {
            Credentials creds = Auth.CredentialsFromContext(ctx);
            foreach (Mount mnt in mounts)
            {
                if (ctx.Interrupted())
                {
                    return Errno.EINTR;
                }
                var mntRootVD = new VirtualDentry(mnt, mnt.RootDentry);
                Errno err = PathnameReachable(ctx, taskRootDir, mntRootVD, out ByteString pathFromRoot);
                if (err != Errno.NOERRNO)
                {
                    Log.Warningf($"VFS.GenerateProcMountInfo: error getting pathname for mount root: {err.Message()}");
                    continue;
                }
                if (pathFromRoot.IsEmpty)
                {
                    continue;
                }
                string pathFromFS;
                if (mntRootVD.Mount.Fs.Impl() is IMountRootPathProvider mrpp)
                {
                    pathFromFS = mrpp.MountRootPath(ctx, mntRootVD);
                }
                else
                {
                    err = PathnameInFilesystem(ctx, mntRootVD, out ByteString p);
                    if (err != Errno.NOERRNO)
                    {
                        Log.Warningf($"VFS.GenerateProcMountInfo: error getting pathname for mount root: {err.Message()}");
                        continue;
                    }
                    pathFromFS = p.ToString();
                }
                if (pathFromFS.Length == 0)
                {
                    continue;
                }
                MountPromise? mp = GetMountPromise(mntRootVD);
                if (mp is not null && !mp.Resolved)
                {
                    buf.Append("0 0 0:0 ").Append(ManglePath(pathFromFS)).Append(' ').Append(ManglePath(pathFromRoot.ToString()))
                        .Append(" promise - promise none promise\n");
                    continue;
                }
                var pop = new PathOperation { Root = mntRootVD, Start = mntRootVD };
                err = StatAt(ctx, creds, ref pop, new StatOptions { Sync = Linux.AT_STATX_DONT_SYNC }, out Statx statx);
                if (err != Errno.NOERRNO)
                {
                    Log.Warningf($"VFS.GenerateProcMountInfo: failed to stat mount root: {err.Message()}");
                    continue;
                }
                ulong pID = mnt.Parent() is { } p2 ? p2.ID : mnt.ID;
                buf.Append(mnt.ID).Append(' ').Append(pID).Append(' ').Append(statx.DevMajor).Append(':').Append(statx.DevMinor).Append(' ')
                    .Append(ManglePath(pathFromFS)).Append(' ').Append(ManglePath(pathFromRoot.ToString())).Append(' ')
                    .Append(OptsString(mnt, includeFsOpts: false)).Append(' ')
                    .Append(GenerateOptionalTags(ctx, mnt, taskRootDir))
                    .Append("- ").Append(mnt.Fs.FilesystemType().Name()).Append(' ').Append(MountSource(mnt)).Append(' ')
                    .Append(SuperBlockOpts(pathFromRoot.ToString(), mnt)).Append('\n');
            }
            return Errno.NOERRNO;
        }
        finally
        {
            foreach (Mount mnt in mounts)
            {
                mnt.DecRef(ctx);
            }
        }
    }

    internal static string ManglePath(string p) =>
        p.Replace("\\", "\\134", StringComparison.Ordinal).Replace(" ", "\\040", StringComparison.Ordinal)
            .Replace("\t", "\\011", StringComparison.Ordinal).Replace("\n", "\\012", StringComparison.Ordinal);

    private static string SuperBlockOpts(string mountPath, Mount mnt)
    {
        string opts = mnt.ReadOnly() ? "ro" : "rw";
        string mopts = mnt.Fs.Impl().MountOptions();
        if (mopts.Length != 0)
        {
            opts += "," + mopts;
        }
        if (mnt.Vfs.GetFilesystemType("cgroup") is { } cgroupfs && cgroupfs.Opts.AllowUserMount)
        {
            return opts;
        }
        if (mnt.Fs.FilesystemType().Name() == "cgroup")
        {
            string[] split = mountPath.Split('/');
            opts += "," + split[^1];
        }
        return opts;
    }

    private string GenerateOptionalTags(IContext ctx, Mount mnt, VirtualDentry root)
    {
        LockMounts();
        try
        {
            var sb = new StringBuilder();
            if (mnt.IsShared)
            {
                sb.Append("shared:").Append(mnt.GroupID).Append(' ');
            }
            if (mnt.IsFollower())
            {
                sb.Append("master:").Append(mnt.Leader!.GroupID).Append(' ');
                Mount? dominant = null;
                for (Mount? m = mnt.Leader; m is not null; m = m.Leader)
                {
                    if ((dominant = PeerUnderRoot(ctx, m, mnt.Ns, root)) is not null)
                    {
                        break;
                    }
                }
                if (dominant is not null && !ReferenceEquals(dominant, mnt.Leader))
                {
                    sb.Append("propagate_from:").Append(dominant.GroupID).Append(' ');
                }
            }
            return sb.ToString();
        }
        finally
        {
            UnlockMounts(ctx);
        }
    }

    /// <summary>Returns every connected Mount with a reference on each.</summary>
    public List<Mount> GetAllMounts(IContext ctx)
    {
        var mnts = new List<Mount>();
        LockMounts();
        try
        {
            foreach (Mount mnt in Mounts.Range())
            {
                if (mnt.TryIncMountedRef())
                {
                    mnts.Add(mnt);
                }
            }
            return mnts;
        }
        finally
        {
            UnlockMounts(ctx);
        }
    }

    private static string MountSource(Mount mnt)
    {
        if (mnt.Fs.Impl() is IMountSourceProvider p)
        {
            string source = p.MountSource();
            if (source.Length != 0)
            {
                return ManglePath(source);
            }
        }
        return "none";
    }
}

/// <summary>Filesystems that name the source of their mounts (Go MountSourceProvider).</summary>
public interface IMountSourceProvider
{
    string MountSource();
}
