// Port of pkg/sentry/fsimpl/cgroup2fs/filesystem.go, the io accountant
// binding of io_xplat.go, and pids_xplat.go.
//
// The memory.max enforcer of memory_xplat.go is in MemoryEnforcer.cs.

using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Sync;
using AtomicBool = Gvx.AtomicBitops.Bool;
using AtomicUint32 = Gvx.AtomicBitops.Uint32;
using BlockdevPkg = Gvx.Sentry.Blockdev.Blockdev;
using FileMode = Gvx.Abi.FileMode;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KFilesystem = Gvx.Sentry.Fsimpl.Kernfs.Filesystem;
using KTask = Gvx.Sentry.Kernel.Task;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Cgroup2fs;

/// <summary>Package-level members of cgroup2fs.</summary>
public static class Cgroup2fs
{
    /// <summary>The default filesystem name.</summary>
    public const string Name = "cgroup2";

    /// <summary>
    /// Creates the cgroup2fs singleton of k. Call it early during boot,
    /// before the first task is created (Go: NewFilesystem).
    /// </summary>
    public static Errno NewFilesystem(IContext ctx, KernelT k, VirtualFilesystem vfsObj, out VfsFilesystem? result)
    {
        result = null;
        Errno err = vfsObj.GetAnonBlockDevMinor(out uint devMinor);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var fs = new Cgroup2Filesystem(Credentials.NewRootCredentials(k.RootUserNamespace()!), devMinor);
        fs._clockKernel = new WeakReference<KernelT>(k);
        fs.VFSFilesystem().Init(vfsObj, new FilesystemType(), fs);
        CgroupNode rootInode = fs.NewRootInode(ctx, new FileMode((ushort)(0x1ED /* 0755 */ | Linux.ModeDirectory)));
        var rootD = new KDentry();
        rootD.InitRoot(fs, rootInode);
        fs.Root = rootD;
        fs.BindIOAccountant(vfsObj);
        result = fs.VFSFilesystem();
        return Errno.NOERRNO;
    }

    /// <summary>
    /// NewFilesystem with the time limits of the checks of memory.max, which
    /// the enforcer of the new filesystem reads (Go: NewFilesystemWithMemoryOptions).
    /// </summary>
    public static Cgroup2FSInitFunc NewFilesystemWithMemoryOptions(MemoryEnforcerOptions opts) =>
        (IContext ctx, KernelT k, VirtualFilesystem vfsObj, out VfsFilesystem? result) =>
        {
            Errno err = NewFilesystem(ctx, k, vfsObj, out result);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            var fs = (Cgroup2Filesystem)result!.Impl();
            fs.MemEnforcer.Opts = opts;
            fs.SetSaveKernel(k);
            return Errno.NOERRNO;
        };

    /// <summary>
    /// Returns a disconnected mount of the singleton at the true root of
    /// the hierarchy, for the sentry control plane (Go: NewInternalMount).
    /// </summary>
    public static Mount NewInternalMount(KernelT k)
    {
        var fs = (Cgroup2Filesystem)k.Cgroup2FS();
        fs.Mounted.Store(1);
        return k.VFS().NewDisconnectedMount(fs.VFSFilesystem(), fs.Root!.VFSDentry(), new MountOptions
        {
            GetFilesystemOptions = new GetFilesystemOptions { InternalMount = true },
            Internal = true,
        });
    }

    /// <summary>Sets the system-wide nsdelegate flag (Go: SetNSDelegate).</summary>
    public static void SetNSDelegate(KernelT k, bool v) => ((Cgroup2Filesystem)k.Cgroup2FS()).NsDelegate.Store(v);

    /// <summary>
    /// Creates an internal mount, sets nsdelegate, and enables every
    /// controller in the root's subtree_control (Go: InitHierarchy).
    /// </summary>
    public static Exception? InitHierarchy(IContext ctx, KernelT k, out Mount? mount)
    {
        Mount cg2Mount = NewInternalMount(k);
        SetNSDelegate(k, true);
        Exception? err = k.Cgroup2FS().RootCgroup().WriteControl(ctx, "cgroup.subtree_control", "+cpu +memory +pids +cpuset +io");
        if (err is not null)
        {
            cg2Mount.DecRef(ctx);
            mount = null;
            return new CgroupException($"enabling root cgroup2 controllers: {err.Message}");
        }
        mount = cg2Mount;
        return null;
    }

    /// <summary>Returns the cgroup2 node backing d, if any (Go: CgroupFromDentry).</summary>
    public static ICgroup2? CgroupFromDentry(VfsDentry d) => d.Impl() is KDentry kd ? kd.Inode() as CgroupNode : null;

    /// <summary>
    /// Sets the sandbox-wide PID limit on the root pids controller; values
    /// at or below 0 remove it (Go: SetRootPidsMax).
    /// </summary>
    public static Exception? SetRootPidsMax(KernelT? k, long limit)
    {
        if (k?.Cgroup2FS().RootCgroup() is not CgroupNode root)
        {
            return new LinuxErrorException(Errno.EINVAL);
        }
        if (limit > Pids.PidMaxLimit)
        {
            return new CgroupException($"cgroup2fs: pids limit {limit} exceeds maximum {Pids.PidMaxLimit}: {Errno.EINVAL.Message()}");
        }
        Pids? p = Pids.Of(root);
        if (p is null)
        {
            return new LinuxErrorException(Errno.ENOENT);
        }
        lock (p.Mu)
        {
            p.Max = limit <= 0 ? Pids.PidLimitUnlimited : limit;
        }
        return null;
    }

    /// <summary>
    /// Returns the committed task count and the sandbox PID limit (0 when
    /// unlimited) of the root pids controller (Go: RootPidsLimit).
    /// </summary>
    public static (long Current, long Limit) RootPidsLimit(KernelT? k)
    {
        if (k?.Cgroup2FS().RootCgroup() is not CgroupNode root)
        {
            return (0, 0);
        }
        Pids? p = Pids.Of(root);
        if (p is null)
        {
            return (0, 0);
        }
        lock (p.Mu)
        {
            return p.Max == Pids.PidLimitUnlimited ? (p.Committed, 0) : (p.Committed, p.Max);
        }
    }
}

/// <summary>The cgroup2 filesystem type (Go: FilesystemType).</summary>
public sealed partial class FilesystemType : IFilesystemType
{
    /// <inheritdoc/>
    public string Name() => Cgroup2fs.Name;

    /// <inheritdoc/>
    public void Release(IContext ctx)
    {
    }

    /// <inheritdoc/>
    public Errno GetFilesystem(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, string source, GetFilesystemOptions opts, out VfsFilesystem? vfsfs, out VfsDentry? root)
    {
        vfsfs = null;
        root = null;
        bool nsDelegate = false;
        foreach (string k in VfsFns.GenericParseMountOptions(opts.Data ?? "").Keys)
        {
            if (k == "nsdelegate")
            {
                nsDelegate = true;
            }
            else
            {
                Log.Debugf($"cgroup2fs.FilesystemType.GetFilesystem: unknown option: {k}");
                return Errno.EINVAL;
            }
        }
        KernelT kernel = KernelT.KernelFromContext(ctx)!;
        var fs = (Cgroup2Filesystem)kernel.Cgroup2FS();
        CgroupNamespace? cgns = MountingCgroupNS(ctx);
        try
        {
            // Mounting requires CAP_SYS_ADMIN in the user namespace that owns
            // the cgroup namespace of the mounter. Sentry-internal mounts are
            // exempt.
            if (!opts.InternalMount)
            {
                UserNamespace owner = cgns?.UserNamespace() ?? kernel.RootUserNamespace()!;
                if (!creds.HasCapabilityIn(new Capability(Linux.CAP_SYS_ADMIN), owner))
                {
                    return Errno.EPERM;
                }
            }
            Errno err = fs.MountRoot(ctx, vfsObj, cgns, out KDentry? rootD);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            // nsdelegate is system wide; only mounts from the init cgroup
            // namespace change it, after a successful mountRoot.
            if (cgns is null || ReferenceEquals(cgns, kernel.RootCgroupNamespace()))
            {
                fs.NsDelegate.Store(nsDelegate);
            }
            fs.Mounted.Store(1);
            fs.VFSFilesystem().IncRef();
            vfsfs = fs.VFSFilesystem();
            root = rootD!.VFSDentry();
            return Errno.NOERRNO;
        }
        finally
        {
            cgns?.DecRef(ctx);
        }
    }

    // The cgroup namespace a mount comes from, with a reference (Go:
    // mountingCgroupNS).
    private static CgroupNamespace? MountingCgroupNS(IContext ctx)
    {
        KTask? t = KernelT.TaskFromContext(ctx);
        return t is not null ? t.GetCgroupNamespace() : KernelT.GetCgroupNamespaceFromContext(ctx);
    }
}

/// <summary>The cgroup2 filesystem (Go: filesystem).</summary>
public sealed partial class Cgroup2Filesystem : KFilesystem, ICgroup2FS, IMountRootPathProvider
{
    internal readonly Credentials RootCreds;
    internal readonly uint DevMinor;
    internal KDentry? Root;

    // Whether the filesystem has ever been mounted.
    internal AtomicUint32 Mounted;

    // Whether cgroup namespaces are delegation boundaries.
    internal AtomicBool NsDelegate;

    private AtomicUint32 _nextMemCgroupID;

    // Topology: the tree, enabled controllers, and eBPF programs (Go: treeMu).
    internal RWMutex TreeMu;

    // Membership: tasks of each cgroup and population (Go: tasksMu).
    internal RWMutex TasksMu;

    internal Cgroup2Filesystem(Credentials rootCreds, uint devMinor)
    {
        RootCreds = rootCreds;
        DevMinor = devMinor;
    }

    /// <inheritdoc/>
    public bool EverMounted() => Mounted.Load() != 0;

    /// <inheritdoc/>
    public override void Release(IContext ctx)
    {
        ReleaseXplat();
        if (Root is not null)
        {
            Root.DecRef(ctx);
            Root = null;
        }
        VFSFilesystem().VirtualFilesystem().PutAnonBlockDevMinor(DevMinor);
        base.Release(ctx);
    }

    /// <inheritdoc/>
    public override string MountOptions() => NsDelegate.Load() ? "nsdelegate" : "";

    /// <inheritdoc/>
    public void LockTree() => TreeMu.Lock();

    /// <inheritdoc/>
    public void UnlockTree() => TreeMu.Unlock();

    /// <inheritdoc/>
    public void RLockTree() => TreeMu.RLock();

    /// <inheritdoc/>
    public void RUnlockTree() => TreeMu.RUnlock();

    /// <inheritdoc/>
    public Errno StealControllerLocked(IContext ctx, Cgroup2Ctrl cType) => ((CgroupNode)Root!.Inode()).StealController(ctx, cType);

    /// <inheritdoc/>
    public void ReturnControllerLocked(IContext ctx, Cgroup2Ctrl cType) => ((CgroupNode)Root!.Inode()).ReturnController(ctx, cType);

    /// <inheritdoc/>
    public ICgroup2 RootCgroup() => (CgroupNode)Root!.Inode();

    /// <inheritdoc/>
    public Exception? FindCgroup(IContext ctx, string path, out ICgroup2? cg)
    {
        cg = null;
        Fspath.Path p = Fspath.Path.Parse(Encoding.UTF8.GetBytes(path));
        if (!p.Absolute)
        {
            return new CgroupException("path must be absolute");
        }
        Errno err = Root!.WalkDentryTree(ctx, VFSFilesystem().VirtualFilesystem(), p, out KDentry? d);
        if (err != Errno.NOERRNO)
        {
            return new LinuxErrorException(err);
        }
        if (d!.Inode() is not CgroupNode c)
        {
            return new LinuxErrorException(Errno.ENOENT);
        }
        cg = c;
        return null;
    }

    // The dentry a new mount is rooted at, with a reference: the root of the
    // cgroup namespace of the mounter, else the real root (Go: mountRoot).
    internal Errno MountRoot(IContext ctx, VirtualFilesystem vfsObj, CgroupNamespace? cgns, out KDentry? d)
    {
        d = null;
        if (cgns is null || cgns.Root() is not CgroupNode nsRoot || !ReferenceEquals(nsRoot.Fs, this) || nsRoot.Parent is null)
        {
            Root!.IncRef();
            d = Root;
            return Errno.NOERRNO;
        }
        if (nsRoot.Deleted())
        {
            return Errno.ENOENT;
        }
        Errno err = Root!.WalkDentryTree(ctx, vfsObj, Fspath.Path.Parse(Encoding.UTF8.GetBytes(nsRoot.PathField)), out d);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!ReferenceEquals(d!.Inode(), nsRoot))
        {
            d.DecRef(ctx);
            d = null;
            return Errno.ENOENT;
        }
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public string MountRootPath(IContext ctx, VirtualDentry vd)
    {
        if (vd.Dentry.Impl() is not KDentry d || d.Inode() is not CgroupNode c)
        {
            return "";
        }
        string path = "";
        if (KernelT.TaskFromContext(ctx)?.CgroupNamespace() is { } cgns)
        {
            path = c.PathFrom(cgns.Root());
        }
        if (path == "")
        {
            path = c.Path();
        }
        return path;
    }

    /// <inheritdoc/>
    public override Errno StatFSAt(IContext ctx, ResolvingPath rp, out Statfs statfs)
    {
        statfs = VfsFns.GenericStatFS(Linux.CGROUP2_SUPER_MAGIC);
        return Errno.NOERRNO;
    }

    internal CgroupNode NewRootInode(IContext ctx, FileMode mode)
    {
        var c = new CgroupNode(this, "/", null);
        c.InitAttrs(ctx, RootCreds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), mode);
        c.Children.Init(new Kernfs.OrderedChildrenOptions { Writable = true });
        c.IncLinks(c.Children.Populate(RootInodes(ctx, RootCreds.FilesystemKUID, RootCreds.FilesystemKGID, c)));
        TreeMu.Lock();
        try
        {
            c.InitRoot(ctx);
            c.MaxDescendants.Store(CgroupNode.LimitMax);
            c.MaxDepth.Store(CgroupNode.LimitMax);
        }
        finally
        {
            TreeMu.Unlock();
        }
        return c;
    }

    // Precondition: TreeMu is locked.
    internal CgroupNode NewCgroupLocked(IContext ctx, Credentials creds, FileMode mode, string path, CgroupNode parent)
    {
        var c = new CgroupNode(this, path, parent);
        c.InitAttrs(ctx, creds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), mode);
        c.Children.Init(new Kernfs.OrderedChildrenOptions { Writable = true });
        c.IncLinks(c.Children.Populate(CgroupInodes(ctx, creds.FilesystemKUID, creds.FilesystemKGID, c)));
        c.Init(ctx);
        c.MaxDescendants.Store(CgroupNode.LimitMax);
        c.MaxDepth.Store(CgroupNode.LimitMax);
        parent.ChildrenSet.Add(c);
        for (CgroupNode? curr = parent; curr is not null; curr = curr.Parent)
        {
            curr.NrDescendants.Add(1);
        }
        return c;
    }

    internal uint NextMemoryID()
    {
        uint id = _nextMemCgroupID.Add(1);
        if (id == 0)
        {
            id = _nextMemCgroupID.Add(1);
        }
        return id;
    }

    // The control files of the root cgroup (Go: rootInodes).
    internal List<KeyValuePair<string, Kernfs.Inode>> RootInodes(IContext ctx, KUID uid, KGID gid, CgroupNode c) =>
    [
        new("cgroup.procs", NewInode(ctx, uid, gid, c, new InterfaceFile("cgroup.procs", new CgroupProcs(c), 0x1A4) { NsDelegatable = true })),
        new("cgroup.controllers", NewInode(ctx, uid, gid, c, new InterfaceFile("cgroup.controllers", new CgroupControllers(c), 0x124))),
        new("cgroup.subtree_control", NewInode(ctx, uid, gid, c, new InterfaceFile("cgroup.subtree_control", new CgroupSubtreeControl(c), 0x1A4) { NsDelegatable = true })),
        new("cgroup.max.descendants", NewInode(ctx, uid, gid, c, new InterfaceFile("cgroup.max.descendants", new CgroupMaxDescendants(c), 0x1A4))),
        new("cgroup.max.depth", NewInode(ctx, uid, gid, c, new InterfaceFile("cgroup.max.depth", new CgroupMaxDepth(c), 0x1A4))),
        new("cgroup.stat", NewInode(ctx, uid, gid, c, new InterfaceFile("cgroup.stat", new CgroupStat(c), 0x124))),
    ];

    // The control files of a non-root cgroup (Go: cgroupInodes).
    internal List<KeyValuePair<string, Kernfs.Inode>> CgroupInodes(IContext ctx, KUID uid, KGID gid, CgroupNode c) =>
    [
        new("cgroup.procs", NewInode(ctx, uid, gid, c, new InterfaceFile("cgroup.procs", new CgroupProcs(c), 0x1A4) { NsDelegatable = true })),
        new("cgroup.controllers", NewInode(ctx, uid, gid, c, new InterfaceFile("cgroup.controllers", new CgroupControllers(c), 0x124))),
        new("cgroup.subtree_control", NewInode(ctx, uid, gid, c, new InterfaceFile("cgroup.subtree_control", new CgroupSubtreeControl(c), 0x1A4) { NsDelegatable = true })),
        new("cgroup.max.descendants", NewInode(ctx, uid, gid, c, new InterfaceFile("cgroup.max.descendants", new CgroupMaxDescendants(c), 0x1A4))),
        new("cgroup.max.depth", NewInode(ctx, uid, gid, c, new InterfaceFile("cgroup.max.depth", new CgroupMaxDepth(c), 0x1A4))),
        new("cgroup.stat", NewInode(ctx, uid, gid, c, new InterfaceFile("cgroup.stat", new CgroupStat(c), 0x124))),
        new("cgroup.type", NewInode(ctx, uid, gid, c, new InterfaceFile("cgroup.type", new CgroupType(c), 0x124))),
        new("cgroup.kill", NewInode(ctx, uid, gid, c, new InterfaceFile("cgroup.kill", new CgroupKill(c), 0x80))),
        new("cgroup.freeze", NewInode(ctx, uid, gid, c, new InterfaceFile("cgroup.freeze", new CgroupFreeze(c), 0x1A4))),
        new("cgroup.events", NewInode(ctx, uid, gid, c, new InterfaceFile("cgroup.events", new CgroupEvents(c), 0x124)
        {
            IsEvent = true,
            OnEventCreated = inode => c.EventsFile = inode,
        })),
    ];

    // Returns the inode of an interface file (Go: newInode).
    internal Kernfs.Inode NewInode(IContext ctx, KUID uid, KGID gid, CgroupNode c, InterfaceFile def)
    {
        if (def.IsEvent)
        {
            EventFile ef = NewEventFile(ctx, uid, gid, c, def.Source, def.Ctrl);
            def.OnEventCreated?.Invoke(ef);
            return ef;
        }
        var f = new CgroupInterfaceFile(c);
        IDynamicBytesSource src = def.Source is IWritableDynamicBytesSource ws
            ? new CgroupSourceWritable(c, def.Ctrl, ws, def.NsDelegatable)
            : new CgroupSourceReadOnly(c, def.Ctrl, def.Source);
        f.InitWithIDs(ctx, uid, gid, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), src, new FileMode(def.Perm));
        return f;
    }

    // Go: newEventFile.
    internal EventFile NewEventFile(IContext ctx, KUID uid, KGID gid, CgroupNode c, IDynamicBytesSource data, IController? ctrl)
    {
        if (data is IWritableDynamicBytesSource)
        {
            throw new InvalidOperationException("cgroup2fs: writable event file sources are not supported");
        }
        var f = new EventFile(c);
        f.InitWithIDs(ctx, uid, gid, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), new CgroupSourceReadOnly(c, ctrl, data), new FileMode(0x124));
        return f;
    }

    // Records block I/O of tasks through a weak reference (Go: bindIOAccountant).
    internal void BindIOAccountant(VirtualFilesystem vfsObj) =>
        BlockdevPkg.Of(vfsObj).SetIOAccountant(new WeakIOAccountant(new WeakReference<Cgroup2Filesystem>(this)));

    private void UnbindIOAccountant()
    {
        VirtualFilesystem? vfsObj = VFSFilesystem().VirtualFilesystem();
        if (vfsObj is not null)
        {
            BlockdevPkg.Of(vfsObj).SetIOAccountant(null);
        }
    }

    // Go: releaseXplat. The enforcer and bandwidth nodes are not ported.
    // The Kernel whose clock the CPU budgets read. Go reads one host clock per
    // process; the port reads the clock of the Kernel that made the
    // filesystem, so tests can replace it.
    internal WeakReference<KernelT>? _clockKernel;

    // The Kernel that save and the enforcers use (Go: memEnforcer.saveKernel).
    private WeakReference<KernelT>? _saveKernel;

    /// <summary>The Kernel known from save, restore, or the memory enforcer, or null.</summary>
    internal KernelT? SaveKernel() => _saveKernel is not null && _saveKernel.TryGetTarget(out var k) ? k : null;

    /// <summary>Records the Kernel that owns the filesystem (Go: memEnforcer.saveKernel = weak.Make(k)).</summary>
    internal void SetSaveKernel(KernelT k) => _saveKernel = new WeakReference<KernelT>(k);

    /// <summary>The clock of new CPU budgets.</summary>
    internal BandwidthClock BandwidthClock() =>
        _clockKernel is not null && _clockKernel.TryGetTarget(out var k) ? k.BandwidthClock : Gvx.Sentry.Kernel.BandwidthClock.Host;

    // Collects every cpu controller of the tree. TreeMu is held.
    private void CollectCpuCtrlsLocked(CgroupNode c, List<CpuCtrl> output, bool limitedOnly)
    {
        if (c.Ctrls[(int)Cgroup2Ctrl.CPU] is CpuCtrl cc && (!limitedOnly || (cc.IsActive() && cc.HasFiniteMax)))
        {
            output.Add(cc);
        }
        foreach (CgroupNode child in c.ChildrenSet)
        {
            CollectCpuCtrlsLocked(child, output, limitedOnly);
        }
    }

    /// <summary>The cpu controllers of the tree, root first.</summary>
    internal List<CpuCtrl> CpuCtrls(bool limitedOnly)
    {
        var ctrls = new List<CpuCtrl>();
        if (Root?.Inode() is not CgroupNode root)
        {
            return ctrls;
        }
        TreeMu.RLock();
        try
        {
            CollectCpuCtrlsLocked(root, ctrls, limitedOnly);
        }
        finally
        {
            TreeMu.RUnlock();
        }
        return ctrls;
    }

    // Stops the memory enforcer and removes the CPU limits when the filesystem
    // releases its tree (Go: releaseXplat).
    private void ReleaseXplat()
    {
        UnbindIOAccountant();
        StopMemoryEnforcer();
        foreach (CpuCtrl cc in CpuCtrls(false))
        {
            cc.ReleaseBandwidth();
        }
    }

    /// <summary>Charges block I/O to the io controller of the cgroup of the calling task (Go: AccountIO).</summary>
    public void AccountIO(IContext? ctx, uint major, uint minor, Blockdev.Op op, ulong nbytes, ulong ios)
    {
        if (ctx is null || (nbytes == 0 && ios == 0))
        {
            return;
        }
        KTask? t = KernelT.TaskFromContext(ctx);
        if (t is null)
        {
            return;
        }
        CgroupNode? cg = t.Cgroup2() as CgroupNode;
        if (cg is null || !ReferenceEquals(cg.Fs, this))
        {
            cg = Root?.Inode() as CgroupNode;
        }
        if (cg?.ClosestCtrls?[(int)Cgroup2Ctrl.IO] is IoCtrl ctrl)
        {
            ctrl.Account(major, minor, op, nbytes, ios);
        }
    }
}

// Go: weakIOAccountant.
internal sealed class WeakIOAccountant(WeakReference<Cgroup2Filesystem> fs) : Blockdev.IIOAccountant
{
    public void AccountIO(IContext ctx, uint major, uint minor, Blockdev.Op op, ulong nbytes, ulong ios)
    {
        if (fs.TryGetTarget(out Cgroup2Filesystem? f))
        {
            f.AccountIO(ctx, major, minor, op, nbytes, ios);
        }
    }
}
