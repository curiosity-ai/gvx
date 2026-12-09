// Port of pkg/sentry/fsimpl/cgroup2fs/cgroup.go, xattr.go, and the
// reparenting helpers of cpu.go and cpu_xplat.go.
//
// Lock order:
//
//	kernfs.Filesystem.Mu
//	  Cgroup2Filesystem.TreeMu
//	    OrderedChildren.Mu
//	    kernel.TaskSet.Mu
//	      Cgroup2Filesystem.TasksMu
//	        kernel.SignalHandlers.Mu
//	          kernel.CgroupRegistry.mu
//	        kernel.Task cgroup2 lock
//
// TreeMu (Linux's cgroup_mutex) governs topology, controllers, and eBPF
// programs; TasksMu (Linux's css_set_lock) governs membership. Go walks the
// children and task maps in random order; the port walks them in insertion
// order, and every walk below has an order-independent result.

using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Sentry.Vfs.Memxattr;
using Gvx.Usermem;
using AtomicBool = Gvx.AtomicBitops.Bool;
using AtomicInt64 = Gvx.AtomicBitops.Int64;
using FileMode = Gvx.Abi.FileMode;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using KTask = Gvx.Sentry.Kernel.Task;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Cgroup2fs;

/// <summary>A cgroup2 directory inode (Go: cgroup).</summary>
public sealed partial class CgroupNode : Kernfs.OrderedChildrenInode, ICgroup2, Kernfs.IInodeWithXattrs, ICPUBandwidthProvider
{
    /// <summary>The value of cgroup.max.descendants and cgroup.max.depth for no limit.</summary>
    internal const long LimitMax = -1;

    private readonly FileLocks _locks = new();

    internal readonly Cgroup2Filesystem Fs;
    internal readonly CgroupNode? Parent;
    internal EventFile? EventsFile;
    internal readonly string PathField;
    internal readonly int Level;

    private AtomicBool _deleted;

    // Protected by Fs.TreeMu.
    internal readonly HashSet<CgroupNode> ChildrenSet = new(ReferenceEqualityComparer.Instance);
    internal readonly bool[] SubtreeCtrls = new bool[Cgroup2Consts.NumControllers];
    internal readonly IController?[] Ctrls = new IController?[Cgroup2Consts.NumControllers];

    // Protected by Fs.TasksMu.
    internal readonly HashSet<KTask> Tasks = new(ReferenceEqualityComparer.Instance);
    internal AtomicInt64 TasksCount;

    // The deepest enabled controller of each type at or above this cgroup.
    // Replaced, never mutated, so readers need no lock.
    private IController?[]? _closestCtrls;

    internal AtomicInt64 NrPopulatedChildren;
    internal AtomicInt64 MaxDescendants;
    internal AtomicInt64 MaxDepth;
    internal AtomicInt64 NrDescendants;

    // Protected by Fs.TasksMu.
    private ulong _killSeq;
    private bool _freezeRequested;
    private AtomicInt64 _nrFreezeCredits;
    private AtomicInt64 _nrChildrenWithCredits;

    private readonly SimpleExtendedAttributes _xattrs = new();

    // Protected by Fs.TreeMu.
    private Cgroup2BPF? _bpf;

    internal CgroupNode(Cgroup2Filesystem fs, string path, CgroupNode? parent)
    {
        Fs = fs;
        PathField = path;
        Parent = parent;
        Level = parent is null ? 0 : parent.Level + 1;
    }

    internal IController?[]? ClosestCtrls => Volatile.Read(ref _closestCtrls);

    private void StoreClosestCtrls(IController?[] set) => Volatile.Write(ref _closestCtrls, set);

    // Whether this cgroup or an ancestor requested a freeze. Fs.TasksMu is held.
    private bool FreezeOrderedLocked()
    {
        for (CgroupNode? cg = this; cg is not null; cg = cg.Parent)
        {
            if (cg._freezeRequested)
            {
                return true;
            }
        }
        return false;
    }

    // Precondition: Fs.TreeMu is locked.
    internal void InitRoot(IContext ctx)
    {
        var arr = new IController?[Cgroup2Consts.NumControllers];
        for (int i = 0; i < Cgroup2Consts.NumControllers; i++)
        {
            // The root cgroup has every controller active.
            IController ctrl = NewControllerWithXplat((Cgroup2Ctrl)i)!;
            Ctrls[i] = ctrl;
            PopulateInterfaceFiles(ctx, ctrl);
            arr[i] = Ctrls[i];
        }
        StoreClosestCtrls(arr);
    }

    // Precondition: Fs.TreeMu is locked.
    internal void Init(IContext ctx)
    {
        if (Parent is null)
        {
            throw new InvalidOperationException("cgroup tree inconsistency: init called on root cgroup");
        }
        IController?[] parentSet = Parent.ClosestCtrls ?? throw new InvalidOperationException("cgroup tree inconsistency: parent closestCtrls is nil");
        var arr = new IController?[Cgroup2Consts.NumControllers];
        for (int i = 0; i < Cgroup2Consts.NumControllers; i++)
        {
            if (Parent.SubtreeCtrls[i])
            {
                IController ctrl = NewControllerWithXplat((Cgroup2Ctrl)i)!;
                Ctrls[i] = ctrl;
                PopulateInterfaceFiles(ctx, ctrl);
            }
            arr[i] = Ctrls[i] ?? parentSet[i];
        }
        StoreClosestCtrls(arr);
    }

    /// <inheritdoc/>
    public override bool Keep() => true;

    /// <inheritdoc/>
    public override Errno SetStat(IContext ctx, VfsFilesystem fs, Credentials creds, SetStatOptions opts) => SetStatAttrs(ctx, fs, creds, opts);

    /// <inheritdoc/>
    public override Errno StatFS(IContext ctx, VfsFilesystem fs, out Statfs statfs)
    {
        statfs = VfsFns.GenericStatFS(Linux.CGROUP2_SUPER_MAGIC);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry kd, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        opts.Flags &= (uint)(Linux.O_ACCMODE | Linux.O_CREAT | Linux.O_EXCL | Linux.O_TRUNC |
            Linux.O_DIRECTORY | Linux.O_NOFOLLOW | Linux.O_NONBLOCK | Linux.O_NOCTTY);
        Errno err = Kernfs.GenericDirectoryFD.NewGenericDirectoryFD(rp.Mount(), kd, rp.Credentials(), Children, _locks, opts,
            new Kernfs.GenericDirectoryFDOptions { SeekEnd = Kernfs.SeekEndConfig.SeekEndStaticEntries }, out Kernfs.GenericDirectoryFD? gfd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = gfd!.VFSFileDescription();
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override bool Valid(IContext ctx, KDentry parent, ReadOnlySpan<byte> name) => !_deleted.Load();

    /// <inheritdoc/>
    public override Errno Lookup(IContext ctx, ReadOnlySpan<byte> name, out KInode? inode)
    {
        if (_deleted.Load())
        {
            inode = null;
            return Errno.ENOENT;
        }
        return Children.Lookup(ctx, name, out inode);
    }

    /// <inheritdoc/>
    public override Errno NewDir(IContext ctx, ByteString name, MkdirOptions opts, out KInode? inode)
    {
        inode = null;
        if (name.Span.IndexOf((byte)'\n') >= 0)
        {
            return Errno.EINVAL;
        }
        Fs.TreeMu.Lock();
        try
        {
            if (_deleted.Load())
            {
                return Errno.ENOENT;
            }
            Errno err = CheckLimitsLocked();
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            var mode = new FileMode((ushort)(opts.Mode.Permissions() | Linux.ModeDirectory));
            Credentials creds = AuthPkgCreds(ctx);
            return Children.Inserter(name, () =>
            {
                IncLinks(1);
                string childPath = PathField;
                if (childPath != "/")
                {
                    childPath += "/";
                }
                childPath += name.ToString();
                return Fs.NewCgroupLocked(ctx, creds, mode, childPath, this);
            }, out inode);
        }
        finally
        {
            Fs.TreeMu.Unlock();
        }
    }

    private static Credentials AuthPkgCreds(IContext ctx) =>
        ctx.Value(Kernel.Auth.ContextID.CtxCredentials) as Credentials ?? Credentials.NewAnonymousCredentials();

    /// <inheritdoc/>
    public override Errno Unlink(IContext ctx, ByteString name, KInode child) => Errno.EPERM;

    /// <summary>
    /// Returns false, so that kernfs does not fail with ENOTEMPTY; RmDir
    /// fails with EBUSY instead (Go: HasChildren).
    /// </summary>
    public override bool HasChildren() => false;

    /// <inheritdoc/>
    public override Errno RmDir(IContext ctx, ByteString name, KInode child)
    {
        if (child is not CgroupNode childCgroup)
        {
            return Errno.ENOTDIR;
        }
        Fs.TreeMu.Lock();
        try
        {
            if (childCgroup.Links() - 2 > 0 || childCgroup.Populated())
            {
                return Errno.EBUSY;
            }
            Errno err = Children.RmDir(ctx, name, child);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            DecLinks();
            ChildrenSet.Remove(childCgroup);
            childCgroup._deleted.Store(true);
            childCgroup.ReleaseCPUBandwidth();
            for (CgroupNode? curr = this; curr is not null; curr = curr.Parent)
            {
                curr.NrDescendants.Add(-1);
            }
            return Errno.NOERRNO;
        }
        finally
        {
            Fs.TreeMu.Unlock();
        }
    }

    /// <inheritdoc/>
    public override Errno Rename(IContext ctx, ByteString oldname, ByteString newname, KInode child, KInode dstDir) => Errno.EPERM;

    // Whether this cgroup or a descendant has tasks.
    internal bool Populated() => TasksCount.Load() > 0 || NrPopulatedChildren.Load() > 0;

    // Propagates a 0/1 crossing of TasksCount up the ancestry. Fs.TasksMu is held.
    private void UpdatePopulated(IContext ctx, bool populated)
    {
        if (NrPopulatedChildren.Load() > 0)
        {
            return;
        }
        long diff = populated ? 1 : -1;
        CgroupNode? child = null;
        for (CgroupNode? curr = this; curr is not null; curr = curr.Parent)
        {
            bool wasPopulated = curr.Populated();
            if (child is not null)
            {
                curr.NrPopulatedChildren.Add(diff);
            }
            if (child is not null && wasPopulated == curr.Populated())
            {
                break;
            }
            curr.EventsFile?.Notify(ctx);
            child = curr;
        }
    }

    // The value of cgroup.freeze.
    internal bool FreezeRequestedForRead()
    {
        Fs.TasksMu.RLock();
        try
        {
            return _freezeRequested;
        }
        finally
        {
            Fs.TasksMu.RUnlock();
        }
    }

    private bool HasFreezeCredits() => _nrFreezeCredits.Load() > 0 || _nrChildrenWithCredits.Load() > 0;

    // The "frozen" value of cgroup.events.
    internal bool Frozen()
    {
        Fs.TasksMu.RLock();
        try
        {
            return FrozenLocked();
        }
        finally
        {
            Fs.TasksMu.RUnlock();
        }
    }

    private bool FrozenLocked() => FreezeOrderedLocked() && !HasFreezeCredits();

    // Propagates a 0/1 crossing of this cgroup's own credits up the ancestry.
    // Fs.TasksMu is held.
    private void PropagateHasCreditsLocked(IContext ctx, bool hasCredits, bool notify)
    {
        if (_nrChildrenWithCredits.Load() > 0)
        {
            return;
        }
        long diff = hasCredits ? 1 : -1;
        CgroupNode? h = null;
        if (notify)
        {
            for (CgroupNode? node = this; node is not null; node = node.Parent)
            {
                if (node._freezeRequested)
                {
                    h = node;
                }
            }
        }
        CgroupNode? child = null;
        bool pastH = h is null;
        for (CgroupNode? curr = this; curr is not null; curr = curr.Parent)
        {
            bool freezeOrdered = !pastH;
            bool hadCredits = curr.HasFreezeCredits();
            if (child is not null)
            {
                curr._nrChildrenWithCredits.Add(diff);
            }
            if (child is not null && hadCredits == curr.HasFreezeCredits())
            {
                break;
            }
            if (freezeOrdered && notify)
            {
                curr.EventsFile?.Notify(ctx);
            }
            if (ReferenceEquals(curr, h))
            {
                pastH = true;
            }
            child = curr;
        }
    }

    // Applies delta to the credits of creditCg. Its Fs.TasksMu is held.
    private static void ApplyFreezeCreditDeltaLocked(IContext ctx, FreezeCreditDelta delta, ICgroup2? creditCg, bool notify)
    {
        if (creditCg is null)
        {
            return;
        }
        var c = (CgroupNode)creditCg;
        switch (delta)
        {
            case FreezeCreditDelta.None:
                break;
            case FreezeCreditDelta.Issue:
                if (c._nrFreezeCredits.Add(1) == 1)
                {
                    c.PropagateHasCreditsLocked(ctx, true, notify);
                }
                break;
            case FreezeCreditDelta.Retract:
                if (c._nrFreezeCredits.Add(-1) == 0)
                {
                    c.PropagateHasCreditsLocked(ctx, false, notify);
                }
                break;
            default:
                throw new InvalidOperationException($"cgroup2fs: unknown FreezeCreditDelta {(int)delta}");
        }
    }

    /// <inheritdoc/>
    public void ApplyFreezeCreditDelta(IContext ctx, FreezeCreditDelta delta)
    {
        Fs.TasksMu.Lock();
        try
        {
            ApplyFreezeCreditDeltaLocked(ctx, delta, this, true);
        }
        finally
        {
            Fs.TasksMu.Unlock();
        }
    }

    // Changes the controllers enabled for the children. Fs.TreeMu is locked.
    private void SetControllersLocked(IContext ctx, List<Cgroup2Ctrl> enable, List<Cgroup2Ctrl> disable)
    {
        var cTypes = new List<Cgroup2Ctrl>();
        foreach (Cgroup2Ctrl cType in enable)
        {
            if (!SubtreeCtrls[(int)cType])
            {
                SubtreeCtrls[(int)cType] = true;
                cTypes.Add(cType);
            }
        }
        foreach (Cgroup2Ctrl cType in disable)
        {
            if (SubtreeCtrls[(int)cType])
            {
                SubtreeCtrls[(int)cType] = false;
                cTypes.Add(cType);
            }
        }
        if (cTypes.Count > 0)
        {
            foreach (CgroupNode child in ChildrenSet)
            {
                child.RebuildCtrlsLocked(ctx, cTypes);
            }
        }
    }

    // Reconciles the controllers of this cgroup with the parent's
    // subtree_control. Fs.TreeMu is locked.
    private void RebuildCtrlsLocked(IContext ctx, List<Cgroup2Ctrl> cTypes)
    {
        if (Parent is null)
        {
            throw new InvalidOperationException("cgroup tree inconsistency: rebuildCtrlsLocked called on root");
        }
        foreach (Cgroup2Ctrl cType in cTypes)
        {
            int i = (int)cType;
            if (Parent.SubtreeCtrls[i] && Ctrls[i] is null)
            {
                IController ctrl = NewControllerWithXplat(cType)!;
                Ctrls[i] = ctrl;
                PopulateInterfaceFiles(ctx, ctrl);
                if (ctrl is Pids newPids)
                {
                    ChargePidsForExistingTasksLocked(newPids);
                }
            }
            else if (!Parent.SubtreeCtrls[i] && Ctrls[i] is { } ctrl)
            {
                Ctrls[i] = null;
                RemoveInterfaceFiles(ctx, ctrl);
                ctrl.Detach();
                // Move the tasks and usage of the cpu controller to the
                // parent, so that disabling +cpu does not discard them.
                if (ctrl is CpuCtrl oldCPU)
                {
                    ReparentCPUOnDisableLocked(oldCPU);
                }
            }
        }
        if (!UpdateClosestCtrlsLocked(cTypes))
        {
            return;
        }
        WalkSubtreeLocked(child => child.UpdateClosestCtrlsLocked(cTypes));
        foreach (Cgroup2Ctrl cType in cTypes)
        {
            if (cType == Cgroup2Ctrl.Memory)
            {
                // The memory controller changed: update the memory cgroup IDs
                // of the tasks in this subtree.
                Fs.TasksMu.Lock();
                try
                {
                    UpdateTaskMemoryCgIDsLocked();
                    WalkSubtreeLocked(child =>
                    {
                        child.UpdateTaskMemoryCgIDsLocked();
                        return true;
                    });
                }
                finally
                {
                    Fs.TasksMu.Unlock();
                }
            }
        }
    }

    // Charges a new pids controller for the tasks already in this subtree.
    // Fs.TreeMu is held.
    private void ChargePidsForExistingTasksLocked(Pids p)
    {
        Fs.TasksMu.RLock();
        try
        {
            long n = TasksCount.Load();
            WalkSubtreeLocked(child =>
            {
                n += child.TasksCount.Load();
                return true;
            });
            if (n == 0)
            {
                return;
            }
            p.Charge(n);
        }
        finally
        {
            Fs.TasksMu.RUnlock();
        }
    }

    // Updates the cached nearest controllers of cTypes; returns whether they
    // changed. Fs.TreeMu is locked.
    private bool UpdateClosestCtrlsLocked(List<Cgroup2Ctrl> cTypes)
    {
        IController?[] curSet = (IController?[])(ClosestCtrls ?? throw new InvalidOperationException("cgroup tree inconsistency: closestCtrls is nil")).Clone();
        IController?[]? parentSet = null;
        if (Parent is not null)
        {
            parentSet = Parent.ClosestCtrls ?? throw new InvalidOperationException("cgroup tree inconsistency: parent closestCtrls is nil");
        }
        bool changed = false;
        foreach (Cgroup2Ctrl cType in cTypes)
        {
            int i = (int)cType;
            IController? ctrl = Ctrls[i] ?? parentSet?[i];
            if (!ReferenceEquals(curSet[i], ctrl))
            {
                curSet[i] = ctrl;
                changed = true;
            }
        }
        if (changed)
        {
            StoreClosestCtrls(curSet);
        }
        return changed;
    }

    /// <inheritdoc/>
    public Errno CanEnter(IContext ctx, KTask t, out Action? rollback, out Action? commit)
    {
        IController?[]? curSet = ClosestCtrls;
        if (curSet is null)
        {
            rollback = static () => { };
            commit = static () => { };
            return Errno.NOERRNO;
        }
        for (int i = 0; i < curSet.Length; i++)
        {
            IController? ctrl = curSet[i];
            if (ctrl is null)
            {
                continue;
            }
            if (!ctrl.CanEnter(ctx, t))
            {
                for (int j = 0; j < i; j++)
                {
                    curSet[j]?.CancelEnter(ctx, t);
                }
                rollback = null;
                commit = null;
                return Errno.EAGAIN;
            }
        }
        // Bind both to curSet, so that a concurrent update of the closest
        // controllers is safe.
        rollback = () =>
        {
            foreach (IController? ctrl in curSet)
            {
                ctrl?.CancelEnter(ctx, t);
            }
        };
        commit = () => CommitEnter(ctx, t, curSet);
        return Errno.NOERRNO;
    }

    private void CommitEnter(IContext ctx, KTask t, IController?[] curSet)
    {
        Fs.TasksMu.Lock();
        try
        {
            Tasks.Add(t);
            if (TasksCount.Add(1) == 1)
            {
                UpdatePopulated(ctx, true);
            }
            // In the same critical section as the insertion, or a
            // concurrent thaw could miss t.
            FreezeCreditDelta delta = t.ApplyFreezeTasksLocked(this, FreezeOrderedLocked(), out ICgroup2? creditCg);
            ApplyFreezeCreditDeltaLocked(ctx, delta, creditCg, true);
        }
        finally
        {
            Fs.TasksMu.Unlock();
        }
        foreach (IController? ctrl in curSet)
        {
            ctrl?.Enter(ctx, t);
        }
    }

    /// <inheritdoc/>
    public void Exit(IContext ctx, KTask t)
    {
        Fs.TasksMu.Lock();
        try
        {
            Tasks.Remove(t);
            if (TasksCount.Add(-1) == 0)
            {
                UpdatePopulated(ctx, false);
            }
            // Retract a credit t still holds: it may die unparked.
            FreezeCreditDelta delta = t.ResolveFreezeCreditTasksLocked(out ICgroup2? creditCg);
            ApplyFreezeCreditDeltaLocked(ctx, delta, creditCg, true);
        }
        finally
        {
            Fs.TasksMu.Unlock();
        }
        IController?[]? curSet = ClosestCtrls;
        if (curSet is null)
        {
            return;
        }
        foreach (IController? ctrl in curSet)
        {
            ctrl?.Exit(ctx, t);
        }
    }

    /// <inheritdoc/>
    public Errno CanCloneInto(IContext ctx, Credentials creds, CgroupNamespace? ns)
    {
        if (_deleted.Load())
        {
            return Errno.ENOENT;
        }
        if (Parent is not null && HasControllersEnabledLocked())
        {
            return Errno.EBUSY;
        }
        Errno err = Children.Lookup(ctx, "cgroup.procs"u8, out KInode? inode);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = inode!.CheckPermissions(ctx, creds, AccessTypes.MayWrite);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        finally
        {
            inode!.DecRef(ctx);
        }
        KTask? t = KernelT.TaskFromContext(ctx);
        if (t is not null && t.Cgroup2() is CgroupNode parentCg)
        {
            CgroupNode? nsRoot = ns?.Root() as CgroupNode;
            return CheckMigrationPermsLocked(ctx, creds, parentCg, nsRoot);
        }
        return Errno.NOERRNO;
    }

    private bool CanAttach(IContext ctx, AttachCtx actx)
    {
        IController?[]? curSet = ClosestCtrls;
        if (curSet is null)
        {
            return true;
        }
        for (int i = 0; i < curSet.Length; i++)
        {
            IController? ctrl = curSet[i];
            if (ctrl is null)
            {
                continue;
            }
            if (!ctrl.CanAttach(ctx, actx))
            {
                for (int j = 0; j < i; j++)
                {
                    curSet[j]?.CancelAttach(ctx, actx);
                }
                return false;
            }
        }
        return true;
    }

    // Migrates the tasks of actx into this cgroup (cgroup.procs writes).
    private void Attach(IContext ctx, AttachCtx actx)
    {
        Fs.TasksMu.Lock();
        try
        {
            foreach (KTask t in actx.Tasks)
            {
                t.SetCgroup2(this);
                CgroupNode oldNode = actx.OldNodes[t] ?? throw new InvalidOperationException("cgroup tree inconsistency: task has no cgroup2 node");
                oldNode.Tasks.Remove(t);
                if (oldNode.TasksCount.Add(-1) == 0)
                {
                    oldNode.UpdatePopulated(ctx, false);
                }
                Tasks.Add(t);
                if (TasksCount.Add(1) == 1)
                {
                    UpdatePopulated(ctx, true);
                }
                // The migration variant moves an unparked credit between
                // cgroups when the effective freeze order stays the same.
                var (delta1, cg1, delta2, cg2) = t.ApplyFreezeForMigrationTasksLocked(this, FreezeOrderedLocked());
                ApplyFreezeCreditDeltaLocked(ctx, delta1, cg1, true);
                ApplyFreezeCreditDeltaLocked(ctx, delta2, cg2, true);
            }
        }
        finally
        {
            Fs.TasksMu.Unlock();
        }
        IController?[]? curSet = ClosestCtrls;
        if (curSet is null)
        {
            return;
        }
        foreach (IController? ctrl in curSet)
        {
            ctrl?.Attach(ctx, actx);
        }
    }

    // Adds the interface files of ctrl (Go: populateInterfaceFiles).
    private void PopulateInterfaceFiles(IContext ctx, IController? ctrl)
    {
        if (ctrl is null)
        {
            return;
        }
        KUID uid = UID();
        KGID gid = GID();
        void AddFile(InterfaceFile def)
        {
            def.Ctrl = ctrl;
            if (Parent is null && !def.ShowAtRoot)
            {
                return;
            }
            KInode inode = Fs.NewInode(ctx, uid, gid, this, def);
            Errno err = Children.Insert(ByteString.FromString(def.Name), inode);
            if (err != Errno.NOERRNO)
            {
                Log.Warningf($"cgroup2fs: failed to insert interface file {GoText.Quote(def.Name)}: {err.Message()}");
            }
        }
        foreach (InterfaceFile def in ctrl.InterfaceFiles())
        {
            AddFile(def);
        }
        foreach (InterfaceFile def in Xplat.InterfaceFiles(ctrl))
        {
            AddFile(def);
        }
    }

    // Removes the interface files of ctrl (Go: removeInterfaceFiles).
    private void RemoveInterfaceFiles(IContext ctx, IController? ctrl)
    {
        if (ctrl is null)
        {
            return;
        }
        void RemoveName(string name)
        {
            ByteString bname = ByteString.FromString(name);
            if (Children.Lookup(ctx, bname.Span, out KInode? inode) == Errno.NOERRNO)
            {
                Children.Unlink(ctx, bname, inode!);
                inode!.DecRef(ctx);
            }
        }
        foreach (string name in ctrl.InterfaceFileNames())
        {
            RemoveName(name);
        }
        foreach (string name in Xplat.InterfaceFileNames(ctrl))
        {
            RemoveName(name);
        }
    }

    /// <inheritdoc/>
    public string Path() => PathField;

    /// <summary>
    /// Returns the path relative to nsRoot, as Linux's cgroup_path_ns(): it
    /// starts with '/', with a leading "/.." per level between nsRoot and
    /// the lowest common ancestor (Go: PathFrom).
    /// </summary>
    public string PathFrom(ICgroup2? nsRoot)
    {
        if (nsRoot is not CgroupNode root || !ReferenceEquals(root.Fs, Fs) || root.Parent is null)
        {
            return Path();
        }
        CgroupNode lca = LowestCommonAncestor(this, root)!;
        var b = new StringBuilder();
        for (int i = 0; i < root.Level - lca.Level; i++)
        {
            b.Append("/..");
        }
        if (!ReferenceEquals(this, lca))
        {
            b.Append(lca.Parent is null ? PathField : PathField[lca.PathField.Length..]);
        }
        if (b.Length == 0)
        {
            b.Append('/');
        }
        return b.ToString();
    }

    /// <inheritdoc/>
    public bool Deleted() => _deleted.Load();

    /// <inheritdoc/>
    public void IfBPF(Action<Cgroup2BPF> f)
    {
        Fs.TreeMu.RLock();
        try
        {
            if (_bpf is not null)
            {
                f(_bpf);
            }
        }
        finally
        {
            Fs.TreeMu.RUnlock();
        }
    }

    /// <inheritdoc/>
    public Errno WriteBPF(Func<Cgroup2BPF, Cgroup2BPF?[], Errno> f)
    {
        Fs.TreeMu.Lock();
        try
        {
            Cgroup2BPF bpf = _bpf ?? new Cgroup2BPF();
            var ancestors = new List<Cgroup2BPF?>(Level);
            for (CgroupNode? cur = Parent; cur is not null; cur = cur.Parent)
            {
                ancestors.Add(cur._bpf);
            }
            Errno err = f(bpf, [.. ancestors]);
            if (err == Errno.NOERRNO)
            {
                _bpf = bpf;
            }
            return err;
        }
        finally
        {
            Fs.TreeMu.Unlock();
        }
    }

    /// <inheritdoc/>
    public ulong KillSeq()
    {
        Fs.TasksMu.RLock();
        try
        {
            return _killSeq;
        }
        finally
        {
            Fs.TasksMu.RUnlock();
        }
    }

    // Fs.TreeMu is held.
    internal bool IsControllerAvailableLocked(Cgroup2Ctrl i) => Parent is not null ? Parent.SubtreeCtrls[(int)i] : Ctrls[(int)i] is not null;

    // Calls f on each descendant; f returns false to skip a branch. Fs.TreeMu is held.
    internal void WalkSubtreeLocked(Func<CgroupNode, bool> f)
    {
        foreach (CgroupNode child in ChildrenSet)
        {
            if (f(child))
            {
                child.WalkSubtreeLocked(f);
            }
        }
    }

    // Checks whether the caller may move a process from oldNode to this
    // cgroup. Fs.TreeMu is held.
    private Errno CheckMigrationPermsLocked(IContext ctx, Credentials creds, CgroupNode oldNode, CgroupNode? nsRoot)
    {
        CgroupNode? lca = LowestCommonAncestor(oldNode, this);
        if (lca is null)
        {
            return Errno.NOERRNO;
        }
        Errno err = lca.Children.Lookup(ctx, "cgroup.procs"u8, out KInode? lcaProcs);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = lcaProcs!.CheckPermissions(ctx, creds, AccessTypes.MayWrite);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        finally
        {
            lcaProcs!.DecRef(ctx);
        }
        // With nsdelegate, both cgroups must be visible from the cgroup
        // namespace of the migrating task.
        if (Fs.NsDelegate.Load() && nsRoot is not null)
        {
            if (!oldNode.IsDescendantOf(nsRoot) || !IsDescendantOf(nsRoot))
            {
                return Errno.ENOENT;
            }
        }
        return Errno.NOERRNO;
    }

    // Whether this cgroup is ancestor or below it.
    private bool IsDescendantOf(CgroupNode? ancestor)
    {
        if (ancestor is null)
        {
            return false;
        }
        CgroupNode? c = this;
        while (c is not null && c.Level > ancestor.Level)
        {
            c = c.Parent;
        }
        return ReferenceEquals(c, ancestor);
    }

    // Rejects writes from inside a non-init cgroup namespace to
    // non-delegatable files of its root cgroup under nsdelegate.
    internal Errno CheckNSDelegateWrite(IContext ctx, FileDescription? fd)
    {
        if (!Fs.NsDelegate.Load() || fd is null)
        {
            return Errno.NOERRNO;
        }
        if (fd.Impl() is not InterfaceFD ifd || ifd.Ns is null)
        {
            return Errno.NOERRNO;
        }
        KernelT? k = KernelT.KernelFromContext(ctx);
        if (k is null || ReferenceEquals(ifd.Ns, k.RootCgroupNamespace()))
        {
            return Errno.NOERRNO;
        }
        return ReferenceEquals(ifd.Ns.Root(), this) ? Errno.EPERM : Errno.NOERRNO;
    }

    private static CgroupNode? LowestCommonAncestor(CgroupNode? a, CgroupNode? b)
    {
        int da = a!.Level;
        int db = b!.Level;
        while (da > db)
        {
            a = a!.Parent;
            da--;
        }
        while (db > da)
        {
            b = b!.Parent;
            db--;
        }
        while (!ReferenceEquals(a, b) && a is not null && b is not null)
        {
            a = a.Parent;
            b = b.Parent;
        }
        return a;
    }

    // Checks cgroup.max.depth and cgroup.max.descendants. Fs.TreeMu is held.
    private Errno CheckLimitsLocked()
    {
        for (CgroupNode? curr = this; curr is not null; curr = curr.Parent)
        {
            long maxDepth = curr.MaxDepth.Load();
            long maxDesc = curr.MaxDescendants.Load();
            if (maxDepth != LimitMax && Level - curr.Level >= maxDepth)
            {
                return Errno.EAGAIN;
            }
            if (maxDesc != LimitMax && curr.NrDescendants.Load() >= maxDesc)
            {
                return Errno.EAGAIN;
            }
        }
        return Errno.NOERRNO;
    }

    // Fs.TreeMu is held.
    private bool HasControllersEnabledLocked() => Array.IndexOf(SubtreeCtrls, true) >= 0;

    // Handles writes to cgroup.procs. nsRoot is the root of the cgroup
    // namespace of the opener of the file.
    internal Errno AttachProcess(IContext ctx, Credentials creds, CgroupNode? nsRoot, int pid)
    {
        Fs.TreeMu.Lock();
        try
        {
            if (_deleted.Load())
            {
                return Errno.ENODEV;
            }
            // No internal processes (cgroup-v2.rst).
            if (Parent is not null && HasControllersEnabledLocked())
            {
                return Errno.EBUSY;
            }
            KTask? t = KernelT.TaskFromContext(ctx);
            if (t is null)
            {
                return Errno.NOERRNO;
            }
            KTask? targetTask = pid != 0 ? t.PIDNamespace().TaskWithID(new ThreadID(pid)) : t;
            if (targetTask is null)
            {
                return Errno.ESRCH;
            }
            var oldNode = (CgroupNode)targetTask.Cgroup2();
            Errno err = CheckMigrationPermsLocked(ctx, creds, oldNode, nsRoot);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            // The TaskSet lock keeps the thread group membership stable.
            Errno errRet = Errno.NOERRNO;
            targetTask.ThreadGroup().WithTaskSetRLock(() =>
            {
                var actx = new AttachCtx();
                targetTask.ThreadGroup().ForEachTaskLocked(tt =>
                {
                    if (tt.ExitState() < TaskExitState.TaskExitInitiated)
                    {
                        var tn = tt.Cgroup2() as CgroupNode;
                        if (!ReferenceEquals(tn, this))
                        {
                            actx.Tasks.Add(tt);
                            actx.OldNodes[tt] = tn!;
                        }
                    }
                    return true;
                });
                if (actx.Tasks.Count > 0)
                {
                    if (!CanAttach(ctx, actx))
                    {
                        errRet = Errno.EAGAIN;
                        return;
                    }
                    Attach(ctx, actx);
                }
            });
            return errRet;
        }
        finally
        {
            Fs.TreeMu.Unlock();
        }
    }

    // Returns the thread group IDs in currPidns of the tasks in this cgroup,
    // sorted (Go: getPIDsInNamespace).
    internal List<int> GetPIDsInNamespace(PIDNamespace? currPidns)
    {
        var pids = new List<int>();
        if (currPidns is null)
        {
            return pids;
        }
        KTask[] tasks;
        Fs.TasksMu.RLock();
        try
        {
            tasks = [.. Tasks];
        }
        finally
        {
            Fs.TasksMu.RUnlock();
        }
        var ids = new HashSet<int>();
        currPidns.Owner.Mu.RLock();
        try
        {
            foreach (KTask task in tasks)
            {
                if (task.ExitStateLocked() < TaskExitState.TaskExitInitiated)
                {
                    int id = currPidns.Tgids.TryGetValue(task.ThreadGroup(), out ThreadID tid) ? tid.Value : 0;
                    if (id != 0)
                    {
                        ids.Add(id);
                    }
                }
            }
        }
        finally
        {
            currPidns.Owner.Mu.RUnlock();
        }
        pids.AddRange(ids);
        pids.Sort();
        return pids;
    }

    // Handles writes to cgroup.subtree_control.
    internal Errno SetSubtreeControl(IContext ctx, List<Cgroup2Ctrl> enable, List<Cgroup2Ctrl> disable)
    {
        Fs.TreeMu.Lock();
        try
        {
            if (_deleted.Load())
            {
                return Errno.ENODEV;
            }
            foreach (Cgroup2Ctrl cType in enable)
            {
                if (!IsControllerAvailableLocked(cType))
                {
                    return Errno.ENOENT;
                }
                // No internal processes; the root is exempt.
                if (Parent is not null && TasksCount.Load() > 0)
                {
                    return Errno.EBUSY;
                }
            }
            foreach (Cgroup2Ctrl cType in disable)
            {
                // A child that enables the controller blocks the disable.
                foreach (CgroupNode child in ChildrenSet)
                {
                    if (child.SubtreeCtrls[(int)cType])
                    {
                        return Errno.EBUSY;
                    }
                }
            }
            SetControllersLocked(ctx, enable, disable);
            return Errno.NOERRNO;
        }
        finally
        {
            Fs.TreeMu.Unlock();
        }
    }

    // Handles writes to cgroup.kill.
    internal Errno Kill(IContext ctx)
    {
        Fs.TreeMu.Lock();
        try
        {
            if (_deleted.Load())
            {
                return Errno.ENODEV;
            }
            List<KTask> toKill;
            Fs.TasksMu.Lock();
            try
            {
                // Mark the kill across the subtree; racing forks check it.
                _killSeq++;
                WalkSubtreeLocked(child =>
                {
                    child._killSeq++;
                    return true;
                });
                toKill = [.. Tasks];
                WalkSubtreeLocked(child =>
                {
                    toKill.AddRange(child.Tasks);
                    return true;
                });
                KTask? writer = KernelT.TaskFromContext(ctx);
                foreach (KTask t in toKill)
                {
                    t.SendSignalFrom(writer, Signals.SignalInfoPriv(new Signal(Linux.SIGKILL)));
                }
            }
            finally
            {
                Fs.TasksMu.Unlock();
            }
            return Errno.NOERRNO;
        }
        finally
        {
            Fs.TreeMu.Unlock();
        }
    }

    // Handles writes to cgroup.freeze.
    internal Errno Freeze(IContext ctx, bool freezeRequested)
    {
        Fs.TreeMu.Lock();
        try
        {
            if (_deleted.Load())
            {
                return Errno.ENODEV;
            }
            Fs.TasksMu.Lock();
            try
            {
                // A change of freezeRequested can flip the frozen state of
                // nodes without touching a credit; notify those from a
                // snapshot.
                var snapshots = new List<(CgroupNode Cg, bool Was)> { (this, FrozenLocked()) };
                WalkSubtreeLocked(child =>
                {
                    snapshots.Add((child, child.FrozenLocked()));
                    return true;
                });
                _freezeRequested = freezeRequested;
                // Relay the effective state: thawing must not thaw a task
                // that an ancestor or descendant still freezes.
                bool eff = FreezeOrderedLocked();
                foreach (KTask t in Tasks)
                {
                    FreezeCreditDelta delta = t.ApplyFreezeTasksLocked(this, eff, out ICgroup2? creditCg);
                    ApplyFreezeCreditDeltaLocked(ctx, delta, creditCg, false);
                }
                WalkSubtreeLocked(child =>
                {
                    bool childEff = child.FreezeOrderedLocked();
                    foreach (KTask t in child.Tasks)
                    {
                        FreezeCreditDelta delta = t.ApplyFreezeTasksLocked(child, childEff, out ICgroup2? creditCg);
                        ApplyFreezeCreditDeltaLocked(ctx, delta, creditCg, false);
                    }
                    return true;
                });
                foreach (var (cg, was) in snapshots)
                {
                    if (cg.FrozenLocked() != was)
                    {
                        cg.EventsFile?.Notify(ctx);
                    }
                }
            }
            finally
            {
                Fs.TasksMu.Unlock();
            }
            return Errno.NOERRNO;
        }
        finally
        {
            Fs.TreeMu.Unlock();
        }
    }

    // Detaches a controller from the root of the v2 tree, for a v1
    // hierarchy. Fs.TreeMu is locked.
    internal Errno StealController(IContext ctx, Cgroup2Ctrl cType)
    {
        if (Parent is not null)
        {
            throw new InvalidOperationException("Unified cgroups inconsistency: stealController called on non-root");
        }
        int i = (int)cType;
        if (SubtreeCtrls[i])
        {
            return Errno.EBUSY;
        }
        if (Ctrls[i] is { } ctrl)
        {
            RemoveInterfaceFiles(ctx, ctrl);
            ctrl.Detach();
        }
        Ctrls[i] = null;
        List<Cgroup2Ctrl> cTypes = [cType];
        UpdateClosestCtrlsLocked(cTypes);
        foreach (CgroupNode child in ChildrenSet)
        {
            child.RebuildCtrlsLocked(ctx, cTypes);
        }
        if (cType == Cgroup2Ctrl.Memory)
        {
            // Tasks in the root now charge the system ID 0.
            Fs.TasksMu.Lock();
            try
            {
                UpdateTaskMemoryCgIDsLocked();
            }
            finally
            {
                Fs.TasksMu.Unlock();
            }
        }
        return Errno.NOERRNO;
    }

    // Attaches a controller back to the root of the v2 tree. Fs.TreeMu is locked.
    internal void ReturnController(IContext ctx, Cgroup2Ctrl cType)
    {
        if (Parent is not null)
        {
            throw new InvalidOperationException("Unified cgroups inconsistency: returnController called on non-root");
        }
        IController ctrl = NewControllerWithXplat(cType)!;
        Ctrls[(int)cType] = ctrl;
        PopulateInterfaceFiles(ctx, ctrl);
        if (ctrl is Pids newPids)
        {
            ChargePidsForExistingTasksLocked(newPids);
        }
        List<Cgroup2Ctrl> cTypes = [cType];
        UpdateClosestCtrlsLocked(cTypes);
        foreach (CgroupNode child in ChildrenSet)
        {
            child.RebuildCtrlsLocked(ctx, cTypes);
        }
        if (cType == Cgroup2Ctrl.Memory)
        {
            Fs.TasksMu.Lock();
            try
            {
                UpdateTaskMemoryCgIDsLocked();
            }
            finally
            {
                Fs.TasksMu.Unlock();
            }
        }
    }

    // Fs.TreeMu and Fs.TasksMu are locked.
    private void UpdateTaskMemoryCgIDsLocked()
    {
        uint memCgID = ClosestCtrls![(int)Cgroup2Ctrl.Memory] is MemoryCtrl mem ? mem.Id : 0;
        foreach (KTask t in Tasks)
        {
            t.SetMemCgID(memCgID);
        }
    }

    /// <inheritdoc/>
    public Exception? ReadControl(IContext ctx, string name, out string value)
    {
        value = "";
        // The true root has no memory.current file, but answers external
        // queries of its usage here.
        if (Parent is null && name == "memory.current")
        {
            var memCgIDs = new HashSet<uint>();
            Fs.TreeMu.RLock();
            try
            {
                MemoryCtrl.CollectMemCgIDs(this, memCgIDs);
            }
            finally
            {
                Fs.TreeMu.RUnlock();
            }
            ulong total = MemoryCtrl.GetUsage(KernelT.KernelFromContext(ctx)!, memCgIDs);
            value = $"{total}\n";
            return null;
        }
        if (Lookup(ctx, Encoding.UTF8.GetBytes(name), out KInode? cfi) != Errno.NOERRNO)
        {
            return new CgroupException("no such control file");
        }
        try
        {
            IDynamicBytesSource? data;
            Errno err;
            if (cfi is CgroupInterfaceFile dbf)
            {
                err = dbf.Data(ctx, out data);
            }
            else if (cfi is EventFile ef)
            {
                err = ef.Data(ctx, out data);
            }
            else
            {
                return new CgroupException("no such control file");
            }
            if (err != Errno.NOERRNO)
            {
                return new LinuxErrorException(err);
            }
            var buf = new System.Buffers.ArrayBufferWriter<byte>();
            err = data!.Generate(ctx, buf);
            if (err != Errno.NOERRNO)
            {
                return new LinuxErrorException(err);
            }
            value = Encoding.UTF8.GetString(buf.WrittenSpan);
            return null;
        }
        finally
        {
            cfi!.DecRef(ctx);
        }
    }

    /// <inheritdoc/>
    public Exception? WriteControl(IContext ctx, string name, string val)
    {
        if (Lookup(ctx, Encoding.UTF8.GetBytes(name), out KInode? cfi) != Errno.NOERRNO)
        {
            return new CgroupException("no such control file");
        }
        try
        {
            if (cfi is not CgroupInterfaceFile dbf)
            {
                return new CgroupException("control file not writable");
            }
            Errno err = dbf.Data(ctx, out IDynamicBytesSource? data);
            if (err != Errno.NOERRNO)
            {
                return new LinuxErrorException(err);
            }
            if (data is not IWritableDynamicBytesSource wdata)
            {
                return new CgroupException("control file not writable");
            }
            byte[] bytes = Encoding.UTF8.GetBytes(val);
            err = wdata.Write(ctx, null!, IOSequence.OfBytes(bytes), 0, out long n);
            if (err != Errno.NOERRNO)
            {
                return new LinuxErrorException(err);
            }
            if (n != bytes.Length)
            {
                return new CgroupException("short write");
            }
            return null;
        }
        finally
        {
            cfi!.DecRef(ctx);
        }
    }

    // Returns a new controller of cType (Go: newController and
    // newControllerWithXplat). Fs.TreeMu is locked.
    private IController? NewControllerWithXplat(Cgroup2Ctrl cType)
    {
        IController? parent = null;
        if (Parent is not null)
        {
            parent = Parent.Ctrls[(int)cType] ?? throw new InvalidOperationException(cType == Cgroup2Ctrl.IO
                ? "unified cgroups inconsistency: parent io controller is nil"
                : "unified cgroups inconsistency: parent controller is nil");
        }
        return cType switch
        {
            Cgroup2Ctrl.CPU => new CpuCtrl(this, (CpuCtrl?)parent),
            Cgroup2Ctrl.Memory => new MemoryCtrl(this, (MemoryCtrl?)parent, Fs.NextMemoryID()),
            Cgroup2Ctrl.PIDs => new Pids(this, (Pids?)parent),
            Cgroup2Ctrl.CPUSet => new CpusetCtrl(this, (CpusetCtrl?)parent),
            Cgroup2Ctrl.IO => new IoCtrl(this, (IoCtrl?)parent),
            _ => null,
        };
    }

    // Calls fn on the tasks of this cgroup and of descendants that have no
    // cpu controller. Fs.TreeMu and Fs.TasksMu are held.
    private void ForEachCPUDomainTaskLocked(Action<KTask> fn)
    {
        foreach (KTask t in Tasks)
        {
            fn(t);
        }
        foreach (CgroupNode child in ChildrenSet)
        {
            if (child.Ctrls[(int)Cgroup2Ctrl.CPU] is null)
            {
                child.ForEachCPUDomainTaskLocked(fn);
            }
        }
    }

    // Moves the tasks and usage of a disabled cpu controller to the parent's
    // (Go: reparentCPUOnDisableLocked).
    private void ReparentCPUOnDisableLocked(CpuCtrl oldCPU)
    {
        CpuCtrl? newCPU = Parent?.ClosestCtrls![(int)Cgroup2Ctrl.CPU] as CpuCtrl;
        Fs.TasksMu.RLock();
        try
        {
            ForEachCPUDomainTaskLocked(t => CpuCtrl.MigrateTaskCPU(t, oldCPU, newCPU));
        }
        finally
        {
            Fs.TasksMu.RUnlock();
        }
        if (newCPU is null)
        {
            return;
        }
        Usage.CPUStats reparented;
        lock (oldCPU.Mu)
        {
            reparented = oldCPU.UsageField;
            oldCPU.UsageField = default;
        }
        lock (newCPU.Mu)
        {
            newCPU.UsageField.Accumulate(reparented);
        }
    }

    /// <summary>
    /// The budget of the nearest controller at or above this cgroup (Go:
    /// CPUBandwidth, kernel.CPUBandwidthProvider).
    /// </summary>
    public CPUBandwidth? CPUBandwidth() => ClosestCtrls?[(int)Cgroup2Ctrl.CPU] is CpuCtrl cc ? cc.BandwidthNode() : null;

    // Removes the CPU limit of a removed cgroup and folds the usage of its cpu
    // controller into the nearest one above (Go: releaseCPUBandwidth).
    private void ReleaseCPUBandwidth()
    {
        if (Ctrls[(int)Cgroup2Ctrl.CPU] is not CpuCtrl cc)
        {
            return;
        }
        cc.ReleaseBandwidth();
        if (Parent is null)
        {
            return;
        }
        if (Parent.ClosestCtrls![(int)Cgroup2Ctrl.CPU] is not CpuCtrl newCPU)
        {
            return;
        }
        Usage.CPUStats removed;
        lock (cc.Mu)
        {
            removed = cc.UsageField;
            cc.UsageField = default;
        }
        lock (newCPU.Mu)
        {
            newCPU.UsageField.Accumulate(removed);
        }
    }

    private static bool XattrAllowed(string name) =>
        name.StartsWith(Linux.XATTR_TRUSTED_PREFIX, StringComparison.Ordinal) ||
        name.StartsWith(Linux.XATTR_SECURITY_PREFIX, StringComparison.Ordinal) ||
        name.StartsWith(Linux.XATTR_USER_PREFIX, StringComparison.Ordinal);

    /// <inheritdoc/>
    public Errno GetXattr(IContext ctx, GetXattrOptions opts, out ByteString value)
    {
        if (!XattrAllowed(opts.Name))
        {
            value = default;
            return Errno.EOPNOTSUPP;
        }
        return _xattrs.GetXattr(AuthPkgCreds(ctx), Mode(), UID(), opts, out value);
    }

    /// <inheritdoc/>
    public Errno SetXattr(IContext ctx, SetXattrOptions opts)
    {
        if (!XattrAllowed(opts.Name))
        {
            return Errno.EOPNOTSUPP;
        }
        return _xattrs.SetXattr(AuthPkgCreds(ctx), Mode(), UID(), GID(), ref opts);
    }

    /// <inheritdoc/>
    public Errno ListXattr(IContext ctx, ulong size, out List<string>? names) => _xattrs.ListXattr(AuthPkgCreds(ctx), size, out names);

    /// <inheritdoc/>
    public Errno RemoveXattr(IContext ctx, string name)
    {
        if (!XattrAllowed(name))
        {
            return Errno.EOPNOTSUPP;
        }
        return _xattrs.RemoveXattr(AuthPkgCreds(ctx), Mode(), UID(), name);
    }
}
