// Port of pkg/sentry/kernel/task_cgroup.go, the cgroup parts of kernel.go
// (CgroupMount, PopulateNewCgroupHierarchy, ReleaseCgroupHierarchy), and
// the frozenStop of task_signals.go.

using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Vfs;
using AtomicUint32 = Gvx.AtomicBitops.Uint32;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;

namespace Gvx.Sentry.Kernel;

/// <summary>A cgroup mount of the root container (Go: CgroupMount).</summary>
public sealed partial class CgroupMount
{
    public VfsFilesystem Fs = null!;
    public VfsDentry Root = null!;
    public Mount Mount = null!;
}

/// <summary>
/// Parks a task frozen through cgroup.freeze (Go: frozenStop). It is
/// killable, so a frozen task stays SIGKILL-able.
/// </summary>
internal sealed class FrozenStop : ITaskStop
{
    public static readonly FrozenStop Instance = new();

    public bool Killable() => true;
}

public sealed partial class Task
{
    // The cgroups this task belongs to, protected by Mu; null once the task
    // left them (Go: cgroups).
    internal Dictionary<Cgroup, byte>? CgroupsField = [];

    // The cgroup v2 node, protected by _cgroup2Mu (Go: cgroup2).
    private ICgroup2? _cgroup2;
    private readonly Lock _cgroup2Mu = new();

    // The memory cgroup ID (Go: memCgID).
    private AtomicUint32 _memCgID;

    // The cgroup namespace, protected by Mu (Go: cgroupns).
    private CgroupNamespace? _cgroupns;

    // Freeze credit state, protected by the signal mutex (Go:
    // hasFreezeCredit, freezeCreditCgroup).
    internal bool HasFreezeCredit;
    internal ICgroup2? FreezeCreditCgroup;

    // Boxes of small memory cgroup IDs, so context lookups do not allocate.
    private static readonly object[] s_memCgIDBoxes = MakeMemCgIDBoxes();

    private static object[] MakeMemCgIDBoxes()
    {
        var boxes = new object[256];
        for (uint i = 0; i < boxes.Length; i++)
        {
            boxes[i] = i;
        }
        return boxes;
    }

    internal static object BoxMemCgID(uint id) => id < (uint)s_memCgIDBoxes.Length ? s_memCgIDBoxes[id] : id;

    /// <summary>The memory cgroup ID of t.</summary>
    public uint MemCgID() => _memCgID.Load();

    internal void InitCgroupState(TaskConfig cfg, ICgroup2? cgroup2)
    {
        _cgroupns = cfg.CgroupNamespace;
        _cgroup2 = cgroup2;
    }

    internal void SetCgroup2Unlocked(ICgroup2 cg) => _cgroup2 = cg;

    // Clears the cgroup namespace on exit and returns it (Go: exit path).
    internal CgroupNamespace? TakeCgroupNamespaceForExit()
    {
        lock (Mu)
        {
            CgroupNamespace? ns = _cgroupns;
            _cgroupns = null;
            return ns;
        }
    }

    internal CgroupNamespace? CgroupNamespaceLocked => _cgroupns;

    // Swaps in a new cgroup namespace and returns the old one; Mu is held
    // (Go: Setns and Unshare).
    internal CgroupNamespace? SwapCgroupNamespaceLocked(CgroupNamespace ns)
    {
        CgroupNamespace? old = _cgroupns;
        _cgroupns = ns;
        return old;
    }

    /// <summary>
    /// Moves t into its initial set of cgroups: initCgroups, else the
    /// parent's, else the roots (Go: EnterInitialV1Cgroups).
    /// </summary>
    public void EnterInitialV1Cgroups(Task? parent, Dictionary<Cgroup, byte>? initCgroups)
    {
        Dictionary<Cgroup, byte>? inherit = null;
        bool parentLocked = false;
        try
        {
            if (initCgroups is not null)
            {
                inherit = initCgroups;
            }
            else if (parent is not null)
            {
                parent.Mu.Enter();
                parentLocked = true;
                inherit = parent.CgroupsField;
            }
            Dictionary<Cgroup, byte> joinSet = K.CgroupRegistryField!.ComputeInitialGroups(inherit);
            lock (Mu)
            {
                CgroupsField = joinSet;
                foreach (Cgroup c in joinSet.Keys)
                {
                    c.Enter(this);
                    SetMemCgIDFromCgroup(c);
                }
            }
        }
        finally
        {
            if (parentLocked)
            {
                parent!.Mu.Exit();
            }
        }
    }

    /// <summary>
    /// Relays freezeOrdered into t and returns the credit change (Go:
    /// ApplyFreezeTasksLocked). Callers hold the cgroup2fs task lock.
    /// </summary>
    public FreezeCreditDelta ApplyFreezeTasksLocked(ICgroup2 cg, bool freezeOrdered, out ICgroup2? creditCg)
    {
        var sh = Tg.SignalHandlersField;
        sh.Mu.Enter();
        try
        {
            return ApplyFreezeSigLocked(cg, freezeOrdered, out creditCg);
        }
        finally
        {
            sh.Mu.Exit();
        }
    }

    private FreezeCreditDelta ApplyFreezeSigLocked(ICgroup2 cg, bool freezeOrdered, out ICgroup2? creditCg)
    {
        bool was = FreezeOrdered;
        FreezeOrdered = freezeOrdered;
        var delta = FreezeCreditDelta.None;
        creditCg = null;
        if (freezeOrdered)
        {
            if (!was && Stop is not GroupStop)
            {
                HasFreezeCredit = true;
                FreezeCreditCgroup = cg;
                delta = FreezeCreditDelta.Issue;
                creditCg = cg;
            }
            Interrupt();
        }
        else if (was)
        {
            if (Stop is FrozenStop)
            {
                EndInternalStopLocked();
            }
            else if (HasFreezeCredit)
            {
                creditCg = FreezeCreditCgroup;
                HasFreezeCredit = false;
                FreezeCreditCgroup = null;
                delta = FreezeCreditDelta.Retract;
            }
        }
        return delta;
    }

    /// <summary>
    /// Relays the freeze state of a migration, moving an unparked credit to
    /// newCg (Go: ApplyFreezeForMigrationTasksLocked).
    /// </summary>
    public (FreezeCreditDelta, ICgroup2?, FreezeCreditDelta, ICgroup2?) ApplyFreezeForMigrationTasksLocked(ICgroup2 newCg, bool newEff)
    {
        var sh = Tg.SignalHandlersField;
        sh.Mu.Enter();
        try
        {
            bool was = FreezeOrdered;
            ICgroup2? oldOwner = FreezeCreditCgroup;
            bool stillOwed = was && newEff && HasFreezeCredit && !ReferenceEquals(oldOwner, newCg);
            FreezeCreditDelta delta1 = ApplyFreezeSigLocked(newCg, newEff, out ICgroup2? cg1);
            if (stillOwed && delta1 == FreezeCreditDelta.None)
            {
                FreezeCreditCgroup = newCg;
                Interrupt();
                return (FreezeCreditDelta.Retract, oldOwner, FreezeCreditDelta.Issue, newCg);
            }
            return (delta1, cg1, FreezeCreditDelta.None, null);
        }
        finally
        {
            sh.Mu.Exit();
        }
    }

    // Clears and returns t's credit (Go: resolveFreezeCreditSigLocked).
    internal FreezeCreditDelta ResolveFreezeCreditSigLocked(out ICgroup2? cg)
    {
        cg = null;
        if (!HasFreezeCredit)
        {
            return FreezeCreditDelta.None;
        }
        cg = FreezeCreditCgroup;
        HasFreezeCredit = false;
        FreezeCreditCgroup = null;
        return FreezeCreditDelta.Retract;
    }

    /// <summary>Clears t's credit; for exiting tasks (Go: ResolveFreezeCreditTasksLocked).</summary>
    public FreezeCreditDelta ResolveFreezeCreditTasksLocked(out ICgroup2? cg)
    {
        var sh = Tg.SignalHandlersField;
        sh.Mu.Enter();
        try
        {
            return ResolveFreezeCreditSigLocked(out cg);
        }
        finally
        {
            sh.Mu.Exit();
        }
    }

    // Parks a freeze-ordered task at the end of runInterrupt (Go: the
    // frozenStop branch of runInterrupt). Returns true if t parked; the
    // signal mutex is then released.
    internal bool TryParkFrozenLocked()
    {
        if (!FreezeOrdered || Stop is not null || KilledLocked())
        {
            return false;
        }
        BeginInternalStopLocked(FrozenStop.Instance);
        FreezeCreditDelta delta = ResolveFreezeCreditSigLocked(out ICgroup2? creditCg);
        Tg.SignalHandlersField.Mu.Exit();
        creditCg?.ApplyFreezeCreditDelta(this, delta);
        return true;
    }

    /// <summary>Sets t's memory cgroup ID (Go: SetMemCgID).</summary>
    public void SetMemCgID(uint memCgID) => _memCgID.Store(memCgID);

    /// <summary>Sets t's memory cgroup ID from cg if cg has the memory controller (Go: SetMemCgIDFromCgroup).</summary>
    public void SetMemCgIDFromCgroup(in Cgroup cg)
    {
        foreach (ICgroupController ctl in cg.Controllers())
        {
            if (ctl.Type() == CgroupControllerType.Memory)
            {
                SetMemCgID(cg.ID());
                return;
            }
        }
    }

    /// <summary>Resets t's memory cgroup ID if cg has the memory controller (Go: ResetMemCgIDFromCgroup).</summary>
    public void ResetMemCgIDFromCgroup(in Cgroup cg)
    {
        foreach (ICgroupController ctl in cg.Controllers())
        {
            if (ctl.Type() == CgroupControllerType.Memory)
            {
                SetMemCgID(0);
                return;
            }
        }
    }

    /// <summary>Moves t into c (Go: EnterCgroup).</summary>
    public Errno EnterCgroup(Cgroup c)
    {
        lock (Mu)
        {
            foreach (Cgroup oldCG in CgroupsField!.Keys)
            {
                if (oldCG.HierarchyID() == c.HierarchyID())
                {
                    Log.Warningf($"Cannot enter new cgroup {c} due to conflicting controllers. Try migrate instead?");
                    return Errno.EBUSY;
                }
            }
            EnterCgroupLocked(c);
        }
        return Errno.NOERRNO;
    }

    private void EnterCgroupLocked(Cgroup c)
    {
        c.IncRef();
        CgroupsField![c] = 0;
        c.Enter(this);
        SetMemCgIDFromCgroup(c);
    }

    internal void EnterCgroupIfNotYetLocked(Cgroup c)
    {
        if (CgroupsField!.ContainsKey(c))
        {
            return;
        }
        EnterCgroupLocked(c);
    }

    /// <summary>Removes t from all its cgroups (Go: LeaveCgroups).</summary>
    public void LeaveCgroups()
    {
        Dictionary<Cgroup, byte>? cgs;
        Tg.Pidns.Owner.Mu.Lock();
        try
        {
            lock (Mu)
            {
                cgs = CgroupsField;
                CgroupsField = null;
                if (cgs is not null)
                {
                    foreach (Cgroup c in cgs.Keys)
                    {
                        c.Leave(this);
                    }
                }
                SetMemCgID(0);
            }
        }
        finally
        {
            Tg.Pidns.Owner.Mu.Unlock();
        }
        if (cgs is not null)
        {
            foreach (Cgroup c in cgs.Keys)
            {
                c.DecRefBackground();
            }
        }
    }

    private bool FindCgroupWithMatchingHierarchyLocked(in Cgroup other, out Cgroup found)
    {
        foreach (Cgroup c in CgroupsField!.Keys)
        {
            if (c.HierarchyID() == other.HierarchyID())
            {
                found = c;
                return true;
            }
        }
        found = default;
        return false;
    }

    /// <summary>Starts a migration of t to dst (Go: CgroupPrepareMigrate).</summary>
    public Errno CgroupPrepareMigrate(Cgroup dst, out CgroupMigrationContext? ctx)
    {
        ctx = null;
        lock (Mu)
        {
            if (!FindCgroupWithMatchingHierarchyLocked(dst, out Cgroup src))
            {
                Log.Warningf($"Cannot migrate to cgroup {dst} since task not currently in target hierarchy {dst.HierarchyID()}");
                return Errno.EINVAL;
            }
            Errno err = dst.Impl.PrepareMigrate(this, src);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ctx = new CgroupMigrationContext(src, dst, this);
            return Errno.NOERRNO;
        }
    }

    /// <summary>Migrates t to dst (Go: Task.MigrateCgroup).</summary>
    public Errno MigrateCgroup(Cgroup dst)
    {
        Tg.Pidns.Owner.Mu.RLock();
        try
        {
            Errno err = CgroupPrepareMigrate(dst, out CgroupMigrationContext? ctx);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ctx!.Commit();
            return Errno.NOERRNO;
        }
        finally
        {
            Tg.Pidns.Owner.Mu.RUnlock();
        }
    }

    /// <summary>Returns the v1 lines of /proc/[pid]/cgroup (Go: GetCgroupEntries).</summary>
    public List<TaskCgroupEntry> GetCgroupEntries()
    {
        List<Cgroup> cgroups;
        lock (Mu)
        {
            cgroups = CgroupsField is null ? [] : [.. CgroupsField.Keys];
        }
        var entries = new List<TaskCgroupEntry>(cgroups.Count);
        foreach (Cgroup c in cgroups)
        {
            ICgroupController[] ctls = c.Controllers();
            var names = new List<string>(ctls.Length + 1);
            string name = c.Name();
            if (name != "")
            {
                names.Add("name=" + name);
            }
            foreach (ICgroupController ctl in ctls)
            {
                names.Add(ctl.Type());
            }
            entries.Add(new TaskCgroupEntry
            {
                HierarchyID = c.HierarchyID(),
                Controllers = string.Join(",", names),
                Path = c.Path(),
            });
        }
        // Hierarchy IDs are unique within a task, so the order is total.
        entries.Sort((a, b) => b.HierarchyID.CompareTo(a.HierarchyID));
        return entries;
    }

    /// <summary>Writes the v1 lines of /proc/[pid]/cgroup (Go: GenerateProcTaskCgroup).</summary>
    public void GenerateProcTaskCgroup(StringBuilder buf)
    {
        foreach (TaskCgroupEntry e in GetCgroupEntries())
        {
            buf.Append(e.HierarchyID).Append(':').Append(e.Controllers).Append(':').Append(e.Path).Append('\n');
        }
    }

    private bool ChargeLocked(Task target, string ctl, CgroupResourceType res, long value, out Cgroup charged, out Errno err)
    {
        // Controllers are unique across hierarchies, so at most one cgroup
        // of t matches.
        if (CgroupsField is not null)
        {
            foreach (Cgroup c in CgroupsField.Keys)
            {
                foreach (ICgroupController cctl in c.Controllers())
                {
                    if (cctl.Type() == ctl)
                    {
                        err = c.Charge(target, ctl, res, value);
                        if (err == Errno.NOERRNO)
                        {
                            c.IncRef();
                        }
                        charged = c;
                        return err == Errno.NOERRNO;
                    }
                }
            }
        }
        charged = default;
        err = Errno.NOERRNO;
        return false;
    }

    /// <summary>
    /// Charges t's cgroup on behalf of other; the charged cgroup comes with
    /// a reference for the caller (Go: ChargeFor).
    /// </summary>
    public Errno ChargeFor(Task other, string ctl, CgroupResourceType res, long value, out bool charged, out Cgroup cg)
    {
        lock (Mu)
        {
            charged = ChargeLocked(other, ctl, res, value, out cg, out Errno err);
            return err;
        }
    }
}

public sealed partial class ThreadGroup
{
    // Ends the frozenStop of tasks when a fatal-by-default signal arrives,
    // so that they reach delivery and die. The signal mutex is held (Go:
    // wakeFrozenTasksForFatalSignalLocked).
    internal void WakeFrozenTasksForFatalSignalLocked(Signal sig)
    {
        SigAction act = SignalHandlersField.Get(sig);
        if (SignalActions.ComputeAction(sig, act) != SignalAction.SignalActionTerm)
        {
            return;
        }
        foreach (Task t in Tasks)
        {
            if (t.Stop is FrozenStop)
            {
                t.EndInternalStopLocked();
            }
        }
    }

    /// <summary>Migrates every task of tg to dst, all or none (Go: ThreadGroup.MigrateCgroup).</summary>
    public Errno MigrateCgroup(Cgroup dst)
    {
        Pidns.Owner.Mu.RLock();
        try
        {
            var ctxs = new List<CgroupMigrationContext>();
            foreach (Task t in Tasks)
            {
                Errno err = t.CgroupPrepareMigrate(dst, out CgroupMigrationContext? ctx);
                if (err != Errno.NOERRNO)
                {
                    foreach (CgroupMigrationContext c in ctxs)
                    {
                        c.Abort();
                    }
                    return err;
                }
                ctxs.Add(ctx!);
            }
            foreach (CgroupMigrationContext c in ctxs)
            {
                c.Commit();
            }
            return Errno.NOERRNO;
        }
        finally
        {
            Pidns.Owner.Mu.RUnlock();
        }
    }

    /// <summary>Calls f on each task of tg until it returns false, under the TaskSet read lock (Go: ForEachTask).</summary>
    public void ForEachTask(Func<Task, bool> f)
    {
        Pidns.Owner.Mu.RLock();
        try
        {
            ForEachTaskLocked(f);
        }
        finally
        {
            Pidns.Owner.Mu.RUnlock();
        }
    }

    /// <summary>Calls f on each task of tg until it returns false; the TaskSet lock is held (Go: ForEachTaskLocked).</summary>
    public void ForEachTaskLocked(Func<Task, bool> f)
    {
        foreach (Task t in Tasks)
        {
            if (!f(t))
            {
                break;
            }
        }
    }

    /// <summary>Runs f with the TaskSet read lock held (Go: WithTaskSetRLock).</summary>
    public void WithTaskSetRLock(Action f)
    {
        Pidns.Owner.Mu.RLock();
        try
        {
            f();
        }
        finally
        {
            Pidns.Owner.Mu.RUnlock();
        }
    }
}

public sealed partial class Kernel
{
    // The cgroup registry (Go: cgroupRegistry).
    internal CgroupRegistry? CgroupRegistryField;

    // The root cgroup namespace (Go: rootCgroupNamespace).
    internal CgroupNamespace? RootCgroupNamespaceField;

    private readonly Lock _cgroupMountsMapMu = new();
    private Dictionary<string, CgroupMount>? _cgroupMountsMap;

    /// <summary>The cgroup registry (Go: CgroupRegistry).</summary>
    public CgroupRegistry? CgroupRegistry() => CgroupRegistryField;

    /// <summary>The root cgroup namespace (Go: RootCgroupNamespace).</summary>
    public CgroupNamespace? RootCgroupNamespace() => RootCgroupNamespaceField;

    /// <summary>Records the cgroup mount of controller ctl (Go: AddCgroupMount).</summary>
    public void AddCgroupMount(string ctl, CgroupMount mnt)
    {
        lock (_cgroupMountsMapMu)
        {
            _cgroupMountsMap ??= [];
            _cgroupMountsMap[ctl] = mnt;
        }
    }

    /// <summary>The cgroup mount of controller ctl (Go: GetCgroupMount).</summary>
    public CgroupMount? GetCgroupMount(string ctl)
    {
        lock (_cgroupMountsMapMu)
        {
            return _cgroupMountsMap is not null && _cgroupMountsMap.TryGetValue(ctl, out CgroupMount? m) ? m : null;
        }
    }

    // Releases the cgroup mounts (Go: releaseCgroupMounts).
    internal void ReleaseCgroupMounts(IContext ctx)
    {
        lock (_cgroupMountsMapMu)
        {
            if (_cgroupMountsMap is null)
            {
                return;
            }
            foreach (CgroupMount m in _cgroupMountsMap.Values)
            {
                m.Mount.DecRef(ctx);
                m.Root.DecRef(ctx);
                m.Fs.DecRef(ctx);
            }
        }
    }

    /// <summary>Moves every task into the new hierarchy root (Go: PopulateNewCgroupHierarchy).</summary>
    public void PopulateNewCgroupHierarchy(Cgroup root)
    {
        Tasks!.Mu.RLock();
        try
        {
            foreach (Task t in Tasks.Root.Tids.Keys)
            {
                if (t.ExitStateLocked() != TaskExitState.TaskExitNone)
                {
                    continue;
                }
                lock (t.Mu)
                {
                    t.EnterCgroupIfNotYetLocked(root);
                }
            }
        }
        finally
        {
            Tasks.Mu.RUnlock();
        }
    }

    /// <summary>Moves every task out of the hierarchy hid (Go: ReleaseCgroupHierarchy).</summary>
    public void ReleaseCgroupHierarchy(uint hid)
    {
        var released = new List<Cgroup>();
        Tasks!.Mu.RLock();
        try
        {
            foreach (Task t in Tasks.Root.Tids.Keys)
            {
                if (t.ExitStateLocked() != TaskExitState.TaskExitNone)
                {
                    continue;
                }
                lock (t.Mu)
                {
                    if (t.CgroupsField is null)
                    {
                        continue;
                    }
                    foreach (Cgroup cg in t.CgroupsField.Keys)
                    {
                        if (cg.HierarchyID() == hid)
                        {
                            cg.Leave(t);
                            t.ResetMemCgIDFromCgroup(cg);
                            t.CgroupsField.Remove(cg);
                            released.Add(cg);
                            break;
                        }
                    }
                }
            }
        }
        finally
        {
            Tasks.Mu.RUnlock();
        }
        foreach (Cgroup c in released)
        {
            c.DecRefBackground();
        }
    }
}
