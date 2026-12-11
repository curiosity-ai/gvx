// Port of pkg/sentry/kernel/task_start.go and the UserCounters of kernel.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Kernel.Sched;
using Gvx.Sentry.Vfs;
using AtomicUint64 = Gvx.AtomicBitops.Uint64;
using AuthKey = Gvx.Sentry.Kernel.Auth.Key;
using InetNamespace = Gvx.Sentry.Inet.Namespace;
using LimitsPkg = Gvx.Sentry.Limits.Limits;

namespace Gvx.Sentry.Kernel;

/// <summary>Per-user counters (Go: UserCounters).</summary>
public sealed partial class UserCounters
{
    internal KUID Uid;
    private AtomicUint64 _rlimitNProc;

    internal Errno IncRLimitNProc(IContext ctx)
    {
        var lim = LimitsPkg.FromContext(ctx)!.Get(Limits.LimitType.ProcessCount);
        var creds = AuthPkgHelpers.CredentialsFromContext(ctx);
        ulong nproc = _rlimitNProc.Add(1);
        if (nproc > lim.Cur && !creds.HasRootCapability(new Capability(Linux.CAP_SYS_ADMIN)) &&
            !creds.HasRootCapability(new Capability(Linux.CAP_SYS_RESOURCE)))
        {
            _rlimitNProc.Add(ulong.MaxValue);
            return Errno.EAGAIN;
        }
        return Errno.NOERRNO;
    }

    internal void DecRLimitNProc() => _rlimitNProc.Add(ulong.MaxValue);
}

internal static class AuthPkgHelpers
{
    public static Credentials CredentialsFromContext(IContext ctx) =>
        ctx.Value(Auth.ContextID.CtxCredentials) as Credentials ?? Credentials.NewAnonymousCredentials();
}

/// <summary>The configuration of a new task (Go: TaskConfig).</summary>
public sealed class TaskConfig
{
    public Kernel Kernel = null!;
    public Task? Parent;
    public Task? InheritParent;
    public ThreadGroup ThreadGroup = null!;
    public SignalSet SignalMask;
    public TaskImage TaskImage = null!;
    public FSContext FSContext = null!;
    public FDTable FDTable = null!;
    public Credentials Credentials = null!;
    public bool NoNewPrivs;
    public long Niceness;
    public InetNamespace? NetworkNamespace;
    public CPUSet AllowedCPUMask;
    public UTSNamespace UTSNamespace = null!;
    public IPCNamespace IPCNamespace = null!;
    public MountNamespace? MountNamespace;
    public Addr RSeqAddr;

    /// <summary>The session keyring of the new task, if any.</summary>
    public AuthKey? SessionKeyring;

    /// <summary>Gives the task a pid struct for CLONE_PIDFD (Go: makePIDFD).</summary>
    internal bool MakePIDFD;
    public uint RSeqSignature;
    public string ContainerID = "";
    public UserCounters UserCounters = null!;
    public uint Personality;
    public TaskOrigin Origin;
    public CgroupNamespace? CgroupNamespace;
    public Dictionary<Cgroup, byte>? InitialCgroups;
    public ICgroup2? InitialCgroupV2;

    // The CLONE_INTO_CGROUP descriptor; valid if CloneIntoCgroup is set.
    internal ulong CgroupFD;
    internal bool CloneIntoCgroup;
}

public sealed partial class TaskSet
{
    /// <summary>Creates a task from cfg; it does not run until Start (Go: NewTask).</summary>
    public Errno NewTask(IContext ctx, TaskConfig cfg, out Task? t)
    {
        void Cleanup()
        {
            cfg.TaskImage.Release(ctx);
            cfg.Credentials.UserNamespace.DecRef(ctx);
            cfg.FSContext.DecRef(ctx);
            cfg.FDTable.DecRef(ctx);
            cfg.UTSNamespace.DecRef(ctx);
            cfg.IPCNamespace.DecRef(ctx);
            cfg.CgroupNamespace?.DecRef(ctx);
            cfg.NetworkNamespace?.DecRef(ctx);
            cfg.MountNamespace?.DecRef(ctx);
        }
        var err = cfg.UserCounters.IncRLimitNProc(ctx);
        if (err != Errno.NOERRNO)
        {
            Cleanup();
            t = null;
            return err;
        }
        err = NewTaskImpl(ctx, cfg, out t);
        if (err != Errno.NOERRNO)
        {
            cfg.UserCounters.DecRLimitNProc();
            Cleanup();
            return err;
        }
        // The new task holds a reference on its Landlock domain. The domain
        // remains alive until here because the caller's credentials refer to it.
        t!.LandlockDomain().IncRef();
        return Errno.NOERRNO;
    }

    private Errno NewTaskImpl(IContext ctx, TaskConfig cfg, out Task? result)
    {
        result = null;
        var srcT = Kernel.TaskFromContext(ctx);
        var tg = cfg.ThreadGroup;
        Task? t = null;
        TTY? inhTTY = null;
        // The reserved cgroup PIDs charge: committed when t enters the
        // cgroup, or rolled back on failure.
        bool charged = false, committed = false;
        Cgroup cg = default;
        // Run on failure (Go: cu).
        Action? abortV2 = null;
        bool treeRLocked = false;
        ICgroup2? cgroup2 = null;
        ulong cachedKillSeq = 0;
        Action? commitCgroupV2 = null;
        try
        {
            if (cfg.CloneIntoCgroup)
            {
                Errno gerr = srcT!.GetCgroup2NodeFromFD(cfg.CgroupFD, out ICgroup2? c);
                if (gerr != Errno.NOERRNO)
                {
                    return gerr;
                }
                CgroupNamespace? srcCgroupNS = srcT.CgroupNamespace();
                // Lock the tree so that the destination cannot be removed
                // until the new task is in it.
                srcT.K.Cgroup2FS().RLockTree();
                treeRLocked = true;
                Errno cerr = c!.CanCloneInto(ctx, srcT.Credentials(), srcCgroupNS);
                if (cerr != Errno.NOERRNO)
                {
                    return cerr;
                }
                cgroup2 = c;
                cachedKillSeq = cgroup2.KillSeq();
            }
            t = new Task(cfg);
            t.InitCgroupState(cfg, cgroup2);
            bool shLocked = false;
            bool isFirstTask = false;
            Mu.Lock();
            try
            {
                // Task creation outside a task (init, exec) bypasses the pids
                // limit. Charging under Mu keeps srcT in its cgroups until t
                // enters them below.
                if (srcT is not null)
                {
                    Errno cherr = srcT.ChargeFor(t, CgroupControllerType.PIDs, CgroupResourceType.PID, 1, out charged, out cg);
                    if (cherr != Errno.NOERRNO)
                    {
                        return cherr;
                    }
                }
                // Inherit the controlling terminal of srcT, as Linux's
                // copy_process() does. GetTTY takes the reference under
                // srcT's signal mutex, before the child's is locked.
                inhTTY = srcT?.Tg.GetTTY();
                if (!cfg.CloneIntoCgroup)
                {
                    if (srcT is not null)
                    {
                        cgroup2 = srcT.Cgroup2();
                    }
                    else if (cfg.InitialCgroupV2 is not null)
                    {
                        cgroup2 = cfg.InitialCgroupV2;
                    }
                    else if (cfg.CgroupNamespace is not null)
                    {
                        cgroup2 = cfg.CgroupNamespace.Root();
                    }
                    else
                    {
                        cgroup2 = cfg.Kernel.Cgroup2FS().RootCgroup();
                    }
                    t.SetCgroup2Unlocked(cgroup2);
                    // Either a racing cgroup.kill finds t in the cgroup, or
                    // the check at the end sees the new sequence number.
                    cachedKillSeq = cgroup2.KillSeq();
                    if (srcT is not null && srcT.Killed())
                    {
                        return Errno.EINTR;
                    }
                }
                Errno eerr = cgroup2!.CanEnter(ctx, t, out abortV2, out commitCgroupV2);
                if (eerr != Errno.NOERRNO)
                {
                    return eerr;
                }
                var sh = tg.SignalHandlersField;
                sh.Mu.Enter();
                shLocked = true;
                if (tg.Exiting || tg.Execing is not null)
                {
                    return Errno.EINTR;
                }
                if (LiveTasks == 0 && NoNewTasksIfZeroLive)
                {
                    throw new InvalidOperationException("task creation disabled after Kernel.WaitExited() may have returned");
                }
                var aerr = AssignTIDsLocked(t);
                if (aerr != Errno.NOERRNO)
                {
                    return aerr;
                }
                // Below this point, newTask does not fail.
                abortV2 = null;
                LiveTasks++;
                if (cfg.InheritParent is not null)
                {
                    t.ParentField = cfg.InheritParent.ParentField;
                }
                if (t.ParentField is not null)
                {
                    t.ParentField.ChildrenLocked[t] = 0;
                }
                t.EnterInitialV1Cgroups(srcT, cfg.InitialCgroups);
                committed = true;
                if (tg.LeaderLocked is null)
                {
                    isFirstTask = true;
                    tg.LeaderLocked = t;
                    tg.SignalUnkillable.Store(tg.IsInitInLocked(tg.Pidns));
                    var parentPG = tg.ParentPG();
                    if (parentPG is null)
                    {
                        tg.CreateSessionLocked(out _);
                    }
                    else
                    {
                        parentPG.IncRefWithParent(parentPG);
                        tg.ProcessGroupField = parentPG;
                        tg.TtyField = inhTTY;
                        inhTTY = null;
                    }
                    if (t.ParentField is not null)
                    {
                        tg.HasChildSubreaper = t.ParentField.Tg.IsChildSubreaperField || t.ParentField.Tg.HasChildSubreaper;
                    }
                }
                t.TgEntry = tg.Tasks.AddLast(t);
                tg.TasksCount++;
                tg.LiveTasks++;
                tg.ActiveTasks++;
                t.StopCount.Store(StopCount);
                lock (t.Mu)
                {
                    t.InitCPU(Task.AssignCPU(t.CPUMaskLocked(), Root.Tids[t]));
                    t.SetStartTimeLocked(t.K.RealtimeClock().Now());
                    t.P = cfg.Kernel.Platform.NewContext(t.AsyncContext());
                }
                sh.Mu.Exit();
                shLocked = false;
            }
            finally
            {
                if (shLocked)
                {
                    tg.SignalHandlersField.Mu.Exit();
                }
                Mu.Unlock();
                abortV2?.Invoke();
            }
            // Committing with the signal mutex held would violate lock order.
            commitCgroupV2!.Invoke();
            if (treeRLocked)
            {
                treeRLocked = false;
                t.K.Cgroup2FS().RUnlockTree();
            }
            // We raced with a cgroup.kill write; later kills find t in the
            // cgroup's task list.
            if (t.Cgroup2().KillSeq() != cachedKillSeq)
            {
                t.SendSignalFrom(srcT, Signals.SignalInfoPriv(new Signal(Linux.SIGKILL)));
            }
            // The first task of a thread group arms its RLIMIT_CPU timers,
            // without the TaskSet or signal mutexes held.
            if (isFirstTask)
            {
                tg.NotifyRlimitCPUUpdated(t);
            }
            result = t;
            return Errno.NOERRNO;
        }
        finally
        {
            if (treeRLocked)
            {
                srcT!.K.Cgroup2FS().RUnlockTree();
            }
            inhTTY?.DecRef(ctx);
            if (charged)
            {
                if (!committed)
                {
                    Errno rerr = cg.Charge(t!, CgroupControllerType.PIDs, CgroupResourceType.PID, -1);
                    if (rerr != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException($"Failed to clean up PIDs charge on task creation failure: {rerr.Message()}");
                    }
                }
                // The reference from ChargeFor.
                cg.DecRef(ctx);
            }
        }
    }

    private Errno AssignTIDsLocked(Task t)
    {
        var allocated = new List<PIDNamespace>();
        Errno err = Errno.NOERRNO;
        for (var ns = t.Tg.Pidns; ns is not null; ns = ns.Parent)
        {
            err = ns.AllocateTID(out var tid);
            if (err != Errno.NOERRNO)
            {
                break;
            }
            ns.AddTask(t, tid);
            allocated.Add(ns);
        }
        if (err != Errno.NOERRNO)
        {
            foreach (var ns in allocated)
            {
                ns.DeleteTask(t);
            }
            return err;
        }
        t.Tg.PidWithinNS.Store(t.Tg.Pidns.Tgids[t.Tg].Value);
        return Errno.NOERRNO;
    }
}

public sealed partial class Task
{
    internal CPUSet CPUMaskLocked() => _allowedCPUMask;
}
