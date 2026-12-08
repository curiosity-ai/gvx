// Port of pkg/sentry/kernel/task_start.go and the UserCounters of kernel.go.
//
// cgroups (v1 and v2) are stage 2: tasks join no cgroup and the PID
// controller charges nothing.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Kernel.Sched;
using Gvx.Sentry.Vfs;
using AtomicUint64 = Gvx.AtomicBitops.Uint64;
using InetNamespace = Gvx.Sentry.Inet.Namespace;
using LimitsPkg = Gvx.Sentry.Limits.Limits;

namespace Gvx.Sentry.Kernel;

/// <summary>Per-user counters (Go: UserCounters).</summary>
public sealed class UserCounters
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

    /// <summary>Gives the task a pid struct for CLONE_PIDFD (Go: makePIDFD).</summary>
    internal bool MakePIDFD;
    public uint RSeqSignature;
    public string ContainerID = "";
    public UserCounters UserCounters = null!;
    public uint Personality;
    public TaskOrigin Origin;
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
        return Errno.NOERRNO;
    }

    private Errno NewTaskImpl(IContext ctx, TaskConfig cfg, out Task? result)
    {
        result = null;
        var srcT = Kernel.TaskFromContext(ctx);
        var tg = cfg.ThreadGroup;
        var t = new Task(cfg);
        TTY? inhTTY = null;
        Mu.Lock();
        try
        {
            if (srcT is not null && srcT.Killed())
            {
                return Errno.EINTR;
            }
            // Inherit the controlling terminal of srcT, as Linux's
            // copy_process() does. GetTTY takes the reference under srcT's
            // signal mutex, before the child's is locked.
            inhTTY = srcT?.Tg.GetTTY();
            var sh = tg.SignalHandlersField;
            sh.Mu.Enter();
            bool shLocked = true;
            try
            {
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
                LiveTasks++;
                if (cfg.InheritParent is not null)
                {
                    t.ParentField = cfg.InheritParent.ParentField;
                }
                if (t.ParentField is not null)
                {
                    t.ParentField.ChildrenLocked[t] = 0;
                }
                if (tg.LeaderLocked is null)
                {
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
                    sh.Mu.Exit();
                }
            }
        }
        finally
        {
            Mu.Unlock();
            inhTTY?.DecRef(ctx);
        }
        result = t;
        return Errno.NOERRNO;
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
