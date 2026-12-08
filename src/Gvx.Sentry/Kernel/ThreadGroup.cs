// Port of pkg/sentry/kernel/thread_group.go and the threadGroupNode half of
// threads.go. The controlling TTY is not ported yet.

using Gvx.Abi;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Usage;
using AtomicBool = Gvx.AtomicBitops.Bool;
using AtomicInt32 = Gvx.AtomicBitops.Int32;
using AtomicUint32 = Gvx.AtomicBitops.Uint32;
using AtomicUint64 = Gvx.AtomicBitops.Uint64;
using IO = Gvx.Sentry.Usage.IO;
using SampledTimer = Gvx.Sentry.Ktime.SampledTimer;
using SyntheticClock = Gvx.Sentry.Ktime.SyntheticClock;
using SyntheticTimer = Gvx.Sentry.Ktime.SyntheticTimer;
using WaiterQueue = Gvx.Waiter.Queue;

namespace Gvx.Sentry.Kernel;

/// <summary>A thread group: a process (Go: ThreadGroup).</summary>
public sealed partial class ThreadGroup
{
    // threadGroupNode.
    internal readonly PIDNamespace Pidns;
    internal AtomicInt32 PidWithinNS;

    /// <summary>Notified of child and tracee events (Go: eventQueue).</summary>
    internal readonly WaiterQueue EventQueue = new();

    internal Task? LeaderLocked;
    internal Task? Execing;
    internal readonly LinkedList<Task> Tasks = new();
    internal int TasksCount;
    internal int LiveTasks;
    internal int ActiveTasks;

    // Signal state.
    internal SignalHandlers SignalHandlersField;
    internal readonly PendingSignals PendingSignals = new();
    internal bool GroupStopDequeued;
    internal Signal GroupStopSignal;
    internal int GroupStopPendingCount;
    internal bool GroupStopComplete;
    internal bool GroupStopWaitable;
    internal bool GroupContNotify;
    internal bool GroupContInterrupted;
    internal bool GroupContWaitable;
    internal AtomicBool SignalUnkillable;
    internal bool Exiting;
    internal WaitStatus ExitStatusField;
    internal Signal TerminationSignalField;

    internal readonly WaitGroup LiveGoroutines = new();

    internal readonly SyntheticClock AppCPUClock = new();
    internal readonly SyntheticClock AppSysCPUClock = new();
    internal Task? AppCPUClockLast;
    internal Task? AppSysCPUClockLast;

    // Serializes updates of the interval and RLIMIT_CPU timers between tasks,
    // and protects Timers and NextTimerID (Go: timerMu).
    internal readonly Lock TimerMu = new();
    internal readonly SampledTimer ItimerRealTimer;
    internal readonly SyntheticTimer ItimerVirtTimer;
    internal readonly SyntheticTimer ItimerProfTimer;
    internal readonly SyntheticTimer RlimitCPUSoftTimer;
    internal readonly SyntheticTimer RlimitCPUHardTimer;
    internal readonly Dictionary<int, IntervalTimer> Timers = [];
    internal int NextTimerID;
    internal AtomicUint64 YieldCount;
    internal CPUStats ChildCPUStats;
    internal readonly IO IOUsageField = new();
    internal ulong MaxRSS;
    internal ulong ChildMaxRSS;
    private readonly LimitSet _limits;
    internal ProcessGroup? ProcessGroupField;
    internal bool ExecedField;
    internal AtomicInt32 OomScoreAdj;
    internal bool IsChildSubreaperField;
    internal bool HasChildSubreaper;
    internal bool ContainerInit;

    internal readonly Lock ExecveCredsMutexMu = new();
    internal bool ExecveCredsMutexLocked;
    internal readonly Dictionary<Task, byte> ExecveCredsMutexWaiters = new(ReferenceEqualityComparer.Instance);
    internal AtomicInt32 SigsegvLockCount;
    internal AtomicUint32 CoredumpFilter;

    internal ThreadGroup(Kernel k, PIDNamespace pidns, SignalHandlers sh, Signal terminationSignal, LimitSet limits)
    {
        Pidns = pidns;
        SignalHandlersField = sh;
        TerminationSignalField = terminationSignal;
        _limits = limits;
        var tk = k.TimekeeperField!;
        ItimerRealTimer = new SampledTimer(tk.MonotonicClock, new ItimerRealListener(this), tk.TimerScheduler);
        ItimerVirtTimer = new SyntheticTimer(AppCPUClock, new ItimerVirtListener(this));
        ItimerProfTimer = new SyntheticTimer(AppSysCPUClock, new ItimerProfListener(this));
        RlimitCPUSoftTimer = new SyntheticTimer(AppSysCPUClock, new RlimitCPUSoftListener(this));
        RlimitCPUHardTimer = new SyntheticTimer(AppSysCPUClock, new RlimitCPUHardListener(this));
    }

    /// <summary>The PID namespace of the group.</summary>
    public PIDNamespace PIDNamespace() => Pidns;

    /// <summary>The TaskSet of the group.</summary>
    public TaskSet TaskSet() => Pidns.Owner;

    /// <summary>The leader, or null before the first task joins (Go: Leader).</summary>
    public Task? Leader()
    {
        Pidns.Owner.Mu.RLock();
        try
        {
            return LeaderLocked;
        }
        finally
        {
            Pidns.Owner.Mu.RUnlock();
        }
    }

    /// <summary>The number of tasks (Go: Count).</summary>
    public int Count()
    {
        Pidns.Owner.Mu.RLock();
        try
        {
            return Tasks.Count;
        }
        finally
        {
            Pidns.Owner.Mu.RUnlock();
        }
    }

    /// <summary>The TIDs of the group's tasks as seen in pidns (Go: MemberIDs).</summary>
    public List<ThreadID> MemberIDs(PIDNamespace pidns)
    {
        Pidns.Owner.Mu.RLock();
        try
        {
            var ids = new List<ThreadID>();
            foreach (var t in Tasks)
            {
                if (pidns.Tids.TryGetValue(t, out var id))
                {
                    ids.Add(id);
                }
            }
            return ids;
        }
        finally
        {
            Pidns.Owner.Mu.RUnlock();
        }
    }

    /// <summary>The group's TGID in its own namespace (Go: ID).</summary>
    public ThreadID ID() => PidWithinNS.Load();

    /// <summary>The current signal handlers.</summary>
    public SignalHandlers SignalHandlers() => Volatile.Read(ref SignalHandlersField);

    internal void SetSignalHandlersLocked(SignalHandlers sh) => Volatile.Write(ref SignalHandlersField, sh);

    /// <summary>Locks the current signal handlers; the handlers can change on exec (Go: signalLock).</summary>
    internal SignalHandlers SignalLock()
    {
        var sh = SignalHandlers();
        while (true)
        {
            sh.Mu.Enter();
            var sh2 = SignalHandlers();
            if (sh == sh2)
            {
                return sh;
            }
            sh.Mu.Exit();
            sh = sh2;
        }
    }

    /// <summary>The resource limits.</summary>
    public LimitSet Limits() => _limits;

    /// <summary>Releases the group's resources (Go: Release).</summary>
    public void Release(IContext ctx)
    {
        // Timers must be destroyed without holding the TaskSet or signal
        // mutexes, since timers send signals with their own mutex held.
        ItimerRealTimer.Destroy();
        ItimerVirtTimer.Destroy();
        ItimerProfTimer.Destroy();
        RlimitCPUSoftTimer.Destroy();
        RlimitCPUHardTimer.Destroy();
        var sh = SignalHandlersField;
        IntervalTimer[] its;
        sh.Mu.Enter();
        try
        {
            its = [.. Timers.Values];
            Timers.Clear();
        }
        finally
        {
            sh.Mu.Exit();
        }
        foreach (var it in its)
        {
            it.DestroyTimer();
        }
        ReleaseTTY(ctx);
        Pidns.DecRef(ctx);
    }

    internal void ForEachChildThreadGroupLocked(Action<ThreadGroup> fn) =>
        WalkDescendantThreadGroupsLocked(child =>
        {
            fn(child);
            return false;
        });

    internal void WalkDescendantThreadGroupsLocked(Func<ThreadGroup, bool> visitor)
    {
        foreach (var t in Tasks)
        {
            foreach (var child in t.ChildrenLocked.Keys)
            {
                if (child == child.Tg.LeaderLocked)
                {
                    if (!visitor(child.Tg))
                    {
                        continue;
                    }
                    child.Tg.WalkDescendantThreadGroupsLocked(visitor);
                }
            }
        }
    }

    /// <summary>Sets the child subreaper flag (Go: SetChildSubreaper).</summary>
    public void SetChildSubreaper(bool isSubreaper)
    {
        var ts = TaskSet();
        ts.Mu.Lock();
        try
        {
            IsChildSubreaperField = isSubreaper;
            WalkDescendantThreadGroupsLocked(child =>
            {
                if (child.IsInitInLocked(child.PIDNamespace()) || child.IsChildSubreaperField)
                {
                    return false;
                }
                child.HasChildSubreaper = isSubreaper;
                return true;
            });
        }
        finally
        {
            ts.Mu.Unlock();
        }
    }

    /// <summary>Whether the group is a child subreaper.</summary>
    public bool IsChildSubreaper()
    {
        var ts = TaskSet();
        ts.Mu.RLock();
        try
        {
            return IsChildSubreaperField;
        }
        finally
        {
            ts.Mu.RUnlock();
        }
    }

    /// <summary>Whether the group was created as a container's init.</summary>
    public bool IsContainerInit() => ContainerInit;

    /// <summary>Whether the group is init in pidns (Go: IsInitIn).</summary>
    public bool IsInitIn(PIDNamespace pidns)
    {
        var ts = TaskSet();
        ts.Mu.RLock();
        try
        {
            return IsInitInLocked(pidns);
        }
        finally
        {
            ts.Mu.RUnlock();
        }
    }

    internal bool IsInitInLocked(PIDNamespace pidns) =>
        pidns.Tgids.TryGetValue(this, out var id) && id.Value == KernelConsts.InitTID;

    /// <summary>Whether the group has execed (Go: Execed).</summary>
    public bool Execed()
    {
        var ts = TaskSet();
        ts.Mu.RLock();
        try
        {
            return ExecedField;
        }
        finally
        {
            ts.Mu.RUnlock();
        }
    }

    /// <summary>The termination signal (Go: TerminationSignal).</summary>
    public Signal TerminationSignal()
    {
        Pidns.Owner.Mu.RLock();
        try
        {
            return TerminationSignalField;
        }
        finally
        {
            Pidns.Owner.Mu.RUnlock();
        }
    }

    /// <summary>The group's I/O usage.</summary>
    public IO IOUsage() => IOUsageField;

    /// <summary>The group's CPU usage (Go: CPUStats).</summary>
    public CPUStats CPUStats()
    {
        long appNS = AppCPUClock.Now().Nanoseconds();
        long appSysNS = AppSysCPUClock.Now().Nanoseconds();
        return new CPUStats
        {
            UserTime = appNS,
            SysTime = Math.Max(appSysNS - appNS, 0),
            VoluntarySwitches = YieldCount.Load(),
        };
    }

    /// <summary>The CPU usage of waited-for children (Go: JoinedChildCPUStats).</summary>
    public CPUStats JoinedChildCPUStats()
    {
        Pidns.Owner.Mu.RLock();
        try
        {
            return ChildCPUStats;
        }
        finally
        {
            Pidns.Owner.Mu.RUnlock();
        }
    }

    /// <summary>Blocks until every task goroutine of the group has exited (Go: WaitExited).</summary>
    public void WaitExited() => LiveGoroutines.Wait();

    internal Task? AnyNonExitingTaskLocked()
    {
        foreach (var t in Tasks)
        {
            if (t.ExitStateLocked() == TaskExitState.TaskExitNone)
            {
                return t;
            }
        }
        return null;
    }

    /// <summary>Whether a task of the group is not exiting (Go: HasNonExitingTasks).</summary>
    public bool HasNonExitingTasks()
    {
        Pidns.Owner.Mu.RLock();
        try
        {
            return AnyNonExitingTaskLocked() is not null;
        }
        finally
        {
            Pidns.Owner.Mu.RUnlock();
        }
    }

    /// <summary>The group's exit status (Go: ExitStatus).</summary>
    public WaitStatus ExitStatus()
    {
        Pidns.Owner.Mu.RLock();
        try
        {
            var sh = SignalHandlersField;
            lock (sh.Mu)
            {
                return Exiting ? ExitStatusField : LeaderLocked!.ExitStatusField;
            }
        }
        finally
        {
            Pidns.Owner.Mu.RUnlock();
        }
    }

    /// <summary>Signals pending for the whole group (Go: PendingSignals).</summary>
    public SignalSet PendingSignalSet() => new(PendingSignals.PendingSet.Load());

    internal void DiscardSpecificLocked(Signal sig)
    {
        PendingSignals.DiscardSpecific(sig);
        foreach (var t in Tasks)
        {
            t.PendingSignalsField.DiscardSpecific(sig);
        }
    }

    internal ProcessGroup? ParentPG() => LeaderLocked!.ParentField?.Tg.ProcessGroupField;

    /// <summary>Increments the SIGSEGV lock (Go: SigsegvLock).</summary>
    public void SigsegvLock() => SigsegvLockCount.Add(1);

    /// <summary>Decrements the SIGSEGV lock and resumes tasks paused by it (Go: SigsegvUnlock).</summary>
    public void SigsegvUnlock()
    {
        var sh = SignalLock();
        try
        {
            int count = SigsegvLockCount.Add(-1);
            if (count == 0)
            {
                foreach (var t in Tasks)
                {
                    if (t.Stop is SigsegvLockStop)
                    {
                        t.EndInternalStopLocked();
                    }
                }
            }
            else if (count < 0)
            {
                throw new InvalidOperationException("unlock of unlocked ThreadGroup.SigsegvLock");
            }
        }
        finally
        {
            sh.Mu.Exit();
        }
    }
}

/// <summary>A stop while a SIGSEGV lock is held (Go: sigsegvLockStop).</summary>
internal sealed class SigsegvLockStop : ITaskStop
{
    public static readonly SigsegvLockStop Instance = new();

    public bool Killable() => true;
}
