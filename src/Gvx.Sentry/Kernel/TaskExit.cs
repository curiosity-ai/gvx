// Port of pkg/sentry/kernel/task_exit.go. Seccheck points and
// ptrace (tracers and tracees) are not ported yet; with
// no tracer, Go's ptrace branches reduce to the paths below.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Waiter;
using DumpabilityKind = Gvx.Sentry.Mm.Dumpability;

namespace Gvx.Sentry.Kernel;

/// <summary>Begins task exit (Go: runExit).</summary>
internal sealed class RunExit : TaskRunState
{
    public static readonly RunExit Instance = new();

    public override TaskRunState? Execute(Task t)
    {
        t.PtraceExit();
        return RunExitMain.Instance;
    }
}

/// <summary>Releases task resources (Go: runExitMain).</summary>
internal sealed class RunExitMain : TaskRunState
{
    public static readonly RunExitMain Instance = new();

    public override TaskRunState? Execute(Task t)
    {
        if (Seccheck.Seccheck.Global.Enabled(Seccheck.Point.TaskExit))
        {
            t.SendTaskExitSeccheck();
        }

        bool lastExiter = t.ExitThreadGroup();

        t.ResetKcov();

        if (t.ClearTID.Value != 0)
        {
            bool signaled;
            lock (t.Tg.SignalHandlersField.Mu)
            {
                signaled = t.Tg.Exiting && t.Tg.ExitStatusField.Signaled();
            }
            if (!signaled)
            {
                Span<byte> zero = stackalloc byte[4];
                if (t.CopyOutBytes(t.ClearTID, zero, out _) == Errno.NOERRNO)
                {
                    t.Futex()!.Wake(t, t.ClearTID, false, uint.MaxValue, 1, out _);
                }
            }
        }
        t.ExitRobustList();
        t.Tg.Pidns.Owner.Mu.Lock();
        t.UpdateRSSLocked();
        t.Tg.Pidns.Owner.Mu.Unlock();
        t.P.PrepareExit();
        Mm.MemoryManager? taskMM;
        lock (t.Mu)
        {
            taskMM = t.Image.MemoryManager;
            if (taskMM is not null)
            {
                t.UserDumpable = taskMM.Dumpability() == DumpabilityKind.UserDumpable;
            }
            t.Image.MemoryManager = null;
            t.Image.Fu = null;
        }
        taskMM?.DecUsers(t);
        t.UnstopVforkParent();
        t.FSContext().DecRef(t);
        t.FdTable!.DecRef(t);
        // Detach the task from all cgroups before the last reference to a
        // cgroupfs mount may drop below.
        t.LeaveCgroups();
        t.Cgroup2().Exit(t, t);
        t.ClearNamespacesForExit(out var mntns, out var utsns, out var ipcns, out var netns, out var childPIDNS);
        t.TakeCgroupNamespaceForExit()?.DecRef(t);
        var userns = t.Credentials().UserNamespace;
        var landlockDom = t.LandlockDomain();
        mntns?.DecRef(t);
        utsns?.DecRef(t);
        ipcns?.DecRef(t);
        netns?.DecRef(t);
        userns.DecRef(t);
        Vfs.LandlockDomainExtensions.DecRef(landlockDom, t);
        childPIDNS?.DecRef(t);
        if (lastExiter)
        {
            t.Tg.Release(t);
        }
        t.Tg.Pidns.Owner.Mu.Lock();
        try
        {
            // Detach tracees, then reparent children.
            t.ExitPtraceLocked();
            t.ExitChildrenLocked();
        }
        finally
        {
            t.Tg.Pidns.Owner.Mu.Unlock();
        }
        return RunExitNotify.Instance;
    }
}

/// <summary>Notifies the parent of the exit (Go: runExitNotify).</summary>
internal sealed class RunExitNotify : TaskRunState
{
    public static readonly RunExitNotify Instance = new();

    public override TaskRunState? Execute(Task t)
    {
        t.Tg.Pidns.Owner.Mu.Lock();
        try
        {
            t.AdvanceExitStateLocked(TaskExitState.TaskExitInitiated, TaskExitState.TaskExitZombie);
            t.Tg.LiveTasks--;
            if (t.Tg.Execing is { } e && t.Tg.LiveTasks == 1)
            {
                lock (e.Tg.SignalHandlersField.Mu)
                {
                    if (e.Stop is SiblingExitStop)
                    {
                        e.EndInternalStopLocked();
                    }
                }
            }
            t.ExitNotifyLocked(false);
            return null;
        }
        finally
        {
            t.Tg.Pidns.Owner.Mu.Unlock();
        }
    }
}

public sealed partial class Task
{
    internal void KillLocked()
    {
        if (Stop is not null && Stop.Killable())
        {
            EndInternalStopLocked();
        }
        PendingSignalsField.Enqueue(new SignalInfo { Signo = (int)Linux.SIGKILL, Code = (int)Linux.SI_USER }, null);
        Interrupt();
    }

    /// <summary>Whether the task has a pending SIGKILL (Go: Killed).</summary>
    public bool Killed() => KilledLocked();

    internal bool KilledLocked() => (PendingSignalsField.PendingSet.Load() & Linux.SignalSetOf(new Signal(Linux.SIGKILL)).Value) != 0;

    /// <summary>Whether a fatal signal is pending (Go: FatalSignalPending).</summary>
    public bool FatalSignalPending()
    {
        if (Killed())
        {
            return true;
        }
        if (PtraceTracer is not null)
        {
            return false;
        }
        ulong mask = SignalMaskField.Load();
        if (((PendingSignalsField.PendingSet.Load() | Tg.PendingSignals.PendingSet.Load()) & ~mask) == 0)
        {
            return false;
        }
        var sh = Tg.SignalHandlersField;
        lock (sh.Mu)
        {
            ulong pending = (PendingSignalsField.PendingSet.RacyLoad() | Tg.PendingSignals.PendingSet.RacyLoad()) & ~mask;
            for (int s = 1; s <= Linux.SignalMaximum; s++)
            {
                var sig = new Signal(s);
                if ((pending & Linux.SignalSetOf(sig).Value) != 0 &&
                    SignalActions.ComputeAction(sig, sh.Get(sig)) == SignalAction.SignalActionTerm)
                {
                    return true;
                }
            }
            return false;
        }
    }

    /// <summary>Records the exit status for a thread exit (Go: PrepareExit).</summary>
    public void PrepareExit(WaitStatus ws)
    {
        Tg.Pidns.Owner.Mu.RLock();
        try
        {
            lock (Tg.SignalHandlersField.Mu)
            {
                if (Tg.ActiveTasks == 1)
                {
                    PrepareGroupExitLocked(ws);
                    return;
                }
                ExitStatusField = ws;
            }
        }
        finally
        {
            Tg.Pidns.Owner.Mu.RUnlock();
        }
    }

    /// <summary>Begins a group exit (Go: PrepareGroupExit).</summary>
    public void PrepareGroupExit(WaitStatus ws)
    {
        lock (Tg.SignalHandlersField.Mu)
        {
            PrepareGroupExitLocked(ws);
        }
    }

    internal void PrepareGroupExitLocked(WaitStatus ws)
    {
        if (Tg.Exiting || Tg.Execing is not null)
        {
            ExitStatusField = Tg.ExitStatusField;
            return;
        }
        Tg.Exiting = true;
        Tg.ExitStatusField = ws;
        ExitStatusField = ws;
        foreach (var sibling in Tg.Tasks)
        {
            if (sibling != this)
            {
                sibling.KillLocked();
            }
        }
    }

    internal void AdvanceExitStateLocked(TaskExitState oldExit, TaskExitState newExit)
    {
        var cur = ExitStateLocked();
        if (cur != oldExit)
        {
            throw new InvalidOperationException($"Transitioning from exit state {oldExit} to {newExit}: unexpected preceding state {cur}");
        }
        _exitState.Store((uint)newExit);
    }

    internal bool ExitThreadGroup()
    {
        Tg.Pidns.Owner.Mu.Lock();
        try
        {
            var sh = Tg.SignalHandlersField;
            sh.Mu.Enter();
            AdvanceExitStateLocked(TaskExitState.TaskExitNone, TaskExitState.TaskExitInitiated);
            Tg.ActiveTasks--;
            bool last = Tg.ActiveTasks == 0;
            SetSignalMaskLocked(new SignalSet(ulong.MaxValue));
            if (!GroupStopPending)
            {
                sh.Mu.Exit();
                return last;
            }
            GroupStopPending = false;
            var sig = Tg.GroupStopSignal;
            bool notifyParent = ParticipateGroupStopLocked();
            sh.Mu.Exit();
            var parent = Tg.LeaderLocked!.ParentField;
            if (notifyParent && parent is not null)
            {
                parent.SignalStop(this, (int)Linux.CLD_STOPPED, (int)sig.Value);
                parent.Tg.EventQueue.Notify(KernelConsts.EventChildGroupStop);
            }
            return last;
        }
        finally
        {
            Tg.Pidns.Owner.Mu.Unlock();
        }
    }

    internal void ExitChildrenLocked()
    {
        var newParent = FindReparentTargetLocked();
        if (newParent is null && !Tg.Pidns.NoInit)
        {
            Tg.Pidns.Exiting = true;
            foreach (var other in Tg.Pidns.Tgids.Keys)
            {
                if (other == Tg)
                {
                    continue;
                }
                lock (other.SignalHandlersField.Mu)
                {
                    other.LeaderLocked!.SendForcedSignalLocked(new SignalInfo { Signo = (int)Linux.SIGKILL }, true);
                }
            }
        }
        foreach (var c in ChildrenLocked.Keys.ToArray())
        {
            var sig = c.ParentDeathSignal();
            if (sig.Value != 0)
            {
                var siginfo = new SignalInfo { Signo = (int)sig.Value, Code = (int)Linux.SI_USER };
                c.Tg.Pidns.Tids.TryGetValue(this, out var pid);
                siginfo.SetPID(pid.Value);
                siginfo.SetUID((int)Credentials().RealKUID.In(c.UserNamespace()).OrOverflow().Value);
                lock (c.Tg.SignalHandlersField.Mu)
                {
                    c.SendSignalTimerLocked(siginfo, true, c.Tg.SignalForcedFrom(this), null);
                }
            }
            c.ReparentLocked(newParent);
            if (newParent is not null)
            {
                newParent.ChildrenLocked[c] = 0;
            }
        }
    }

    private Task? FindReparentTargetLocked()
    {
        var t2 = Tg.AnyNonExitingTaskLocked();
        if (t2 is not null)
        {
            return t2;
        }
        if (Tg.IsInitInLocked(PIDNamespace()))
        {
            return null;
        }
        if (!Tg.HasChildSubreaper)
        {
            if (Tg.Pidns.Tasks.TryGetValue(KernelConsts.InitTID, out var init))
            {
                return init.Tg.AnyNonExitingTaskLocked();
            }
            return null;
        }
        for (var parent = ParentField; parent is not null; parent = parent.ParentField)
        {
            if (parent.Tg.IsInitInLocked(parent.PIDNamespace()))
            {
                return parent.Tg.AnyNonExitingTaskLocked();
            }
            if (parent.Tg.IsChildSubreaperField)
            {
                var target = parent.Tg.AnyNonExitingTaskLocked();
                if (target is not null)
                {
                    return target;
                }
            }
        }
        return null;
    }

    private void ReparentLocked(Task? parent)
    {
        var oldParent = ParentField;
        ParentField = parent;
        oldParent?.ChildrenLocked.Remove(this);
        if (parent is not null)
        {
            parent.ChildrenLocked[this] = 0;
        }
        if (this != Tg.LeaderLocked)
        {
            return;
        }
        if (oldParent is null && parent is null)
        {
            return;
        }
        if (oldParent is not null && parent is not null && oldParent.Tg == parent.Tg)
        {
            return;
        }
        Tg.TerminationSignalField = new Signal(Linux.SIGCHLD);
        if (ExitParentNotified && !ExitParentAcked)
        {
            ExitParentNotified = false;
            ExitNotifyLocked(false);
        }
    }

    internal void ExitNotifyLocked(bool fromPtraceDetach)
    {
        if (ExitStateLocked() != TaskExitState.TaskExitZombie)
        {
            return;
        }
        if (this != Tg.LeaderLocked || Tg.TasksCount == 1)
        {
            // A subthread or an empty group leader.
            NotifyPIDFDsLocked();
        }
        if (!ExitTracerNotified)
        {
            ExitTracerNotified = true;
            var tracer = Tracer();
            if (tracer is null)
            {
                ExitTracerAcked = true;
            }
            else if (this != Tg.LeaderLocked || ParentField is null || tracer.Tg != ParentField.Tg)
            {
                // A non-leader does not set ExitParentNotified even if its
                // tracer is in the parent's group, so that a detach reaps it
                // at once. Tracer notification ignores SIG_IGN and SA_NOCLDWAIT.
                lock (tracer.Tg.SignalHandlersField.Mu)
                {
                    tracer.SendSignalLocked(ExitNotificationSignal(new Signal(Linux.SIGCHLD), tracer), true);
                }
                // t will never ptrace-stop again.
                tracer.Tg.EventQueue.Notify(KernelConsts.EventExit | KernelConsts.EventTraceeStop);
            }
            else
            {
                // A leader whose tracer is in its parent's group.
                ExitParentNotified = true;
                var sig = new Signal(Linux.SIGCHLD);
                if (Tg.TasksCount == 1)
                {
                    sig = Tg.TerminationSignalField;
                }
                lock (ParentField.Tg.SignalHandlersField.Mu)
                {
                    ParentField.SendSignalLocked(ExitNotificationSignal(sig, ParentField), true);
                }
                ParentField.Tg.EventQueue.Notify(KernelConsts.EventExit | KernelConsts.EventChildGroupStop | KernelConsts.EventGroupContinue);
            }
        }
        if (ExitTracerAcked && !ExitParentNotified)
        {
            if (this != Tg.LeaderLocked)
            {
                ExitParentNotified = true;
                ExitParentAcked = true;
            }
            else if (Tg.TasksCount == 1)
            {
                ExitParentNotified = true;
                if (ParentField is null)
                {
                    ExitParentAcked = true;
                }
                else
                {
                    bool signalParent = Tg.TerminationSignalField.IsValid();
                    var psh = ParentField.Tg.SignalHandlersField;
                    lock (psh.Mu)
                    {
                        if (Tg.TerminationSignalField.Value == Linux.SIGCHLD || fromPtraceDetach)
                        {
                            if (psh.TryGet(new Signal(Linux.SIGCHLD), out var act))
                            {
                                if (act.Handler == Linux.SIG_IGN)
                                {
                                    ExitParentAcked = true;
                                    signalParent = false;
                                }
                                else if ((act.Flags & Linux.SA_NOCLDWAIT) != 0)
                                {
                                    ExitParentAcked = true;
                                }
                            }
                        }
                        if (signalParent)
                        {
                            ParentField.Tg.LeaderLocked!.SendSignalLocked(ExitNotificationSignal(Tg.TerminationSignalField, ParentField), true);
                        }
                    }
                    ParentField.Tg.EventQueue.Notify(KernelConsts.EventExit | KernelConsts.EventChildGroupStop | KernelConsts.EventGroupContinue);
                }

                // No exit events for the root process: it gets no clone or
                // exec events either.
                if (Tg != K.GlobalInitUnlocked && Seccheck.Seccheck.Global.Enabled(Seccheck.Point.ExitNotifyParent))
                {
                    SendExitNotifyParentSeccheckLocked();
                }
            }
        }
        if (ExitTracerAcked && ExitParentAcked)
        {
            AdvanceExitStateLocked(TaskExitState.TaskExitZombie, TaskExitState.TaskExitDead);
            for (var ns = Tg.Pidns; ns is not null; ns = ns.Parent)
            {
                ns.DeleteTask(this);
            }
            UserCountersField.DecRLimitNProc();
            int tc;
            lock (Tg.SignalHandlersField.Mu)
            {
                Tg.Tasks.Remove(TgEntry!);
                Tg.TasksCount--;
                tc = Tg.TasksCount;
            }
            Tg.IOUsageField.Accumulate(IoUsage);
            if (this != Tg.LeaderLocked)
            {
                NotifyPIDFDsOnDeathLocked();
                if (tc == 1)
                {
                    Tg.LeaderLocked!.ExitNotifyLocked(false);
                }
            }
            else if (tc == 0)
            {
                Tg.PidWithinNS.Store(0);
                Tg.ProcessGroupField!.DecRefWithParent(Tg.ParentPG());
                NotifyPIDFDsOnDeathLocked();
            }
            ParentField?.ChildrenLocked.Remove(this);
            ExecOnDestroyActions();
        }
    }

    private SignalInfo ExitNotificationSignal(Signal sig, Task receiver)
    {
        var info = new SignalInfo { Signo = (int)sig.Value };
        receiver.Tg.Pidns.Tids.TryGetValue(this, out var pid);
        info.SetPID(pid.Value);
        info.SetUID((int)Credentials().RealKUID.In(receiver.UserNamespace()).OrOverflow().Value);
        if (ExitStatusField.Signaled())
        {
            info.Code = (int)Linux.CLD_KILLED;
            info.SetStatus((int)ExitStatusField.TerminationSignal().Value);
        }
        else
        {
            info.Code = (int)Linux.CLD_EXITED;
            info.SetStatus((int)ExitStatusField.ExitStatus());
        }
        return info;
    }

    /// <summary>The task's exit status (Go: ExitStatus).</summary>
    public WaitStatus ExitStatus()
    {
        var sh = Tg.SignalLock();
        try
        {
            return ExitStatusField;
        }
        finally
        {
            sh.Mu.Exit();
        }
    }

    /// <summary>The exit state (Go: ExitState).</summary>
    public TaskExitState ExitState() => (TaskExitState)_exitState.Load();

    internal TaskExitState ExitStateLocked() => (TaskExitState)_exitState.RacyLoad();

    internal void UpdateRSSLocked()
    {
        ulong rss = MemoryManager()!.MaxResidentSetSize();
        if (Tg.MaxRSS < rss)
        {
            Tg.MaxRSS = rss;
        }
    }

    /// <summary>Waits for a child event (Go: Wait).</summary>
    public Errno Wait(WaitOptions opts, out WaitResult? wr)
    {
        if (opts.NonBlock || opts.BlockInterruptErr == Errno.NOERRNO)
        {
            return WaitOnce(opts, out wr);
        }
        var w = Entry.NewChannelEntry(opts.Events, out var ch);
        Tg.EventQueue.EventRegister(w);
        try
        {
            while (true)
            {
                var err = WaitOnce(opts, out wr);
                if (err != KernelConsts.ErrNoWaitableEvent)
                {
                    return err;
                }
                if (Block(ch) != Errno.NOERRNO)
                {
                    return opts.BlockInterruptErr;
                }
            }
        }
        finally
        {
            Tg.EventQueue.EventUnregister(w);
        }
    }

    private Errno WaitOnce(WaitOptions opts, out WaitResult? wr)
    {
        bool anyWaitable = false;
        Tg.Pidns.Owner.Mu.Lock();
        try
        {
            if (opts.SiblingChildren)
            {
                foreach (var parent in Tg.Tasks)
                {
                    wr = WaitParentLocked(opts, parent, out bool any);
                    if (wr is not null)
                    {
                        return Errno.NOERRNO;
                    }
                    anyWaitable = anyWaitable || any;
                }
            }
            else
            {
                wr = WaitParentLocked(opts, this, out anyWaitable);
                if (wr is not null)
                {
                    return Errno.NOERRNO;
                }
            }
            wr = null;
            return anyWaitable ? KernelConsts.ErrNoWaitableEvent : Errno.ECHILD;
        }
        finally
        {
            Tg.Pidns.Owner.Mu.Unlock();
        }
    }

    private static bool MatchesTask(WaitOptions o, Task t, PIDNamespace pidns, bool tracee)
    {
        if (o.SpecificTID.Value != 0 && (!pidns.Tids.TryGetValue(t, out var tid) || o.SpecificTID != tid))
        {
            return false;
        }
        if (o.SpecificPGID.Value != 0 && (!pidns.Pgids.TryGetValue(t.Tg.ProcessGroupField!, out var pgid) || o.SpecificPGID != pgid))
        {
            return false;
        }
        if (o.SpecificThreadGroup is not null && o.SpecificThreadGroup != t.Tg)
        {
            return false;
        }
        if (tracee)
        {
            return true;
        }
        if (t == t.Tg.LeaderLocked && t.Tg.TerminationSignalField.Value == Linux.SIGCHLD)
        {
            return o.NonCloneTasks;
        }
        return o.CloneTasks;
    }

    private WaitResult? WaitParentLocked(WaitOptions opts, Task parent, out bool anyWaitable)
    {
        anyWaitable = false;
        foreach (var child in parent.ChildrenLocked.Keys)
        {
            if (!MatchesTask(opts, child, parent.Tg.Pidns, false))
            {
                continue;
            }
            if ((opts.Events & KernelConsts.EventExit) != 0 && child == child.Tg.LeaderLocked && !child.ExitParentAcked)
            {
                anyWaitable = true;
                var wr = WaitCollectZombieLocked(child, opts, false);
                if (wr is not null)
                {
                    return wr;
                }
            }
            if ((opts.Events & (KernelConsts.EventChildGroupStop | KernelConsts.EventGroupContinue)) == 0)
            {
                continue;
            }
            if (child.ExitStateLocked() >= TaskExitState.TaskExitInitiated)
            {
                continue;
            }
            var tracer = child.Tracer();
            if (tracer is not null && tracer.Tg == parent.Tg)
            {
                continue;
            }
            anyWaitable = true;
            if ((opts.Events & KernelConsts.EventChildGroupStop) != 0)
            {
                var wr = WaitCollectChildGroupStopLocked(child, opts);
                if (wr is not null)
                {
                    return wr;
                }
            }
            if ((opts.Events & KernelConsts.EventGroupContinue) != 0)
            {
                var wr = WaitCollectGroupContinueLocked(child, opts);
                if (wr is not null)
                {
                    return wr;
                }
            }
        }
        foreach (var tracee in parent.PtraceTracees.Keys)
        {
            if (!MatchesTask(opts, tracee, parent.Tg.Pidns, true))
            {
                continue;
            }
            if ((opts.Events & KernelConsts.EventExit) != 0 && !tracee.ExitTracerAcked)
            {
                anyWaitable = true;
                var wr = WaitCollectZombieLocked(tracee, opts, true);
                if (wr is not null)
                {
                    return wr;
                }
            }
            if ((opts.Events & (KernelConsts.EventTraceeStop | KernelConsts.EventGroupContinue)) == 0)
            {
                continue;
            }
            if (tracee.ExitStateLocked() >= TaskExitState.TaskExitInitiated)
            {
                continue;
            }
            anyWaitable = true;
            if ((opts.Events & KernelConsts.EventTraceeStop) != 0)
            {
                var wr = WaitCollectTraceeStopLocked(tracee, opts);
                if (wr is not null)
                {
                    return wr;
                }
            }
            if ((opts.Events & KernelConsts.EventGroupContinue) != 0)
            {
                var wr = WaitCollectGroupContinueLocked(tracee, opts);
                if (wr is not null)
                {
                    return wr;
                }
            }
        }
        return null;
    }

    private WaitResult? WaitCollectZombieLocked(Task target, WaitOptions opts, bool asPtracer)
    {
        if (asPtracer && !target.ExitTracerNotified)
        {
            return null;
        }
        if (!asPtracer && !target.ExitParentNotified)
        {
            return null;
        }
        if (target == target.Tg.LeaderLocked && target.Tg.TasksCount != 1)
        {
            return null;
        }
        Tg.Pidns.Tids.TryGetValue(target, out var pid);
        var uid = target.Credentials().RealKUID.In(UserNamespace()).OrOverflow();
        var status = target.ExitStatusField;
        lock (target.Tg.SignalHandlersField.Mu)
        {
            if (target.Tg.Exiting)
            {
                status = target.Tg.ExitStatusField;
            }
        }
        var wr = new WaitResult { Task = target, TID = pid, UID = uid, Event = KernelConsts.EventExit, Status = status };
        if (!opts.ConsumeEvent)
        {
            return wr;
        }
        var tracer = target.Tracer();
        if (tracer is not null && tracer.Tg == Tg && target.ExitTracerNotified)
        {
            target.ExitTracerAcked = true;
            Volatile.Write(ref target.PtraceTracer, null);
            target.PtracerCreds = null;
            PtraceTracees.Remove(target);
        }
        if (target.ParentField is not null && target.ParentField.Tg == Tg && target.ExitParentNotified)
        {
            target.ExitParentAcked = true;
            if (target == target.Tg.LeaderLocked)
            {
                Tg.ChildCPUStats.Accumulate(target.Tg.CPUStats());
                Tg.ChildCPUStats.Accumulate(target.Tg.ChildCPUStats);
                if (Tg.ChildMaxRSS < target.Tg.MaxRSS)
                {
                    Tg.ChildMaxRSS = target.Tg.MaxRSS;
                }
                if (Tg.ChildMaxRSS < target.Tg.ChildMaxRSS)
                {
                    Tg.ChildMaxRSS = target.Tg.ChildMaxRSS;
                }
            }
        }
        target.ExitNotifyLocked(false);
        return wr;
    }

    private WaitResult? WaitCollectChildGroupStopLocked(Task target, WaitOptions opts)
    {
        lock (target.Tg.SignalHandlersField.Mu)
        {
            if (!target.Tg.GroupStopWaitable)
            {
                return null;
            }
            Tg.Pidns.Tids.TryGetValue(target, out var pid);
            var uid = target.Credentials().RealKUID.In(UserNamespace()).OrOverflow();
            var sig = target.Tg.GroupStopSignal;
            if (opts.ConsumeEvent)
            {
                target.Tg.GroupStopWaitable = false;
            }
            return new WaitResult
            {
                Task = target,
                TID = pid,
                UID = uid,
                Event = KernelConsts.EventChildGroupStop,
                Status = Linux.WaitStatusStopped((uint)sig.Value),
            };
        }
    }

    private WaitResult? WaitCollectTraceeStopLocked(Task target, WaitOptions opts)
    {
        lock (target.Tg.SignalHandlersField.Mu)
        {
            if (target.Stop is not PtraceStop || target.PtraceCode == 0)
            {
                return null;
            }
            Tg.Pidns.Tids.TryGetValue(target, out var pid);
            var uid = target.Credentials().RealKUID.In(UserNamespace()).OrOverflow();
            var code = target.PtraceCode;
            if (opts.ConsumeEvent)
            {
                target.PtraceCode = 0;
            }
            return new WaitResult
            {
                Task = target,
                TID = pid,
                UID = uid,
                Event = KernelConsts.EventTraceeStop,
                Status = Linux.WaitStatusStopped((uint)code),
            };
        }
    }

    private WaitResult? WaitCollectGroupContinueLocked(Task target, WaitOptions opts)
    {
        lock (target.Tg.SignalHandlersField.Mu)
        {
            if (!target.Tg.GroupContWaitable)
            {
                return null;
            }
            Tg.Pidns.Tids.TryGetValue(target, out var pid);
            var uid = target.Credentials().RealKUID.In(UserNamespace()).OrOverflow();
            if (opts.ConsumeEvent)
            {
                target.Tg.GroupContWaitable = false;
            }
            return new WaitResult
            {
                Task = target,
                TID = pid,
                UID = uid,
                Event = KernelConsts.EventGroupContinue,
                Status = Linux.WaitStatusContinued(),
            };
        }
    }
}

public sealed partial class TaskSet
{
    /// <summary>Kills every task with status ws (Go: Kill).</summary>
    public void Kill(WaitStatus ws)
    {
        Mu.Lock();
        try
        {
            Root.Exiting = true;
            foreach (var t in Root.Tids.Keys)
            {
                lock (t.Tg.SignalHandlersField.Mu)
                {
                    if (!t.Tg.Exiting)
                    {
                        t.Tg.Exiting = true;
                        t.Tg.ExitStatusField = ws;
                    }
                    t.KillLocked();
                }
            }
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Whether Kill ran (Go: IsExiting).</summary>
    public bool IsExiting()
    {
        Mu.Lock();
        try
        {
            return Root.Exiting;
        }
        finally
        {
            Mu.Unlock();
        }
    }
}
