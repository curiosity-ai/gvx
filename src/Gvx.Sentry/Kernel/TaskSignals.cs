// Port of pkg/sentry/kernel/task_signals.go and signal.go.
//
// ptrace is stage 2: no task has a tracer, so the ptrace branches are
// the "no tracer" paths of Go.

using System.Numerics;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Waiter;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using Arm64Context = Gvx.Sentry.Arch.Arm64.Context64;

namespace Gvx.Sentry.Kernel;

/// <summary>Package signal helpers (Go: signal.go).</summary>
public static class Signals
{
    /// <summary>A SignalInfo for a kernel-generated signal (Go: SignalInfoPriv).</summary>
    public static SignalInfo SignalInfoPriv(Signal sig) => new() { Signo = (int)sig.Value, Code = (int)Linux.SI_KERNEL };

    /// <summary>A SignalInfo for a user-generated signal from sender to receiver (Go: SignalInfoNoInfo).</summary>
    public static SignalInfo SignalInfoNoInfo(Signal sig, Task sender, Task receiver)
    {
        var info = new SignalInfo { Signo = (int)sig.Value, Code = (int)Linux.SI_USER };
        info.SetPID(receiver.Tg.Pidns.IDOfThreadGroup(sender.Tg).Value);
        info.SetUID((int)sender.Credentials().RealKUID.In(receiver.UserNamespace()).OrOverflow().Value);
        return info;
    }

    internal static Errno SignalSetup(IArchContext ac, Stack st, in SigAction act, ref SignalInfo info, in SignalStack alt, SignalSet mask, Kernel k) =>
        ac switch
        {
            Amd64Context c => c.SignalSetup(st, act, ref info, alt, mask, k.FeatureSetAmd64),
            Arm64Context c => c.SignalSetup(st, act, ref info, alt, mask, k.FeatureSetArm64),
            _ => throw new InvalidOperationException("unknown architecture context"),
        };

    internal static Errno SignalRestore(IArchContext ac, Stack st, bool rt, Kernel k, out SignalSet sigset, out SignalStack alt) =>
        ac switch
        {
            Amd64Context c => c.SignalRestore(st, rt, k.FeatureSetAmd64, out sigset, out alt),
            Arm64Context c => c.SignalRestore(st, rt, k.FeatureSetArm64, out sigset, out alt),
            _ => throw new InvalidOperationException("unknown architecture context"),
        };

    /// <summary>Returns a restart errno held in a syscall return value (Go: linuxerr.SyscallRestartErrorFromReturn).</summary>
    internal static bool SyscallRestartErrorFromReturn(ulong rv, out Errno e)
    {
        long v = -(long)rv;
        switch (v)
        {
            case (long)Errno.ERESTARTSYS:
            case (long)Errno.ERESTARTNOINTR:
            case (long)Errno.ERESTARTNOHAND:
            case (long)Errno.ERESTART_RESTARTBLOCK:
                e = (Errno)v;
                return true;
            default:
                e = Errno.NOERRNO;
                return false;
        }
    }
}

/// <summary>A group stop (Go: groupStop).</summary>
internal sealed class GroupStop : ITaskStop
{
    public static readonly GroupStop Instance = new();

    public bool Killable() => true;
}

public sealed partial class Task
{
    internal bool InitSignalDropped(Signal sig, in SigAction act)
    {
        if (SignalActions.ComputeAction(sig, act) == SignalAction.SignalActionHandler)
        {
            return false;
        }
        if ((Linux.SignalSetOf(sig).Value & KernelConsts.UnblockableSignals.Value) != 0)
        {
            return false;
        }
        return IsUnkillableInit();
    }

    internal bool IsUnkillableInit() => K.SignalUnkillable != SignalUnkillablePolicy.SignalUnkillableNone && Tg.SignalUnkillable.Load();

    internal bool DequeueSignalLocked(SignalSet mask, out SignalInfo info) =>
        PendingSignalsField.Dequeue(mask, out info) || Tg.PendingSignals.Dequeue(mask, out info);

    /// <summary>Signals pending for the task or its group (Go: PendingSignals).</summary>
    public SignalSet PendingSignals() => new(PendingSignalsField.PendingSet.Load() | Tg.PendingSignals.PendingSet.Load());

    /// <summary>Signals pending for the task alone (Go: TaskPendingSignals).</summary>
    public SignalSet TaskPendingSignals() => new(PendingSignalsField.PendingSet.Load());

    internal TaskRunState DeliverSignal(ref SignalInfo info, SigAction act)
    {
        var sig = new Signal(info.Signo);
        var sigact = SignalActions.ComputeAction(sig, act);
        if (InitSignalDropped(sig, act))
        {
            return RunInterrupt.Instance;
        }
        if (HaveSyscallReturn && Signals.SyscallRestartErrorFromReturn(Arch().Return(), out var sre) &&
            sigact == SignalAction.SignalActionHandler)
        {
            if (sre == Errno.ERESTARTNOHAND || sre == Errno.ERESTART_RESTARTBLOCK ||
                (sre == Errno.ERESTARTSYS && (act.Flags & Linux.SA_RESTART) == 0))
            {
                Arch().SetReturn(unchecked((ulong)-(long)Errno.EINTR));
            }
            else
            {
                Arch().RestartSyscall();
            }
        }
        switch (sigact)
        {
            case SignalAction.SignalActionTerm:
            case SignalAction.SignalActionCore:
                // Go emits an UncaughtSignal event here; eventchannel is not wired to the kernel yet.
                PrepareGroupExit(Linux.WaitStatusTerminationSignal(sig));
                return RunExit.Instance;
            case SignalAction.SignalActionStop:
                InitiateGroupStop(info);
                break;
            case SignalAction.SignalActionIgnore:
                break;
            case SignalAction.SignalActionHandler:
                BypassSeccompRestartSyscall = false;
                if (DeliverSignalToHandler(ref info, act) != Errno.NOERRNO)
                {
                    ForceSignal(new Signal(Linux.SIGSEGV), sig.Value == Linux.SIGSEGV);
                    SendSignal(Signals.SignalInfoPriv(new Signal(Linux.SIGSEGV)));
                }
                break;
            default:
                throw new InvalidOperationException($"Unknown signal action {sigact}");
        }
        return RunInterrupt.Instance;
    }

    private Errno DeliverSignalToHandler(ref SignalInfo info, SigAction act)
    {
        RseqInterrupt();
        var sp = new Addr(Arch().Stack());
        var alt = SignalStack();
        if ((act.Flags & Linux.SA_ONSTACK) != 0 && alt.IsEnabled() && !alt.Contains(sp))
        {
            sp = alt.Top();
        }
        var mm = MemoryManager()!;
        var st = new Stack(Arch(), mm, sp);
        var mask = new SignalSet(SignalMaskField.Load());
        if (HaveSavedSignalMask)
        {
            mask = SavedSignalMask;
        }
        if ((act.Flags & Linux.SA_RESTORER) == 0)
        {
            act.Restorer = mm.VDSOSigReturn();
        }
        var err = Signals.SignalSetup(Arch(), st, act, ref info, alt, mask, K);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        P.FullStateChanged();
        HaveSavedSignalMask = false;
        ulong newMask = SignalMaskField.Load() | act.Mask;
        if ((act.Flags & Linux.SA_NODEFER) == 0)
        {
            newMask |= Linux.SignalSetOf(new Signal(info.Signo)).Value;
        }
        SetSignalMask(new SignalSet(newMask));
        return Errno.NOERRNO;
    }

    /// <summary>Implements sigreturn(2) and rt_sigreturn(2) (Go: SignalReturn).</summary>
    public Errno SignalReturn(bool rt, out SyscallControl? ctrl)
    {
        ctrl = null;
        var err = Signals.SignalRestore(Arch(), Stack(), rt, K, out var sigset, out var alt);
        if (err != Errno.NOERRNO)
        {
            ForceSignal(new Signal(Linux.SIGSEGV), false);
            SendSignal(Signals.SignalInfoPriv(new Signal(Linux.SIGSEGV)));
            return err;
        }
        SetSignalStack(alt);
        SetSignalMask(new SignalSet(sigset.Value & ~KernelConsts.UnblockableSignals.Value));
        P.FullStateChanged();
        ctrl = SyscallControl.CtrlResume;
        return Errno.NOERRNO;
    }

    /// <summary>Implements rt_sigtimedwait(2) (Go: Sigtimedwait).</summary>
    public Errno Sigtimedwait(SignalSet set, long timeoutNs, out SignalInfo info)
    {
        var mask = new SignalSet(~(set.Value & ~KernelConsts.UnblockableSignals.Value));
        var sh = Tg.SignalLock();
        try
        {
            if (DequeueSignalLocked(mask, out info))
            {
                return Errno.NOERRNO;
            }
            if (timeoutNs == 0)
            {
                return Errno.EAGAIN;
            }
            RealSignalMask = new SignalSet(SignalMaskField.RacyLoad());
            SetSignalMaskLocked(new SignalSet(RealSignalMask.Value & mask.Value));
            sh.Mu.Exit();
            var err = BlockWithTimeout(null, true, timeoutNs, out _);
            sh.Mu.Enter();
            SetSignalMaskLocked(RealSignalMask);
            RealSignalMask = default;
            if (DequeueSignalLocked(mask, out info))
            {
                return Errno.NOERRNO;
            }
            return err == Errno.ETIMEDOUT ? Errno.EAGAIN : err;
        }
        finally
        {
            sh.Mu.Exit();
        }
    }

    /// <summary>Sends a task-directed signal (Go: SendSignal).</summary>
    public Errno SendSignal(in SignalInfo info) => SendSignalImpl(info, false, false);

    /// <summary>Sends a group-directed signal (Go: SendGroupSignal).</summary>
    public Errno SendGroupSignal(in SignalInfo info) => SendSignalImpl(info, true, false);

    /// <summary>Sends a task-directed signal from sender (Go: SendSignalFrom).</summary>
    public Errno SendSignalFrom(Task? sender, in SignalInfo info) => SendSignalImpl(info, false, Tg.SignalForcedFrom(sender));

    /// <summary>Sends a group-directed signal from sender (Go: SendGroupSignalFrom).</summary>
    public Errno SendGroupSignalFrom(Task? sender, in SignalInfo info) => SendSignalImpl(info, true, Tg.SignalForcedFrom(sender));

    // Go: sendSignal(info, group, forced).
    internal Errno SendSignalForced(in SignalInfo info, bool group) => SendSignalImpl(info, group, true);

    private Errno SendSignalImpl(in SignalInfo info, bool group, bool forced)
    {
        var sh = Tg.SignalLock();
        try
        {
            return SendSignalTimerLocked(info, group, forced, null);
        }
        finally
        {
            sh.Mu.Exit();
        }
    }

    internal Errno SendSignalLocked(in SignalInfo info, bool group) => SendSignalTimerLocked(info, group, false, null);

    internal Errno SendForcedSignalLocked(in SignalInfo info, bool group) => SendSignalTimerLocked(info, group, true, null);

    internal Errno SendSignalTimerLocked(in SignalInfo info, bool group, bool forced, ISignalTimer? timer)
    {
        if (ExitState() == TaskExitState.TaskExitDead)
        {
            return Errno.ESRCH;
        }
        var sig = new Signal(info.Signo);
        if (sig.Value == 0)
        {
            return Errno.NOERRNO;
        }
        if (!sig.IsValid())
        {
            return Errno.EINVAL;
        }
        bool ignored = SignalIgnoredLocked(sig, forced);
        if (!ignored || sig.Value != Linux.SIGKILL)
        {
            Tg.ApplySignalSideEffectsLocked(sig);
        }
        if (!ignored && K.Cgroup2FS().EverMounted())
        {
            Tg.WakeFrozenTasksForFatalSignalLocked(sig);
        }
        if (ignored)
        {
            timer?.SignalRejectedLocked();
            return Errno.NOERRNO;
        }
        var q = group ? Tg.PendingSignals : PendingSignalsField;
        if (!q.Enqueue(info, timer))
        {
            if (sig.IsRealtime())
            {
                return Errno.EAGAIN;
            }
            timer?.SignalRejectedLocked();
            return Errno.NOERRNO;
        }
        if (CanReceiveSignalLocked(sig))
        {
            Interrupt();
            return Errno.NOERRNO;
        }
        if (group)
        {
            var nt = Tg.FindSignalReceiverLocked(sig);
            nt?.Interrupt();
        }
        return Errno.NOERRNO;
    }

    private bool SignalIgnoredLocked(Signal sig, bool forced)
    {
        ulong sigset = Linux.SignalSetOf(sig).Value;
        if ((sigset & SignalMaskField.RacyLoad()) != 0 || (sigset & RealSignalMask.Value) != 0)
        {
            return false;
        }
        if (HasTracer() && sig.Value != Linux.SIGKILL)
        {
            return false;
        }
        var act = Tg.SignalHandlersField.Get(sig);
        if (IsUnkillableInit() && SignalActions.InitSignalDiscarded(sig, act, forced))
        {
            return true;
        }
        return SignalActions.ComputeAction(sig, act) == SignalAction.SignalActionIgnore;
    }

    internal bool CanReceiveSignalLocked(Signal sig)
    {
        SignalQueue.Notify((EventMask)Linux.MakeSignalSet(sig).Value);
        if ((Linux.SignalSetOf(sig).Value & SignalMaskField.RacyLoad()) != 0)
        {
            return false;
        }
        if (Stop is not null)
        {
            return false;
        }
        return !_interruptChan.Pending;
    }

    internal void ForceSignal(Signal sig, bool unconditional)
    {
        Tg.Pidns.Owner.Mu.RLock();
        try
        {
            lock (Tg.SignalHandlersField.Mu)
            {
                ForceSignalLocked(sig, unconditional);
            }
        }
        finally
        {
            Tg.Pidns.Owner.Mu.RUnlock();
        }
    }

    internal void ForceSignalLocked(Signal sig, bool unconditional)
    {
        bool blocked = (Linux.SignalSetOf(sig).Value & SignalMaskField.RacyLoad()) != 0;
        var act = Tg.SignalHandlersField.Get(sig);
        bool ignored = act.Handler == Linux.SIG_IGN;
        if (blocked || ignored || unconditional)
        {
            act.Handler = Linux.SIG_DFL;
            Tg.SignalHandlersField.Set(sig, act);
            if (blocked)
            {
                SetSignalMaskLocked(new SignalSet(SignalMaskField.RacyLoad() & ~Linux.SignalSetOf(sig).Value));
            }
        }
        if (act.Handler == Linux.SIG_DFL && !HasTracer())
        {
            Tg.SignalUnkillable.Store(false);
        }
    }

    /// <summary>The signal mask (Go: SignalMask).</summary>
    public SignalSet SignalMask() => new(SignalMaskField.Load());

    /// <summary>Sets the signal mask (Go: SetSignalMask).</summary>
    public void SetSignalMask(SignalSet mask)
    {
        lock (Tg.SignalHandlersField.Mu)
        {
            SetSignalMaskLocked(mask);
        }
    }

    internal void SetSignalMaskLocked(SignalSet mask)
    {
        ulong oldMask = SignalMaskField.RacyLoad();
        SignalMaskField.Store(mask.Value);
        ulong blocked = mask.Value & ~oldMask;
        ulong blockedGroupPending = blocked & Tg.PendingSignals.PendingSet.RacyLoad();
        if (blockedGroupPending != 0 && Interrupted0())
        {
            // Go returns from the visitor without stopping, so every signal is visited.
            ulong set = blockedGroupPending;
            while (set != 0)
            {
                var sig = new Signal(BitOperations.TrailingZeroCount(set) + 1);
                Tg.FindSignalReceiverLocked(sig)?.Interrupt();
                set &= set - 1;
            }
        }
        ulong unblocked = oldMask & ~mask.Value;
        ulong unblockedPending = unblocked & (PendingSignalsField.PendingSet.RacyLoad() | Tg.PendingSignals.PendingSet.RacyLoad());
        if (unblockedPending != 0)
        {
            InterruptSelf();
        }
    }

    /// <summary>Sets the mask restored on return to user mode (Go: SetSavedSignalMask).</summary>
    public void SetSavedSignalMask(SignalSet mask)
    {
        SavedSignalMask = mask;
        HaveSavedSignalMask = true;
    }

    /// <summary>The alternate signal stack, with SS_ONSTACK if in use (Go: SignalStack).</summary>
    public SignalStack SignalStack()
    {
        var alt = SignalStackField;
        if (OnSignalStack(alt))
        {
            alt.Flags |= (uint)Linux.SS_ONSTACK;
        }
        return alt;
    }

    private bool OnSignalStack(in SignalStack alt) => alt.Contains(new Addr(Arch().Stack()));

    /// <summary>Sets the alternate signal stack; false while running on it (Go: SetSignalStack).</summary>
    public bool SetSignalStack(SignalStack alt)
    {
        if (OnSignalStack(SignalStackField))
        {
            return false;
        }
        if ((alt.Flags & Linux.SS_DISABLE) != 0)
        {
            SignalStackField = new SignalStack { Flags = (uint)Linux.SS_DISABLE };
        }
        else
        {
            alt.Flags &= (uint)Linux.SS_DISABLE;
            SignalStackField = alt;
        }
        return true;
    }

    private void InitiateGroupStop(in SignalInfo info)
    {
        Tg.Pidns.Owner.Mu.RLock();
        try
        {
            lock (Tg.SignalHandlersField.Mu)
            {
                if (GroupStopPending || !Tg.GroupStopDequeued || Tg.Exiting || Tg.Execing is not null)
                {
                    return;
                }
                if (!Tg.GroupStopComplete)
                {
                    Tg.GroupStopSignal = new Signal(info.Signo);
                }
                Tg.GroupStopPendingCount = 0;
                foreach (var t2 in Tg.Tasks)
                {
                    if (t2.KilledLocked() || t2.ExitStateLocked() >= TaskExitState.TaskExitInitiated)
                    {
                        t2.GroupStopPending = false;
                        continue;
                    }
                    t2.GroupStopPending = true;
                    t2.GroupStopAcknowledged = false;
                    if (t2.PtraceSeized)
                    {
                        t2.TrapNotifyPending = true;
                        if (t2.Stop is PtraceStop { Listen: true })
                        {
                            t2.EndInternalStopLocked();
                        }
                    }
                    t2.Interrupt();
                    Tg.GroupStopPendingCount++;
                }
            }
        }
        finally
        {
            Tg.Pidns.Owner.Mu.RUnlock();
        }
    }

    internal bool ParticipateGroupStopLocked()
    {
        if (GroupStopAcknowledged)
        {
            return false;
        }
        GroupStopAcknowledged = true;
        Tg.GroupStopPendingCount--;
        if (Tg.GroupStopPendingCount != 0 || Tg.GroupStopComplete)
        {
            return false;
        }
        Tg.GroupStopComplete = true;
        Tg.GroupStopWaitable = true;
        Tg.GroupContNotify = false;
        Tg.GroupContWaitable = false;
        return true;
    }

    internal void SignalStop(Task target, int code, int status)
    {
        lock (Tg.SignalHandlersField.Mu)
        {
            bool ok = Tg.SignalHandlersField.TryGet(new Signal(Linux.SIGCHLD), out var act);
            if (!ok || (act.Handler != Linux.SIG_IGN && (act.Flags & Linux.SA_NOCLDSTOP) == 0))
            {
                var sigchld = new SignalInfo { Signo = (int)Linux.SIGCHLD, Code = code };
                Tg.Pidns.Tids.TryGetValue(target, out var pid);
                sigchld.SetPID(pid.Value);
                sigchld.SetUID((int)target.Credentials().RealKUID.In(UserNamespace()).OrOverflow().Value);
                sigchld.SetStatus(status);
                SendSignalLocked(sigchld, true);
            }
        }
    }

    /// <summary>Registers e for signal notifications (Go: SignalRegister).</summary>
    public void SignalRegister(Entry e)
    {
        var sh = Tg.SignalLock();
        SignalQueue.EventRegister(e);
        sh.Mu.Exit();
    }

    /// <summary>Unregisters e (Go: SignalUnregister).</summary>
    public void SignalUnregister(Entry e)
    {
        var sh = Tg.SignalLock();
        SignalQueue.EventUnregister(e);
        sh.Mu.Exit();
    }

    /// <summary>Whether the task may send sig to target (Go: MayKill).</summary>
    public bool MayKill(Task target, Signal sig)
    {
        if (ThreadGroup() == target.ThreadGroup())
        {
            return true;
        }
        if (HasCapabilityIn(new Capability(Linux.CAP_KILL), target.UserNamespace()))
        {
            return true;
        }
        var creds = Credentials();
        var tcreds = target.Credentials();
        if (creds.EffectiveKUID == tcreds.SavedKUID || creds.EffectiveKUID == tcreds.RealKUID ||
            creds.RealKUID == tcreds.SavedKUID || creds.RealKUID == tcreds.RealKUID)
        {
            return true;
        }
        return sig.Value == Linux.SIGCONT && target.ThreadGroup().Session() == ThreadGroup().Session();
    }
}

/// <summary>Signal operations of thread groups (Go: task_signals.go).</summary>
public static class ThreadGroupSignals
{
    /// <summary>Sends a group signal (Go: ThreadGroup.SendSignal).</summary>
    public static Errno SendSignal(this ThreadGroup tg, in SignalInfo info) => tg.SendSignalImpl(info, false);

    /// <summary>Sends a group signal from sender (Go: SendSignalFrom).</summary>
    public static Errno SendSignalFrom(this ThreadGroup tg, Task? sender, in SignalInfo info) => tg.SendSignalImpl(info, tg.SignalForcedFrom(sender));

    /// <summary>Sends a forced group signal (Go: SendForcedSignal).</summary>
    public static Errno SendForcedSignal(this ThreadGroup tg, in SignalInfo info) => tg.SendSignalImpl(info, true);

    private static Errno SendSignalImpl(this ThreadGroup tg, in SignalInfo info, bool forced)
    {
        tg.Pidns.Owner.Mu.RLock();
        try
        {
            lock (tg.SignalHandlersField.Mu)
            {
                return tg.LeaderLocked!.SendSignalTimerLocked(info, true, forced, null);
            }
        }
        finally
        {
            tg.Pidns.Owner.Mu.RUnlock();
        }
    }

    internal static bool SignalForcedFrom(this ThreadGroup tg, Task? sender)
    {
        if (sender is null)
        {
            return true;
        }
        for (var ns = sender.Tg.Pidns; ns is not null; ns = ns.Parent)
        {
            if (ns == tg.Pidns)
            {
                return false;
            }
        }
        return true;
    }

    internal static void ApplySignalSideEffectsLocked(this ThreadGroup tg, Signal sig)
    {
        if ((Linux.SignalSetOf(sig).Value & KernelConsts.StopSignals.Value) != 0)
        {
            tg.DiscardSpecificLocked(new Signal(Linux.SIGCONT));
        }
        else if (sig.Value == Linux.SIGCONT)
        {
            tg.EndGroupStopLocked(true);
        }
        else if (sig.Value == Linux.SIGKILL)
        {
            if (!tg.Exiting)
            {
                tg.Exiting = true;
                tg.ExitStatusField = Linux.WaitStatusTerminationSignal(new Signal(Linux.SIGKILL));
            }
            foreach (var t in tg.Tasks)
            {
                t.KillLocked();
            }
        }
    }

    internal static Task? FindSignalReceiverLocked(this ThreadGroup tg, Signal sig)
    {
        foreach (var t in tg.Tasks)
        {
            if (t.CanReceiveSignalLocked(sig))
            {
                return t;
            }
        }
        return null;
    }

    /// <summary>The ignored and caught signals (Go: IgnoredAndCaughtSignals).</summary>
    public static (SignalSet Ignored, SignalSet Caught) IgnoredAndCaughtSignals(this ThreadGroup tg)
    {
        tg.Pidns.Owner.Mu.RLock();
        try
        {
            var sh = tg.SignalHandlersField;
            lock (sh.Mu)
            {
                ulong ignored = 0, caught = 0;
                for (int i = 1; i <= Linux.SignalMaximum; i++)
                {
                    if (!sh.HasEntry(i))
                    {
                        continue;
                    }
                    ulong h = sh.Actions[i].Handler;
                    if (h == Linux.SIG_IGN)
                    {
                        ignored |= 1UL << (i - 1);
                    }
                    else if (h != Linux.SIG_DFL)
                    {
                        caught |= 1UL << (i - 1);
                    }
                }
                return (new SignalSet(ignored), new SignalSet(caught));
            }
        }
        finally
        {
            tg.Pidns.Owner.Mu.RUnlock();
        }
    }

    /// <summary>Sets the action of sig and returns the old one (Go: SetSigAction).</summary>
    public static Errno SetSigAction(this ThreadGroup tg, Signal sig, SigAction? actptr, out SigAction oldact)
    {
        oldact = default;
        if (!sig.IsValid())
        {
            return Errno.EINVAL;
        }
        tg.Pidns.Owner.Mu.RLock();
        try
        {
            var sh = tg.SignalHandlersField;
            lock (sh.Mu)
            {
                oldact = sh.Get(sig);
                if (actptr is { } act)
                {
                    if (sig.Value == Linux.SIGKILL || sig.Value == Linux.SIGSTOP)
                    {
                        return Errno.EINVAL;
                    }
                    act.Mask &= ~KernelConsts.UnblockableSignals.Value;
                    sh.Set(sig, act);
                    if (SignalActions.ComputeAction(sig, act) == SignalAction.SignalActionIgnore)
                    {
                        tg.DiscardSpecificLocked(sig);
                    }
                }
                return Errno.NOERRNO;
            }
        }
        finally
        {
            tg.Pidns.Owner.Mu.RUnlock();
        }
    }

    internal static void EndGroupStopLocked(this ThreadGroup tg, bool broadcast)
    {
        ulong set = KernelConsts.StopSignals.Value;
        while (set != 0)
        {
            tg.DiscardSpecificLocked(new Signal(BitOperations.TrailingZeroCount(set) + 1));
            set &= set - 1;
        }
        tg.GroupStopDequeued = false;
        if (tg.GroupStopPendingCount == 0 && !tg.GroupStopComplete)
        {
            return;
        }
        foreach (var t in tg.Tasks)
        {
            t.GroupStopPending = false;
            if (t.PtraceSeized)
            {
                t.TrapNotifyPending = true;
                if (t.Stop is PtraceStop { Listen: true })
                {
                    t.EndInternalStopLocked();
                }
            }
            else if (t.Stop is GroupStop)
            {
                t.EndInternalStopLocked();
                if (t.FreezeOrdered)
                {
                    t.Interrupt();
                }
            }
        }
        if (broadcast)
        {
            tg.GroupContNotify = true;
            tg.GroupContInterrupted = !tg.GroupStopComplete;
            tg.GroupContWaitable = true;
        }
        tg.GroupStopSignal = default;
        tg.GroupStopPendingCount = 0;
        tg.GroupStopComplete = false;
        tg.GroupStopWaitable = false;
    }
}

/// <summary>Handles interrupts: group stops, continues, and signal delivery (Go: runInterrupt).</summary>
internal sealed class RunInterrupt : TaskRunState
{
    public static readonly RunInterrupt Instance = new();

    public override TaskRunState? Execute(Task t)
    {
        var tg = t.Tg;
        var sh = tg.SignalHandlersField;
        sh.Mu.Enter();
        if (tg.GroupContNotify)
        {
            tg.GroupContNotify = false;
            var sig = tg.GroupStopSignal;
            bool intr = tg.GroupContInterrupted;
            sh.Mu.Exit();
            tg.Pidns.Owner.Mu.RLock();
            try
            {
                var leader = tg.LeaderLocked!;
                var parent = leader.ParentField;
                // If the parent and the leader's tracer are in the same thread
                // group, deduplicate notifications, as Linux does.
                bool notifyParent = parent is not null;
                var tracer = leader.Tracer();
                if (tracer is not null)
                {
                    if (notifyParent && tracer.Tg == parent!.Tg)
                    {
                        notifyParent = false;
                    }
                    if (intr)
                    {
                        tracer.SignalStop(leader, (int)Linux.CLD_STOPPED, (int)sig.Value);
                        tracer.Tg.EventQueue.Notify(!notifyParent
                            ? KernelConsts.EventGroupContinue | KernelConsts.EventTraceeStop | KernelConsts.EventChildGroupStop
                            : KernelConsts.EventGroupContinue | KernelConsts.EventTraceeStop);
                    }
                    else
                    {
                        tracer.SignalStop(leader, (int)Linux.CLD_CONTINUED, (int)sig.Value);
                        tracer.Tg.EventQueue.Notify(KernelConsts.EventGroupContinue);
                    }
                }
                if (notifyParent)
                {
                    if (intr)
                    {
                        parent!.SignalStop(leader, (int)Linux.CLD_STOPPED, (int)sig.Value);
                        parent.Tg.EventQueue.Notify(KernelConsts.EventGroupContinue | KernelConsts.EventChildGroupStop);
                    }
                    else
                    {
                        parent!.SignalStop(leader, (int)Linux.CLD_CONTINUED, (int)sig.Value);
                        parent.Tg.EventQueue.Notify(KernelConsts.EventGroupContinue);
                    }
                }
            }
            finally
            {
                tg.Pidns.Owner.Mu.RUnlock();
            }
            return Instance;
        }
        if (t.GroupStopPending || t.TrapStopPending || t.TrapNotifyPending)
        {
            var sig = tg.GroupStopSignal;
            bool notifyParent = false;
            if (t.GroupStopPending)
            {
                t.GroupStopPending = false;
                notifyParent = t.ParticipateGroupStopLocked();
            }
            t.TrapStopPending = false;
            t.TrapNotifyPending = false;
            var delta = FreezeCreditDelta.None;
            ICgroup2? creditCg = null;
            var tracer = t.Tracer();
            if (tracer is null && !t.KilledLocked())
            {
                t.BeginInternalStopLocked(GroupStop.Instance);
                // A group-stopped task counts as frozen, and it never reaches
                // the frozenStop park below: resolve its credit now.
                delta = t.ResolveFreezeCreditSigLocked(out creditCg);
            }
            sh.Mu.Exit();
            creditCg?.ApplyFreezeCreditDelta(t, delta);
            tg.Pidns.Owner.Mu.RLock();
            try
            {
                var parent = tg.LeaderLocked!.ParentField;
                if (parent is null)
                {
                    notifyParent = false;
                }
                if (tracer is not null)
                {
                    notifyParent = t.PtraceGroupStopLocked(tracer, sig, notifyParent);
                }
                if (notifyParent)
                {
                    parent!.SignalStop(tg.LeaderLocked, (int)Linux.CLD_STOPPED, (int)sig.Value);
                    parent.Tg.EventQueue.Notify(KernelConsts.EventChildGroupStop);
                }
            }
            finally
            {
                tg.Pidns.Owner.Mu.RUnlock();
            }
            return Instance;
        }
        var mask = new SignalSet(t.SignalMaskField.RacyLoad());
        bool canDeliver = true;
        if (t.FreezeOrdered)
        {
            canDeliver = SignalActions.AnyFatalPending(t.PendingSignalsField.PendingSet.RacyLoad(), mask, sh) ||
                SignalActions.AnyFatalPending(tg.PendingSignals.PendingSet.RacyLoad(), mask, sh);
        }
        if (canDeliver && t.DequeueSignalLocked(mask, out var info))
        {
            var mm = t.MemoryManager();
            if (t.P.PullFullState(mm!.AddressSpace()!, t.Arch()) is not null)
            {
                t.PrepareGroupExitLocked(Linux.WaitStatusTerminationSignal(new Signal(Linux.SIGILL)));
                sh.Mu.Exit();
                return RunExit.Instance;
            }
            if ((Linux.SignalSetOf(new Signal(info.Signo)).Value & KernelConsts.StopSignals.Value) != 0)
            {
                tg.GroupStopDequeued = true;
            }
            if (t.PtraceSignalLocked(info))
            {
                // The tracer can change or suppress the signal, so the action
                // is dequeued after the signal-delivery-stop ends.
                sh.Mu.Exit();
                return RunInterruptAfterSignalDeliveryStop.Instance;
            }
            var act = sh.DequeueAction(new Signal(info.Signo));
            sh.Mu.Exit();
            return t.DeliverSignal(ref info, act);
        }
        // Park a freeze-ordered task; thaw ends the stop in
        // ApplyFreezeTasksLocked.
        if (t.TryParkFrozenLocked())
        {
            return Instance;
        }
        t.UnsetInterrupted();
        sh.Mu.Exit();
        return RunApp.Instance;
    }
}

/// <summary>Delivers a signal after a signal-delivery-stop (Go: runInterruptAfterSignalDeliveryStop).</summary>
internal sealed class RunInterruptAfterSignalDeliveryStop : TaskRunState
{
    public static readonly RunInterruptAfterSignalDeliveryStop Instance = new();

    public override TaskRunState? Execute(Task t)
    {
        var tg = t.Tg;
        tg.Pidns.Owner.Mu.Lock();
        var sig = new Signal(t.PtraceCode);
        if (!sig.IsValid())
        {
            t.PtraceSiginfo = null;
            tg.Pidns.Owner.Mu.Unlock();
            return RunInterrupt.Instance;
        }
        var info = t.PtraceSiginfo!.Value;
        t.PtraceSiginfo = null;
        if (sig.Value != info.Signo)
        {
            info.Signo = (int)sig.Value;
            info.Errno = 0;
            info.Code = (int)Linux.SI_USER;
            // Linux uses t->parent for the tid and uid here: the tracer if it
            // has not detached, or the real parent otherwise.
            var parent = t.Tracer() ?? t.ParentField;
            if (parent is null)
            {
                info.SetPID(0);
                info.SetUID((int)Auth.Auth.OverflowUID.Value);
            }
            else
            {
                tg.Pidns.Tids.TryGetValue(parent, out var ptid);
                info.SetPID(ptid.Value);
                info.SetUID((int)parent.Credentials().RealKUID.In(t.UserNamespace()).OrOverflow().Value);
            }
        }
        var sh = tg.SignalHandlersField;
        sh.Mu.Enter();
        tg.Pidns.Owner.Mu.Unlock();
        // Requeue a masked signal.
        if ((Linux.SignalSetOf(sig).Value & t.SignalMaskField.RacyLoad()) != 0)
        {
            t.SendSignalLocked(info, false);
            sh.Mu.Exit();
            return RunInterrupt.Instance;
        }
        var act = sh.DequeueAction(new Signal(info.Signo));
        sh.Mu.Exit();
        return t.DeliverSignal(ref info, act);
    }
}
