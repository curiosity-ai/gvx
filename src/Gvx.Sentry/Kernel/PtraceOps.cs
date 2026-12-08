// Port of the tracing half of pkg/sentry/kernel/ptrace.go, ptrace_amd64.go,
// ptrace_arm64.go, and ptrace_gs_xplat.go: attach, ptrace-stops, ptrace
// events, and the ptrace(2) requests.

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Io;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Mm;
using Gvx.Usermem;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using Arm64Context = Gvx.Sentry.Arch.Arm64.Context64;
using DumpabilityKind = Gvx.Sentry.Mm.Dumpability;

namespace Gvx.Sentry.Kernel;

/// <summary>The PTRACE_SETOPTIONS options of a tracee (Go: ptraceOptions).</summary>
internal struct PtraceOptions
{
    public bool ExitKill;
    public bool SysGood;
    public bool TraceClone;
    public bool TraceExec;
    public bool TraceExit;
    public bool TraceFork;
    public bool TraceSeccomp;
    public bool TraceVfork;
    public bool TraceVforkDone;
}

/// <summary>How a traced task stops at syscall entry and exit (Go: ptraceSyscallMode).</summary>
internal enum PtraceSyscallMode
{
    // Not intercepted: never stopped, or resumed by PTRACE_CONT or PTRACE_DETACH.
    None,

    // Resumed by PTRACE_SYSCALL: stop at the next syscall entry or exit.
    Intercept,

    // Resumed by PTRACE_SYSEMU: stop at the next syscall entry and skip it.
    Emu,
}

/// <summary>Which kind of clone ptraceClone reports (Go: ptraceCloneKind).</summary>
internal enum PtraceCloneKind
{
    Clone,
    Fork,
    Vfork,
}

/// <summary>A ptrace-stop (Go: ptraceStop).</summary>
internal sealed class PtraceStop : ITaskStop
{
    // The tracer is operating on the stopped task; Task.Kill must not end the stop.
    public bool Frozen;

    // The tracer invoked PTRACE_LISTEN; ptraceFreeze fails.
    public bool Listen;

    public bool Killable() => !Frozen;
}

// Continues PTRACE_ATTACH and PTRACE_SEIZE once the lock that serializes them
// with execve is held (Go: runPtraceAfterExecveCredsLock).
internal sealed class RunPtraceAfterExecveCredsLock(Task target, bool seize, Addr data) : TaskRunState
{
    public override TaskRunState? Execute(Task t)
    {
        if (t.Killed())
        {
            if (t.ExecveCredsMutexOwner is not null)
            {
                t.ExecveCredsMutexUnlock();
            }
            return RunInterrupt.Instance;
        }
        try
        {
            var err = t.PtraceAttachImpl(target, seize, data.Value);
            return err != Errno.NOERRNO ? t.DoSyscallError(err) : RunSyscallExit.Instance;
        }
        finally
        {
            t.ExecveCredsMutexUnlock();
        }
    }
}

// Reads and writes task memory at an advancing address, for register sets
// (Go: usermem.IOReadWriter over a MemoryManager).
internal sealed class TaskMemoryReadWriter(IOReadWriter rw) : IReader, IWriter
{
    public Errno Read(Span<byte> dst, out int n) => rw.Read(dst, out n);

    public Errno Write(ReadOnlySpan<byte> src, out int n) => rw.Write(src, out n);
}

public sealed partial class Task
{
    internal PtraceOptions PtraceOpts;
    internal PtraceSyscallMode PtraceSyscallModeField;

    // The siginfo the tracer sees for the current ptrace-stop (Go: ptraceSiginfo).
    internal SignalInfo? PtraceSiginfo;

    // The PTRACE_GETEVENTMSG value (Go: ptraceEventMsg).
    internal ulong PtraceEventMsg;

    // The tracer's credentials when the relationship began (Go: ptracerCreds).
    internal Credentials? PtracerCreds;

    // Whether the task appears in a YAMA exception (Go: ptraceYAMAExceptionAdded).
    internal bool PtraceYAMAExceptionAdded;

    // Go: memoryManagerAndUserDumpable.
    private (MemoryManager? MM, bool UserDumpable) MemoryManagerAndUserDumpable()
    {
        lock (Mu)
        {
            return (MemoryManager(), UserDumpable);
        }
    }

    /// <summary>
    /// Checks CanTrace and returns target's MemoryManager with a user
    /// reference (Go: CanTraceAndGetMM): ESRCH without one, EACCES on denial.
    /// </summary>
    public Errno CanTraceAndGetMM(Task target, bool attach, out MemoryManager? targetMM)
    {
        (targetMM, bool userDumpable) = target.MemoryManagerAndUserDumpable();
        if (targetMM is null)
        {
            return Errno.ESRCH;
        }
        if (!targetMM.IncUsers())
        {
            targetMM = null;
            return Errno.EFAULT;
        }
        if (!CanTraceWithMM(target, attach, targetMM, userDumpable))
        {
            targetMM.DecUsers(this);
            targetMM = null;
            return Errno.EACCES;
        }
        return Errno.NOERRNO;
    }

    // Go: canTraceLocked. The TaskSet mutex is held.
    private bool CanTraceLocked(Task target, bool attach)
    {
        if (Tg == target.Tg)
        {
            return true;
        }
        var (targetMM, userDumpable) = target.MemoryManagerAndUserDumpable();
        if (!CanTraceStandardWithMM(target, targetMM, userDumpable))
        {
            return false;
        }
        if (!Auth.Auth.LandlockCanPtrace(Credentials().LandlockDomain, target.Credentials().LandlockDomain))
        {
            return false;
        }
        return !attach || K.YAMAPtraceScope.Load() != Linux.YAMA_SCOPE_RELATIONAL || CanTraceYAMALocked(target);
    }

    // Whether the tracer may access target's memory (Go: ptraceAccessVM;
    // kernel/ptrace.c:ptrace_access_vm()).
    private bool PtraceAccessVM(Task target)
    {
        MemoryManager? targetMM;
        Credentials? tracerCreds;
        var ts = Tg.Pidns.Owner;
        ts.Mu.RLock();
        try
        {
            tracerCreds = target.PtracerCreds;
            lock (target.Mu)
            {
                targetMM = target.MemoryManager();
            }
        }
        finally
        {
            ts.Mu.RUnlock();
        }
        if (targetMM is null)
        {
            return false;
        }
        if (targetMM.Dumpability() == DumpabilityKind.UserDumpable)
        {
            return true;
        }
        if (tracerCreds is null)
        {
            throw new InvalidOperationException("traced task has no tracer credential snapshot");
        }
        var ns = targetMM.UserNamespace() ?? throw new InvalidOperationException("MemoryManager has no user namespace");
        return tracerCreds.HasCapabilityIn(new Capability(Linux.CAP_SYS_PTRACE), ns);
    }

    // Starts an unfrozen ptrace-stop unless t was killed (Go:
    // beginPtraceStopLocked). The TaskSet mutex is held; on the task goroutine.
    private bool BeginPtraceStopLocked()
    {
        lock (Tg.SignalHandlersField.Mu)
        {
            // As Linux's ptrace_stop(): a killed task does not stop.
            if (KilledLocked())
            {
                return false;
            }
            BeginInternalStopLocked(new PtraceStop());
            return true;
        }
    }

    private void PtraceTrapLocked(int code)
    {
        // Unconditional in ptrace_stop().
        lock (Tg.SignalHandlersField.Mu)
        {
            TrapStopPending = false;
        }
        PtraceCode = code;
        var si = new SignalInfo { Signo = (int)Linux.SIGTRAP, Code = code };
        si.SetPID(Tg.Pidns.Tids[this].Value);
        si.SetUID((int)Credentials().RealKUID.In(UserNamespace()).OrOverflow().Value);
        PtraceSiginfo = si;
        if (BeginPtraceStopLocked())
        {
            var tracer = Tracer()!;
            tracer.SignalStop(this, (int)Linux.CLD_TRAPPED, (int)Linux.SIGTRAP);
            tracer.Tg.EventQueue.Notify(KernelConsts.EventTraceeStop);
        }
    }

    // Freezes a ptrace-stop of t so that a concurrent Kill cannot end it (Go:
    // ptraceFreeze). The TaskSet mutex is held; on the tracer's goroutine.
    private bool PtraceFreeze()
    {
        lock (Tg.SignalHandlersField.Mu)
        {
            if (Stop is not PtraceStop s || s.Listen)
            {
                return false;
            }
            s.Frozen = true;
            return true;
        }
    }

    private void PtraceUnfreeze()
    {
        // The signal handlers are stable: a frozen ptrace-stop keeps the
        // group from completing execve.
        lock (Tg.SignalHandlersField.Mu)
        {
            PtraceUnfreezeLocked();
        }
    }

    private void PtraceUnfreezeLocked()
    {
        ((PtraceStop)Stop!).Frozen = false;
        if (KilledLocked())
        {
            EndInternalStopLocked();
        }
    }

    // Implements PTRACE_CONT, PTRACE_SYSCALL, PTRACE_SINGLESTEP, PTRACE_SYSEMU,
    // and PTRACE_SYSEMU_SINGLESTEP (Go: ptraceUnstop). t is frozen.
    private Errno PtraceUnstop(PtraceSyscallMode mode, bool singlestep, Signal sig)
    {
        if (sig.Value != 0 && !sig.IsValid())
        {
            return Errno.EIO;
        }
        Tg.Pidns.Owner.Mu.Lock();
        try
        {
            PtraceCode = (int)sig.Value;
            PtraceSyscallModeField = mode;
            PtraceSinglestep = singlestep;
            lock (Tg.SignalHandlersField.Mu)
            {
                EndInternalStopLocked();
            }
            return Errno.NOERRNO;
        }
        finally
        {
            Tg.Pidns.Owner.Mu.Unlock();
        }
    }

    // Whether t's parent may trace t through PTRACE_TRACEME (Go:
    // canTracemeLocked; security/commoncap.c:cap_ptrace_traceme()).
    private bool CanTracemeLocked()
    {
        var parentCreds = ParentField!.Credentials();
        var childCreds = Credentials();
        if (parentCreds.UserNamespace == childCreds.UserNamespace &&
            (childCreds.PermittedCaps.Value & ~parentCreds.PermittedCaps.Value) == 0)
        {
            return true;
        }
        return parentCreds.HasCapabilityIn(new Capability(Linux.CAP_SYS_PTRACE), childCreds.UserNamespace);
    }

    private Errno PtraceTraceme()
    {
        Tg.Pidns.Owner.Mu.Lock();
        try
        {
            if (HasTracer())
            {
                return Errno.EPERM;
            }
            if (ParentField is null)
            {
                // TGID 1, or a task whose parent group exited: as if traced and
                // immediately detached by an invisible ancestor.
                return Errno.NOERRNO;
            }
            if (ParentField.Credentials().LandlockDomain is not null)
            {
                return Errno.EPERM;
            }
            if (!CanTracemeLocked())
            {
                return Errno.EPERM;
            }
            if (ParentField.ExitStateLocked() != TaskExitState.TaskExitNone)
            {
                // Silently succeed, as if attached and immediately detached.
                return Errno.NOERRNO;
            }
            Volatile.Write(ref PtraceTracer, ParentField);
            // Linux's ptrace_link() snapshots the tracee's own credentials here.
            PtracerCreds = Credentials();
            ParentField.PtraceTracees[this] = 0;
            return Errno.NOERRNO;
        }
        finally
        {
            Tg.Pidns.Owner.Mu.Unlock();
        }
    }

    // Prepares t's address space for tracing (Go: prepareForPtrace).
    private Exception? PrepareForPtrace(IContext ctx)
    {
        var (targetMM, _) = MemoryManagerAndUserDumpable();
        if (targetMM is null || !targetMM.IncUsers())
        {
            return null;
        }
        try
        {
            return targetMM.PrepareForPtrace(ctx);
        }
        finally
        {
            targetMM.DecUsers(ctx);
        }
    }

    // Implements PTRACE_ATTACH and PTRACE_SEIZE (Go: ptraceAttach).
    internal Errno PtraceAttachImpl(Task target, bool seize, ulong opts)
    {
        var ts = Tg.Pidns.Owner;
        ts.Mu.Lock();
        try
        {
            if (!CanTraceLocked(target, true) || target.HasTracer())
            {
                return Errno.EPERM;
            }
            // Zombies and dead tasks cannot be attached; exit notification
            // relies on this.
            if (target.ExitStateLocked() >= TaskExitState.TaskExitZombie)
            {
                return Errno.EPERM;
            }
            if (seize && target.PtraceSetOptionsLocked(opts) != Errno.NOERRNO)
            {
                return Errno.EIO;
            }
            Volatile.Write(ref target.PtraceTracer, this);
            target.PtracerCreds = Credentials();
            PtraceTracees[target] = 0;
            lock (target.Tg.SignalHandlersField.Mu)
            {
                target.PtraceSeized = seize;
            }
        }
        finally
        {
            ts.Mu.Unlock();
        }
        if (target.PrepareForPtrace(this) is { } perr)
        {
            Log.Warningf($"Unable to prepare address space for ptrace: {perr.Message}");
            target.DetachPtraceRelationship(this);
            return Errno.EIO;
        }
        ts.Mu.Lock();
        try
        {
            if (target.Tracer() != this || target.ExitStateLocked() >= TaskExitState.TaskExitZombie)
            {
                return Errno.NOERRNO;
            }
            lock (target.Tg.SignalHandlersField.Mu)
            {
                // "Unlike PTRACE_ATTACH, PTRACE_SEIZE does not stop the process."
                if (!seize)
                {
                    target.SendForcedSignalLocked(new SignalInfo { Signo = (int)Linux.SIGSTOP, Code = (int)Linux.SI_USER }, false);
                }
                // Report an existing group-stop to the new tracer: leave and
                // re-enter the stop so that it becomes a waitable ptrace-stop.
                if (target.Stop is GroupStop)
                {
                    target.TrapStopPending = true;
                    target.EndInternalStopLocked();
                }
            }
            return Errno.NOERRNO;
        }
        finally
        {
            ts.Mu.Unlock();
        }
    }

    // Detaches t if tracer still traces it (Go: detachPtraceRelationship).
    private void DetachPtraceRelationship(Task tracer)
    {
        Tg.Pidns.Owner.Mu.Lock();
        try
        {
            if (Tracer() != tracer)
            {
                return;
            }
            ForgetTracerLocked();
            tracer.PtraceTracees.Remove(this);
        }
        finally
        {
            Tg.Pidns.Owner.Mu.Unlock();
        }
    }

    // Implements PTRACE_DETACH (Go: ptraceDetach). target is frozen.
    private Errno PtraceDetach(Task target, Signal sig)
    {
        if (sig.Value != 0 && !sig.IsValid())
        {
            return Errno.EIO;
        }
        Tg.Pidns.Owner.Mu.Lock();
        try
        {
            target.PtraceCode = (int)sig.Value;
            target.ForgetTracerLocked();
            PtraceTracees.Remove(target);
            return Errno.NOERRNO;
        }
        finally
        {
            Tg.Pidns.Owner.Mu.Unlock();
        }
    }

    // Detaches every tracee of an exiting task (Go: exitPtraceLocked).
    internal void ExitPtraceLocked()
    {
        foreach (var target in PtraceTracees.Keys.ToArray())
        {
            if (target.PtraceOpts.ExitKill)
            {
                lock (target.Tg.SignalHandlersField.Mu)
                {
                    target.SendForcedSignalLocked(new SignalInfo { Signo = (int)Linux.SIGKILL }, false);
                }
            }
            // Leave PtraceCode unchanged, so a ptrace-stopped tracee sees the
            // code it set before it stopped.
            target.ForgetTracerLocked();
        }
        PtraceTracees.Clear();
        if (PtraceYAMAExceptionAdded)
        {
            K.PtraceExceptions.Remove(this);
            foreach (var (tracee, tracer) in K.PtraceExceptions.ToArray())
            {
                if (tracer == this)
                {
                    K.PtraceExceptions.Remove(tracee);
                }
            }
        }
    }

    // Detaches t's tracer and ends any ptrace-stop (Go: forgetTracerLocked).
    internal void ForgetTracerLocked()
    {
        PtraceOpts = default;
        PtraceSyscallModeField = PtraceSyscallMode.None;
        PtraceSinglestep = false;
        Volatile.Write(ref PtraceTracer, null);
        PtracerCreds = null;
        if (ExitTracerNotified && !ExitTracerAcked)
        {
            ExitTracerAcked = true;
            ExitNotifyLocked(true);
        }
        lock (Tg.SignalHandlersField.Mu)
        {
            PtraceSeized = false;
            // Clear a PTRACE_INTERRUPT trap; groupStopPending resets it if needed.
            TrapStopPending = false;
            // Rejoin a group stop: the reverse of the special case in
            // PtraceAttachImpl.
            if ((Tg.GroupStopComplete || Tg.GroupStopPendingCount != 0) && !GroupStopPending && ExitStateLocked() < TaskExitState.TaskExitInitiated)
            {
                GroupStopPending = true;
                // t already took part in the group stop when it cleared
                // GroupStopPending.
                GroupStopAcknowledged = true;
                Interrupt();
            }
            if (Stop is PtraceStop)
            {
                EndInternalStopLocked();
            }
        }
    }

    // Enters the group-stop or job-control ptrace stop of runInterrupt when t
    // is traced, and returns whether the parent still needs a notification.
    // The TaskSet mutex is held for reading.
    internal bool PtraceGroupStopLocked(Task tracer, Signal sig, bool notifyParent)
    {
        if (PtraceSeized)
        {
            if (sig.Value == 0)
            {
                sig = new Signal(Linux.SIGTRAP);
            }
            // "If tracee was attached using PTRACE_SEIZE, group-stop is
            // indicated by PTRACE_EVENT_STOP: status>>16 ==
            // PTRACE_EVENT_STOP." - "Group-stop", ptrace(2)
            PtraceCode = (int)sig.Value | (int)(Linux.PTRACE_EVENT_STOP << 8);
            var si = new SignalInfo { Signo = (int)sig.Value, Code = PtraceCode };
            si.SetPID(Tg.Pidns.Tids[this].Value);
            si.SetUID((int)Credentials().RealKUID.In(UserNamespace()).OrOverflow().Value);
            PtraceSiginfo = si;
        }
        else
        {
            PtraceCode = (int)sig.Value;
            PtraceSiginfo = null;
        }
        if (BeginPtraceStopLocked())
        {
            tracer.SignalStop(this, (int)Linux.CLD_STOPPED, (int)sig.Value);
            // If the parent and tracer are in the same thread group,
            // deduplicate notification signals, as Linux does.
            if (notifyParent && tracer.Tg == Tg.LeaderLocked!.ParentField!.Tg)
            {
                notifyParent = false;
                tracer.Tg.EventQueue.Notify(KernelConsts.EventChildGroupStop | KernelConsts.EventTraceeStop);
            }
            else
            {
                tracer.Tg.EventQueue.Notify(KernelConsts.EventTraceeStop);
            }
        }
        return notifyParent;
    }

    // Enters a signal-delivery-stop for info if t is traced (Go:
    // ptraceSignalLocked). The signal mutex is held, and released and
    // retaken inside.
    internal bool PtraceSignalLocked(in SignalInfo info)
    {
        if (info.Signo == (int)Linux.SIGKILL || !HasTracer())
        {
            return false;
        }
        // The tracer may turn this into a stop signal, which a later SIGCONT
        // must then cancel, as on Linux.
        Tg.GroupStopDequeued = true;
        TrapStopPending = false;
        var sh = Tg.SignalHandlersField;
        sh.Mu.Exit();
        try
        {
            Tg.Pidns.Owner.Mu.RLock();
            try
            {
                var tracer = Tracer();
                if (tracer is null)
                {
                    return false;
                }
                PtraceCode = info.Signo;
                PtraceSiginfo = info;
                if (BeginPtraceStopLocked())
                {
                    tracer.SignalStop(this, (int)Linux.CLD_TRAPPED, info.Signo);
                    tracer.Tg.EventQueue.Notify(KernelConsts.EventTraceeStop);
                }
                return true;
            }
            finally
            {
                Tg.Pidns.Owner.Mu.RUnlock();
            }
        }
        finally
        {
            sh.Mu.Enter();
        }
    }

    // Enters a PTRACE_EVENT_SECCOMP stop if the tracer asked for one (Go:
    // ptraceSeccomp). data is the low 16 bits of the filter's result.
    internal bool PtraceSeccomp(ushort data)
    {
        if (!HasTracer())
        {
            return false;
        }
        Tg.Pidns.Owner.Mu.RLock();
        try
        {
            if (!PtraceOpts.TraceSeccomp)
            {
                return false;
            }
            PtraceEventLocked(Linux.PTRACE_EVENT_SECCOMP, data);
            return true;
        }
        finally
        {
            Tg.Pidns.Owner.Mu.RUnlock();
        }
    }

    // Enters a syscall-enter-stop if the tracer asked for one (Go: ptraceSyscallEnter).
    internal bool PtraceSyscallEnter(out TaskRunState? next)
    {
        next = null;
        if (!HasTracer())
        {
            return false;
        }
        Tg.Pidns.Owner.Mu.RLock();
        try
        {
            switch (PtraceSyscallModeField)
            {
                case PtraceSyscallMode.None:
                    return false;
                case PtraceSyscallMode.Intercept:
                    PtraceSyscallStopLocked();
                    next = RunSyscallAfterSyscallEnterStop.Instance;
                    return true;
                case PtraceSyscallMode.Emu:
                    PtraceSyscallStopLocked();
                    next = RunSyscallAfterSysemuStop.Instance;
                    return true;
                default:
                    throw new InvalidOperationException($"Unknown ptraceSyscallMode: {PtraceSyscallModeField}");
            }
        }
        finally
        {
            Tg.Pidns.Owner.Mu.RUnlock();
        }
    }

    // Enters a syscall-exit-stop if the tracer asked for one (Go: ptraceSyscallExit).
    internal void PtraceSyscallExit()
    {
        if (!HasTracer())
        {
            return;
        }
        Tg.Pidns.Owner.Mu.RLock();
        try
        {
            if (PtraceSyscallModeField == PtraceSyscallMode.Intercept)
            {
                PtraceSyscallStopLocked();
            }
        }
        finally
        {
            Tg.Pidns.Owner.Mu.RUnlock();
        }
    }

    private void PtraceSyscallStopLocked()
    {
        int code = (int)Linux.SIGTRAP;
        if (PtraceOpts.SysGood)
        {
            code |= 0x80;
        }
        PtraceTrapLocked(code);
    }

    // Reports a clone to the tracer and auto-attaches child (Go: ptraceClone).
    // Returns whether t entered a PTRACE_EVENT stop.
    internal bool PtraceClone(PtraceCloneKind kind, Task child, ulong cloneFlags)
    {
        if (!HasTracer())
        {
            return false;
        }
        var ts = Tg.Pidns.Owner;
        bool ev = false;
        bool autoAttached = false;
        ts.Mu.Lock();
        try
        {
            if ((cloneFlags & Linux.CLONE_UNTRACED) == 0)
            {
                ulong childTID = (ulong)(long)Tg.Pidns.Tids[child].Value;
                switch (kind)
                {
                    case PtraceCloneKind.Clone:
                        if (PtraceOpts.TraceClone)
                        {
                            PtraceEventLocked(Linux.PTRACE_EVENT_CLONE, childTID);
                            ev = true;
                        }
                        break;
                    case PtraceCloneKind.Fork:
                        if (PtraceOpts.TraceFork)
                        {
                            PtraceEventLocked(Linux.PTRACE_EVENT_FORK, childTID);
                            ev = true;
                        }
                        break;
                    case PtraceCloneKind.Vfork:
                        if (PtraceOpts.TraceVfork)
                        {
                            PtraceEventLocked(Linux.PTRACE_EVENT_VFORK, childTID);
                            ev = true;
                        }
                        break;
                }
            }
            // Children of traced tasks with these options, or created with
            // CLONE_PTRACE, attach to the same tracer (kernel/fork.c and
            // include/linux/ptrace.h:ptrace_init_task()).
            if (ev || (cloneFlags & Linux.CLONE_PTRACE) != 0)
            {
                var tracer = Tracer();
                if (tracer is not null)
                {
                    autoAttached = true;
                    Volatile.Write(ref child.PtraceTracer, tracer);
                    child.PtracerCreds = PtracerCreds;
                    tracer.PtraceTracees[child] = 0;
                    lock (child.Tg.SignalHandlersField.Mu)
                    {
                        // Seized behavior and options are inherited.
                        child.PtraceSeized = PtraceSeized;
                        child.PtraceOpts = PtraceOpts;
                        // Seized children stop with PTRACE_EVENT_STOP; others
                        // receive SIGSTOP.
                        if (child.PtraceSeized)
                        {
                            child.TrapStopPending = true;
                        }
                        else
                        {
                            child.PendingSignalsField.Enqueue(new SignalInfo { Signo = (int)Linux.SIGSTOP }, null);
                        }
                        // The child interrupts itself when it starts.
                    }
                }
            }
        }
        finally
        {
            ts.Mu.Unlock();
        }
        if (autoAttached && child.PrepareForPtrace(this) is { } perr)
        {
            Log.Warningf($"Unable to prepare auto-attached child for ptrace: {perr.Message}");
        }
        return ev;
    }

    // Enters PTRACE_EVENT_VFORK_DONE after a vfork stop (Go: ptraceVforkDone).
    internal bool PtraceVforkDone(ThreadID child)
    {
        if (!HasTracer())
        {
            return false;
        }
        Tg.Pidns.Owner.Mu.RLock();
        try
        {
            if (!PtraceOpts.TraceVforkDone)
            {
                return false;
            }
            PtraceEventLocked(Linux.PTRACE_EVENT_VFORK_DONE, (ulong)(long)child.Value);
            return true;
        }
        finally
        {
            Tg.Pidns.Owner.Mu.RUnlock();
        }
    }

    // Enters PTRACE_EVENT_EXEC, or sends the legacy SIGTRAP, after execve
    // (Go: ptraceExec). oldTID is t's TID in its tracer's namespace before
    // the execve, or 0.
    internal void PtraceExec(ThreadID oldTID)
    {
        if (!HasTracer())
        {
            return;
        }
        if (PrepareForPtrace(this) is { } perr)
        {
            Log.Warningf($"Unable to prepare exec address space for ptrace: {perr.Message}");
            return;
        }
        Tg.Pidns.Owner.Mu.RLock();
        try
        {
            // Recheck: PTRACE_EVENT_EXEC acts both with and without TraceExec.
            if (!HasTracer())
            {
                return;
            }
            if (PtraceOpts.TraceExec)
            {
                PtraceEventLocked(Linux.PTRACE_EVENT_EXEC, (ulong)(long)oldTID.Value);
                return;
            }
            // A tracee attached with PTRACE_ATTACH gets an ordinary SIGTRAP
            // after execve (ptrace(2)).
            if (PtraceSeized)
            {
                return;
            }
            lock (Tg.SignalHandlersField.Mu)
            {
                SendSignalLocked(new SignalInfo { Signo = (int)Linux.SIGTRAP, Code = (int)Linux.SI_USER }, false);
            }
        }
        finally
        {
            Tg.Pidns.Owner.Mu.RUnlock();
        }
    }

    // Enters PTRACE_EVENT_EXIT early in the exit path (Go: ptraceExit).
    internal void PtraceExit()
    {
        if (!HasTracer())
        {
            return;
        }
        Tg.Pidns.Owner.Mu.RLock();
        try
        {
            if (!PtraceOpts.TraceExit)
            {
                return;
            }
            WaitStatus status;
            lock (Tg.SignalHandlersField.Mu)
            {
                status = ExitStatusField;
            }
            PtraceEventLocked(Linux.PTRACE_EVENT_EXIT, status.Value);
        }
        finally
        {
            Tg.Pidns.Owner.Mu.RUnlock();
        }
    }

    private void PtraceEventLocked(int ev, ulong msg)
    {
        PtraceEventMsg = msg;
        // The tracer sees WSTOPSIG == SIGTRAP and the event in status>>16.
        PtraceTrapLocked((int)Linux.SIGTRAP | (ev << 8));
    }

    // Implements PTRACE_KILL (Go: ptraceKill).
    private Errno PtraceKill(Task target)
    {
        Tg.Pidns.Owner.Mu.Lock();
        try
        {
            if (target.Tracer() != this)
            {
                return Errno.ESRCH;
            }
            lock (target.Tg.SignalHandlersField.Mu)
            {
                // Only kills a tracee in a ptrace-stop (ptrace(2)).
                if (target.Stop is not PtraceStop)
                {
                    return Errno.NOERRNO;
                }
                target.PtraceCode = (int)Linux.SIGKILL;
                target.EndInternalStopLocked();
                return Errno.NOERRNO;
            }
        }
        finally
        {
            Tg.Pidns.Owner.Mu.Unlock();
        }
    }

    // Implements PTRACE_INTERRUPT (Go: ptraceInterrupt).
    private Errno PtraceInterrupt(Task target)
    {
        Tg.Pidns.Owner.Mu.Lock();
        try
        {
            if (target.Tracer() != this)
            {
                return Errno.ESRCH;
            }
            if (!target.PtraceSeized)
            {
                return Errno.EIO;
            }
            lock (target.Tg.SignalHandlersField.Mu)
            {
                if (target.KilledLocked() || target.ExitStateLocked() >= TaskExitState.TaskExitInitiated)
                {
                    return Errno.NOERRNO;
                }
                target.TrapStopPending = true;
                if (target.Stop is PtraceStop { Listen: true })
                {
                    target.EndInternalStopLocked();
                }
                target.Interrupt();
                return Errno.NOERRNO;
            }
        }
        finally
        {
            Tg.Pidns.Owner.Mu.Unlock();
        }
    }

    // Go: ptraceSetOptionsLocked. The TaskSet mutex is held for writing.
    private Errno PtraceSetOptionsLocked(ulong opts)
    {
        const ulong valid = Linux.PTRACE_O_EXITKILL | Linux.PTRACE_O_TRACESYSGOOD | Linux.PTRACE_O_TRACECLONE |
            Linux.PTRACE_O_TRACEEXEC | Linux.PTRACE_O_TRACEEXIT | Linux.PTRACE_O_TRACEFORK |
            Linux.PTRACE_O_TRACESECCOMP | Linux.PTRACE_O_TRACEVFORK | Linux.PTRACE_O_TRACEVFORKDONE;
        if ((opts & ~valid) != 0)
        {
            return Errno.EINVAL;
        }
        PtraceOpts = new PtraceOptions
        {
            ExitKill = (opts & Linux.PTRACE_O_EXITKILL) != 0,
            SysGood = (opts & Linux.PTRACE_O_TRACESYSGOOD) != 0,
            TraceClone = (opts & Linux.PTRACE_O_TRACECLONE) != 0,
            TraceExec = (opts & Linux.PTRACE_O_TRACEEXEC) != 0,
            TraceExit = (opts & Linux.PTRACE_O_TRACEEXIT) != 0,
            TraceFork = (opts & Linux.PTRACE_O_TRACEFORK) != 0,
            TraceSeccomp = (opts & Linux.PTRACE_O_TRACESECCOMP) != 0,
            TraceVfork = (opts & Linux.PTRACE_O_TRACEVFORK) != 0,
            TraceVforkDone = (opts & Linux.PTRACE_O_TRACEVFORKDONE) != 0,
        };
        return Errno.NOERRNO;
    }

    /// <summary>Implements PTRACE_ATTACH and PTRACE_SEIZE (Go: PtraceAttach).</summary>
    public Errno PtraceAttach(long req, ThreadID pid, Addr addr, Addr data, out SyscallControl? ctrl)
    {
        ctrl = null;
        var target = Tg.Pidns.TaskWithID(pid);
        if (target is null)
        {
            return Errno.ESRCH;
        }
        bool seize = req == Linux.PTRACE_SEIZE;
        if (seize && addr.Value != 0)
        {
            return Errno.EIO;
        }
        if (Tg == target.Tg)
        {
            return Errno.EPERM;
        }
        // Serialize with execve, which computes credentials from the tracer.
        ExecveCredsMutexStartLock(target.Tg);
        ctrl = new SyscallControl(new RunPtraceAfterExecveCredsLock(target, seize, data), false);
        return Errno.NOERRNO;
    }

    private TaskMemoryReadWriter IOAt(Addr addr) => new(new IOReadWriter(this, MemoryManager()!, addr, default));

    /// <summary>Implements ptrace(2) except PTRACE_ATTACH and PTRACE_SEIZE (Go: Ptrace).</summary>
    public Errno Ptrace(long req, ThreadID pid, Addr addr, Addr data)
    {
        // PTRACE_TRACEME ignores the other arguments.
        if (req == Linux.PTRACE_TRACEME)
        {
            var err = PtraceTraceme();
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            var tracer = Tracer();
            if (tracer is null)
            {
                return Errno.NOERRNO;
            }
            if (PrepareForPtrace(this) is { } perr)
            {
                Log.Warningf($"Unable to prepare address space for ptrace: {perr.Message}");
                DetachPtraceRelationship(tracer);
                return Errno.EIO;
            }
            return Errno.NOERRNO;
        }
        var target = Tg.Pidns.TaskWithID(pid);
        if (target is null)
        {
            return Errno.ESRCH;
        }
        // These need a tracee, but not a ptrace-stop.
        if (req == Linux.PTRACE_KILL)
        {
            return PtraceKill(target);
        }
        if (req == Linux.PTRACE_INTERRUPT)
        {
            return PtraceInterrupt(target);
        }
        // The others need a ptrace-stopped tracee, and freeze the stop.
        Tg.Pidns.Owner.Mu.RLock();
        try
        {
            if (target.Tracer() != this || !target.PtraceFreeze())
            {
                return Errno.ESRCH;
            }
        }
        finally
        {
            Tg.Pidns.Owner.Mu.RUnlock();
        }
        // The tracee's goroutine may not have reached its stop yet; it cannot
        // block before it does.
        UninterruptibleSleepStart();
        target.WaitGoroutineStoppedOrExited();
        UninterruptibleSleepFinish();
        // Resuming requests end the stop, but only on success.
        switch (req)
        {
            case Linux.PTRACE_DETACH:
                return Resume(target, PtraceDetach(target, new Signal((long)data.Value)));
            case Linux.PTRACE_CONT:
                return Resume(target, target.PtraceUnstop(PtraceSyscallMode.None, false, new Signal((long)data.Value)));
            case Linux.PTRACE_SYSCALL:
                return Resume(target, target.PtraceUnstop(PtraceSyscallMode.Intercept, false, new Signal((long)data.Value)));
            case Linux.PTRACE_SINGLESTEP:
                return Resume(target, target.PtraceUnstop(PtraceSyscallMode.None, true, new Signal((long)data.Value)));
            case Linux.PTRACE_SYSEMU:
                return Resume(target, target.PtraceUnstop(PtraceSyscallMode.Emu, false, new Signal((long)data.Value)));
            case Linux.PTRACE_SYSEMU_SINGLESTEP:
                return Resume(target, target.PtraceUnstop(PtraceSyscallMode.Emu, true, new Signal((long)data.Value)));
            case Linux.PTRACE_LISTEN:
                Tg.Pidns.Owner.Mu.RLock();
                try
                {
                    if (!target.PtraceSeized || target.PtraceSiginfo is not { } psi || (psi.Code >> 8) != Linux.PTRACE_EVENT_STOP)
                    {
                        return Errno.EIO;
                    }
                    lock (target.Tg.SignalHandlersField.Mu)
                    {
                        if (target.TrapNotifyPending)
                        {
                            target.EndInternalStopLocked();
                        }
                        else
                        {
                            ((PtraceStop)target.Stop!).Listen = true;
                            target.PtraceUnfreezeLocked();
                        }
                    }
                    return Errno.NOERRNO;
                }
                finally
                {
                    Tg.Pidns.Owner.Mu.RUnlock();
                }
        }
        // The other requests leave the stop frozen until they finish.
        try
        {
            return PtraceFrozen(target, req, addr, data);
        }
        finally
        {
            target.PtraceUnfreeze();
        }

        static Errno Resume(Task target, Errno err)
        {
            if (err != Errno.NOERRNO)
            {
                target.PtraceUnfreeze();
            }
            return err;
        }
    }

    private Errno PtraceFrozen(Task target, long req, Addr addr, Addr data)
    {
        Span<byte> word = stackalloc byte[8];
        int width = (int)Arch().Width();
        switch (req)
        {
            case Linux.PTRACE_PEEKTEXT:
            case Linux.PTRACE_PEEKDATA:
                {
                    if (!PtraceAccessVM(target))
                    {
                        return Errno.EIO;
                    }
                    // The result goes to data; the return value is the error.
                    var err = target.CopyContext(this, new IOOpts { IgnorePermissions = true }).CopyInBytes(addr, word[..width], out _);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    return CopyOutBytes(data, word[..width], out _);
                }
            case Linux.PTRACE_POKETEXT:
            case Linux.PTRACE_POKEDATA:
                if (!PtraceAccessVM(target))
                {
                    return Errno.EIO;
                }
                BinaryPrimitives.WriteUInt64LittleEndian(word, data.Value);
                return target.CopyContext(this, new IOOpts { IgnorePermissions = true }).CopyOutBytes(addr, word[..width], out _);
            case Linux.PTRACE_GETREGSET:
                {
                    // "data points to a struct iovec, which describes the
                    // destination buffer's location and length. On return, the
                    // kernel modifies iov.len to indicate the actual number of
                    // bytes returned." - ptrace(2)
                    var err = CopyInIovecs(data, 1, out var ars);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    var ar = ars.Head();
                    var dst = IOAt(ar.Start);
                    int n;
                    switch (target.Arch())
                    {
                        case Amd64Context ac:
                            err = ac.PtraceGetRegSet(addr.Value, dst, (int)ar.Length(), target.K.FeatureSetAmd64, out n);
                            break;
                        case Arm64Context ac:
                            err = ac.PtraceGetRegSet(addr.Value, dst, (int)ar.Length(), target.K.FeatureSetArm64, out n);
                            break;
                        default:
                            return Errno.EIO;
                    }
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    // Describe the range of the written register set.
                    var end = ar.Start.AddLength((ulong)n, out bool ok);
                    if (!ok)
                    {
                        throw new InvalidOperationException($"{GoText.Hx(ar.Start.Value)} + {GoText.Hx((ulong)n)} overflows. Invalid reg size > {GoText.Hx(ar.Length())}");
                    }
                    return CopyOutIovecs(data, AddrRangeSeq.Of(new AddrRange(ar.Start, end)));
                }
            case Linux.PTRACE_SETREGSET:
                {
                    var err = CopyInIovecs(data, 1, out var ars);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    var ar = ars.Head();
                    ulong oldGS = target.Arch().GS();
                    var src = IOAt(ar.Start);
                    int n;
                    switch (target.Arch())
                    {
                        case Amd64Context ac:
                            err = ac.PtraceSetRegSet(addr.Value, src, (int)ar.Length(), target.K.FeatureSetAmd64, out n);
                            break;
                        case Arm64Context ac:
                            err = ac.PtraceSetRegSet(addr.Value, src, (int)ar.Length(), target.K.FeatureSetArm64, out n);
                            break;
                        default:
                            return Errno.EIO;
                    }
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    target.P.FullStateChanged();
                    err = PtraceUserModifiedGS(target, oldGS);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    return CopyOutIovecs(data, AddrRangeSeq.Of(new AddrRange(ar.Start, new Addr(ar.End.Value - (ulong)n))));
                }
            case Linux.PTRACE_GETSIGINFO:
                Tg.Pidns.Owner.Mu.RLock();
                try
                {
                    if (target.PtraceSiginfo is not { } si)
                    {
                        return Errno.EINVAL;
                    }
                    return CopyOutBytes(data, MemoryMarshal.AsBytes(new ReadOnlySpan<SignalInfo>(in si)), out _);
                }
                finally
                {
                    Tg.Pidns.Owner.Mu.RUnlock();
                }
            case Linux.PTRACE_SETSIGINFO:
                {
                    SignalInfo info = default;
                    var err = CopyInBytes(data, MemoryMarshal.AsBytes(new Span<SignalInfo>(ref info)), out _);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    Tg.Pidns.Owner.Mu.RLock();
                    try
                    {
                        if (target.PtraceSiginfo is null)
                        {
                            return Errno.EINVAL;
                        }
                        target.PtraceSiginfo = info;
                        return Errno.NOERRNO;
                    }
                    finally
                    {
                        Tg.Pidns.Owner.Mu.RUnlock();
                    }
                }
            case Linux.PTRACE_GETSIGMASK:
                if (addr.Value != Linux.SignalSetSize)
                {
                    return Errno.EINVAL;
                }
                BinaryPrimitives.WriteUInt64LittleEndian(word, target.SignalMask().Value);
                return CopyOutBytes(data, word, out _);
            case Linux.PTRACE_SETSIGMASK:
                {
                    if (addr.Value != Linux.SignalSetSize)
                    {
                        return Errno.EINVAL;
                    }
                    var err = CopyInBytes(data, word, out _);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    // The target's goroutine is stopped.
                    target.SetSignalMask(new SignalSet(BinaryPrimitives.ReadUInt64LittleEndian(word) & ~KernelConsts.UnblockableSignals.Value));
                    return Errno.NOERRNO;
                }
            case Linux.PTRACE_SETOPTIONS:
                Tg.Pidns.Owner.Mu.Lock();
                try
                {
                    return target.PtraceSetOptionsLocked(data.Value);
                }
                finally
                {
                    Tg.Pidns.Owner.Mu.Unlock();
                }
            case Linux.PTRACE_GETEVENTMSG:
                Tg.Pidns.Owner.Mu.RLock();
                try
                {
                    BinaryPrimitives.WriteUInt64LittleEndian(word, target.PtraceEventMsg);
                    return CopyOutBytes(data, word, out _);
                }
                finally
                {
                    Tg.Pidns.Owner.Mu.RUnlock();
                }
            default:
                return PtraceArch(target, req, addr, data);
        }
    }

    // The architecture-specific requests (Go: ptraceArch).
    private Errno PtraceArch(Task target, long req, Addr addr, Addr data)
    {
        if (target.Arch() is Amd64Context ac)
        {
            switch (req)
            {
                case Linux.PTRACE_PEEKUSR:
                    {
                        var err = ac.PtracePeekUser(addr.Value, out ulong v);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        Span<byte> b = stackalloc byte[8];
                        BinaryPrimitives.WriteUInt64LittleEndian(b, v);
                        return CopyOutBytes(data, b, out _);
                    }
                case Linux.PTRACE_POKEUSR:
                    {
                        ulong oldGS = ac.GS();
                        var err = ac.PtracePokeUser(addr.Value, data.Value);
                        return err != Errno.NOERRNO ? err : PtraceUserModifiedGS(target, oldGS);
                    }
                case Linux.PTRACE_GETREGS:
                    return ac.PtraceGetRegs(IOAt(data), out _);
                case Linux.PTRACE_GETFPREGS:
                    return ac.FloatingPointData().PtraceGetFPRegs(IOAt(data), ac.FloatingPointData().Length, out _);
                case Linux.PTRACE_SETREGS:
                    {
                        ulong oldGS = ac.GS();
                        var err = ac.PtraceSetRegs(IOAt(data), out _);
                        if (err == Errno.NOERRNO)
                        {
                            target.P.FullStateChanged();
                            err = PtraceUserModifiedGS(target, oldGS);
                        }
                        return err;
                    }
                case Linux.PTRACE_SETFPREGS:
                    {
                        var err = ac.FloatingPointData().PtraceSetFPRegs(IOAt(data), ac.FloatingPointData().Length, out _);
                        if (err == Errno.NOERRNO)
                        {
                            target.P.FullStateChanged();
                        }
                        return err;
                    }
            }
        }
        // arm64 has no architecture-specific requests.
        return Errno.EIO;
    }

    // Notifies the MemoryManager after a tracer changed the GS base (Go:
    // ptraceUserModifiedGS).
    private static Errno PtraceUserModifiedGS(Task target, ulong oldGS)
    {
        if (target.Arch().GS() == oldGS)
        {
            return Errno.NOERRNO;
        }
        return target.MemoryManager()!.UserModifiedGS(target) is null ? Errno.NOERRNO : Errno.EFAULT;
    }
}
