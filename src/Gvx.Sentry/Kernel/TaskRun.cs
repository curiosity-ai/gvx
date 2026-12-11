// Port of pkg/sentry/kernel/task_run.go, task_block.go, task_stop.go,
// task_work.go, and the goroutine state accounting of task_sched.go.
//
// CPU bandwidth throttling and SIGSEGV locking of user faults are not
// ported yet; their hooks keep Go's call sites.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Ktime;
using Gvx.Sync;
using Gvx.Waiter;
using PlatformPkg = Gvx.Sentry.Platform.Platform;
using KernelTGS = Gvx.Sentry.Kernel.TaskGoroutineState;

namespace Gvx.Sentry.Kernel;

/// <summary>A step of the task state machine (Go: taskRunState). Null ends the goroutine.</summary>
public abstract class TaskRunState
{
    /// <summary>Runs the step and returns the next one.</summary>
    public abstract TaskRunState? Execute(Task t);
}

/// <summary>Runs application code (Go: runApp).</summary>
internal sealed class RunApp : TaskRunState
{
    public static readonly RunApp Instance = new();

    public override TaskRunState? Execute(Task t)
    {
        if (t.Interrupted0())
        {
            return RunInterrupt.Instance;
        }
        // Hold the task back while its cgroup has no CPU quota left (cpu.max).
        if (t.CpuBandwidthThrottled() && t.ThrottleCPUBandwidth())
        {
            return Instance;
        }
        t.RunTaskWork();
        if (t.HaveSyscallReturn)
        {
            if (t.P.PullFullState(t.MemoryManager()!.AddressSpace()!, t.Arch()) is { } perr)
            {
                Log.Warningf($"Unable to pull a full state: {perr.Message}");
                t.PrepareExit(Linux.WaitStatusExit((int)Errno.EFAULT));
                return RunExit.Instance;
            }
            if (Signals.SyscallRestartErrorFromReturn(t.Arch().Return(), out var sre) && sre == Errno.ERESTART_RESTARTBLOCK)
            {
                t.Arch().RestartSyscallWithRestartBlock();
            }
            else
            {
                t.BypassSeccompRestartSyscall = false;
                if (sre != Errno.NOERRNO)
                {
                    t.Arch().RestartSyscall();
                }
            }
            t.HaveSyscallReturn = false;
        }
        if (t.HaveSavedSignalMask)
        {
            t.SetSignalMask(t.SavedSignalMask);
            t.HaveSavedSignalMask = false;
            if (t.Interrupted0())
            {
                return RunInterrupt.Instance;
            }
        }
        // Apply restartable sequences; on failure, re-enter the run loop for
        // signal delivery.
        if (!t.RseqApplyPreempted())
        {
            return Instance;
        }
        // Enable single-stepping for PTRACE_SINGLESTEP, and clear the flag
        // afterward only if this code set it (Linux's TIF_FORCED_TF).
        bool clearSinglestep = false;
        if (t.HasTracer())
        {
            t.Tg.Pidns.Owner.Mu.RLock();
            try
            {
                if (t.PtraceSinglestep)
                {
                    clearSinglestep = !t.Arch().SingleStep();
                    t.Arch().SetSingleStep();
                }
            }
            finally
            {
                t.Tg.Pidns.Owner.Mu.RUnlock();
            }
        }
        t.AccountTaskGoroutineEnter(KernelTGS.TaskGoroutineRunningApp);
        var err = t.P.Switch(t, t.MemoryManager()!, t.Arch(), t.RseqCPU, out var info, out var at);
        t.AccountTaskGoroutineLeave(KernelTGS.TaskGoroutineRunningApp);
        if (clearSinglestep)
        {
            t.Arch().ClearSingleStep();
        }
        if (t.HasTracer() && t.P.PullFullState(t.MemoryManager()!.AddressSpace()!, t.Arch()) is { } pfe)
        {
            Log.Warningf($"Unable to pull a full state: {pfe.Message}");
            err = pfe;
        }
        if (err is null)
        {
            return t.DoSyscall();
        }
        if (err == PlatformPkg.ErrContextInterrupt)
        {
            return Instance;
        }
        if (err == PlatformPkg.ErrContextSignal)
        {
            var si = info!.Value;
            var sig = new Signal(si.Signo);
            if (at.Any())
            {
                var addr = new Addr(si.Addr());
                var ferr = t.MemoryManager()!.HandleUserFault(t, addr, at, new Addr(t.Arch().Stack()));
                if (ferr == Errno.NOERRNO)
                {
                    return Instance;
                }
                // Is this a vsyscall that we need emulate?
                if (at.Execute && t.SyscallTable()!.LookupEmulate(addr, out ulong vsysno))
                {
                    return t.DoVsyscall(addr, vsysno);
                }
                if (sig.Value == Linux.SIGSEGV && ferr == Errno.EPERM)
                {
                    si.Code = 2; // SEGV_ACCERR
                }
                t.Arch().SetFaultAccess(at);
                if (Memmap.Memmap.IsBusError(ferr))
                {
                    sig = new Signal(Linux.SIGBUS);
                    si.Signo = (int)Linux.SIGBUS;
                }
            }
            switch (sig.Value)
            {
                case Linux.SIGILL or Linux.SIGSEGV or Linux.SIGBUS or Linux.SIGFPE or Linux.SIGTRAP:
                    t.ForceSignal(sig, false);
                    t.SendSignal(si);
                    break;
                case Linux.SIGCHLD:
                    // platform.SignalInterrupt: ignore.
                    break;
                case Linux.SIGPROF:
                    break;
                default:
                    t.K.SendExternalSignalLocked(si, "application");
                    break;
            }
            return Instance;
        }
        if (err == PlatformPkg.ErrContextCPUPreempted)
        {
            // Interrupt rseq critical sections and update per-thread CPU
            // values before the next Switch.
            t.RseqPreempted = true;
            return Instance;
        }
        Log.Warningf($"Unexpected SwitchToApp error: {err.Message}");
        t.Kernel().RecordEngineFault(err.Message);
        t.PrepareGroupExit(Linux.WaitStatusTerminationSignal(new Signal(Linux.SIGKILL)));
        return RunExit.Instance;
    }
}

public sealed partial class Task
{
    // The task goroutine (Go: run).
    internal void Run()
    {
        Goid = Environment.CurrentManagedThreadId;
        InitBlockingTimer();
        try
        {
            InterruptSelf();
            while (true)
            {
                DoStop();
                RunState = RunState!.Execute(this);
                if (RunState is null)
                {
                    AccountTaskGoroutineEnter(KernelTGS.TaskGoroutineNonexistent);
                    GoroutineStopped.Done();
                    Tg.LiveGoroutines.Done();
                    P.Release();
                    var ts = Tg.Pidns.Owner;
                    ts.Mu.Lock();
                    ts.LiveTasks--;
                    if (ts.LiveTasks == 0)
                    {
                        ts.ZeroLiveTasksCond.Broadcast();
                    }
                    ts.Mu.Unlock();
                    ts.RunningGoroutines.Done();
                    Goid = 0;
                    return;
                }
            }
        }
        finally
        {
            DestroyBlockingTimer();
        }
    }

    private void DoStop()
    {
        if (StopCount.Load() == 0)
        {
            return;
        }
        P.PrepareStop();
        AccountTaskGoroutineEnter(KernelTGS.TaskGoroutineStopped);
        var sh = Tg.SignalHandlersField;
        sh.Mu.Enter();
        Tg.Pidns.Owner.RunningGoroutines.Add(-1);
        GoroutineStopped.Add(-1);
        try
        {
            while (StopCount.RacyLoad() > 0)
            {
                EndStopCond.Wait(Tg.SignalHandlersField.Mu);
            }
        }
        finally
        {
            GoroutineStopped.Add(1);
            Tg.Pidns.Owner.RunningGoroutines.Add(1);
            Tg.SignalHandlersField.Mu.Exit();
            AccountTaskGoroutineLeave(KernelTGS.TaskGoroutineStopped);
        }
    }

    internal void RunTaskWork()
    {
        if (_taskWorkCount.Load() <= 0)
        {
            return;
        }
        List<ITaskWorker>? queue;
        lock (_taskWorkMu)
        {
            queue = _taskWork;
            _taskWork = null;
            _taskWorkCount.Store(0);
        }
        if (queue is null)
        {
            return;
        }
        foreach (var work in queue)
        {
            work.TaskWork(this);
        }
    }

    /// <summary>Queues work for the task goroutine (Go: RegisterWork).</summary>
    public void RegisterWork(ITaskWorker work)
    {
        lock (_taskWorkMu)
        {
            _taskWorkCount.Add(1);
            (_taskWork ??= []).Add(work);
        }
    }

    /// <summary>Starts the task goroutine (Go: Start).</summary>
    public void Start(ThreadID tid)
    {
        if (RunState is null)
        {
            return;
        }
        GoroutineStopped.Add(1);
        Tg.LiveGoroutines.Add(1);
        Tg.Pidns.Owner.RunningGoroutines.Add(1);
        AccountTaskGoroutineLeave(KernelTGS.TaskGoroutineNonexistent);
        // Go runs the goroutine on a runtime thread that outlives it.
        GoroutineThreads.Go(Run, $"task {tid.Value}");
    }

    internal void WaitGoroutineStoppedOrExited() => GoroutineStopped.Wait();

    // task_block.go.

    /// <summary>Blocks until c is signalled, the timeout expires, or an interrupt arrives (Go: BlockWithTimeout).</summary>
    public Errno BlockWithTimeout(Notification? c, bool haveTimeout, long timeoutNs, out long remainingNs)
    {
        if (!haveTimeout)
        {
            remainingNs = timeoutNs;
            return BlockImpl(c, null);
        }
        var clock = K.MonotonicClock();
        var start = clock.Now();
        var deadline = start.Add(timeoutNs);
        var err = BlockWithDeadlineFromSampledClock(c, clock, deadline);
        if (err == Errno.ETIMEDOUT)
        {
            remainingNs = 0;
            return err;
        }
        var end = clock.Now();
        remainingNs = Math.Max(timeoutNs - end.Sub(start), 0);
        return err;
    }

    Errno IBlocker.BlockWithTimeout(Notification c, bool haveTimeout, long timeoutNs, out long remainingNs) =>
        BlockWithTimeout(c, haveTimeout, timeoutNs, out remainingNs);

    /// <summary>Blocks until w is ready or the timeout expires (Go: BlockWithTimeoutOn).</summary>
    public bool BlockWithTimeoutOn(IWaitable w, EventMask mask, long timeoutNs, out long remainingNs)
    {
        var e = Entry.NewChannelEntry(mask, out var ch);
        w.EventRegister(e);
        try
        {
            return BlockWithTimeout(ch, true, timeoutNs, out remainingNs) == Errno.NOERRNO;
        }
        finally
        {
            w.EventUnregister(e);
        }
    }

    /// <summary>Blocks until c is signalled or the deadline passes (Go: BlockWithDeadline).</summary>
    public Errno BlockWithDeadline(Notification? c, bool haveDeadline, Ktime.Time deadline) =>
        haveDeadline ? BlockWithDeadlineFromSampledClock(c, K.MonotonicClock(), deadline) : BlockImpl(c, null);

    /// <summary>Blocks until c is signalled or clock reaches deadline (Go: BlockWithDeadlineFrom for sampled clocks).</summary>
    public Errno BlockWithDeadlineFrom(Notification? c, ISampledClock clock, Ktime.Time deadline) =>
        BlockWithDeadlineFromSampledClock(c, clock, deadline);

    /// <summary>
    /// Blocks until c is signalled or clock reaches deadline, for any clock,
    /// such as a CPU clock (Go: BlockWithDeadlineFrom).
    /// </summary>
    public Errno BlockWithDeadlineFrom(Notification? c, IClock clock, Ktime.Time deadline)
    {
        if (clock is ISampledClock sc)
        {
            return BlockWithDeadlineFromSampledClock(c, sc, deadline);
        }
        var timer = clock.NewTimer(_blockingTimerListener);
        try
        {
            timer.Set(new Setting { Enabled = true, Next = deadline }, null);
            var err = BlockImpl(c, _blockingTimerChan);
            // A timer that did not fire leaves the channel empty.
            var (_, s) = timer.Set(default, null);
            if (!s.Enabled)
            {
                _blockingTimerChan.TryReceive();
            }
            return err;
        }
        finally
        {
            timer.Destroy();
        }
    }

    private Errno BlockWithDeadlineFromSampledClock(Notification? c, ISampledClock clock, Ktime.Time deadline)
    {
        _blockingTimer.SetClock(clock, new Setting { Enabled = true, Next = deadline });
        var err = BlockImpl(c, _blockingTimerChan);
        var (_, s) = _blockingTimer.Set(default, null);
        if (!s.Enabled)
        {
            _blockingTimerChan.TryReceive();
        }
        return err;
    }

    /// <summary>Blocks until c is signalled or an interrupt arrives (Go: Block).</summary>
    public Errno Block(Notification c) => BlockImpl(c, null);

    /// <summary>Blocks until w is ready for mask; false if interrupted (Go: BlockOn).</summary>
    public bool BlockOn(IWaitable w, EventMask mask)
    {
        var e = Entry.NewChannelEntry(mask, out var ch);
        w.EventRegister(e);
        try
        {
            return Block(ch) == Errno.NOERRNO;
        }
        finally
        {
            w.EventUnregister(e);
        }
    }

    /// <summary>
    /// Blocks until c is signalled, a fatal signal is pending, or a stop is
    /// requested. Other interrupts do not end the wait; they stay pending
    /// (Go: BlockKillable). Returns EINTR (Go ErrInterrupted) on a fatal
    /// signal or stop.
    /// </summary>
    public Errno BlockKillable(Notification c)
    {
        bool consumed = false;
        while (true)
        {
            if (Interrupted0())
            {
                UnsetInterrupted();
                consumed = true;
            }
            if (StopRequested() || FatalSignalPending())
            {
                InterruptSelf();
                return Errno.EINTR;
            }
            if (BlockImpl(c, null) == Errno.NOERRNO)
            {
                if (consumed)
                {
                    InterruptSelf();
                }
                return Errno.NOERRNO;
            }
        }
    }

    /// <summary>Whether an external stop is requested (Go: StopRequested).</summary>
    public bool StopRequested() => StopCount.Load() > 0;

    private Errno BlockImpl(Notification? c, Notification? timerChan)
    {
        if (c is not null && c.TryReceive())
        {
            return Errno.NOERRNO;
        }
        _blockChan = c;
        _blockTimerChan = timerChan;
        PrepareSleep();
        try
        {
            if (timerChan is not null && timerChan.Pending)
            {
                Thread.Yield();
            }
            switch (Notification.ReceiveAny3(c, _interruptChan, timerChan, -1))
            {
                case 0:
                    return Errno.NOERRNO;
                case 1:
                    InterruptSelf();
                    return Errno.EINTR;
                default:
                    return Errno.ETIMEDOUT;
            }
        }
        finally
        {
            CompleteSleep();
            _blockChan = null;
            _blockTimerChan = null;
        }
    }

    // The channels BlockImpl waits on, for WakeupPending.
    private Notification? _blockChan;
    private Notification? _blockTimerChan;

    /// <summary>
    /// Whether a channel this blocked task waits on already holds a signal,
    /// so the task is about to wake. Test harnesses that wait for quiescence
    /// use it the way Go's synctest.Wait sees a runnable goroutine. Racy.
    /// </summary>
    internal bool WakeupPending() =>
        Volatile.Read(ref _blockChan)?.Pending == true || Volatile.Read(ref _blockTimerChan)?.Pending == true;

    private void PrepareSleep()
    {
        AssertTaskGoroutine();
        P.PrepareSleep();
        AccountTaskGoroutineEnter(KernelTGS.TaskGoroutineBlockedInterruptible);
    }

    private void CompleteSleep() => AccountTaskGoroutineLeave(KernelTGS.TaskGoroutineBlockedInterruptible);

    /// <summary>Whether an interrupt is pending (Go: Interrupted).</summary>
    public bool Interrupted() => Interrupted0();

    /// <summary>Marks the start of an uninterruptible sleep.</summary>
    public void UninterruptibleSleepStart()
    {
        AssertTaskGoroutine();
        P.PrepareUninterruptibleSleep();
        AccountTaskGoroutineEnter(KernelTGS.TaskGoroutineBlockedUninterruptible);
    }

    /// <summary>Marks the end of an uninterruptible sleep.</summary>
    public void UninterruptibleSleepFinish() => AccountTaskGoroutineLeave(KernelTGS.TaskGoroutineBlockedUninterruptible);

    internal bool Interrupted0() => _interruptChan.Pending;

    internal void UnsetInterrupted() => _interruptChan.TryReceive();

    /// <summary>Interrupts the task goroutine and the platform context (Go: Interrupt).</summary>
    public void Interrupt()
    {
        InterruptSelf();
        P.Interrupt();
    }

    internal void InterruptSelf() => _interruptChan.Notify();

    // task_stop.go.

    internal void BeginInternalStopLocked(ITaskStop s)
    {
        if (Stop is not null)
        {
            throw new InvalidOperationException($"Attempting to enter internal stop {s} when already in internal stop {Stop}");
        }
        BypassSeccompRestartSyscall = false;
        Stop = s;
        BeginStopLocked();
    }

    internal void EndInternalStopLocked()
    {
        if (Stop is null)
        {
            throw new InvalidOperationException("Attempting to leave non-existent internal stop");
        }
        Stop = null;
        if (((PendingSignalsField.PendingSet.RacyLoad() | Tg.PendingSignals.PendingSet.RacyLoad()) & ~SignalMaskField.RacyLoad()) != 0)
        {
            Interrupt();
        }
        EndStopLocked();
    }

    /// <summary>Begins an external stop (Go: BeginExternalStop).</summary>
    public void BeginExternalStop()
    {
        var sh = Tg.SignalLock();
        try
        {
            BeginStopLocked();
            Interrupt();
        }
        finally
        {
            sh.Mu.Exit();
        }
    }

    /// <summary>Ends an external stop (Go: EndExternalStop).</summary>
    public void EndExternalStop()
    {
        var sh = Tg.SignalLock();
        try
        {
            EndStopLocked();
        }
        finally
        {
            sh.Mu.Exit();
        }
    }

    internal void BeginStopLocked()
    {
        int v = StopCount.Add(1);
        if (v <= 0)
        {
            throw new InvalidOperationException($"Invalid stopCount: {v}");
        }
    }

    internal void EndStopLocked()
    {
        int v = StopCount.Add(-1);
        if (v < 0)
        {
            throw new InvalidOperationException($"Invalid stopCount: {v}");
        }
        if (v == 0)
        {
            EndStopCond.Signal();
        }
    }

    // task_sched.go: goroutine state accounting.

    private const int GostateBits = 3;

    /// <summary>The goroutine state (Go: TaskGoroutineState).</summary>
    public KernelTGS TaskGoroutineState() => (KernelTGS)(_gostate.Load() & ((1 << GostateBits) - 1));

    private KernelTGS OwnTaskGoroutineState() => (KernelTGS)(_gostate.RacyLoad() & ((1 << GostateBits) - 1));

    internal void SetGostate(KernelTGS state) =>
        _gostate.Store(((ulong)K.CpuClock.Load() << GostateBits) | (ulong)state);

    internal void AccountTaskGoroutineEnter(KernelTGS state)
    {
        var old = OwnTaskGoroutineState();
        if (old != Kernel_TaskGoroutineRunningSys)
        {
            throw new InvalidOperationException($"Task goroutine switching from state {old} (expected {Kernel_TaskGoroutineRunningSys}) to {state}");
        }
        SetGostate(state);
        if (state == Kernel_TaskGoroutineRunningApp && CpuMeterField.SkipToApp)
        {
            CpuMeterField.Restart(K.MeterNow());
        }
        if (state != Kernel_TaskGoroutineRunningApp)
        {
            // Task is blocking or stopping.
            K.DecRunningTasks();
            CpuMeterField.Stop(K.MeterNow());
        }
        if (state == KernelTGS.TaskGoroutineBlockedUninterruptible)
        {
            K.BlockedTasks.Add(1);
        }
    }

    internal void AccountTaskGoroutineLeave(KernelTGS state)
    {
        if (state != Kernel_TaskGoroutineRunningApp)
        {
            K.IncRunningTasks();
            CpuMeterField.Start(K.MeterNow());
        }
        if (state == KernelTGS.TaskGoroutineBlockedUninterruptible)
        {
            K.BlockedTasks.Add(-1);
        }
        var old = OwnTaskGoroutineState();
        if (old != state)
        {
            throw new InvalidOperationException($"Task goroutine switching from state {old} (expected {state}) to {Kernel_TaskGoroutineRunningSys}");
        }
        SetGostate(Kernel_TaskGoroutineRunningSys);
    }

    private const KernelTGS Kernel_TaskGoroutineRunningSys = KernelTGS.TaskGoroutineRunningSys;
    private const KernelTGS Kernel_TaskGoroutineRunningApp = KernelTGS.TaskGoroutineRunningApp;

    /// <summary>The state letter of /proc/[pid]/stat (Go: StateStatus).</summary>
    public string StateStatus()
    {
        var s = TaskGoroutineState();
        switch (s)
        {
            case KernelTGS.TaskGoroutineNonexistent:
            case KernelTGS.TaskGoroutineRunningSys:
                return ExitState() switch
                {
                    TaskExitState.TaskExitZombie => "Z (zombie)",
                    TaskExitState.TaskExitDead => "X (dead)",
                    _ => "R (running)",
                };
            case KernelTGS.TaskGoroutineRunningApp:
                return "R (running)";
            case KernelTGS.TaskGoroutineBlockedInterruptible:
                return "S (sleeping)";
            case KernelTGS.TaskGoroutineStopped:
                {
                    var sh = Tg.SignalLock();
                    try
                    {
                        if (Stop is GroupStop)
                        {
                            return "T (stopped)";
                        }
                        if (Stop is PtraceStop)
                        {
                            return "t (tracing stop)";
                        }
                    }
                    finally
                    {
                        sh.Mu.Exit();
                    }
                    return "D (disk sleep)";
                }
            case KernelTGS.TaskGoroutineBlockedUninterruptible:
                return "D (disk sleep)";
            default:
                throw new InvalidOperationException($"Invalid TaskGoroutineState: {s}");
        }
    }

    /// <summary>Yields the processor (Go: Yield).</summary>
    public void Yield()
    {
        YieldCountField.Add(1);
        Tg.YieldCount.Add(1);
        Thread.Yield();
    }

}
