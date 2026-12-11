// Port of pkg/sentry/platform/systrap/context_windows.go: the execution
// context of one task. Switch runs the task's stub thread until a system
// call, a signal, or an interrupt, and serves the stops that the engine
// repairs itself: patches, copy and view changes, and store steps.

using System.Runtime.Versioning;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Platform.Interrupt;
using HvcommonPkg = Gvx.Sentry.Platform.Hvcommon.Hvcommon;
using TaskContext = Gvx.IContext;

namespace Gvx.Sentry.Platform.Systrap.Windows;

/// <summary>The result of one stop of a guest thread (Go: outcome).</summary>
internal readonly record struct Outcome(bool Done, SignalInfo? Si = null, AccessType At = default, Exception? Err = null)
{
    /// <summary>The thread runs on (Go: running).</summary>
    public static readonly Outcome Running = default;

    /// <summary>A failed stop (Go: fatal).</summary>
    public static Outcome Fatal(Exception err, Errno errno) => new(true, Err: new ContextError(err, errno));
}

/// <summary>An execution context with one stub thread (Go: Context).</summary>
[SupportedOSPlatform("windows")]
internal sealed partial class WinContext : IContext, IReceiver
{
    private static readonly ContextError ErrDeadContext = new(WinStubLayout.ErrStubDead, Errno.ECHILD);

    private readonly WinPlatform _p;
    private readonly Forwarder _interrupt = new();
    private int _kicked;
    private WinThread? _th;

    // needRestoreFP is set when the thread must load the vector state of ac at the next start.
    private bool _needRestoreFP;

    // fpInStub is set while the vector state of the guest lives in the thread only.
    private bool _fpInStub;

    public WinContext(WinPlatform p)
    {
        _p = p;
        _interrupt.Dst = this;
    }

    /// <summary>The thread of the context.</summary>
    public WinThread? Thread => Volatile.Read(ref _th);

    private bool Kicked
    {
        get => Volatile.Read(ref _kicked) != 0;
        set => Volatile.Write(ref _kicked, value ? 1 : 0);
    }

    // releaseThread detaches the thread and returns it to the stub (Go: releaseThread).
    private void ReleaseThread()
    {
        _fpInStub = false;
        Interlocked.Exchange(ref _th, null)?.ReleaseOrRecycle();
    }

    // threadIn returns the thread of the context in a (Go: threadIn).
    private WinThread ThreadIn(WinAddressSpace a)
    {
        WinThread? th = Thread;
        if (th is not null && th.Sp == a.Sp)
        {
            return th;
        }
        if (th is not null)
        {
            ReleaseThread();
        }
        th = a.AcquireGuestThread();
        Volatile.Write(ref _th, th);
        _needRestoreFP = true;
        _fpInStub = false;
        return th;
    }

    public Exception? Switch(TaskContext ctx, IMemoryManager mm, IArchContext ac, int cpu, out SignalInfo? info, out AccessType at)
    {
        info = null;
        at = AccessType.NoAccess;
        if (_p.ThreadInit is { } fn && fn() is { } ierr)
        {
            return new ContextError(ierr, Errno.EPERM);
        }
        if (mm?.AddressSpace() is not WinAddressSpace a)
        {
            return WinPlatform.ErrNoAddressSpace;
        }
        if (a.Sp.Dead)
        {
            return ErrDeadContext;
        }
        WinThread th;
        try
        {
            th = ThreadIn(a);
        }
        catch (Exception e)
        {
            return new ContextError(e, Errno.ENOMEM);
        }
        Kicked = false;
        if (!_interrupt.Enable())
        {
            return Platform.ErrContextInterrupt;
        }
        try
        {
            bool loadFP = _needRestoreFP;
            _needRestoreFP = false;
            try
            {
                th.Start(ac, loadFP);
            }
            catch (Exception e)
            {
                if (loadFP)
                {
                    _needRestoreFP = true;
                }
                return RunErr(a, e);
            }
            while (true)
            {
                if (Kicked)
                {
                    // The thread is parked and ac still holds its state.
                    if (loadFP)
                    {
                        _needRestoreFP = true;
                    }
                    th.ClearRestart();
                    return Platform.ErrContextInterrupt;
                }
                try
                {
                    th.Run();
                }
                catch (Exception e)
                {
                    if (loadFP)
                    {
                        _needRestoreFP = true;
                    }
                    th.ClearRestart();
                    return RunErr(a, e);
                }
                loadFP = false;
                _fpInStub = false;
                if (Kicked)
                {
                    StopThread(th);
                }
                while (true)
                {
                    long waited = WinDebugTrace.TraceEvents ? System.Diagnostics.Stopwatch.GetTimestamp() : 0;
                    bool trapped;
                    DebugEvent ev;
                    try
                    {
                        trapped = th.WaitNext(out ev);
                    }
                    catch (Exception)
                    {
                        return ErrDeadContext;
                    }
                    Outcome o;
                    if (trapped)
                    {
                        o = FastTrap(a, th, ac);
                    }
                    else
                    {
                        if (WinDebugTrace.TraceEvents)
                        {
                            Interlocked.Add(ref WinDebugTrace.StopWaitNs[(int)WinDebugTrace.KindOf(ev)], (long)System.Diagnostics.Stopwatch.GetElapsedTime(waited).TotalNanoseconds);
                        }
                        o = HandleEvent(ctx, mm, a, th, ac, ev);
                    }
                    if (o.Done)
                    {
                        if (WinDebugTrace.TraceAll && !WinDebugTrace.TraceMuted)
                        {
                            WinDebugTrace.Tracef($"pid {th.Sp.Pid} thread {th.Tid}: switch returns, signal {(o.Si is not null ? "true" : "false")}, error {o.Err?.Message ?? "<nil>"}");
                        }
                        // The vector registers stay in the parked thread until PullFullState.
                        _fpInStub = true;
                        info = o.Si;
                        at = o.At;
                        return o.Err;
                    }
                    if (Kicked)
                    {
                        StopThread(th);
                    }
                }
            }
        }
        finally
        {
            _interrupt.Disable();
            Kicked = false;
        }
    }

    private static Exception RunErr(WinAddressSpace a, Exception err) =>
        a.Sp.Dead ? ErrDeadContext : new ContextError(err, Errno.EFAULT);

    // handleEvent serves one exception of the thread (Go: handleEvent).
    private Outcome HandleEvent(TaskContext ctx, IMemoryManager mm, WinAddressSpace a, WinThread th, IArchContext ac, DebugEvent ev)
    {
        lock (th.Mu)
        {
            if (th.GetContextErr(th.Ctx!.GprFlags()) is { } gerr)
            {
                return Outcome.Fatal(gerr, Errno.EFAULT);
            }
            if (th.Fast is { } f && (!f.Recycled || !th.IsFastExit(ev)))
            {
                Interlocked.Increment(ref f.Stops);
            }
            long start = WinDebugTrace.TraceEvents ? System.Diagnostics.Stopwatch.GetTimestamp() : 0;
            try
            {
                if (WinDebugTrace.TraceEvents)
                {
                    Interlocked.Increment(ref WinDebugTrace.StopCount[(int)WinDebugTrace.KindOf(ev)]);
                }
                if (WinDebugTrace.TraceAll && !WinDebugTrace.TraceMuted)
                {
                    th.TraceStop(a, ev);
                }
                if (th.ArchEvent(a, ac, ev, out Outcome ao))
                {
                    return ao;
                }
                if ((ev.State == WinNt.DbgStateSingleStep || ev.Code == WinNt.StatusSingleStep) && th.StoreStepStop(ev, out Outcome so))
                {
                    return so;
                }
                if (ev.State == WinNt.DbgStateSingleStep)
                {
                    return StepStop(th, ac, ev);
                }
                // A fault in a relocated instruction stops in a slot.
                ulong pc = th.GuestPC(th.Ctx.PC());
                switch (ev.Code)
                {
                    case WinNt.StatusAccessViol or WinNt.StatusInPageError:
                        return FaultStop(ctx, mm, a, th, ac, ev);
                    case WinNt.StatusIllegalInsn or WinNt.StatusPrivInsn:
                    {
                        (int sig, int code) = th.IllegalSignal(a, pc);
                        return SignalStop(a, th, ac, ev, sig, code, pc);
                    }
                    case WinNt.StatusBreakpoint:
                        return SignalStop(a, th, ac, ev, Linux.SIGTRAP, HvcommonPkg.TrapBrkpt, pc);
                    case WinNt.StatusSingleStep:
                        return StepStop(th, ac, ev);
                    case WinNt.StatusDatatypeMis:
                        return SignalStop(a, th, ac, ev, Linux.SIGBUS, HvcommonPkg.BusAdrAln, pc);
                    case WinNt.StatusIntDivZero:
                        return SignalStop(a, th, ac, ev, Linux.SIGFPE, HvcommonPkg.FpeIntDiv, pc);
                    case WinNt.StatusIntOverflow:
                        return SignalStop(a, th, ac, ev, Linux.SIGFPE, HvcommonPkg.FpeIntOvf, pc);
                    case WinNt.StatusFltDivZero:
                        return SignalStop(a, th, ac, ev, Linux.SIGFPE, HvcommonPkg.FpeFltDiv, pc);
                    case WinNt.StatusFltOverflow:
                        return SignalStop(a, th, ac, ev, Linux.SIGFPE, HvcommonPkg.FpeFltOvf, pc);
                    case WinNt.StatusFltUnderflow:
                        return SignalStop(a, th, ac, ev, Linux.SIGFPE, HvcommonPkg.FpeFltUnd, pc);
                    case WinNt.StatusFltInexact:
                        return SignalStop(a, th, ac, ev, Linux.SIGFPE, HvcommonPkg.FpeFltRes, pc);
                    case WinNt.StatusFltInvalid or WinNt.StatusFltDenormal or WinNt.StatusFltStack:
                        return SignalStop(a, th, ac, ev, Linux.SIGFPE, HvcommonPkg.FpeFltInv, pc);
                }
                return Outcome.Fatal(new Exception($"the stub reported exception {WinNt.Hex(ev.Code)} at {WinNt.Hex(ev.Addr)} (pc {WinNt.Hex(th.Ctx.PC())})"), Errno.EFAULT);
            }
            finally
            {
                if (WinDebugTrace.TraceEvents)
                {
                    Interlocked.Add(ref WinDebugTrace.StopHandleNs[(int)WinDebugTrace.KindOf(ev)], (long)System.Diagnostics.Stopwatch.GetElapsedTime(start).TotalNanoseconds);
                }
            }
        }
    }

    // stepStop serves a single-step stop of a forced stop (Go: stepStop).
    private static Outcome StepStop(WinThread th, IArchContext ac, in DebugEvent ev)
    {
        if (th.Stepping && !th.RewindToSite() && th.InEngineCode(th.Ctx!.PC()))
        {
            // The thread runs engine code. Step on until it reaches guest code.
            th.Ctx.SetSingleStep(true);
            try
            {
                th.ContinueEvent(ev);
            }
            catch (Exception e)
            {
                return Outcome.Fatal(e, Errno.EFAULT);
            }
            return Outcome.Running;
        }
        try
        {
            th.StopAndPull(ac, ev);
        }
        catch (Exception e)
        {
            return Outcome.Fatal(e, Errno.EFAULT);
        }
        return new Outcome(true, Err: Platform.ErrContextInterrupt);
    }

    // signalStop reports a signal of the guest at pc (Go: signalStop).
    internal static Outcome SignalStop(WinAddressSpace a, WinThread th, IArchContext ac, in DebugEvent ev, long sig, int code, ulong addr)
    {
        if (WinDebugTrace.TraceEvents && !WinDebugTrace.TraceMuted)
        {
            WinDebugTrace.Tracef($"signal {sig} code {code} to the guest");
            th.TraceStop(a, ev);
        }
        try
        {
            th.StopAndPull(ac, ev);
        }
        catch (Exception e)
        {
            return Outcome.Fatal(e, Errno.EFAULT);
        }
        var si = new SignalInfo { Signo = (int)sig, Code = code };
        si.SetAddr(addr);
        return new Outcome(true, si, Err: Platform.ErrContextSignal);
    }

    // faultStop serves an access violation (Go: faultStop).
    private Outcome FaultStop(TaskContext ctx, IMemoryManager mm, WinAddressSpace a, WinThread th, IArchContext ac, DebugEvent ev)
    {
        bool fromSlot;
        try
        {
            fromSlot = th.RecoverIslandFault(a, ac, ref ev);
        }
        catch (Exception e)
        {
            return Outcome.Fatal(e, Errno.EFAULT);
        }
        try
        {
            return FaultStopInner(ctx, mm, a, th, ac, ev, fromSlot);
        }
        catch (Exception e)
        {
            return Outcome.Fatal(e, Errno.EFAULT);
        }
    }

    private Outcome FaultStopInner(TaskContext ctx, IMemoryManager mm, WinAddressSpace a, WinThread th, IArchContext ac, DebugEvent ev, bool fromSlot)
    {
        void ContinueFault(in DebugEvent e)
        {
            if (fromSlot)
            {
                th.ContinueEvent(e);
            }
            else
            {
                th.ContinueUnchanged(e);
            }
        }
        ulong kind = ev.Info0, addr = ev.Info1;
        ulong pc = th.Ctx!.PC();
        switch (kind)
        {
            case WinEngine.AvExecute:
                addr = pc;
                if (a.BlockStateOf(WinEngine.BlockRound(pc), out _, out _))
                {
                    // An instruction can cross into the next block; patch every block that its fetch window touches.
                    bool patched = false, raced = false;
                    for (ulong b = WinEngine.BlockRound(pc); b < pc + WinArch.FetchWindow; b += WinEngine.BlockSize)
                    {
                        if (!a.BlockStateOf(b, out BlockState st, out _) || st != BlockState.Data)
                        {
                            continue;
                        }
                        Exception? perr = a.PatchBlock(ctx, mm, b);
                        if (perr is not null && WinErrors.Is(perr, WinPlatform.ErrPatchRaced))
                        {
                            raced = true;
                            continue;
                        }
                        if (perr is not null)
                        {
                            return Outcome.Fatal(WinErrors.Wrap($"patch the code page at {WinNt.Hex(b)}", perr), Errno.ENOMEM);
                        }
                        patched = true;
                    }
                    if (raced && !patched)
                    {
                        return Refetch(th, pc, ev);
                    }
                    // A fault of a thread that waited for the lock can be stale.
                    bool stale = !patched && a.ViewAllows(ev.Info1, WinEngine.AvExecute) && th.StaleRetry(a, pc);
                    if (patched)
                    {
                        th.ExecRepeats = 0;
                    }
                    else if (stale)
                    {
                        th.LastExecPC = pc;
                    }
                    else if (th.LastExecPC == pc)
                    {
                        th.ExecRepeats++;
                    }
                    else
                    {
                        th.LastExecPC = pc;
                        th.ExecRepeats = 1;
                    }
                    if (patched || stale || th.ExecRepeats <= WinEngine.ExecRetryLimit)
                    {
                        return Refetch(th, pc, ev);
                    }
                    if (ev.Info1 >= pc && ev.Info1 - pc < WinArch.FetchWindow)
                    {
                        addr = ev.Info1;
                    }
                }
                break;
            case WinEngine.AvWrite:
            {
                if (!fromSlot && th.ServeStoreFault(a, ev, addr, out Outcome so))
                {
                    return so;
                }
                if (a.LowersOwnFrame(addr, th.GuestPC(pc)))
                {
                    // The guest writes the frame that it runs through another view; report the fault.
                    break;
                }
                bool handled;
                try
                {
                    handled = a.AliasWriteFault(addr);
                }
                catch (Exception e)
                {
                    return Outcome.Fatal(e, Errno.ENOMEM);
                }
                if (handled)
                {
                    ContinueFault(ev);
                    return Outcome.Running;
                }
                ulong b = WinEngine.BlockRound(addr);
                if (WinEngine.BlockRound(th.GuestPC(pc)) == b)
                {
                    // The guest writes the page that it executes, and no store step serves it.
                    break;
                }
                bool restored;
                try
                {
                    restored = a.RestoreData(b);
                }
                catch (Exception e)
                {
                    return Outcome.Fatal(e, Errno.ENOMEM);
                }
                if (restored)
                {
                    ContinueFault(ev);
                    return Outcome.Running;
                }
                if (a.BlockStateOf(b, out BlockState st, out AccessType bat) && bat.Write &&
                    (st == BlockState.Data || a.StoreWindowOpen(b) || ((st == BlockState.Exec || a.ViewAllows(addr, WinEngine.AvWrite)) && th.StaleRetry(a, pc))))
                {
                    ContinueFault(ev);
                    return Outcome.Running;
                }
                break;
            }
        }
        if (kind == WinEngine.AvRead && ev.Code == WinNt.StatusAccessViol && a.ViewAllows(addr, WinEngine.AvRead) && th.StaleRetry(a, pc))
        {
            // A write of the Sentry unmapped and mapped the page again while this thread read it.
            ContinueFault(ev);
            return Outcome.Running;
        }
        if (th.ArchFault(a, ac, ev))
        {
            th.ContinueEvent(ev);
            return Outcome.Running;
        }
        return ReportFault(th, ac, ev, kind, addr, a);
    }

    // refetch continues the thread at the resume address of pc, or unchanged.
    private static Outcome Refetch(WinThread th, ulong pc, in DebugEvent ev)
    {
        ulong next = th.ResumePC(pc);
        if (next != pc)
        {
            th.Ctx!.SetPC(next);
            th.ContinueEvent(ev);
            return Outcome.Running;
        }
        th.ContinueUnchanged(ev);
        return Outcome.Running;
    }

    // reportFault converts a memory fault into SIGSEGV or SIGBUS (Go: reportFault).
    private static Outcome ReportFault(WinThread th, IArchContext ac, in DebugEvent ev, ulong kind, ulong addr, WinAddressSpace a)
    {
        AccessType at = kind switch
        {
            WinEngine.AvExecute => AccessType.ExecuteOnly,
            WinEngine.AvWrite => AccessType.WriteOnly,
            _ => AccessType.ReadOnly,
        };
        int sig = (int)Linux.SIGSEGV, code = HvcommonPkg.SegvMapErr;
        if (ev.Code == WinNt.StatusInPageError)
        {
            sig = (int)Linux.SIGBUS;
            code = HvcommonPkg.BusAdrErr;
        }
        else if (a.Mapped(addr))
        {
            code = HvcommonPkg.SegvAccErr;
        }
        try
        {
            th.StopAndPull(ac, ev);
        }
        catch (Exception e)
        {
            return Outcome.Fatal(e, Errno.EFAULT);
        }
        var si = new SignalInfo { Signo = sig, Code = code };
        si.SetAddr(addr);
        return new Outcome(true, si, at, Platform.ErrContextSignal);
    }

    public void NotifyInterrupt()
    {
        Kicked = true;
        if (Thread is { } th)
        {
            StopThread(th);
        }
    }

    // stopThread forces a stop of a running thread (Go: stopThread).
    private void StopThread(WinThread th)
    {
        for (int i = 0; !th.ForceStop(this); i++)
        {
            if (Thread != th)
            {
                return;
            }
            if (th.Fast is { } f && f.Slot.Sm.Header.LoadState() == WinLayout.StateTrapped)
            {
                return;
            }
            if (Volatile.Read(ref th.EvQueued) > 0 || th.Sp.Dead)
            {
                return;
            }
            if (!Kicked)
            {
                return;
            }
            if (i < 64)
            {
                System.Threading.Thread.Yield();
            }
            else
            {
                System.Threading.Thread.Sleep(0);
            }
        }
    }

    public Exception? PullFullState(IAddressSpace addressSpace, IArchContext ac)
    {
        if (!_fpInStub || Thread is not { } th)
        {
            return null;
        }
        lock (th.Mu)
        {
            try
            {
                if (th.Fast is { InSpill: true } f)
                {
                    // The thread waits in the spill routine, which keeps the vector state.
                    th.ArchFastGetFP(f, ac);
                }
                else
                {
                    th.GetContext(th.Ctx!.FpFlags());
                    th.Ctx.StoreFP(ac);
                }
            }
            catch (Exception e)
            {
                return e;
            }
        }
        _fpInStub = false;
        return null;
    }

    // fastTrap serves a trap of the fast path (Go: Context.fastTrap).
    private static Outcome FastTrap(WinAddressSpace a, WinThread th, IArchContext ac)
    {
        lock (th.Mu)
        {
            try
            {
                th.FastTrapLocked(a, th.Fast!, ac);
            }
            catch (Exception e)
            {
                return Outcome.Fatal(e, Errno.EFAULT);
            }
            return new Outcome(true);
        }
    }

    public void FullStateChanged()
    {
        _needRestoreFP = true;
        _fpInStub = false;
    }

    public void Interrupt() => _interrupt.NotifyInterrupt();

    public void Preempt()
    {
    }

    public void Release() => ReleaseThread();

    // hintStubSleep tells the stub that the task sleeps (Go: hintStubSleep).
    private void HintStubSleep()
    {
        if (Thread?.Fast is { } f)
        {
            Volatile.Write(ref f.Slot.Sm.Word32(f.Slot.SleepHintOffset), 1);
            f.Handoff.HotInit = false;
        }
    }

    public void PrepareSleep() => HintStubSleep();

    public void PrepareUninterruptibleSleep() => HintStubSleep();

    public void PrepareStop() => HintStubSleep();

    public void PrepareExecve() => ReleaseThread();

    public void PrepareExit() => ReleaseThread();

    public int LastCPUNumber() => NoCPUNumbers.LastCPUNumber();
}

internal sealed partial class WinThread
{
    /// <summary>Prints one stop for GVX_SYSTRAP_TRACE (Go: traceStop).</summary>
    public void TraceStop(WinAddressSpace a, in DebugEvent ev)
    {
        byte[] code = a.CodeBytes(Ctx!.PC(), 16);
        WinDebugTrace.Tracef($"pid {Sp.Pid} thread {Tid}: state {ev.State} code {WinNt.Hex(ev.Code)} addr {WinNt.Hex(ev.Addr)} info [{WinNt.Hex(ev.Info0)} {WinNt.Hex(ev.Info1)} {WinNt.Hex(ev.Info2)}] first {ev.FirstChance}, pc {WinNt.Hex(Ctx.PC())} sp {WinNt.Hex(Ctx.SP())} code bytes {Convert.ToHexString(code)}");
    }

    /// <summary>Parks the thread at an exception and copies its registers into ac; callers hold Mu (Go: stopAndPull).</summary>
    public void StopAndPull(IArchContext ac, in DebugEvent ev)
    {
        bool stored = StoreStepState is not null;
        CloseStoreStepLocked();
        if (Stepping || stored)
        {
            // A forced stop or a store step set the flag. The guest never sees it.
            Ctx!.SetSingleStep(false);
        }
        // The conversion of a slot address to a guest address comes before park ends the hold of the slot.
        Ctx!.StoreTo(ac);
        PullArch(ac);
        Park(ev);
        Stepping = false;
    }

    /// <summary>Counts a stale fault at pc and reports whether the thread may retry it (Go: staleRetry).</summary>
    public bool StaleRetry(WinAddressSpace a, ulong pc)
    {
        ulong gen = a.Win.Generation();
        if (StaleAt != pc || StaleGen != gen)
        {
            StaleAt = pc;
            StaleGen = gen;
            Stale = 0;
        }
        Stale++;
        return Stale <= WinEngine.StaleRetryLimit;
    }
}
