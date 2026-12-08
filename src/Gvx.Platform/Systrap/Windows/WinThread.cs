// Port of pkg/sentry/platform/systrap/thread_windows.go: one guest thread of
// a stub process, its debug events, its CONTEXT record, the park and resume
// protocol, and its reuse in the stub.

using System.Runtime.Versioning;
using System.Threading.Channels;
using Gvx.Interop;
using Gvx.Sentry.Arch;

namespace Gvx.Sentry.Platform.Systrap.Windows;

/// <summary>One guest thread of a stub process (Go: thread).</summary>
[SupportedOSPlatform("windows")]
internal sealed partial class WinThread
{
    public static readonly Exception ErrWaitAborted = new("the wait for the event was aborted");

    public readonly WinStubProc Sp;
    public readonly nint H;
    public readonly uint Tid;

    /// <summary>The debug events of the thread, from the pump.</summary>
    public readonly Channel<DebugEvent> Events = Debugger.NewQueue();

    /// <summary>Guards the thread state below.</summary>
    public readonly Lock Mu = new();

    /// <summary>The CONTEXT record; null for the initial thread of the stub.</summary>
    public HostContext? Ctx;

    /// <summary>The thread is suspended at a stop that the engine replied to.</summary>
    public bool Parked;

    /// <summary>A forced stop set the single-step flag.</summary>
    public bool Stepping;

    public ulong LastExecPC;
    public int ExecRepeats;

    public StoreStep? StoreStepState;
    public int StoreFaults;

    public ulong StaleAt;
    public ulong StaleGen;
    public int Stale;

    private int _closeOnce;
    public bool HandleClosed;

    private FastThread? _fast;

    /// <summary>The TEB address of the thread, once known.</summary>
    public ulong Teb;

    /// <summary>The count of queued events.</summary>
    public int EvQueued;

    /// <summary>The count of memory barrier stops.</summary>
    public long BarrierStops;

    public WinThread(WinStubProc sp, nint h, uint tid)
    {
        Sp = sp;
        H = h;
        Tid = tid;
        Ctx = HostContext.New();
        InitArch();
    }

    /// <summary>The fast slot of the thread, or null (Go: fast).</summary>
    public FastThread? Fast
    {
        get => Volatile.Read(ref _fast);
        set => Volatile.Write(ref _fast, value);
    }

    public DebugEvent WaitEvent(int limitMs) => WaitEventUntil(limitMs, CancellationToken.None);

    /// <summary>Waits for an event of the thread, the death of the stub, abort, or the limit (Go: waitEventUntil).</summary>
    public DebugEvent WaitEventUntil(int limitMs, CancellationToken abort)
    {
        if (Events.Reader.TryRead(out DebugEvent ev))
        {
            Interlocked.Decrement(ref EvQueued);
            return ev;
        }
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(abort, Sp.DeadCh.Token);
        if (limitMs > 0)
        {
            linked.CancelAfter(limitMs);
        }
        try
        {
            ev = Events.Reader.ReadAsync(linked.Token).AsTask().GetAwaiter().GetResult();
            Interlocked.Decrement(ref EvQueued);
            return ev;
        }
        catch (OperationCanceledException)
        {
            if (Sp.DeadCh.IsCancellationRequested)
            {
                if (Events.Reader.TryRead(out ev))
                {
                    Interlocked.Decrement(ref EvQueued);
                    return ev;
                }
                throw Sp.DeathError();
            }
            if (abort.IsCancellationRequested)
            {
                throw ErrWaitAborted;
            }
            throw new Exception($"no stop within {GoDuration.FormatMs(limitMs)}");
        }
    }

    /// <summary>Reads the context of the thread with flags (Go: getContext).</summary>
    public void GetContext(uint flags)
    {
        if (GetContextErr(flags) is { } err)
        {
            throw err;
        }
    }

    /// <summary>GetContext that returns the error.</summary>
    public Exception? GetContextErr(uint flags)
    {
        Ctx!.SetFlags(flags);
        Ctx.PrepareGet();
        int e = Nt.GetThreadContext(H, Ctx.Ptr);
        return e != 0 ? CtxErr("GetThreadContext", new Win32Error(e)) : null;
    }

    /// <summary>Writes the context of the thread (Go: setContext).</summary>
    public void SetContext()
    {
        int e = Nt.SetThreadContext(H, Ctx!.Ptr);
        if (e != 0)
        {
            throw CtxErr("SetThreadContext", new Win32Error(e));
        }
        if (WinDebugTrace.TraceEvents)
        {
            ulong want = Ctx.PC();
            uint flags = Ctx.U32(Ctx.FlagsOffset);
            if (GetContextErr(flags) is null && Ctx.PC() != want)
            {
                WinDebugTrace.Tracef($"thread {Tid}: SetThreadContext wrote pc {WinNt.Hex(want)} but the thread reads back {WinNt.Hex(Ctx.PC())}");
            }
        }
    }

    /// <summary>The error of a failed context call; the death of the stub when it died (Go: ctxErr).</summary>
    public Exception CtxErr(string op, Exception err) =>
        Sp.Dead ? Sp.DeathError() : WinErrors.Wrap($"{op} of thread {Tid}", err);

    /// <summary>Suspends the thread and replies to its event (Go: park).</summary>
    public void Park(in DebugEvent ev)
    {
        if (WinNt.SuspendThread(H) is { } e)
        {
            throw CtxErr("NtSuspendThread", e);
        }
        Parked = true;
        if (Fast is { } f)
        {
            f.Slot.Reader.GoOffline(StopPin());
        }
        if (Sp.P.Dbg.Reply(ev) is { } r)
        {
            throw CtxErr("NtDebugContinue", r);
        }
    }

    /// <summary>Writes the context and resumes a parked thread (Go: resumeParked).</summary>
    public void ResumeParked()
    {
        SetContext();
        Parked = false;
        if (Fast is { } f)
        {
            f.Slot.Reader.GoOnline();
            Volatile.Write(ref f.Slot.Sm.Word32(f.Slot.SleepHintOffset), 0);
        }
        if (WinNt.ResumeThread(H) is { } e)
        {
            throw CtxErr("NtResumeThread", e);
        }
    }

    /// <summary>Writes the context and replies to the event (Go: continueEvent).</summary>
    public void ContinueEvent(in DebugEvent ev)
    {
        if (StoreStepState is not null)
        {
            Ctx!.SetSingleStep(true);
        }
        SetContext();
        if (Sp.P.Dbg.Reply(ev) is { } r)
        {
            throw CtxErr("NtDebugContinue", r);
        }
    }

    /// <summary>Replies to the event without writing the context (Go: continueUnchanged).</summary>
    public void ContinueUnchanged(in DebugEvent ev)
    {
        if (StoreStepState is not null)
        {
            ContinueEvent(ev);
            return;
        }
        if (Sp.P.Dbg.Reply(ev) is { } r)
        {
            throw CtxErr("NtDebugContinue", r);
        }
    }

    /// <summary>Closes the thread handle once (Go: closeHandle).</summary>
    public void CloseHandle()
    {
        if (Interlocked.Exchange(ref _closeOnce, 1) != 0)
        {
            return;
        }
        lock (Mu)
        {
            HandleClosed = true;
            Win32.Close(H);
        }
    }

    /// <summary>Removes the thread from the stub and terminates it (Go: destroy).</summary>
    public void Destroy()
    {
        WinStubProc sp = Sp;
        lock (sp.Mu)
        {
            if (!sp.Threads.Remove(Tid))
            {
                return;
            }
            sp.FreeThreads.Remove(this);
        }
        AbortStoreStep();
        ReleaseArch();
        if (!sp.Dead)
        {
            WinNt.TerminateThread(H);
        }
        ReleaseFast();
        CloseHandle();
    }

    /// <summary>Returns a clean thread to the stub's free list, or destroys it (Go: releaseOrRecycle).</summary>
    public void ReleaseOrRecycle()
    {
        WinStubProc sp = Sp;
        if (sp.Dead)
        {
            Destroy();
            return;
        }
        Mu.Enter();
        FastThread? f = Fast;
        bool inSpill = f is not null && f.InSpill;
        bool clean = (Parked || inSpill) && !Stepping && StoreStepState is null &&
            Volatile.Read(ref EvQueued) == 0 && Events.Reader.Count == 0 && (!sp.P.Fast || f is not null);
        if (!clean)
        {
            Mu.Exit();
            Destroy();
            return;
        }
        LastExecPC = 0;
        ExecRepeats = 0;
        StoreFaults = 0;
        StaleAt = 0;
        StaleGen = 0;
        Stale = 0;
        Interlocked.Exchange(ref BarrierStops, 0);
        ClearRestart();
        ResetArch();
        if (f is not null)
        {
            Volatile.Write(ref f.Slot.Sm.Word32(f.Slot.SleepHintOffset), 1);
            f.Slot.Reader.GoOffline(0);
            f.Trap = default;
            f.Resume = 0;
            f.Handoff = new WinHandoffState();
            f.Recycled = inSpill;
            Interlocked.Exchange(ref f.Traps, 0);
            Interlocked.Exchange(ref f.Colds, 0);
            Interlocked.Exchange(ref f.Stops, 0);
        }
        bool kept = false;
        lock (sp.Mu)
        {
            if (!sp.Closed && !sp.Dead && sp.FreeThreads.Count < WinStubLayout.MaxFreeThreads)
            {
                sp.FreeThreads.Add(this);
                kept = true;
            }
        }
        Mu.Exit();
        if (!kept)
        {
            Destroy();
        }
    }

    /// <summary>Loads ac into the thread, which then waits for run (Go: start).</summary>
    public void Start(IArchContext ac, bool loadFP)
    {
        lock (Mu)
        {
            StoreFaults = 0;
            Stale = 0;
            if (Fast is { InSpill: true } f)
            {
                FastStart(f, ac, loadFP);
                return;
            }
            Ctx!.LoadFrom(ac, loadFP);
            Stepping = false;
            LastExecPC = 0;
            ExecRepeats = 0;
            try
            {
                CloseStoreStepLocked();
            }
            catch (Exception)
            {
            }
            ArchStart(ac);
        }
    }

    /// <summary>Resumes the thread (Go: run).</summary>
    public void Run()
    {
        lock (Mu)
        {
            if (Fast is { InSpill: true } f)
            {
                FastRun(f);
                return;
            }
            ResumeParked();
        }
    }

    /// <summary>Makes a running thread stop at its next instruction; false while it runs engine code (Go: forceStop).</summary>
    public bool ForceStop(WinContext? c)
    {
        lock (Mu)
        {
            if (c is not null && c.Thread != this)
            {
                return true;
            }
            if (Parked || Stepping || HandleClosed || Sp.Dead)
            {
                return true;
            }
            if (Fast is { InSpill: true })
            {
                return true;
            }
            if (WinNt.SuspendThread(H) is not null)
            {
                return true;
            }
            try
            {
                if (GetContextErr(Ctx!.ControlFlags) is not null)
                {
                    return true;
                }
                if (InFastCode(Ctx.PC()))
                {
                    return false;
                }
                Ctx.SetSingleStep(true);
                try
                {
                    SetContext();
                }
                catch (Exception)
                {
                    return true;
                }
                Stepping = true;
                return true;
            }
            finally
            {
                WinNt.ResumeThread(H);
            }
        }
    }

    /// <summary>Reports whether the thread can run guest code; callers hold Mu (Go: mayRunGuest).</summary>
    public bool MayRunGuest()
    {
        if (Ctx is null || Parked || Sp.Dead)
        {
            return false;
        }
        if (Fast is { InSpill: true })
        {
            return false;
        }
        // destroy removes the thread before it closes the handle.
        return Sp.Thread(Tid) == this;
    }

    /// <summary>Drops an error that the end of the thread or its stub caused (Go: stopErr).</summary>
    public Exception? StopErr(Exception? err)
    {
        if (err is null || Sp.Dead)
        {
            return null;
        }
        if (WinErrors.As<NtError>(err) is { } nt && (nt.Status == WinNt.StatusThreadIsTerminating || nt.Status == WinNt.StatusProcessIsTerminating))
        {
            return null;
        }
        // A thread object in the signaled state has exited.
        if (Nt.WaitForSingleObject(H, 0, out int werr) == WinNt.WaitObject0 && werr == 0)
        {
            return null;
        }
        return err;
    }

    /// <summary>Prints the state of the thread for GVX_SYSTRAP_TRACE (Go: dumpState).</summary>
    public void DumpState()
    {
        if (!Mu.TryEnter())
        {
            Console.Error.WriteLine($"systrap: watch:   thread {Tid} busy, pending events {Events.Reader.Count}");
            return;
        }
        try
        {
            if (Parked)
            {
                Console.Error.WriteLine($"systrap: watch:   thread {Tid} parked, pending events {Events.Reader.Count}");
                return;
            }
            if (Ctx is null)
            {
                Console.Error.WriteLine($"systrap: watch:   thread {Tid} is the initial thread of the stub");
                return;
            }
            if (WinNt.SuspendThread(H) is { } se)
            {
                Console.Error.WriteLine($"systrap: watch:   thread {Tid}: suspend: {se.Message}");
                return;
            }
            try
            {
                if (GetContextErr(Ctx.GprFlags()) is { } ge)
                {
                    Console.Error.WriteLine($"systrap: watch:   thread {Tid}: get context: {ge.Message}");
                    return;
                }
                ulong pc = Ctx.PC();
                byte[] around = new byte[32];
                int rerr = Nt.ReadProcessMemory(Sp.Proc, pc - 16, around, out ulong read);
                Console.Error.WriteLine($"systrap: watch:   thread {Tid} running, stepping {Stepping}, pending events {Events.Reader.Count}, pc {WinNt.Hex(pc)} sp {WinNt.Hex(Ctx.SP())}, bytes from pc-16 ({rerr}) {Convert.ToHexString(around, 0, (int)read)}");
            }
            finally
            {
                WinNt.ResumeThread(H);
            }
        }
        finally
        {
            Mu.Exit();
        }
    }
}

/// <summary>Go's time.Duration text for whole milliseconds.</summary>
internal static class GoDuration
{
    public static string FormatMs(int ms) => ms % 1000 == 0 ? $"{ms / 1000}s" : $"{ms}ms";
}
