// Port of pkg/sentry/platform/systrap/debug_windows.go: the debug object
// and its pump thread, the dispatch of debug events to the threads, the
// stop kinds and statistics, and the GVX_SYSTRAP_TRACE output.

using System.Globalization;
using System.Runtime.Versioning;
using System.Text;
using System.Threading.Channels;
using Gvx.Interop;

namespace Gvx.Sentry.Platform.Systrap.Windows;

/// <summary>The kinds of a stop of a guest thread (Go: stopKind).</summary>
public enum StopKind
{
    Trap,
    FaultRead,
    FaultWrite,
    FaultExec,
    Step,
    Other,
}

/// <summary>The trace switches, counters, and statistics of the engine (Go: debug_windows.go).</summary>
public static class WinDebugTrace
{
    private static readonly string? s_trace = Environment.GetEnvironmentVariable("GVX_SYSTRAP_TRACE");

    /// <summary>GVX_SYSTRAP_TRACE is set.</summary>
    public static readonly bool TraceEvents = !string.IsNullOrEmpty(s_trace);

    /// <summary>GVX_SYSTRAP_TRACE=2: every stop.</summary>
    public static readonly bool TraceAll = s_trace == "2";

    /// <summary>GVX_SYSTRAP_TRACE=4: sample the program counters.</summary>
    public static readonly bool TraceSample = s_trace == "4";

    /// <summary>GVX_SYSTRAP_TRACE=2, 3, or 4: a periodic dump of the state.</summary>
    public static readonly bool TraceWatch = TraceAll || s_trace == "3" || TraceSample;

    private static long s_traceLines;
    private static int s_traceMuted;

    /// <summary>Whether the trace output is muted (Go: traceMuted).</summary>
    public static bool TraceMuted
    {
        get => Volatile.Read(ref s_traceMuted) != 0;
        set => Volatile.Write(ref s_traceMuted, value ? 1 : 0);
    }

    /// <summary>The names of the stop kinds (Go: stopKindNames).</summary>
    public static readonly string[] StopKindNames = ["trap", "read fault", "write fault", "execute fault", "step", "other"];

    /// <summary>The counts and times of the stops by kind (Go: stopStats).</summary>
    public static readonly long[] StopCount = new long[6];
    public static readonly long[] StopHandleNs = new long[6];
    public static readonly long[] StopWaitNs = new long[6];

    /// <summary>The fast path counters (Go: fastTraps, fastSentrySleeps, fastStubWakes).</summary>
    public static long FastTraps;
    public static long FastSentrySleeps;
    public static long FastStubWakes;

    /// <summary>The counters of stub bring-ups (Go: bringUpStats).</summary>
    public static class BringUp
    {
        public static long Attempts;
        public static long Stubs;
        public static long Discarded;
        public static long HostNs;
        public static long WindowNs;
        public static long LoaderNs;
        public static long PagesNs;
        public static long ThreadNs;
    }

    /// <summary>Writes one line of trace output, with a bound on the count (Go: tracef).</summary>
    public static void Tracef(string line)
    {
        long limit = TraceAll ? 200000 : 400;
        if (TraceMuted || Interlocked.Increment(ref s_traceLines) > limit)
        {
            return;
        }
        Console.Error.WriteLine("systrap: " + line);
    }

    /// <summary>The kind of a stop (Go: kindOf).</summary>
    public static StopKind KindOf(in DebugEvent ev)
    {
        if (ev.State == WinNt.DbgStateSingleStep)
        {
            return StopKind.Step;
        }
        if (ev.Code is WinNt.StatusBreakpoint or WinNt.StatusIllegalInsn or WinNt.StatusPrivInsn)
        {
            return StopKind.Trap;
        }
        if (ev.Code == WinNt.StatusAccessViol && ev.Info0 == WinEngine.AvExecute)
        {
            return StopKind.FaultExec;
        }
        if (ev.Code == WinNt.StatusAccessViol && ev.Info0 == WinEngine.AvWrite)
        {
            return StopKind.FaultWrite;
        }
        if (ev.Code is WinNt.StatusAccessViol or WinNt.StatusInPageError)
        {
            return StopKind.FaultRead;
        }
        return StopKind.Other;
    }

    /// <summary>The bring-up statistics (Go: bringUpLine).</summary>
    public static string BringUpLine()
    {
        long n = Interlocked.Read(ref BringUp.Stubs), attempts = Interlocked.Read(ref BringUp.Attempts);
        if (n == 0 || attempts == 0)
        {
            return "no stub";
        }
        static string Avg(long v, long count) => (v / (double)count / 1e6).ToString("F1", CultureInfo.InvariantCulture);
        return $"{n} stubs from {attempts} attempts ({Interlocked.Read(ref BringUp.Discarded)} discarded), ms for each attempt: host {Avg(BringUp.HostNs, attempts)}, window {Avg(BringUp.WindowNs, attempts)}; ms for each stub: loader {Avg(BringUp.LoaderNs, n)}, engine pages {Avg(BringUp.PagesNs, n)}, first thread {Avg(BringUp.ThreadNs, n)}";
    }

    /// <summary>The stop statistics (Go: statsLine).</summary>
    public static string StatsLine()
    {
        var b = new StringBuilder("stops (count, ms to serve, ms from resume to stop):");
        for (int k = 0; k < 6; k++)
        {
            b.Append(CultureInfo.InvariantCulture, $" {StopKindNames[k]} {StopCount[k]} {StopHandleNs[k] / 1_000_000} {StopWaitNs[k] / 1_000_000},");
        }
        string line = b.ToString().TrimEnd(',') + $"; fast traps {FastTraps} (Sentry slept {FastSentrySleeps}, stub woken {FastStubWakes})";
        string sites = WinArch.StatsLine();
        if (sites != "")
        {
            line += "; " + sites;
        }
        return line + "; " + BringUpLine();
    }
}

/// <summary>The debug object of the platform and its pump (Go: debugger).</summary>
[SupportedOSPlatform("windows")]
internal sealed class Debugger
{
    /// <summary>The slots of the event queue of one thread (Go: eventSlots).</summary>
    public const int EventSlots = 2;

    public readonly nint Obj;
    private readonly Lock _mu = new();
    private readonly Dictionary<uint, WinStubProc> _procs = [];
    private int _stop;
    private readonly ManualResetEventSlim _done = new();
    private nint _pump;
    private readonly ManualResetEventSlim _ready = new();
    private long _foreign;

    private Debugger(nint obj) => Obj = obj;

    /// <summary>Creates the debug object and starts the pump (Go: newDebugger).</summary>
    public static Debugger New()
    {
        nint obj = WinNt.CreateDebugObject();
        var d = new Debugger(obj);
        new Thread(d.Run) { IsBackground = true, Name = "systrap-debug" }.Start();
        if (WinDebugTrace.TraceWatch)
        {
            new Thread(d.Watch) { IsBackground = true, Name = "systrap-watch" }.Start();
        }
        return d;
    }

    private void Watch()
    {
        while (!_done.Wait(3000))
        {
            DumpState();
        }
    }

    private void DumpState()
    {
        List<WinStubProc> procs = Stubs();
        Console.Error.WriteLine($"systrap: watch: {procs.Count} stub processes, {Interlocked.Read(ref _foreign)} foreign events, {WinDebugTrace.StatsLine()}");
        foreach (WinStubProc sp in procs)
        {
            List<WinThread> threads;
            lock (sp.Mu)
            {
                threads = [.. sp.Threads.Values];
            }
            Console.Error.WriteLine($"systrap: watch: pid {sp.Pid} dead {(sp.Dead ? "true" : "false")} dropped {sp.DroppedEvents} unknown {sp.UnknownThread} threads {threads.Count}");
            foreach (WinThread th in threads)
            {
                th.DumpState();
            }
        }
    }

    /// <summary>Stops the pump and closes the object (Go: close).</summary>
    public void Close()
    {
        if (Interlocked.Exchange(ref _stop, 1) != 0)
        {
            return;
        }
        _ready.Wait();
        if (_pump != 0)
        {
            Nt.AlertThread(_pump);
        }
        _done.Wait();
        if (_pump != 0)
        {
            Win32.Close(_pump);
        }
        Win32.Close(Obj);
    }

    public void Register(WinStubProc sp)
    {
        lock (_mu)
        {
            _procs[sp.Pid] = sp;
        }
    }

    public void Unregister(uint pid)
    {
        lock (_mu)
        {
            _procs.Remove(pid);
        }
    }

    public List<WinStubProc> Stubs()
    {
        lock (_mu)
        {
            return [.. _procs.Values];
        }
    }

    private WinStubProc? Lookup(uint pid)
    {
        lock (_mu)
        {
            return _procs.GetValueOrDefault(pid);
        }
    }

    // run is the pump: it waits on the debug object and dispatches each event (Go: run).
    private void Run()
    {
        try
        {
            long waitNs = 50_000_000;
            if (Nt.OpenThread(WinNt.ThreadAlert, false, Nt.CurrentThreadId(), out nint h) == 0)
            {
                _pump = h;
                waitNs = 1_000_000_000;
            }
            _ready.Set();
            byte[] rec = new byte[WinNt.DebugRecordSize];
            while (Volatile.Read(ref _stop) == 0)
            {
                bool ok;
                try
                {
                    ok = WinNt.WaitForDebugEvent(Obj, waitNs, rec);
                }
                catch (Exception e)
                {
                    FailAll(e);
                    return;
                }
                if (!ok)
                {
                    continue;
                }
                Dispatch(WinNt.ParseDebugEvent(rec));
            }
        }
        finally
        {
            _ready.Set();
            _done.Set();
        }
    }

    private void FailAll(Exception err)
    {
        foreach (WinStubProc sp in Stubs())
        {
            sp.MarkDead(WinErrors.Wrap("the debug object failed", err));
        }
    }

    // dispatch hands an event to its thread, or continues it (Go: dispatch).
    private void Dispatch(DebugEvent ev)
    {
        WinStubProc? sp = Lookup(ev.PID);
        if (sp is null)
        {
            Interlocked.Increment(ref _foreign);
            WinNt.DebugContinue(Obj, ev.PID, ev.TID, WinNt.DbgContinue);
            return;
        }
        switch (ev.State)
        {
            case WinNt.DbgStateException or WinNt.DbgStateBreakpoint or WinNt.DbgStateSingleStep:
            {
                WinThread? th = sp.Thread(ev.TID);
                if (th is null)
                {
                    Interlocked.Increment(ref sp.UnknownThread);
                    WinNt.DebugContinue(Obj, ev.PID, ev.TID, WinNt.DbgNotHandled);
                    return;
                }
                if (th.Events.Writer.TryWrite(ev))
                {
                    Interlocked.Increment(ref th.EvQueued);
                    th.WakeFast();
                }
                else
                {
                    Interlocked.Increment(ref sp.DroppedEvents);
                    WinNt.DebugContinue(Obj, ev.PID, ev.TID, WinNt.DbgContinue);
                }
                break;
            }
            case WinNt.DbgStateExitProc:
                sp.MarkDead(new Exception("the stub process exited"));
                WinNt.DebugContinue(Obj, ev.PID, ev.TID, WinNt.DbgContinue);
                break;
            default:
                WinNt.DebugContinue(Obj, ev.PID, ev.TID, WinNt.DbgContinue);
                break;
        }
    }

    /// <summary>Continues the thread of an event (Go: reply).</summary>
    public NtError? Reply(in DebugEvent ev) => WinNt.DebugContinue(Obj, ev.PID, ev.TID, WinNt.DbgContinue);

    /// <summary>A bounded queue for the events of one thread.</summary>
    public static Channel<DebugEvent> NewQueue() => Channel.CreateBounded<DebugEvent>(EventSlots);
}
