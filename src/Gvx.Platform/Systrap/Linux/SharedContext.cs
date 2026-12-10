// Port of pkg/sentry/platform/systrap: shared_context.go,
// shared_context_norace.go, context_list.go, and recordLatency of
// metrics.go. A SharedContext is the Sentry side of one ThreadContext slot
// in memory shared with the stub threads.

using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Platform.Systrap.Sysmsg;
using Gvx.Syncevent;
using EventWaiter = Gvx.Syncevent.Waiter;
using SysmsgPkg = Gvx.Sentry.Platform.Systrap.Sysmsg.Sysmsg;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>The Sentry side of a shared ThreadContext (Go: sharedContext).</summary>
internal sealed class SharedContext
{
    /// <summary>A context has new events (Go: sharedContextReady).</summary>
    public const Set EvReady = (Set)1;

    /// <summary>A new stub thread should be woken up (Go: sharedContextKicked).</summary>
    public const Set EvKicked = (Set)2;

    /// <summary>The context must be waited for in the slow path (Go: sharedContextSlowPath).</summary>
    public const Set EvSlowPath = (Set)4;

    /// <summary>The goroutine of a context must start the wait loop (Go: sharedContextDispatch).</summary>
    public const Set EvDispatch = (Set)8;

    private const long ContextPreemptTimeoutNs = 10_000_000;
    private const long ContextCheckupTimeoutNs = 5_000_000_000;
    private const long StuckContextTimeoutNs = 30_000_000_000;
    private const long HostStallThresholdNs = 1_000_000_000;

    /// <summary>The offset of the context state, the futex word, in a ThreadContext.</summary>
    private static readonly nint s_stateOffset = StateOffset();

    // Intrusive list links (Go: contextEntry).
    public SharedContext? Next;
    public SharedContext? Prev;

    /// <summary>The subprocess of the slot.</summary>
    public readonly Subprocess Subprocess;

    /// <summary>The ID of the ThreadContext slot.</summary>
    public readonly uint ContextID;

    /// <summary>The Sentry address of the ThreadContext.</summary>
    public readonly nint SharedAddr;

    /// <summary>The waiter of the task thread for dispatcher events (Go: sync).</summary>
    public readonly EventWaiter Sync = new();

    /// <summary>When the context entered the queue, in cputicks.</summary>
    public long StartWaitingTS;

    /// <summary>Whether a stub thread was kicked for this wait.</summary>
    public bool Kicked;

    /// <summary>Whether the task of the context fell asleep.</summary>
    public bool Sleeping;

    // The futex timeout of the slow path; only the task thread uses it.
    private readonly long[] _timeout = GC.AllocateArray<long>(2, pinned: true);

    public SharedContext(Subprocess s, uint contextID, nint sharedAddr)
    {
        Subprocess = s;
        ContextID = contextID;
        SharedAddr = sharedAddr;
    }

    /// <summary>The shared ThreadContext of an amd64 host.</summary>
    public ref ThreadContextAmd64 SharedAmd64 => ref HostMemory.Ref<ThreadContextAmd64>(SharedAddr);

    /// <summary>The shared ThreadContext of an arm64 host.</summary>
    public ref ThreadContextArm64 SharedArm64 => ref HostMemory.Ref<ThreadContextArm64>(SharedAddr);

    /// <summary>The fields after the registers of the shared ThreadContext.</summary>
    public ref ThreadContextTail Tail => ref HostMemory.Ref<ThreadContextTail>(SharedAddr + s_tailOffset);

    /// <summary>The FP state of the shared ThreadContext; it starts both layouts.</summary>
    public Span<byte> FPState => SharedAmd64.FPState;

    /// <summary>Initializes the shared ThreadContext (Go: ThreadContext.Init).</summary>
    public void InitShared(uint initialThreadID)
    {
        if (LinuxArch.IsArm64)
        {
            SharedArm64.Init(initialThreadID);
        }
        else
        {
            SharedAmd64.Init(initialThreadID);
        }
    }

    /// <summary>The offset of the tail in the ThreadContext of the host.</summary>
    private static readonly nint s_tailOffset = TailOffset(LinuxArch.IsArm64);

    /// <summary>The offset of the tail in the ThreadContext of an architecture.</summary>
    internal static nint TailOffset(bool arm64)
    {
        if (arm64)
        {
            var a = new ThreadContextArm64[1];
            return Unsafe.ByteOffset(ref Unsafe.As<ThreadContextArm64, byte>(ref a[0]), ref Unsafe.As<ThreadContextTail, byte>(ref a[0].Tail));
        }
        var tc = new ThreadContextAmd64[1];
        return Unsafe.ByteOffset(ref Unsafe.As<ThreadContextAmd64, byte>(ref tc[0]), ref Unsafe.As<ThreadContextTail, byte>(ref tc[0].Tail));
    }

    private static nint StateOffset()
    {
        var t = new ThreadContextTail[1];
        return TailOffset(LinuxArch.IsArm64) + Unsafe.ByteOffset(ref Unsafe.As<ThreadContextTail, byte>(ref t[0]), ref Unsafe.As<ContextState, byte>(ref t[0].State));
    }

    public override string ToString() => ContextID.ToString(System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>Releases the slot (Go: release). Null receivers are no-ops.</summary>
    public void Release()
    {
        if (!Sleeping)
        {
            Subprocess.DecAwakeContexts();
        }
        Subprocess.ThreadContextPool.Put(ContextID);
        Subprocess.DecRef(Subprocess.ReleaseAction);
    }

    /// <summary>Whether the context belongs to s (Go: isActiveInSubprocess).</summary>
    public static bool IsActiveInSubprocess(SharedContext? sc, Subprocess s) => sc is not null && sc.Subprocess == s;

    /// <summary>
    /// Marks the context interrupted and signals the stub thread that runs
    /// it (Go: interruptStub).
    /// </summary>
    public Errno InterruptStub(out StubThread? thread)
    {
        thread = null;
        Subprocess s = Subprocess;
        // DestroyIdle unmaps the slot after taking aliveMu for writing, so a
        // late interrupt never writes to an unmapped slot.
        s.AliveMu.RLock();
        try
        {
            if (s.Dead)
            {
                return SystrapErr.DeadSubprocess;
            }
            // Mark the context, so the next executor does not start it.
            Interlocked.Exchange(ref Tail.Interrupt, 1);
            // Read ThreadID once: the guest can write shared memory.
            uint threadID = Volatile.Read(ref Tail.ThreadID);
            if (threadID == Subprocess.InvalidThreadID)
            {
                return SystrapErr.NoStubThread;
            }
            s.SysmsgThreadsMu.RLock();
            try
            {
                if (!s.SysmsgThreads.TryGetValue(threadID, out SysmsgThread? st))
                {
                    // Garbage or an unknown thread; marking is all we can do.
                    return SystrapErr.NoStubThread;
                }
                StubThread t = st.Thread;
                Errno e = HostErrnoOf(PtraceHost.Tgkill(t.Tgid, t.Tid, (int)Platform.SignalInterrupt.Value));
                thread = t;
                if (e == Errno.NOERRNO)
                {
                    return Errno.NOERRNO;
                }
                if (e == Errno.ESRCH)
                {
                    return SystrapErr.StubThreadGone;
                }
                throw new InvalidOperationException($"failed to interrupt the child process {t.Tid}: {e.Message()}");
            }
            finally
            {
                s.SysmsgThreadsMu.RUnlock();
            }
        }
        finally
        {
            s.AliveMu.RUnlock();
        }
    }

    private static Errno HostErrnoOf(long r) => Gvx.Host.HostErrno.FromResult(r);

    /// <summary>Interrupts the context (Go: NotifyInterrupt).</summary>
    public void NotifyInterrupt()
    {
        Errno e = InterruptStub(out StubThread? t);
        if (e == SystrapErr.StubThreadGone)
        {
            Subprocess.SyscallThread!.Thread.Warningf($"Cannot interrupt stub thread [{t!.Tgid,4}:{t.Tid,4}] as it no longer exists; killing syscall thread.");
            Subprocess.Kill();
        }
    }

    public ContextState State() => Tail.GetState();

    public void SetState(ContextState state) => Tail.SetState(state);

    public void SetInterrupt() => Volatile.Write(ref Tail.Interrupt, 1);

    public void ClearInterrupt() => Volatile.Write(ref Tail.Interrupt, 0);

    public void SetFPStateChanged() => Volatile.Write(ref SharedAmd64.FPStateChanged, 1) /* the same offset in both layouts */;

    public uint ThreadID() => Volatile.Read(ref Tail.ThreadID);

    /// <summary>Turns on the polling mode of the Sentry; call it before queueing (Go: enableSentryFastPath).</summary>
    public void EnableSentryFastPath() => Volatile.Write(ref Tail.SentryFastPath, 1);

    /// <summary>Turns off the polling mode of the Sentry (Go: disableSentryFastPath).</summary>
    public void DisableSentryFastPath() => Volatile.Write(ref Tail.SentryFastPath, 0);

    /// <summary>Whether a stub thread picked the context up (Go: isAcked).</summary>
    public bool IsAcked() => Volatile.Read(ref Tail.AckedTime) != 0;

    /// <summary>The ticks between queueing and the pickup by a stub thread (Go: getAckedTimeDiff).</summary>
    private ulong GetAckedTimeDiff()
    {
        ulong ackedAt = Volatile.Read(ref Tail.AckedTime);
        if (ackedAt < (ulong)StartWaitingTS)
        {
            Log.Infof($"likely memory tampering detected: found a condition where ackedAt ({ackedAt}) < startWaitingTS ({(ulong)StartWaitingTS})");
            return 0;
        }
        return ackedAt - (ulong)StartWaitingTS;
    }

    /// <summary>The ticks since a stub thread changed the state (Go: getStateChangedTimeDiff).</summary>
    private ulong GetStateChangedTimeDiff()
    {
        ulong changedAt = Volatile.Read(ref Tail.StateChangedTime);
        ulong now = (ulong)LinuxStub.Cputicks();
        if (now < changedAt)
        {
            Log.Infof($"likely memory tampering detected: found a condition where now ({now}) < changedAt ({changedAt})");
            return 0;
        }
        return now - changedAt;
    }

    public void ResetLatencyMeasures()
    {
        Volatile.Write(ref Tail.AckedTime, 0);
        Volatile.Write(ref Tail.StateChangedTime, 0);
    }

    /// <summary>Records the latencies of both switches (Go: recordLatency).</summary>
    public void RecordLatency()
    {
        ulong sentryBound = GetStateChangedTimeDiff();
        if (sentryBound != 0)
        {
            FastPath.SentryBound.Record(sentryBound);
        }
        ulong stubBound = GetAckedTimeDiff();
        if (stubBound != 0)
        {
            FastPath.StubBound.Record(stubBound);
        }
    }

    /// <summary>Waits in the futex until the state leaves state (Go: sleepOnState).</summary>
    public Errno SleepOnState(ContextState state)
    {
        Errno e = SleepOnStateWithTimeout(state, StuckContextTimeoutNs, ContextCheckupTimeoutNs);
        if (e == SystrapErr.StuckContext)
        {
            Log.TracebackAll($"Systrap context is stuck; killing its subprocess. ThreadContext: {this}");
            Subprocess.Kill();
            return SystrapErr.DeadSubprocess;
        }
        if (e == SystrapErr.StubThreadGone || e == SystrapErr.NoStubThread)
        {
            Log.Warningf($"Stub thread no longer exists; killing subprocess. ThreadContext: {this}");
            Subprocess.Kill();
            return SystrapErr.DeadSubprocess;
        }
        return e;
    }

    private void SetTimeout(long ns)
    {
        _timeout[0] = ns / 1_000_000_000;
        _timeout[1] = ns % 1_000_000_000;
    }

    /// <summary>Go: sleepOnStateWithTimeout.</summary>
    internal Errno SleepOnStateWithTimeout(ContextState state, long stuckTimeoutNs, long checkupTimeoutNs)
    {
        long sleep = ContextPreemptTimeoutNs;
        SetTimeout(sleep);
        nuint timeoutAddr = (nuint)Marshal.UnsafeAddrOfPinnedArrayElement(_timeout, 0);
        nuint stateAddr = (nuint)(SharedAddr + s_stateOffset);
        int interruptsSent = 0;
        long now = 0, deadline = 0;
        while (State() == state)
        {
            if (Subprocess.Dead)
            {
                return SystrapErr.DeadSubprocess;
            }
            Errno errno = SysmsgPkg.SleepOnState(stateAddr, state, timeoutAddr);
            if (errno == Errno.NOERRNO && State() != state)
            {
                return Errno.NOERRNO;
            }
            if (errno != Errno.NOERRNO && errno != Errno.ETIMEDOUT)
            {
                throw new InvalidOperationException($"error waiting for state: {errno.Message()}");
            }
            // The clock is read only on wakeups that do not end the wait, so
            // the stuck timeout starts at the first one.
            long prev = now;
            now = Stopwatch.GetTimestamp();
            if (prev == 0)
            {
                deadline = now + NsToTicks(stuckTimeoutNs);
            }
            else if (TicksToNs(now - prev) - sleep is var stall && stall > HostStallThresholdNs)
            {
                // Give the stub threads a checkup interval once the sandbox runs again.
                deadline += NsToTicks(stall);
                long checkupDeadline = now + NsToTicks(checkupTimeoutNs);
                if (checkupDeadline > deadline)
                {
                    deadline = checkupDeadline;
                }
            }
            if (errno == Errno.NOERRNO)
            {
                continue;
            }
            if (!Subprocess.Alive())
            {
                return SystrapErr.DeadSubprocess;
            }
            if (interruptsSent > 0 && now > deadline)
            {
                // The context can recover between the timeout and here.
                return State() != state ? Errno.NOERRNO : SystrapErr.StuckContext;
            }
            if (!IsAcked() || Subprocess.ContextQueue!.IsEmpty())
            {
                continue;
            }
            Errno ie = InterruptStub(out _);
            if (ie != Errno.NOERRNO)
            {
                return State() != state ? Errno.NOERRNO : ie;
            }
            if (interruptsSent == 0)
            {
                long checkupDeadline = now + NsToTicks(checkupTimeoutNs);
                if (checkupDeadline > deadline)
                {
                    deadline = checkupDeadline;
                }
                sleep = checkupTimeoutNs;
                SetTimeout(sleep);
            }
            interruptsSent++;
        }
        return Errno.NOERRNO;
    }

    private static long NsToTicks(long ns) => (long)((double)ns * Stopwatch.Frequency / 1e9);

    private static long TicksToNs(long ticks) => (long)((double)ticks * 1e9 / Stopwatch.Frequency);
}

/// <summary>An intrusive list of shared contexts (Go: contextList).</summary>
internal struct ContextList
{
    public SharedContext? Head;
    public SharedContext? Tail;

    public readonly bool Empty() => Head is null;

    public readonly SharedContext? Front() => Head;

    public void PushBack(SharedContext e)
    {
        e.Next = null;
        e.Prev = Tail;
        if (Tail is not null)
        {
            Tail.Next = e;
        }
        else
        {
            Head = e;
        }
        Tail = e;
    }

    /// <summary>Inserts m at the end of this list and empties m.</summary>
    public void PushBackList(ref ContextList m)
    {
        if (Head is null)
        {
            Head = m.Head;
            Tail = m.Tail;
        }
        else if (m.Head is not null)
        {
            Tail!.Next = m.Head;
            m.Head.Prev = Tail;
            Tail = m.Tail;
        }
        m.Head = null;
        m.Tail = null;
    }

    public void Remove(SharedContext e)
    {
        SharedContext? prev = e.Prev;
        SharedContext? next = e.Next;
        if (prev is not null)
        {
            prev.Next = next;
        }
        else if (Head == e)
        {
            Head = next;
        }
        if (next is not null)
        {
            next.Prev = prev;
        }
        else if (Tail == e)
        {
            Tail = prev;
        }
        e.Next = null;
        e.Prev = null;
    }
}

/// <summary>
/// Polls the states of waiting contexts on behalf of their task threads
/// (Go: fastPathDispatcher). One task thread at a time runs the loop.
/// </summary>
internal static class Dispatcher
{
    /// <summary>
    /// The deep sleep timeout in nanoseconds (Go: deepSleepTimeoutNS). Stub
    /// threads and the dispatcher stop polling after two of them.
    /// </summary>
    public const ulong DeepSleepTimeoutNS = 20000;

    /// <summary>The handshake timeout in nanoseconds (Go: handshakeTimeoutNS).</summary>
    public const ulong HandshakeTimeoutNS = 500;

    /// <summary>The deep sleep timeout in cputicks (Go: deepSleepTimeout).</summary>
    public static ulong DeepSleepTimeout;

    /// <summary>The handshake timeout in cputicks (Go: handshakeTimeout).</summary>
    public static ulong HandshakeTimeout;

    // The loop's list; only the loop uses it.
    private static ContextList s_list;

    private static readonly Lock s_mu = new();

    // The number of contexts in the queue; guarded by s_mu.
    private static int s_nr;

    // New contexts not yet in s_list; guarded by s_mu.
    private static ContextList s_entrants;

    /// <summary>Converts the timeouts into cputicks units (Go: initSleepTimeouts).</summary>
    public static void InitSleepTimeouts()
    {
        // cputicksFreq is never zero.
        ulong freq = LinuxStub.CputicksFreq();
        const ulong nsPerSec = 1000000000;
        DeepSleepTimeout = Math.Max(1, freq * DeepSleepTimeoutNS / nsPerSec);
        HandshakeTimeout = Math.Max(1, freq * HandshakeTimeoutNS / nsPerSec);
    }

    /// <summary>Processes the queued contexts until target is done (Go: loop).</summary>
    private static void Loop(SharedContext target)
    {
        bool done = false;
        int processed = 0;
        bool firstTimeout = false;
        bool slowPath = false;
        long startedSpinning = LinuxStub.Cputicks();
        while (true)
        {
            SharedContext? ctx;
            lock (s_mu)
            {
                s_nr -= processed;
                s_list.PushBackList(ref s_entrants);
                ctx = s_list.Front();
            }

            if (done)
            {
                if (ctx is not null)
                {
                    // Wake the next task thread to run the loop.
                    ctx.Sync.Receiver().Notify(SharedContext.EvDispatch);
                }
                break;
            }

            slowPath = !FastPath.State.SentryFastPath() || slowPath;
            processed = 0;
            long now = LinuxStub.Cputicks();
            SharedContext? next;
            for (ctx = s_list.Front(); ctx is not null; ctx = next)
            {
                next = ctx.Next;
                Set ev = SharedContext.EvReady;
                if (ctx.State() == ContextState.None)
                {
                    if (slowPath)
                    {
                        ev = SharedContext.EvSlowPath;
                    }
                    else if (!ctx.Kicked && (ulong)(now - ctx.StartWaitingTS) > HandshakeTimeout)
                    {
                        if (ctx.IsAcked())
                        {
                            ctx.Kicked = true;
                            continue;
                        }
                        ev = SharedContext.EvKicked;
                    }
                    else
                    {
                        continue;
                    }
                }
                processed++;
                s_list.Remove(ctx);
                if (ctx == target)
                {
                    done = true;
                }
                ctx.Sync.Receiver().Notify(ev);
            }

            if (processed != 0)
            {
                startedSpinning = now;
                firstTimeout = false;
            }
            else
            {
                FastPath.State.UsedSentryFastPath = true;
            }
            // A dispatcher that spun too long goes to sleep.
            if ((ulong)(now - startedSpinning) > DeepSleepTimeout)
            {
                slowPath = firstTimeout;
                firstTimeout = true;
            }

            // Go yields the goroutine (sync.Goyield), which costs no system
            // call; a spin hint is the cheap equivalent for a thread.
            Thread.SpinWait(1);
        }
    }

    /// <summary>Waits for an event of ctx, running the loop when it is this thread's turn (Go: waitFor).</summary>
    public static Set WaitFor(SharedContext ctx)
    {
        Set events = Set.NoEvents;
        lock (s_mu)
        {
            s_entrants.PushBack(ctx);
            s_nr++;
            if (s_nr == 1)
            {
                events = SharedContext.EvDispatch;
            }
        }
        while (true)
        {
            if ((events & SharedContext.EvDispatch) != 0)
            {
                ctx.Sync.Ack(SharedContext.EvDispatch);
                Loop(ctx);
            }
            // The running dispatcher spins for every queued context, so a
            // waiting thread blocks at once, as Go parks the goroutine.
            // Spinning here too took CPU time from the stub threads.
            events = ctx.Sync.WaitAndAckAll(spin: false);
            if ((events & SharedContext.EvDispatch) == 0)
            {
                break;
            }
        }
        return events;
    }
}
