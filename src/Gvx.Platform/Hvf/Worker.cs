// Port of pkg/sentry/platform/hvf/worker_darwin.go: the vCPU workers.
//
// Hypervisor.framework binds a vCPU to the thread that creates it, so every
// vCPU has a dedicated thread, a worker. A Switch borrows an idle worker,
// hands it the request, and waits. The hand-off spins briefly before it parks,
// because a parked thread wakes in about 15 microseconds and a guest system
// call costs a few. Spinning ends after a bounded budget.

using Gvx.Abi;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Platform.Hvcommon;
using Gvx.Sync;
using Arm64Context = Gvx.Sentry.Arch.Arm64.Context64;
using TaskContext = Gvx.IContext;

namespace Gvx.Sentry.Platform.Hvf;

public static partial class Hvf
{
    internal const long WorkerSpinNs = 40_000;
    internal const long WorkerColdSpinNs = 4_000;
    internal const long CallerSpinNs = 40_000;
    internal const long CallerColdSpinNs = 4_000;
    internal const long HandoffBurstWindowNs = 250_000;
    internal const int HandoffBurstThreshold = 16;
    internal const long HandoffYieldIntervalNs = 1_000_000;
    internal const long HandoffPolicyRefreshNs = 10_000_000;

    /// <summary>Converts a short spin budget into counter ticks (spinTicks).</summary>
    internal static ulong SpinTicks(long d, ulong freqHz)
    {
        if (d <= 0 || freqHz == 0)
        {
            return 0;
        }
        UInt128 prod = (UInt128)(ulong)d * freqHz;
        if ((ulong)(prod >> 64) >= 1_000_000_000UL)
        {
            return ulong.MaxValue;
        }
        ulong ticks = (ulong)(prod / 1_000_000_000UL);
        return Math.Max(ticks, 1);
    }

    /// <summary>
    /// The budgets in counter ticks for a runtime with procs processors
    /// (newHandoffPolicy). One processor never runs both sides at once, so
    /// it gets no spin budget.
    /// </summary>
    internal static HandoffPolicy NewHandoffPolicy(ulong freqHz, int procs)
    {
        HandoffPolicy p = new()
        {
            BurstWindow = SpinTicks(HandoffBurstWindowNs, freqHz),
            YieldInterval = SpinTicks(HandoffYieldIntervalNs, freqHz),
        };
        if (procs < 2)
        {
            return p;
        }
        p.WorkerSpin = SpinTicks(WorkerSpinNs, freqHz);
        p.WorkerCold = SpinTicks(WorkerColdSpinNs, freqHz);
        p.CallerSpin = SpinTicks(CallerSpinNs, freqHz);
        p.CallerCold = SpinTicks(CallerColdSpinNs, freqHz);
        return p;
    }

    private static readonly Lazy<(HandoffPolicy Spin, HandoffPolicy Park, ulong Refresh)> s_policies = new(() =>
    {
        ulong f = HvCounters.CounterFreq();
        return (NewHandoffPolicy(f, 2), NewHandoffPolicy(f, 1), SpinTicks(HandoffPolicyRefreshNs, f));
    });

    private static HandoffPolicy? s_active;
    private static long s_policyChecked;

    internal static HandoffPolicy HandoffPolicyFor(int procs) => procs < 2 ? s_policies.Value.Park : s_policies.Value.Spin;

    /// <summary>The active policy; GOMAXPROCS becomes the processor count of the process.</summary>
    internal static HandoffPolicy ActivePolicy() =>
        Volatile.Read(ref s_active) ?? Interlocked.CompareExchange(ref s_active, HandoffPolicyFor(Environment.ProcessorCount), null) ?? s_active!;

    /// <summary>Follows a change of the processor count once per refresh interval (refreshHandoffPolicy).</summary>
    internal static void RefreshHandoffPolicy(ulong now)
    {
        long last = Interlocked.Read(ref s_policyChecked);
        if (now <= (ulong)last || now - (ulong)last < s_policies.Value.Refresh ||
            Interlocked.CompareExchange(ref s_policyChecked, (long)now, last) != last)
        {
            return;
        }
        HandoffPolicy p = HandoffPolicyFor(Environment.ProcessorCount);
        if (ActivePolicy() != p)
        {
            Volatile.Write(ref s_active, p);
        }
    }
}

/// <summary>The spin budgets in counter ticks (handoffPolicy).</summary>
internal sealed record HandoffPolicy
{
    public ulong WorkerSpin;
    public ulong WorkerCold;
    public ulong CallerSpin;
    public ulong CallerCold;
    public ulong BurstWindow;

    /// <summary>The longest time a hot side keeps its processor without a yield; zero never yields.</summary>
    public ulong YieldInterval;
}

/// <summary>One Switch call carried to a worker and its result (switchReq). A Context reuses one.</summary>
internal sealed class SwitchReq
{
    internal TaskContext? Ctx;
    internal IMemoryManager? MM;
    internal HvfContext? C;
    internal HvfAddressSpace? As;
    internal Arm64Context? AC;

    internal SignalInfo? Info;
    internal AccessType At;
    internal Exception? Err;

    private int _done;
    private int _parked;
    internal byte BurstStreak;
    internal ulong LastDoneTick;
    internal ulong HotSince;
    internal readonly Notification Wake = new();

    internal bool Done
    {
        get => Volatile.Read(ref _done) != 0;
        set => Volatile.Write(ref _done, value ? 1 : 0);
    }

    private bool SpinWaitDoneFrom(ulong start, ulong budget)
    {
        if (budget == 0)
        {
            return Done;
        }
        for (int i = 1; ; i++)
        {
            if (Done)
            {
                return true;
            }
            HvCounters.Yield();
            if ((i & 63) == 0 && HvCounters.SystemCounter() - start >= budget)
            {
                return false;
            }
        }
    }

    private void Park()
    {
        Volatile.Write(ref _parked, 1);
        while (!Done)
        {
            Wake.Receive();
        }
        Volatile.Write(ref _parked, 0);
    }

    private void Promote()
    {
        if (BurstStreak < Hvf.HandoffBurstThreshold)
        {
            BurstStreak++;
        }
    }

    /// <summary>Waits for the worker to finish the request (await).</summary>
    internal void Await(bool wokeWorker) => AwaitWith(wokeWorker, Hvf.ActivePolicy());

    internal void AwaitWith(bool wokeWorker, HandoffPolicy p)
    {
        ulong now = HvCounters.SystemCounter();
        Hvf.RefreshHandoffPolicy(now);
        if (BurstStreak > 0 && now - LastDoneTick > p.BurstWindow)
        {
            BurstStreak = 0;
        }
        bool hot = BurstStreak >= Hvf.HandoffBurstThreshold;
        if (!hot)
        {
            HotSince = now;
        }
        if (wokeWorker && !hot)
        {
            if (Done)
            {
                Promote();
                LastDoneTick = now;
                return;
            }
            Park();
            ulong end = HvCounters.SystemCounter();
            if (end - now <= p.BurstWindow)
            {
                Promote();
            }
            else
            {
                BurstStreak = 0;
            }
            LastDoneTick = end;
            HotSince = end;
            return;
        }
        ulong budget = p.CallerCold;
        if (hot)
        {
            budget = p.CallerSpin;
            if (wokeWorker || (p.YieldInterval != 0 && now - HotSince >= p.YieldInterval))
            {
                HotSince = now;
                Thread.Yield();
            }
        }
        if (SpinWaitDoneFrom(now, budget))
        {
            Promote();
            LastDoneTick = now;
            return;
        }
        ulong parkStart = HvCounters.SystemCounter();
        Park();
        ulong fin = HvCounters.SystemCounter();
        if (fin - parkStart <= p.BurstWindow)
        {
            Promote();
        }
        else
        {
            BurstStreak = 0;
        }
        LastDoneTick = fin;
        HotSince = fin;
    }

    /// <summary>Publishes the result (finish).</summary>
    internal void Finish()
    {
        Done = true;
        if (Volatile.Read(ref _parked) != 0)
        {
            Wake.Notify();
        }
    }
}

/// <summary>The per-Context backend state (contextHW).</summary>
internal sealed class ContextHW
{
    private VcpuWorker? _worker;

    /// <summary>The sticky worker hint, owned by the thread that runs Switch.</summary>
    internal VcpuWorker? LastWorker;

    /// <summary>Wakes a Switch that waits for a free worker.</summary>
    internal readonly Notification WaitIntr = new();

    internal readonly SwitchReq Req = new();

    internal VcpuWorker? Worker
    {
        get => Volatile.Read(ref _worker);
        set => Volatile.Write(ref _worker, value);
    }

    /// <summary>Forces the worker that runs the Context out of the guest and wakes a waiting Switch (cancel).</summary>
    internal void Cancel()
    {
        Worker?.Cancel();
        WaitIntr.Notify();
    }
}

/// <summary>A grant of a worker to a waiting Switch (workerGrant).</summary>
internal readonly record struct WorkerGrant(VcpuWorker? W, Exception? Err, bool Retry);

/// <summary>One waiter of the pool (workerWaiter).</summary>
internal sealed class WorkerWaiter(ulong ptID)
{
    internal readonly ulong PtID = ptID;
    internal readonly Notification Ch = new();
    internal WorkerGrant Grant;

    internal void Send(WorkerGrant g)
    {
        Grant = g;
        Ch.Notify();
    }
}

/// <summary>The vCPU workers of a VM (workerPool).</summary>
internal sealed class WorkerPool
{
    internal VmState? VM;
    internal int Max;

    /// <summary>The worker of each CommPage slot; readers need no lock.</summary>
    internal readonly VcpuWorker?[] Slots = new VcpuWorker?[Hvf.KernelCommPages];

    private long _fence;
    private int _stopping;
    private int _waiterCount;
    private int _highSlot;

    private readonly Lock _mu = new();
    private List<int> _freeSlots = [];
    private int _started;
    private int _starting;
    private bool _clamped;
    private int _limit;
    private List<WorkerWaiter>? _waiters;
    private readonly List<Exception> _errs = [];
    private readonly CountdownEvent _wg = new(1);

    /// <summary>Overrides worker creation in unit tests (startFn).</summary>
    internal Func<int, (VcpuWorker? W, Exception? Err)>? StartFn;

    internal bool Stopping => Volatile.Read(ref _stopping) != 0;

    internal int WaiterCount => Volatile.Read(ref _waiterCount);

    internal void Init(VmState vm, int max)
    {
        VM = vm;
        Max = max;
        _limit = max;
        for (int i = max - 1; i >= 0; i--)
        {
            _freeSlots.Add(i);
        }
    }

    internal void Record(Exception err)
    {
        lock (_mu)
        {
            _errs.Add(err);
        }
    }

    private void RaiseHighSlot(int slot)
    {
        int want = slot + 1;
        while (true)
        {
            int cur = Volatile.Read(ref _highSlot);
            if (cur >= want || Interlocked.CompareExchange(ref _highSlot, want, cur) == cur)
            {
                return;
            }
        }
    }

    /// <summary>Claims an idle worker without the lock, preferring one that last ran ptID, else the least recently used (tryClaimForPT).</summary>
    internal VcpuWorker? TryClaimForPT(ulong ptID)
    {
        int n = Volatile.Read(ref _highSlot);
        VcpuWorker? fallback = null;
        ulong fallbackUse = 0;
        for (int i = 0; i < n; i++)
        {
            VcpuWorker? w = Volatile.Read(ref Slots[i]);
            if (w is null || w.Busy)
            {
                continue;
            }
            if (w.LastPT == ptID)
            {
                if (w.TryClaim())
                {
                    return w;
                }
                continue;
            }
            ulong use = w.LastUse;
            if (fallback is null || use < fallbackUse)
            {
                fallback = w;
                fallbackUse = use;
            }
        }
        if (fallback is null)
        {
            return null;
        }
        if (fallback.TryClaim())
        {
            return fallback;
        }
        for (int i = 0; i < n; i++)
        {
            VcpuWorker? w = Volatile.Read(ref Slots[i]);
            if (w is not null && !w.Busy && w.TryClaim())
            {
                return w;
            }
        }
        return null;
    }

    /// <summary>Tries the Context's sticky worker first (tryClaimFast).</summary>
    internal VcpuWorker? TryClaimFast(HvfContext c, ulong ptID)
    {
        VcpuWorker? w = c.HW.LastWorker;
        if (w is not null && !w.Busy && w.LastPT == ptID && w.TryClaim())
        {
            return w;
        }
        return TryClaimForPT(ptID);
    }

    /// <summary>Hands idle workers to waiters in FIFO order; the caller holds the lock (drainWaitersLocked).</summary>
    private void DrainWaitersLocked()
    {
        while (_waiters is { Count: > 0 } && !Stopping)
        {
            VcpuWorker? w = TryClaimForPT(_waiters[0].PtID);
            if (w is null)
            {
                return;
            }
            WorkerWaiter waiter = PopWaiterLocked();
            waiter.Send(new WorkerGrant(w, null, false));
        }
    }

    private WorkerWaiter PopWaiterLocked()
    {
        WorkerWaiter waiter = _waiters![0];
        _waiters.RemoveAt(0);
        if (_waiters.Count == 0)
        {
            _waiters = null;
        }
        Interlocked.Decrement(ref _waiterCount);
        return waiter;
    }

    private void WakeWaiters()
    {
        lock (_mu)
        {
            DrainWaitersLocked();
        }
    }

    /// <summary>
    /// Returns an idle worker, starting one while slots remain or waiting in
    /// FIFO order (acquire). An interrupt returns ErrInterruptedWait.
    /// </summary>
    internal Exception? Acquire(HvfContext c, ulong ptID, out VcpuWorker? wOut)
    {
        wOut = null;
        while (true)
        {
            if (Stopping)
            {
                return Hvf.ErrPlatformClosed;
            }
            // The lock-free fast path when no waiters are queued.
            if (WaiterCount == 0 && TryClaimFast(c, ptID) is { } fw)
            {
                if (Stopping)
                {
                    fw.Unclaim();
                    return Hvf.ErrPlatformClosed;
                }
                wOut = fw;
                return null;
            }

            _mu.Enter();
            if (Stopping)
            {
                _mu.Exit();
                return Hvf.ErrPlatformClosed;
            }
            DrainWaitersLocked();
            if (_waiters is null && TryClaimFast(c, ptID) is { } lw)
            {
                _mu.Exit();
                wOut = lw;
                return null;
            }
            if (_freeSlots.Count > 0)
            {
                int slot = _freeSlots[^1];
                _freeSlots.RemoveAt(_freeSlots.Count - 1);
                // Register the worker before the lock ends: stop waits for it,
                // so the VM cannot disappear under hv_vcpu_create.
                _starting++;
                _wg.AddCount();
                _mu.Exit();
                (VcpuWorker? w, Exception? err) = StartFn is { } sf ? sf(slot) : Start(slot);
                if (err is null)
                {
                    if (RegisterStarted(slot, w!) is { } regErr)
                    {
                        return regErr;
                    }
                    wOut = w;
                    return null;
                }
                _mu.Enter();
                _starting--;
                if (Hvf.HvCode(err, out uint code) && code == Hvf.HvErrNoRes && (_started > 0 || _starting > 0))
                {
                    // The framework refused another vCPU while other workers
                    // exist or start. Stop creating and wait for a release.
                    _freeSlots = [];
                    _clamped = true;
                    if (_started > 0)
                    {
                        _limit = _started;
                    }
                    _mu.Exit();
                    continue;
                }
                _freeSlots.Add(slot);
                if (_started == 0 && _starting == 0 && _waiters is not null)
                {
                    // No workers exist or start, so fail the parked waiters.
                    foreach (WorkerWaiter waiter in _waiters)
                    {
                        waiter.Send(new WorkerGrant(null, err, false));
                    }
                    _waiters = null;
                    Volatile.Write(ref _waiterCount, 0);
                }
                else if (_waiters is not null && !Stopping)
                {
                    // Wake one waiter so it can retry the returned slot.
                    PopWaiterLocked().Send(new WorkerGrant(null, null, true));
                }
                _mu.Exit();
                return err;
            }
            if (_started == 0 && _starting == 0)
            {
                _mu.Exit();
                return Hvf.ErrPlatformClosed;
            }
            WorkerWaiter ww = new(ptID);
            (_waiters ??= []).Add(ww);
            Interlocked.Increment(ref _waiterCount);
            // A Dekker re-scan paired with Release's busy swap and count read.
            DrainWaitersLocked();
            _mu.Exit();

            if (Notification.ReceiveAny(ww.Ch, c.HW.WaitIntr, -1) == 0)
            {
                WorkerGrant g = ww.Grant;
                if (g.Retry)
                {
                    continue;
                }
                if (g.Err is not null)
                {
                    return g.Err;
                }
                if (g.W is null)
                {
                    return Hvf.ErrPlatformClosed;
                }
                wOut = g.W;
                return null;
            }
            if (CancelWait(ww))
            {
                if (c.ConsumeInterrupt())
                {
                    return Hvf.ErrInterruptedWait;
                }
                continue; // A stale wake token: wait again.
            }
            // A grant arrived before the cancel: honor it.
            ww.Ch.Receive();
            WorkerGrant g2 = ww.Grant;
            if (g2.Retry)
            {
                if (c.ConsumeInterrupt())
                {
                    return Hvf.ErrInterruptedWait;
                }
                continue;
            }
            if (g2.Err is not null)
            {
                return g2.Err;
            }
            if (g2.W is not null)
            {
                wOut = g2.W;
                return null;
            }
            return Hvf.ErrPlatformClosed;
        }
    }

    /// <summary>Removes a waiter; false when release or stop already removed it (cancelWait).</summary>
    private bool CancelWait(WorkerWaiter ww)
    {
        lock (_mu)
        {
            if (_waiters is null)
            {
                return false;
            }
            int i = _waiters.IndexOf(ww);
            if (i < 0)
            {
                return false;
            }
            _waiters.RemoveAt(i);
            if (_waiters.Count == 0)
            {
                _waiters = null;
            }
            Interlocked.Decrement(ref _waiterCount);
            return true;
        }
    }

    /// <summary>Returns a worker to idle and wakes the oldest waiter (release).</summary>
    internal void Release(VcpuWorker w, ulong ptID)
    {
        w.LastPT = ptID;
        w.LastUse = HvCounters.SystemCounter();
        w.Unclaim();
        if (WaiterCount > 0 && !Stopping)
        {
            WakeWaiters();
        }
    }

    /// <summary>Publishes a started busy worker into slot (registerStarted).</summary>
    internal Exception? RegisterStarted(int slot, VcpuWorker w)
    {
        Volatile.Write(ref Slots[slot], w);
        RaiseHighSlot(slot);
        bool stopping;
        lock (_mu)
        {
            _starting--;
            _started++;
            if (_clamped || _limit < _started)
            {
                _limit = _started;
            }
            stopping = Stopping;
        }
        if (stopping)
        {
            // Stop scanned the slots before this worker appeared.
            w.Quit = true;
            w.Poke();
            return Hvf.ErrPlatformClosed;
        }
        return null;
    }

    /// <summary>Creates a worker and its vCPU on a new thread (start).</summary>
    private (VcpuWorker?, Exception?) Start(int slot)
    {
        VcpuWorker w = new(VM!, slot, VM!.Kernel.Comm[slot]);
        w.TryClaim();
        if (VcpuWorker.StartThread(w, this) is { } err)
        {
            return (null, err);
        }
        return (w, null);
    }

    /// <summary>Marks a worker thread as finished (wg.Done).</summary>
    internal void WorkerDone() => _wg.Signal();

    /// <summary>Ends every worker and waits until each destroyed its vCPU (stop).</summary>
    internal Exception? Stop()
    {
        lock (_mu)
        {
            Volatile.Write(ref _stopping, 1);
            if (_waiters is not null)
            {
                foreach (WorkerWaiter waiter in _waiters)
                {
                    waiter.Send(new WorkerGrant(null, Hvf.ErrPlatformClosed, false));
                }
            }
            _waiters = null;
            Volatile.Write(ref _waiterCount, 0);
        }
        for (int i = 0; i < Max; i++)
        {
            if (Volatile.Read(ref Slots[i]) is { } w)
            {
                w.Quit = true;
                w.Cancel();
                w.Poke();
            }
        }
        _wg.Signal();
        _wg.Wait();
        lock (_mu)
        {
            return ErrorChain.Join([.. _errs]);
        }
    }

    /// <summary>Stops every vCPU that runs pt with an older translation (quiesce).</summary>
    internal void Quiesce(Stage1Tables pt)
    {
        ulong target = pt.TlbGen;
        for (int i = 0; i < Max; i++)
        {
            Volatile.Read(ref Slots[i])?.Quiesce(pt, target);
        }
    }

    /// <summary>
    /// Returns after every vCPU that runs guest code has left the guest once
    /// (memoryBarrier). The order comes from the atomics around hv_vcpu_run.
    /// </summary>
    internal void MemoryBarrier()
    {
        Interlocked.Increment(ref _fence);
        List<(VcpuWorker W, ulong Exits)> waits = [];
        for (int i = 0; i < Max; i++)
        {
            VcpuWorker? w = Volatile.Read(ref Slots[i]);
            if (w is null)
            {
                continue;
            }
            ulong exits = w.Exits;
            if (!w.InGuest)
            {
                continue;
            }
            w.Cancel();
            waits.Add((w, exits));
        }
        foreach ((VcpuWorker w, ulong exits) in waits)
        {
            w.AwaitExit(exits);
        }
    }

    /// <summary>The vCPU limit that ConcurrencyCount reports.</summary>
    internal int Limit()
    {
        lock (_mu)
        {
            return _limit;
        }
    }

    internal int StartedCount()
    {
        lock (_mu)
        {
            return _started;
        }
    }
}
