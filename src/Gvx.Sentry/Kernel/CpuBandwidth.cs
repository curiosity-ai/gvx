// Port of pkg/sentry/kernel/cpu_bandwidth_xplat.go: the CPU budget of the
// cgroup v2 cpu.max control. It follows the CFS bandwidth model of Linux: a
// node has a quota of CPU time for each period, the tasks of the node and of
// its descendants share it, and a node whose quota is spent throttles its
// tasks until the next period starts.
//
// A node reads time and arms timers only through a BandwidthClock, so the
// budget logic runs in tests without a Kernel and without real time.

using System.Diagnostics;
using Gvx.Sentry.Ktime;
using Gvx.Sync;
using AtomicBool = Gvx.AtomicBitops.Bool;
using AtomicInt32 = Gvx.AtomicBitops.Int32;
using AtomicInt64 = Gvx.AtomicBitops.Int64;

namespace Gvx.Sentry.Kernel;

/// <summary>
/// The counters of the CPU bandwidth control of one Kernel (Go:
/// cpuBandwidthCounters). Each Kernel owns one set, so a limit in one sandbox
/// never changes the accounting of another.
/// </summary>
public sealed class CpuBandwidthCounters
{
    /// <summary>The nodes with a finite quota.</summary>
    internal AtomicInt32 Limited;

    /// <summary>The nodes that throttle their tasks now.</summary>
    internal AtomicInt32 Throttled;

    /// <summary>Changes each time the first finite quota appears.</summary>
    internal AtomicInt32 Generation;

    /// <summary>The host-enforced per-sandbox budget above all guest cgroups.</summary>
    internal volatile CPUBandwidth? SandboxRoot;

    // Go: addLimited.
    internal void AddLimited()
    {
        if (Limited.Add(1) == 1)
        {
            Generation.Add(1);
        }
    }
}

/// <summary>The source of time and of timers for a CPUBandwidth (Go: bandwidthClock).</summary>
public abstract class BandwidthClock
{
    /// <summary>The clock on the host monotonic time (Go: hostBandwidthClock).</summary>
    public static readonly BandwidthClock Host = new HostClock();

    /// <summary>Returns a monotonic time in nanoseconds.</summary>
    public abstract long Now();

    /// <summary>Calls f once after d nanoseconds; the returned action stops the call.</summary>
    public abstract Action After(long d, Action f);

    /// <summary>A clock that reads now and arms timers on scheduler.</summary>
    public static BandwidthClock FromScheduler(Func<long> now, ITimerScheduler scheduler) => new SchedulerClock(now, scheduler);

    private sealed class HostClock : BandwidthClock
    {
        private readonly long _epoch = Stopwatch.GetTimestamp();

        public override long Now()
        {
            long ticks = Stopwatch.GetTimestamp() - _epoch;
            return Stopwatch.Frequency == 1_000_000_000 ? ticks : (long)((Int128)ticks * 1_000_000_000 / Stopwatch.Frequency);
        }

        public override Action After(long d, Action f) => FromScheduler(Now, ThreadPoolTimerScheduler.Instance).After(d, f);
    }

    private sealed class SchedulerClock(Func<long> now, ITimerScheduler scheduler) : BandwidthClock
    {
        public override long Now() => now();

        public override Action After(long d, Action f)
        {
            var target = new OneShot(f);
            ITimerKicker kicker = scheduler.NewKicker(target);
            target.Kicker = kicker;
            kicker.Reset(d);
            return target.Stop;
        }
    }

    private sealed class OneShot(Action f) : ITimerTickTarget
    {
        public ITimerKicker? Kicker;
        private int _done;

        public void Tick()
        {
            if (Interlocked.Exchange(ref _done, 1) == 0)
            {
                Kicker!.Close();
                f();
            }
        }

        public void Stop()
        {
            if (Interlocked.Exchange(ref _done, 1) == 0)
            {
                Kicker!.Close();
            }
        }
    }
}

/// <summary>The counters that cpu.stat reports (Go: CPUBandwidthStats).</summary>
public readonly record struct CPUBandwidthStats(ulong Periods, ulong Throttled, long ThrottledTime);

/// <summary>The CPU time of one task between two charges (Go: bandwidthSpan).</summary>
internal readonly record struct BandwidthSpan(long From, long Ns)
{
    // Returns the part of the span time that lies before t. The span ends at
    // end and covers at most maxSpan nanoseconds before end.
    public long Before(long t, long end, long maxSpan)
    {
        if (Ns <= 0)
        {
            return 0;
        }
        long span = end - From;
        if (span <= 0)
        {
            return t >= end ? Ns : 0;
        }
        long start = Math.Max(From, end - maxSpan);
        if (t <= start)
        {
            return 0;
        }
        return CPUBandwidth.MulDiv(Ns, Math.Min(t, end) - start, span);
    }

    // The first instant that the span covers.
    public long Start(long end, long maxSpan) => Math.Min(Math.Max(From, end - maxSpan), end);
}

/// <summary>The CPU time of one task that one node takes at one tick (Go: bandwidthRun).</summary>
internal readonly record struct BandwidthRun(CPUBandwidth Node, BandwidthSpan Span);

/// <summary>
/// The CPU budget of one cgroup (Go: CPUBandwidth). The node of a child points
/// to the node of the nearest ancestor with the cpu controller.
/// </summary>
public sealed partial class CPUBandwidth
{
    // The debt that a node tolerates before it throttles (Go: bandwidthSlackNS).
    internal const long BandwidthSlackNS = 10_000_000;

    // The periods that one charge can cover (Go: bandwidthMaxCoveredPeriods).
    internal const long BandwidthMaxCoveredPeriods = 1024;

    private readonly CPUBandwidth? _parent;
    private BandwidthClock _clock;
    private CpuBandwidthCounters? _counters;
    private AtomicInt64 _quotaNS;
    private AtomicBool _throttled;
    private readonly System.Threading.Lock _mu = new();
    private bool _restoredPending;
    private long _periodNS;
    private long _periodEnd;
    private long _remainingNS;
    private bool _charged;
    private long _throttleStart;
    private Action? _stopRefill;
    private Notification _wake = new();
    private ulong _nrPeriods;
    private ulong _nrThrottled;
    private long _throttledNS;

    /// <summary>Returns a node without a limit on the host clock (Go: NewCPUBandwidth).</summary>
    public CPUBandwidth(CPUBandwidth? parent)
        : this(parent, BandwidthClock.Host)
    {
    }

    /// <summary>Returns a node without a limit on clock (Go: newCPUBandwidth).</summary>
    public CPUBandwidth(CPUBandwidth? parent, BandwidthClock clock)
    {
        _parent = parent;
        _clock = clock;
        _quotaNS.Store(-1);
    }

    /// <summary>The node of the nearest ancestor, or null at the root (Go: Parent).</summary>
    public CPUBandwidth? Parent => _parent;

    // Test views of the internal state.
    internal long QuotaNSForTest => _quotaNS.Load();
    internal long PeriodNSForTest => _periodNS;
    internal bool ThrottledFlagForTest => _throttled.Load();
    internal long RemainingNSForTest => _remainingNS;
    internal long PeriodEndForTest => _periodEnd;
    internal bool ChargedForTest => _charged;
    internal (ulong Periods, ulong Throttled, long ThrottledNS) RawCountersForTest => (_nrPeriods, _nrThrottled, _throttledNS);

    // Binds the node to counters when it has none; null counters give the
    // node a private set. _mu is held (Go: attachLocked).
    private void AttachLocked(CpuBandwidthCounters? counters) => _counters ??= counters ?? new CpuBandwidthCounters();

    /// <summary>
    /// Sets the quota and the period in nanoseconds. A negative quota removes
    /// the limit. A new limit starts a fresh period with a full quota and ends
    /// a throttle at once. k owns the counters that a finite quota changes; it
    /// can be null only when the quota is negative (Go: SetLimits).
    /// </summary>
    public void SetLimits(Kernel? k, long quotaNS, long periodNS) => SetLimitsWith(k?.BandwidthCounters, quotaNS, periodNS);

    /// <summary>SetLimits with the counters of a Kernel.</summary>
    internal void SetLimitsWith(CpuBandwidthCounters? counters, long quotaNS, long periodNS)
    {
        lock (_mu)
        {
            long now = _clock.Now();
            bool wasPending = _restoredPending;
            _restoredPending = false;
            bool wasLimited = !wasPending && _quotaNS.Load() >= 0;
            if (quotaNS < 0)
            {
                quotaNS = -1;
            }
            _periodNS = periodNS;
            _quotaNS.Store(quotaNS);
            _remainingNS = Math.Max(quotaNS, 0);
            _periodEnd = now + _periodNS;
            _charged = false;
            bool isLimited = quotaNS >= 0;
            if (isLimited && !wasLimited)
            {
                AttachLocked(counters);
                _counters!.AddLimited();
            }
            else if (!isLimited && wasLimited)
            {
                _counters!.Limited.Add(-1);
            }
            if (_throttled.Load())
            {
                if (wasPending)
                {
                    _throttled.Store(false);
                    _throttledNS += -_throttleStart;
                    WakeAllLocked();
                }
                else
                {
                    EndThrottleLocked(now);
                }
            }
        }
    }

    /// <summary>The quota and the period in nanoseconds; false when the node has no quota (Go: Limit).</summary>
    public bool Limit(out long quotaNS, out long periodNS)
    {
        lock (_mu)
        {
            quotaNS = _quotaNS.Load();
            periodNS = _periodNS;
            return quotaNS >= 0;
        }
    }

    /// <summary>The counters of the node; a throttle in progress counts up to now (Go: Stats).</summary>
    public CPUBandwidthStats Stats()
    {
        lock (_mu)
        {
            long throttledNS = _throttledNS;
            if (_throttled.Load())
            {
                throttledNS += _restoredPending ? -_throttleStart : _clock.Now() - _throttleStart;
            }
            return new CPUBandwidthStats(_nrPeriods, _nrThrottled, throttledNS);
        }
    }

    // Whether the node has a finite quota (Go: limited).
    internal bool IsLimited => _quotaNS.Load() >= 0;

    /// <summary>a*b/c without overflow; 0 &lt;= b &lt;= c and 0 &lt;= a (Go: mulDiv).</summary>
    internal static long MulDiv(long a, long b, long c)
    {
        UInt128 p = (UInt128)(ulong)a * (ulong)b;
        return (long)(ulong)(p / (ulong)c);
    }

    /// <summary>Appends a run for node and for each ancestor with a limit (Go: appendBandwidthRuns).</summary>
    internal static void AppendBandwidthRuns(List<BandwidthRun> runs, CPUBandwidth? node, long from, long ns)
    {
        for (CPUBandwidth? n = node; n is not null; n = n._parent)
        {
            if (n.IsLimited)
            {
                runs.Add(new BandwidthRun(n, new BandwidthSpan(from, ns)));
            }
        }
    }

    [ThreadStatic]
    private static BandwidthSpan[]? t_spans;

    /// <summary>
    /// Takes the CPU time of the runs from their nodes, all runs of one node
    /// together. Reorders runs, as Go does (Go: chargeBandwidthRuns).
    /// </summary>
    internal static void ChargeBandwidthRuns(long end, List<BandwidthRun> runs)
    {
        var spans = t_spans ??= new BandwidthSpan[16];
        int count = runs.Count;
        while (count > 0)
        {
            CPUBandwidth node = runs[0].Node;
            int nspans = 0;
            int rest = 0;
            for (int i = 0; i < count; i++)
            {
                BandwidthRun r = runs[i];
                if (ReferenceEquals(r.Node, node))
                {
                    if (nspans == spans.Length)
                    {
                        Array.Resize(ref spans, spans.Length * 2);
                        t_spans = spans;
                    }
                    spans[nspans++] = r.Span;
                }
                else
                {
                    runs[rest++] = r;
                }
            }
            node.ChargeRuns(end, spans.AsSpan(0, nspans));
            count = rest;
        }
    }

    // Returns the time of the spans that lies in [from, to).
    private static long InRange(ReadOnlySpan<BandwidthSpan> spans, long from, long to, long now, long maxSpan)
    {
        long used = 0;
        foreach (BandwidthSpan r in spans)
        {
            used += r.Before(to, now, maxSpan) - r.Before(from, now, maxSpan);
        }
        return used;
    }

    /// <summary>
    /// Takes the CPU time of the spans from the node. A late charge covers many
    /// periods; the node takes the part of each span that lies in each period
    /// and refills between them (Go: chargeRuns).
    /// </summary>
    internal void ChargeRuns(long end, ReadOnlySpan<BandwidthSpan> spans)
    {
        lock (_mu)
        {
            if (_quotaNS.Load() < 0 || _periodNS <= 0)
            {
                return;
            }
            long now = end;
            long maxSpan = BandwidthMaxCoveredPeriods * _periodNS;
            long firstStart = now;
            foreach (BandwidthSpan r in spans)
            {
                if (r.Ns > 0)
                {
                    firstStart = Math.Min(firstStart, r.Start(now, maxSpan));
                }
            }
            long from = long.MinValue;
            while (now >= _periodEnd)
            {
                if (firstStart >= _periodEnd)
                {
                    AdvancePeriodsLocked((firstStart - _periodEnd) / _periodNS + 1, now);
                    continue;
                }
                long used = InRange(spans, from, _periodEnd, now, maxSpan);
                long runtime = _remainingNS;
                _remainingNS -= used;
                _charged = true;
                if (_remainingNS < -BandwidthSlackNS && !_throttled.Load())
                {
                    CountThrottledPeriodLocked(runtime, used);
                }
                from = _periodEnd;
                AdvancePeriodsLocked(1, now);
            }
            long rem = InRange(spans, from, now, now, maxSpan);
            if (rem > 0)
            {
                _charged = true;
                _remainingNS -= rem;
            }
            if (_remainingNS < -BandwidthSlackNS && !_throttled.Load())
            {
                _throttled.Store(true);
                _throttleStart = now;
                _counters!.Throttled.Add(1);
                ArmRefillLocked(_clock.Now());
            }
        }
    }

    // Counts a period that ended in debt as throttled (Go: countThrottledPeriodLocked).
    private void CountThrottledPeriodLocked(long runtime, long used)
    {
        _nrThrottled++;
        long running = 0;
        if (runtime > 0 && used > 0)
        {
            running = MulDiv(_periodNS, Math.Min(runtime, used), used);
        }
        _throttledNS += _periodNS - running;
    }

    /// <summary>Whether the node or an ancestor holds its tasks back (Go: Throttled).</summary>
    public bool Throttled()
    {
        for (CPUBandwidth? n = this; n is not null; n = n._parent)
        {
            if (n._throttled.Load())
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>
    /// The signal that fires when the first throttled node of the chain
    /// releases its tasks, or null if no node throttles (Go: throttleWake).
    /// The signal stays ready once fired: a receiver passes it on.
    /// </summary>
    internal Notification? ThrottleWake()
    {
        for (CPUBandwidth? n = this; n is not null; n = n._parent)
        {
            if (!n._throttled.Load())
            {
                continue;
            }
            Notification wake;
            bool throttled;
            lock (n._mu)
            {
                wake = n._wake;
                throttled = n._throttled.Load();
            }
            if (throttled)
            {
                return wake;
            }
        }
        return null;
    }

    // Starts the timer that begins the next period. The timer holds the node
    // weakly. _mu is held and the node throttles (Go: armRefillLocked).
    private void ArmRefillLocked(long now)
    {
        var node = new WeakReference<CPUBandwidth>(this);
        _stopRefill = _clock.After(Math.Max(_periodEnd - now, 0), () =>
        {
            if (node.TryGetTarget(out var b))
            {
                b.RefillTimer();
            }
        });
    }

    // The callback of the refill timer (Go: refillTimer).
    private void RefillTimer()
    {
        lock (_mu)
        {
            if (!_throttled.Load())
            {
                return;
            }
            long now = _clock.Now();
            RefillLocked(now);
            if (_throttled.Load())
            {
                ArmRefillLocked(now);
            }
        }
    }

    // Starts the next period when the current one ended (Go: refillLocked).
    private void RefillLocked(long now)
    {
        if (now < _periodEnd)
        {
            return;
        }
        AdvancePeriodsLocked((now - _periodEnd) / _periodNS + 1, now);
    }

    // Ends the next n periods and starts the one after them (Go: advancePeriodsLocked).
    private void AdvancePeriodsLocked(long n, long now)
    {
        long quotaNS = _quotaNS.Load();
        bool active = _charged || _throttled.Load();
        if (_throttled.Load())
        {
            _nrPeriods += (ulong)n;
            _nrThrottled += (ulong)n;
        }
        else if (active)
        {
            _nrPeriods += (ulong)Math.Min(n, 2);
        }
        _periodEnd += n * _periodNS;
        if (_remainingNS >= 0 || quotaNS <= 0 || n >= (quotaNS - _remainingNS + quotaNS - 1) / quotaNS)
        {
            _remainingNS = quotaNS;
        }
        else
        {
            _remainingNS += n * quotaNS;
        }
        _charged = false;
        if (_throttled.Load() && _remainingNS >= -BandwidthSlackNS)
        {
            EndThrottleLocked(now);
        }
    }

    // Releases the tasks of a throttled node and wakes them (Go: endThrottleLocked).
    private void EndThrottleLocked(long now)
    {
        _throttled.Store(false);
        _throttledNS += now - _throttleStart;
        _counters!.Throttled.Add(-1);
        if (_stopRefill is not null)
        {
            _stopRefill();
            _stopRefill = null;
        }
        WakeAllLocked();
    }

    // Go: close(b.wake); b.wake = make(chan struct{}).
    private void WakeAllLocked()
    {
        _wake.Notify();
        _wake = new Notification();
    }

    // Save and restore (Go: savePeriodEnd, saveThrottleStart, afterLoad,
    // ActivateRestored).

    internal long SavePeriodEnd() =>
        !_restoredPending && _periodNS > 0 ? _periodEnd - _clock.Now() : _periodEnd;

    internal long SaveThrottleStart() =>
        !_restoredPending && _throttled.Load() ? _throttleStart - _clock.Now() : _throttleStart;

    /// <summary>
    /// Rebases saved deadlines onto now, updates the counters of k, and arms
    /// the refill timer when throttled. A no-op unless the node was loaded
    /// and not yet activated (Go: ActivateRestored).
    /// </summary>
    public void ActivateRestored(Kernel? k, long now)
    {
        var counters = k?.BandwidthCounters;
        lock (_mu)
        {
            if (!_restoredPending)
            {
                return;
            }
            _restoredPending = false;
            // A loaded node reads the clock of the Kernel that activates it,
            // which gives now; Go has one host clock.
            if (k is not null)
            {
                _clock = k.BandwidthClock;
            }
            if (_periodNS > 0)
            {
                _periodEnd += now;
            }
            if (_quotaNS.Load() >= 0 || _throttled.Load())
            {
                AttachLocked(counters);
            }
            if (_quotaNS.Load() >= 0)
            {
                _counters!.AddLimited();
            }
            if (_throttled.Load())
            {
                _throttleStart += now;
                _counters!.Throttled.Add(1);
                ArmRefillLocked(now);
            }
        }
    }

    /// <summary>Loads saved state; the node waits for ActivateRestored (Go: StateLoad and afterLoad).</summary>
    internal void LoadSaved(long quotaNS, bool throttled, long periodNS, long periodEndDelta, long remainingNS, bool charged, long throttleStartDelta, ulong nrPeriods, ulong nrThrottled, long throttledNS, BandwidthClock clock)
    {
        lock (_mu)
        {
            _quotaNS.Store(quotaNS);
            _throttled.Store(throttled);
            _periodNS = periodNS;
            _periodEnd = periodEndDelta;
            _remainingNS = remainingNS;
            _charged = charged;
            _throttleStart = throttleStartDelta;
            _nrPeriods = nrPeriods;
            _nrThrottled = nrThrottled;
            _throttledNS = throttledNS;
            _clock = clock;
            _wake = new Notification();
            _restoredPending = true;
        }
    }
}
