// Port of pkg/sentry/kernel/task_cpu_bandwidth_xplat.go (the charges of the
// CPU clock ticker and the throttle of the run loop) and cpu_meter_xplat.go
// (the wall time in which a task goroutine runs).

using Gvx.Sync;
using AtomicInt64 = Gvx.AtomicBitops.Int64;
using KernelTGS = Gvx.Sentry.Kernel.TaskGoroutineState;

namespace Gvx.Sentry.Kernel;

/// <summary>
/// Measures the wall time in which a task goroutine runs, in the state
/// RunningApp or RunningSys (Go: cpuMeter). The meter reads the clock when
/// the task blocks and when it resumes.
/// </summary>
internal struct CpuMeter
{
    // The time of the finished runs in nanoseconds.
    public AtomicInt64 Total;

    // The start of the current run, or 0 while the task is blocked.
    public AtomicInt64 RunStart;

    // The measured time that the budget already took. Ticker only.
    public long Billed;

    // The time of the last reading of the ticker. Ticker only.
    public long BilledAt;

    // True after a throttled task woke. Task goroutine only.
    public bool SkipToApp;

    // The generation of the counters when Billed was set.
    public int BilledGen;

    // The bandwidth counters of the Kernel of the task.
    public volatile CpuBandwidthCounters? Counters;

    public void Start(long now) => RunStart.Store(now);

    public void Stop(long now)
    {
        long s = RunStart.Swap(0);
        if (s != 0)
        {
            Total.Add(Math.Max(now - s, 0));
        }
    }

    // Drops the unbilled time since the wake of a throttled task and starts a
    // new run (Go: restart).
    public void Restart(long now)
    {
        SkipToApp = false;
        RunStart.Store(now);
    }

    // The running time up to now (Go: measured).
    public long Measured(long now, bool running)
    {
        long total = Total.Load();
        if (!running)
        {
            return total;
        }
        long s = RunStart.Load();
        if (s == 0)
        {
            RunStart.CompareAndSwap(0, now);
            return total;
        }
        return total + Math.Max(now - s, 0);
    }
}

/// <summary>
/// Implemented by a Cgroup2 node with a CPU budget; returns the budget of its
/// nearest ancestor with the cpu controller (Go: CPUBandwidthProvider).
/// </summary>
public interface ICPUBandwidthProvider
{
    CPUBandwidth? CPUBandwidth();
}

public sealed partial class Kernel
{
    /// <summary>The CPU bandwidth counters of this Kernel (Go: bandwidthCountersOf(k)).</summary>
    internal readonly CpuBandwidthCounters BandwidthCounters = new();

    private readonly List<BandwidthRun> _tickRuns = [];
    private readonly System.Threading.Lock _sandboxCPUMu = new();
    private CPUBandwidth? _sandboxCPU;

    /// <summary>
    /// The clock of the CPU meters and of the budgets that this Kernel's
    /// cgroups create. Go reads one host clock per process; tests that replay
    /// synctest goldens set a clock on their fake scheduler.
    /// </summary>
    public BandwidthClock BandwidthClock { get; set; } = BandwidthClock.Host;

    /// <summary>The current time on the CPU bandwidth clock (Go: BandwidthNow).</summary>
    public long BandwidthNow() => BandwidthClock.Now();

    // The meter time; never 0 (Go: meterNow).
    internal long MeterNow() => BandwidthClock.Now() + 1;

    // Whether a cgroup of the Kernel has a finite quota (Go: cpuBandwidthLimited).
    internal bool CpuBandwidthLimited() => BandwidthCounters.Limited.Load() != 0;

    /// <summary>
    /// Charges the time that each task ran since its last charge to its budget
    /// and to every ancestor with a limit, then interrupts the tasks that run
    /// application code in a throttled cgroup. The CPU clock ticker calls it
    /// (Go: accountCPUBandwidth).
    /// </summary>
    internal void AccountCPUBandwidth(List<Task> all)
    {
        long now = MeterNow();
        var counters = BandwidthCounters;
        int gen = counters.Generation.Load();
        var runs = _tickRuns;
        runs.Clear();
        foreach (var t in all)
        {
            ref CpuMeter m = ref t.CpuMeterField;
            bool running = t.Running();
            if (!running && m.Total.Load() == m.Billed)
            {
                m.BilledAt = now;
                continue;
            }
            long cur = m.Measured(now, running);
            if (m.BilledGen != gen)
            {
                m.Billed = cur;
                m.BilledGen = gen;
                m.BilledAt = now;
                continue;
            }
            if (cur <= m.Billed)
            {
                m.BilledAt = now;
                continue;
            }
            CPUBandwidth.AppendBandwidthRuns(runs, t.CpuBandwidth(), m.BilledAt, cur - m.Billed);
            if (counters.SandboxRoot is { IsLimited: true } rootBW)
            {
                runs.Add(new BandwidthRun(rootBW, new BandwidthSpan(m.BilledAt, cur - m.Billed)));
            }
            m.Billed = cur;
            m.BilledAt = now;
        }
        CPUBandwidth.ChargeBandwidthRuns(now, runs);
        runs.Clear();
        if (counters.Throttled.Load() == 0)
        {
            return;
        }
        var root = counters.SandboxRoot;
        bool rootThrottled = root is not null && root.Throttled();
        foreach (var t in all)
        {
            if (t.TaskGoroutineState() != KernelTGS.TaskGoroutineRunningApp)
            {
                continue;
            }
            if (rootThrottled)
            {
                t.Interrupt();
                continue;
            }
            if (t.CpuBandwidth() is { } bw && bw.Throttled())
            {
                t.Interrupt();
            }
        }
    }

    /// <summary>
    /// Sets the host-managed per-sandbox CPU cap in nanoseconds; a negative
    /// quota removes it (Go: SetSandboxCPULimit).
    /// </summary>
    public void SetSandboxCPULimit(long quotaNS, long periodNS)
    {
        EnsureExtState();
        CPUBandwidth bw;
        lock (_sandboxCPUMu)
        {
            if (_sandboxCPU is null)
            {
                if (quotaNS < 0)
                {
                    return;
                }
                _sandboxCPU = new CPUBandwidth(null, BandwidthClock);
                BandwidthCounters.SandboxRoot = _sandboxCPU;
            }
            bw = _sandboxCPU;
        }
        bw.SetLimits(this, quotaNS, periodNS);
    }

    /// <summary>The per-sandbox CPU quota and period (Go: SandboxCPULimit).</summary>
    public bool SandboxCPULimit(out long quotaNS, out long periodNS)
    {
        if (BandwidthCounters.SandboxRoot is not { } bw)
        {
            quotaNS = -1;
            periodNS = 0;
            return false;
        }
        return bw.Limit(out quotaNS, out periodNS);
    }

    /// <summary>The throttle counters of the per-sandbox CPU cap (Go: SandboxCPUBandwidthStats).</summary>
    public CPUBandwidthStats SandboxCPUBandwidthStats() => BandwidthCounters.SandboxRoot?.Stats() ?? default;

    /// <summary>Activates a restored per-sandbox CPU cap (Go: ActivateRestoredSandboxCPUBandwidth).</summary>
    public void ActivateRestoredSandboxCPUBandwidth(long now) => BandwidthCounters.SandboxRoot?.ActivateRestored(this, now);

    /// <summary>The non-zero measured CPU time of every task in nanoseconds (Go: SaveTaskCPUMeters).</summary>
    public Dictionary<Task, long>? SaveTaskCPUMeters()
    {
        if (Tasks?.Root is null)
        {
            return null;
        }
        long now = MeterNow();
        Dictionary<Task, long>? output = null;
        foreach (var t in Tasks.Root.TasksList())
        {
            long ns = t.CpuMeterField.Measured(now, t.Running());
            if (ns > 0)
            {
                (output ??= new Dictionary<Task, long>(ReferenceEqualityComparer.Instance))[t] = ns;
            }
        }
        return output;
    }

    /// <summary>Restores saved CPU time without billing it again (Go: LoadTaskCPUMeters).</summary>
    public static void LoadTaskCPUMeters(Dictionary<Task, long>? meters)
    {
        if (meters is null)
        {
            return;
        }
        foreach (var (t, ns) in meters)
        {
            if (ns > 0)
            {
                t.SetCPUTimeMeasured(ns);
            }
        }
    }
}

public sealed partial class Task
{
    internal CpuMeter CpuMeterField;

    // The cgroup v2 node without the lock; the ticker and the run loop read it
    // racily.
    internal ICgroup2? Cgroup2Node() => Volatile.Read(ref _cgroup2);

    // The CPU budget that limits the task, or null (Go: cpuBandwidth).
    internal CPUBandwidth? CpuBandwidth() => Cgroup2Node() is ICPUBandwidthProvider p ? p.CPUBandwidth() : null;

    // The bandwidth counters of the Kernel of the task (Go: bandwidthCounters).
    private CpuBandwidthCounters BandwidthCounters() => CpuMeterField.Counters ??= K.BandwidthCounters;

    // Whether a cgroup of the Kernel throttles (Go: cpuBandwidthThrottled).
    internal bool CpuBandwidthThrottled() => BandwidthCounters().Throttled.Load() != 0;

    /// <summary>
    /// Makes the task read the budget of its cgroup again; a task that moves
    /// to another cgroup calls it (Go: WakeCPUBandwidth).
    /// </summary>
    public void WakeCPUBandwidth() => Interrupt();

    /// <summary>
    /// Blocks the task while its cgroup has no CPU quota left. Returns true if
    /// it blocked; the run loop then repeats its interrupt checks (Go:
    /// throttleCPUBandwidth).
    /// </summary>
    internal bool ThrottleCPUBandwidth()
    {
        if (BandwidthCounters().SandboxRoot is { } rootBW && rootBW.ThrottleWake() is { } rootWake)
        {
            BlockOnWake(rootWake);
            return true;
        }
        if (CpuBandwidth()?.ThrottleWake() is not { } wake)
        {
            return false;
        }
        BlockOnWake(wake);
        return true;
    }

    private void BlockOnWake(Notification wake)
    {
        _inBandwidthThrottle = true;
        try
        {
            if (Block(wake) == Errors.Errno.NOERRNO)
            {
                // A closed channel stays ready: pass the signal on to the next
                // waiter.
                wake.Notify();
            }
        }
        finally
        {
            _inBandwidthThrottle = false;
        }
        CpuMeterField.SkipToApp = true;
    }

    private volatile bool _inBandwidthThrottle;

    /// <summary>
    /// Whether the task waits in a throttle that has ended, so it is about to
    /// run. Test drivers that wait for quiescence read it.
    /// </summary>
    internal bool BandwidthWakePending()
    {
        if (!_inBandwidthThrottle)
        {
            return false;
        }
        if (BandwidthCounters().SandboxRoot is { } root && root.Throttled())
        {
            return false;
        }
        return CpuBandwidth()?.Throttled() != true;
    }

    /// <summary>
    /// The wall time in nanoseconds that the task goroutine ran in application
    /// and Sentry code (Go: CPUTimeMeasured).
    /// </summary>
    public long CPUTimeMeasured() => CpuMeterField.Measured(K.MeterNow(), Running());

    /// <summary>Sets the finished run time and resets the run start (Go: SetCPUTimeMeasured).</summary>
    public void SetCPUTimeMeasured(long ns)
    {
        ns = Math.Max(ns, 0);
        CpuMeterField.RunStart.Store(0);
        CpuMeterField.Total.Store(ns);
        CpuMeterField.Billed = ns;
    }

    // Whether the task goroutine runs application or Sentry code (Go: running).
    internal bool Running()
    {
        var s = TaskGoroutineState();
        return s == KernelTGS.TaskGoroutineRunningApp || s == KernelTGS.TaskGoroutineRunningSys;
    }
}
