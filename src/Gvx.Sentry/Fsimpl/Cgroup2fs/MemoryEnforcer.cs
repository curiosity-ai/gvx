// Port of the memory.max enforcer of pkg/sentry/fsimpl/cgroup2fs/
// memory_xplat.go (memoryEnforcer, oomState, oomGate, checkMemoryLimits,
// oomCheck, and the OOM event counters) and of memory_oom_log_xplat.go (the
// OOM report in the kernel log).
//
// Go runs the enforcer in a goroutine that waits on a timer. The port runs one
// check per tick of a kicker on the Kernel's timer scheduler, so tests replay
// the oracle's synctest runs on a deterministic scheduler.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Ktime;
using Gvx.Sentry.Usage;
using KTask = Gvx.Sentry.Kernel.Task;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KernelLogT = Gvx.Sentry.Kernel.KernelLog;
using ThreadGroup = Gvx.Sentry.Kernel.ThreadGroup;

namespace Gvx.Sentry.Fsimpl.Cgroup2fs;

/// <summary>
/// The time limits of the checks of memory.max. A zero field selects the
/// default (Go: MemoryEnforcerOptions).
/// </summary>
public struct MemoryEnforcerOptions
{
    /// <summary>The shortest time between two checks while a cgroup uses at least half of its limit (default 5 ms).</summary>
    public long PollInterval;

    /// <summary>The time between two checks while every limited cgroup uses less than half (default 25 ms).</summary>
    public long IdlePollInterval;

    /// <summary>Limits the checks to 1/ScanRatio of a CPU (default 4).</summary>
    public long ScanRatio;

    /// <summary>The values that a zero field selects (Go: DefaultMemoryEnforcerOptions).</summary>
    public static MemoryEnforcerOptions Default() => default(MemoryEnforcerOptions).WithDefaults();

    internal readonly MemoryEnforcerOptions WithDefaults()
    {
        MemoryEnforcerOptions o = this;
        if (o.PollInterval <= 0)
        {
            o.PollInterval = MemoryEnforcer.OomPollInterval;
        }
        if (o.IdlePollInterval <= 0)
        {
            o.IdlePollInterval = MemoryEnforcer.OomIdlePollInterval;
        }
        if (o.ScanRatio <= 0)
        {
            o.ScanRatio = MemoryEnforcer.OomScanRatio;
        }
        return o;
    }
}

/// <summary>
/// Implemented by a platform that knows whether the Sentry can count guest
/// memory for a memory cgroup (Go: cgroupMemoryCounter).
/// </summary>
public interface ICgroupMemoryCounter
{
    bool CountsCgroupMemory();
}

/// <summary>
/// Decides when the enforcer may kill again: after a kill it waits until a
/// check sees the usage at or below the limit, or two more checks above it
/// (Go: oomGate).
/// </summary>
internal struct OomGate
{
    public bool Disarmed;
    public long OverChecks;

    // Go: shouldKill.
    public bool ShouldKill(bool over, int pending)
    {
        if (!over)
        {
            this = default;
            return false;
        }
        if (pending > 0)
        {
            return false;
        }
        if (Disarmed)
        {
            OverChecks++;
            if (OverChecks < 2)
            {
                return false;
            }
        }
        this = new OomGate { Disarmed = true };
        return true;
    }
}

/// <summary>A process that the OOM killer can end (Go: oomCandidate).</summary>
internal sealed class OomCandidate
{
    public required ThreadGroup Group;
    public int Id;
    public ulong Rss;
    public int Adj;
    public required MemoryCtrl Mem;
    public string Comm = "";
    public uint Uid;
    public ulong Vm;
    public string Cgroup = "";
}

/// <summary>The state of the enforcer of memory.max (Go: memoryEnforcer).</summary>
internal sealed class MemoryEnforcer : ITimerTickTarget
{
    internal const long OomPollInterval = 5_000_000;
    internal const long OomIdlePollInterval = 25_000_000;
    internal const long OomScanRatio = 4;
    internal const int OomImmune = -1000;

    private readonly Cgroup2Filesystem _fs;
    private readonly System.Threading.Lock _mu = new();

    // Held while a check runs, so that a stop waits for it (Go: wg).
    private readonly System.Threading.Lock _runMu = new();
    private int _running;
    private bool _paused;
    private bool _stopped;
    private ITimerKicker? _kicker;
    private KernelT? _k;
    private long _delay;

    internal MemoryEnforcerOptions Opts;

    internal MemoryEnforcer(Cgroup2Filesystem fs) => _fs = fs;

    // Go: enforcerSupported.
    private static bool Supported(object? platform) => platform is not ICgroupMemoryCounter c || c.CountsCgroupMemory();

    /// <summary>Starts the checks if they do not run (Go: armMemoryEnforcer).</summary>
    internal void Arm(KernelT? k)
    {
        if (k is null)
        {
            return;
        }
        _fs.SetSaveKernel(k);
        if (!Supported(k.Platform))
        {
            return;
        }
        lock (_mu)
        {
            if (_stopped || _paused || Interlocked.CompareExchange(ref _running, 1, 0) != 0)
            {
                return;
            }
            _k = k;
            _delay = Opts.WithDefaults().IdlePollInterval;
            _kicker = k.TimekeeperField!.TimerScheduler.NewKicker(this);
            _kicker.Reset(_delay);
        }
    }

    // Ends the checks; mu is held.
    private void CloseKickerLocked()
    {
        _kicker?.Close();
        _kicker = null;
    }

    /// <summary>Quiesces the checks before a save; BeforeResume restarts them (Go: pauseMemoryEnforcer).</summary>
    internal void Pause()
    {
        lock (_mu)
        {
            _paused = true;
            CloseKickerLocked();
            Volatile.Write(ref _running, 0);
        }
        lock (_runMu)
        {
        }
    }

    /// <summary>Allows the checks again after a save (Go: BeforeResume).</summary>
    internal void Unpause()
    {
        lock (_mu)
        {
            _paused = false;
        }
    }

    /// <summary>Stops the checks and waits for a running one (Go: stopMemoryEnforcer).</summary>
    internal void Stop()
    {
        lock (_mu)
        {
            _stopped = true;
            CloseKickerLocked();
            Volatile.Write(ref _running, 0);
        }
        lock (_runMu)
        {
        }
    }

    /// <summary>One iteration of the enforcer loop (Go: enforceMemoryLimits).</summary>
    public void Tick()
    {
        lock (_runMu)
        {
            ITimerKicker? kicker;
            KernelT k;
            lock (_mu)
            {
                kicker = _kicker;
                if (kicker is null || _stopped || _paused)
                {
                    return;
                }
                k = _k!;
            }
            MemoryEnforcerOptions opts = Opts.WithDefaults();
            if (k.TaskSet() is null || k.RootPIDNamespace() is null || k.RootPIDNamespace().NumTasks() == 0)
            {
                Finish(kicker);
                return;
            }
            List<MemoryCtrl> limited = _fs.LimitedMemory();
            if (limited.Count == 0)
            {
                Volatile.Write(ref _running, 0);
                bool inactive;
                lock (_mu)
                {
                    inactive = _stopped || _paused;
                }
                if (inactive || _fs.LimitedMemory().Count == 0 || Interlocked.CompareExchange(ref _running, 1, 0) != 0)
                {
                    lock (_mu)
                    {
                        if (ReferenceEquals(_kicker, kicker))
                        {
                            CloseKickerLocked();
                        }
                    }
                    return;
                }
                kicker.Reset(_delay);
                return;
            }
            long start = k.BandwidthNow();
            bool near = _fs.CheckMemoryLimits(k.SupervisorContext(), k, limited);
            _delay = near ? opts.PollInterval : opts.IdlePollInterval;
            _delay = Math.Max(_delay, opts.ScanRatio * (k.BandwidthNow() - start));
            kicker.Reset(_delay);
        }
    }

    // Ends the checks after the guest lost its tasks.
    private void Finish(ITimerKicker kicker)
    {
        lock (_mu)
        {
            Volatile.Write(ref _running, 0);
            if (ReferenceEquals(_kicker, kicker))
            {
                CloseKickerLocked();
            }
        }
    }
}

public sealed partial class Cgroup2Filesystem
{
    internal MemoryEnforcer? _memEnforcer;

    internal MemoryEnforcer MemEnforcer => _memEnforcer ??= new MemoryEnforcer(this);

    /// <summary>Starts the enforcer of memory.max (Go: armMemoryEnforcer).</summary>
    internal void ArmMemoryEnforcer(KernelT? k) => MemEnforcer.Arm(k);

    // Go: stopMemoryEnforcer.
    private void StopMemoryEnforcer() => _memEnforcer?.Stop();

    /// <summary>The active memory controllers with a finite memory.max, parents first (Go: limitedMemory).</summary>
    internal List<MemoryCtrl> LimitedMemory()
    {
        var limited = new List<MemoryCtrl>();
        if (Root?.Inode() is not CgroupNode root)
        {
            return limited;
        }
        TreeMu.RLock();
        try
        {
            void Visit(CgroupNode c)
            {
                if (c.Ctrls[(int)Kernel.Cgroup2Ctrl.Memory] is MemoryCtrl m && m.IsActive() && m.MaxBytes != long.MaxValue)
                {
                    limited.Add(m);
                }
            }
            Visit(root);
            root.WalkSubtreeLocked(c =>
            {
                Visit(c);
                return true;
            });
        }
        finally
        {
            TreeMu.RUnlock();
        }
        return limited;
    }

    // The memory that the enforcer compares with memory.max (Go: unreclaimableUsage).
    private static ulong UnreclaimableUsage(MemoryStats s) => s.Anonymous + s.Tmpfs + s.Ramdiskfs;

    /// <summary>
    /// Kills in each limited cgroup whose usage passes its limit. Returns true
    /// when a cgroup uses at least half of its limit (Go: checkMemoryLimits).
    /// </summary>
    internal bool CheckMemoryLimits(IContext ctx, KernelT k, List<MemoryCtrl> limited)
    {
        var subtrees = new HashSet<uint>[limited.Count];
        var all = new HashSet<uint>();
        TreeMu.RLock();
        try
        {
            for (int i = 0; i < limited.Count; i++)
            {
                subtrees[i] = [];
                MemoryCtrl.CollectMemCgIDs(limited[i].Node, subtrees[i]);
                MemoryCtrl.CollectMemCgIDs(limited[i].Node, all);
            }
        }
        finally
        {
            TreeMu.RUnlock();
        }
        k.MemoryFile()!.UpdateUsage(all);
        bool near = false;
        var killed = new HashSet<ThreadGroup>(ReferenceEqualityComparer.Instance);
        for (int i = limited.Count - 1; i >= 0; i--)
        {
            MemoryCtrl m = limited[i];
            ulong used = UnreclaimableUsage(MemoryCtrl.SumUsageStats(k, subtrees[i]));
            ulong limit = (ulong)m.MaxBytes;
            near = near || used >= limit / 2;
            m.OomCheck(ctx, k, used, limit, killed);
        }
        return near;
    }
}

internal sealed partial class MemoryCtrl
{
    // The thread groups that the enforcer killed and that are still in the
    // cgroup (Go: oomState.pending).
    internal Dictionary<ThreadGroup, bool>? OomPending;
    internal OomGate Gate;

    internal CgroupNode Node => _c;

    internal long MaxBytes => _maxBytes.Load();

    // Go: oomVictims. With group set it returns all candidates; otherwise the
    // one with the highest score, the lower ID on a tie.
    internal static List<OomCandidate> OomVictims(List<OomCandidate> candidates, bool group, ulong limit)
    {
        var sorted = new List<OomCandidate>(candidates);
        sorted.Sort((a, b) => (int)((long)a.Id - b.Id));
        if (group || sorted.Count <= 1)
        {
            return sorted;
        }
        long Score(OomCandidate c) => (long)c.Rss + c.Adj * (long)limit / 1000;
        OomCandidate largest = sorted[0];
        for (int i = 1; i < sorted.Count; i++)
        {
            if (Score(sorted[i]) > Score(largest))
            {
                largest = sorted[i];
            }
        }
        return [largest];
    }

    /// <summary>
    /// Compares the controller with its limit and ends processes of its
    /// subtree, as the OOM killer of Linux does (Go: oomCheck).
    /// </summary>
    internal void OomCheck(IContext ctx, KernelT k, ulong used, ulong limit, HashSet<ThreadGroup> killed)
    {
        bool over = used > limit;
        if (!over)
        {
            OomPending = null;
            Gate.ShouldKill(false, 0);
            return;
        }
        var fs = _c.Fs;
        var tasks = new List<(KTask T, MemoryCtrl Mem, CgroupNode Cg)>();
        MemoryCtrl ClosestMemory(CgroupNode c) => c.ClosestCtrls?[(int)Kernel.Cgroup2Ctrl.Memory] as MemoryCtrl ?? this;
        fs.TreeMu.RLock();
        fs.TasksMu.RLock();
        try
        {
            foreach (KTask t in _c.Tasks)
            {
                tasks.Add((t, this, _c));
            }
            _c.WalkSubtreeLocked(c =>
            {
                MemoryCtrl mem = ClosestMemory(c);
                foreach (KTask t in c.Tasks)
                {
                    tasks.Add((t, mem, c));
                }
                return true;
            });
        }
        finally
        {
            fs.TasksMu.RUnlock();
            fs.TreeMu.RUnlock();
        }
        var rootNS = k.RootPIDNamespace();
        var candidates = new Dictionary<ThreadGroup, OomCandidate>(ReferenceEqualityComparer.Instance);
        var order = new List<OomCandidate>();
        var present = new HashSet<ThreadGroup>(ReferenceEqualityComparer.Instance);
        foreach (var (t, mem, cg) in tasks)
        {
            ThreadGroup tg = t.ThreadGroup();
            present.Add(tg);
            if (t.ExitState() != Kernel.TaskExitState.TaskExitNone || tg.IsInitIn(rootNS))
            {
                continue;
            }
            if (!candidates.TryGetValue(tg, out OomCandidate? c))
            {
                c = new OomCandidate { Group = tg, Id = rootNS.IDOfThreadGroup(tg).Value, Mem = mem, Cgroup = cg.Path() };
                if (tg.Leader() is { } leader)
                {
                    c.Adj = leader.OOMScoreAdj();
                    c.Comm = leader.Name();
                    c.Uid = leader.Credentials().RealKUID.Value;
                }
                candidates[tg] = c;
                order.Add(c);
            }
            if (t.MemoryManager() is { } mm)
            {
                c.Rss = Math.Max(c.Rss, mm.ResidentSetSize());
                c.Vm = Math.Max(c.Vm, mm.VirtualMemorySize());
            }
        }
        if (OomPending is not null)
        {
            foreach (ThreadGroup tg in OomPending.Keys.ToList())
            {
                if (!present.Contains(tg))
                {
                    OomPending.Remove(tg);
                }
            }
        }
        foreach (OomCandidate c in order)
        {
            if (killed.Contains(c.Group))
            {
                return;
            }
        }
        if (!Gate.ShouldKill(true, OomPending?.Count ?? 0))
        {
            return;
        }
        var eligible = new List<OomCandidate>();
        foreach (OomCandidate c in order)
        {
            if (c.Adj > MemoryEnforcer.OomImmune)
            {
                eligible.Add(c);
            }
        }
        // Linux records the OOM event before it kills, also when no process
        // can be killed.
        CountOOMEvent(ctx);
        List<OomCandidate> victims = OomVictims(eligible, _oomGroup.Load(), limit);
        if (victims.Count == 0)
        {
            return;
        }
        OomCandidate selected = victims[0];
        MemoryCtrl? groupMem = OomGroupOf(selected.Mem, this);
        if (groupMem is not null)
        {
            victims = OomGroupMembers(eligible, groupMem);
        }
        KernelLogT klog = k.KernelLog();
        LogOOMContext(klog, _c.Path(), selected);
        OomPending ??= new Dictionary<ThreadGroup, bool>(ReferenceEqualityComparer.Instance);
        bool sent = false;
        foreach (OomCandidate v in OrderVictims(victims, selected))
        {
            LogOOMKill(klog, v);
            if (ReferenceEquals(v.Group, selected.Group) && groupMem is not null)
            {
                LogOOMGroup(klog, groupMem._c.Path());
            }
            v.Mem.CountOOMKill(ctx);
            if (k.SendExternalSignalThreadGroup(v.Group, new SignalInfo { Signo = (int)Linux.SIGKILL }) != Errno.NOERRNO)
            {
                continue;
            }
            OomPending[v.Group] = true;
            killed.Add(v.Group);
            sent = true;
        }
        if (groupMem is not null && sent)
        {
            groupMem.CountOOMGroupKill(ctx);
        }
    }

    // The highest controller with memory.oom.group on the path from mem up to
    // top, or null (Go: oomGroupOf).
    private static MemoryCtrl? OomGroupOf(MemoryCtrl mem, MemoryCtrl top)
    {
        MemoryCtrl? group = null;
        for (MemoryCtrl? cur = mem; cur is not null; cur = cur.Parent)
        {
            if (cur._oomGroup.Load())
            {
                group = cur;
            }
            if (ReferenceEquals(cur, top))
            {
                break;
            }
        }
        return group;
    }

    // The candidates in the subtree of group (Go: oomGroupMembers).
    private static List<OomCandidate> OomGroupMembers(List<OomCandidate> candidates, MemoryCtrl group)
    {
        var members = new List<OomCandidate>();
        foreach (OomCandidate c in candidates)
        {
            for (MemoryCtrl? cur = c.Mem; cur is not null; cur = cur.Parent)
            {
                if (ReferenceEquals(cur, group))
                {
                    members.Add(c);
                    break;
                }
            }
        }
        return members;
    }

    // Go: countOOMEvent.
    private void CountOOMEvent(IContext ctx)
    {
        _localHitMax.Add(1);
        _localOOM.Add(1);
        LocalEventsFile?.Notify(ctx);
        for (MemoryCtrl? cur = this; cur is not null; cur = cur.Parent)
        {
            cur._hitMax.Add(1);
            cur._oom.Add(1);
            cur.EventsFile?.Notify(ctx);
        }
    }

    // Go: countOOMKill.
    private void CountOOMKill(IContext ctx)
    {
        _localOOMKill.Add(1);
        LocalEventsFile?.Notify(ctx);
        for (MemoryCtrl? cur = this; cur is not null; cur = cur.Parent)
        {
            cur._oomKill.Add(1);
            cur.EventsFile?.Notify(ctx);
        }
    }

    // Go: countOOMGroupKill.
    private void CountOOMGroupKill(IContext ctx)
    {
        _localOOMGroupKill.Add(1);
        LocalEventsFile?.Notify(ctx);
        for (MemoryCtrl? cur = this; cur is not null; cur = cur.Parent)
        {
            cur._oomGroupKill.Add(1);
            cur.EventsFile?.Notify(ctx);
        }
    }

    // memory_oom_log_xplat.go.

    // Returns victims with selected first (Go: orderVictims).
    private static List<OomCandidate> OrderVictims(List<OomCandidate> victims, OomCandidate selected)
    {
        var first = new List<OomCandidate>();
        var rest = new List<OomCandidate>();
        foreach (OomCandidate v in victims)
        {
            (ReferenceEquals(v.Group, selected.Group) ? first : rest).Add(v);
        }
        first.AddRange(rest);
        return first;
    }

    // The name after "cpuset=": the last element of the path, or "/" (Go: oomCpusetName).
    private static string OomCpusetName(string cgroupPath)
    {
        if (cgroupPath is "/" or "")
        {
            return "/";
        }
        return GoPath.Base(cgroupPath);
    }

    // Go: logOOMContext.
    private static void LogOOMContext(KernelLogT klog, string limited, OomCandidate v)
    {
        klog.Printk(Kernel.KernelLogConsts.LogWarning, $"{v.Comm} invoked oom-killer: gfp_mask=0xcc0(GFP_KERNEL), order=0, oom_score_adj={v.Adj}");
        klog.Printk(Kernel.KernelLogConsts.LogInfo,
            $"oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset={OomCpusetName(v.Cgroup)},mems_allowed=0,oom_memcg={limited},task_memcg={v.Cgroup},task={v.Comm},pid={v.Id},uid={v.Uid}");
    }

    // Go: logOOMKill.
    private static void LogOOMKill(KernelLogT klog, OomCandidate v) =>
        klog.Printk(Kernel.KernelLogConsts.LogErr,
            $"Memory cgroup out of memory: Killed process {v.Id} ({v.Comm}) total-vm:{v.Vm >> 10}kB, anon-rss:{v.Rss >> 10}kB, file-rss:0kB, shmem-rss:0kB, UID:{v.Uid} pgtables:0kB oom_score_adj:{v.Adj}");

    // Go: logOOMGroup.
    private static void LogOOMGroup(KernelLogT klog, string groupPath) =>
        klog.Printk(Kernel.KernelLogConsts.LogInfo, $"Tasks in {groupPath} are going to be killed due to memory.oom.group set");
}
