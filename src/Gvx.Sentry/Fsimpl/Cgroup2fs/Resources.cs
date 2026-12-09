// Port of pkg/sentry/fsimpl/cgroup2fs/cpu.go, cpu_xplat.go (the files and
// the cpu.max budget), memory.go, memory_xplat.go (the files,
// without the memory.max enforcer), cpuset.go, cpuset_xplat.go, and the
// io controller of io_xplat.go.

using System.Buffers;
using System.Text;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Usage;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using AtomicBool = Gvx.AtomicBitops.Bool;
using AtomicInt64 = Gvx.AtomicBitops.Int64;
using AtomicUint64 = Gvx.AtomicBitops.Uint64;
using KTask = Gvx.Sentry.Kernel.Task;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using static Gvx.Sentry.Fsimpl.Cgroup2fs.CgText;

namespace Gvx.Sentry.Fsimpl.Cgroup2fs;

/// <summary>The cpu controller (Go: cpu).</summary>
internal sealed partial class CpuCtrl : IController
{
    // The limits Linux accepts for cpu.max (tg_set_cfs_bandwidth).
    private const long MinCPUPeriodUSec = 1000;
    private const long MaxCPUPeriodUSec = 1000000;
    private const long MinCPUQuotaUSec = 1000;
    private const long MaxCPUQuotaUSec = (1L << 44) - 1;
    private const long CpuMaxUnlimited = long.MaxValue;

    private readonly CgroupNode _c;
    private readonly CpuCtrl? _parent;
    private AtomicBool _detached;

    internal readonly System.Threading.Lock Mu = new();
    private readonly Dictionary<KTask, CPUStats> _baselineCharges = new(ReferenceEqualityComparer.Instance);
    internal CPUStats UsageField;

    private AtomicInt64 _weight;
    private AtomicInt64 _maxUSec;
    private AtomicInt64 _periodUSec;

    // Guards the creation of the budget, _burstUSec, and cpu.max updates
    // (Go: cpuBandwidth.mu).
    private readonly System.Threading.Lock _bandwidthMu = new();
    private long _burstUSec;

    // The budget; the first use creates it (Go: cpuBandwidth.node).
    private volatile CPUBandwidth? _bandwidthNode;

    internal CpuCtrl(CgroupNode c, CpuCtrl? parent)
    {
        _c = c;
        _parent = parent;
        _weight.Store(100);
        _maxUSec.Store(long.MaxValue);
        _periodUSec.Store(100000);
    }

    public bool CanEnter(IContext ctx, KTask t) => true;

    public void CancelEnter(IContext ctx, KTask t)
    {
    }

    public void Enter(IContext ctx, KTask t)
    {
        lock (Mu)
        {
            _baselineCharges[t] = TaskCPUStats(t);
        }
    }

    private void CommitTaskCharges(KTask t, CPUStats charge)
    {
        lock (Mu)
        {
            CPUStats outstanding = charge.DifferenceSince(_baselineCharges.GetValueOrDefault(t));
            UsageField.Accumulate(outstanding);
            _baselineCharges.Remove(t);
        }
    }

    public void Exit(IContext ctx, KTask t) => CommitTaskCharges(t, TaskCPUStats(t));

    public bool CanAttach(IContext ctx, AttachCtx actx) => true;

    public void CancelAttach(IContext ctx, AttachCtx actx)
    {
    }

    public void Attach(IContext ctx, AttachCtx actx)
    {
        foreach (KTask t in actx.Tasks)
        {
            CpuCtrl? oldCPU = actx.OldNodes.GetValueOrDefault(t)?.ClosestCtrls?[(int)Cgroup2Ctrl.CPU] as CpuCtrl;
            MigrateTaskCPU(t, oldCPU, this);
        }
    }

    // Moves the accounting of t from oldCPU to newCPU and wakes a task that
    // left a throttled cgroup (Go: migrateTaskCPU).
    internal static void MigrateTaskCPU(KTask t, CpuCtrl? oldCPU, CpuCtrl? newCPU)
    {
        if (ReferenceEquals(oldCPU, newCPU))
        {
            return;
        }
        CPUStats charge = TaskCPUStats(t);
        oldCPU?.CommitTaskCharges(t, charge);
        if (newCPU is not null)
        {
            lock (newCPU.Mu)
            {
                newCPU._baselineCharges[t] = charge;
            }
        }
        if (oldCPU is not null && oldCPU.BandwidthNode().Throttled())
        {
            t.WakeCPUBandwidth();
        }
    }

    // Fs.TreeMu and Fs.TasksMu are held.
    private void CollectCPUStatsLocked(ref CPUStats acc)
    {
        AccumulateDomainLocked(_c, ref acc);
        lock (Mu)
        {
            acc.Accumulate(UsageField);
        }
    }

    private void AccumulateDomainLocked(CgroupNode c, ref CPUStats acc)
    {
        foreach (KTask t in c.Tasks)
        {
            CPUStats charge = TaskCPUStats(t);
            CPUStats outstanding;
            lock (Mu)
            {
                outstanding = charge.DifferenceSince(_baselineCharges.GetValueOrDefault(t));
            }
            acc.Accumulate(outstanding);
        }
        foreach (CgroupNode child in c.ChildrenSet)
        {
            if (child.Ctrls[(int)Cgroup2Ctrl.CPU] is CpuCtrl childCtrl)
            {
                childCtrl.CollectCPUStatsLocked(ref acc);
            }
            else
            {
                AccumulateDomainLocked(child, ref acc);
            }
        }
    }

    private CPUStats CollectCPUStats()
    {
        var cs = default(CPUStats);
        _c.Fs.TreeMu.RLock();
        _c.Fs.TasksMu.RLock();
        try
        {
            CollectCPUStatsLocked(ref cs);
        }
        finally
        {
            _c.Fs.TasksMu.RUnlock();
            _c.Fs.TreeMu.RUnlock();
        }
        return cs;
    }

    // The CPU time of t: the measured wall time of its task goroutine, split
    // by the tick count of its system time (Go: taskCPUStats).
    private static CPUStats TaskCPUStats(KTask t)
    {
        CPUStats s = t.CPUStats();
        long total = t.CPUTimeMeasured();
        long sys = Math.Min(s.SysTime, total);
        s.SysTime = sys;
        s.UserTime = total - sys;
        return s;
    }

    // Go: bandwidthLimits. A quota of "max" becomes a negative quota.
    private static (long QuotaNS, long PeriodNS) BandwidthLimits(long quotaUSec, long periodUSec)
    {
        long period = periodUSec * 1000;
        return quotaUSec == CpuMaxUnlimited ? (-1, period) : (quotaUSec * 1000, period);
    }

    /// <summary>The budget of the controller (Go: bandwidthNode).</summary>
    internal CPUBandwidth BandwidthNode()
    {
        if (_bandwidthNode is { } node)
        {
            return node;
        }
        lock (_bandwidthMu)
        {
            return BandwidthNodeLocked(null);
        }
    }

    // The Kernel that owns the controller, or null (Go: bandwidthKernel).
    private KernelT? BandwidthKernel(IContext? ctx) =>
        (ctx is not null ? KernelT.KernelFromContext(ctx) : null) ?? _c.Fs.SaveKernel();

    // Creates the budget on first use with the stored limits. _bandwidthMu is
    // held (Go: bandwidthNodeLocked).
    private CPUBandwidth BandwidthNodeLocked(IContext? ctx)
    {
        if (_bandwidthNode is { } node)
        {
            return node;
        }
        CPUBandwidth? parent = _parent?.BandwidthNode();
        node = new CPUBandwidth(parent, _c.Fs.BandwidthClock());
        long quotaUSec = _maxUSec.Load();
        if (quotaUSec != CpuMaxUnlimited && IsActive())
        {
            var (quota, period) = BandwidthLimits(quotaUSec, _periodUSec.Load());
            node.SetLimits(BandwidthKernel(ctx), quota, period);
        }
        _bandwidthNode = node;
        return node;
    }

    /// <summary>The budget if it exists (Go: bandwidth.node.Load).</summary>
    internal CPUBandwidth? LoadedBandwidthNode => _bandwidthNode;

    /// <summary>Stores a restored budget (Go: loadNode).</summary>
    internal void StoreBandwidthNode(CPUBandwidth? node) => _bandwidthNode = node;

    /// <summary>
    /// Removes the limit of a controller that leaves the tree and frees the
    /// tasks it holds back (Go: releaseBandwidth).
    /// </summary>
    internal void ReleaseBandwidth()
    {
        lock (_bandwidthMu)
        {
            if (_bandwidthNode is { } node)
            {
                var (quota, period) = BandwidthLimits(CpuMaxUnlimited, _periodUSec.Load());
                node.SetLimits((KernelT?)null, quota, period);
            }
        }
    }

    /// <summary>Whether cpu.max has a finite quota.</summary>
    internal bool HasFiniteMax => _maxUSec.Load() != CpuMaxUnlimited;

    public InterfaceFile[] InterfaceFiles() =>
    [
        new("cpu.stat", new CpuStat(this), 0x124) { ShowAtRoot = true },
        new("cpu.max", new CpuMax(this), 0x1A4),
        new("cpu.weight", new CpuWeight(this), 0x1A4),
    ];

    public string[] InterfaceFileNames() => ["cpu.stat", "cpu.max", "cpu.weight"];

    internal InterfaceFile[] XplatInterfaceFiles() =>
    [
        new("cpu.max.burst", new CpuMaxBurst(this), 0x1A4),
        new("cpu.idle", new CpuIdle(), 0x1A4),
    ];

    public void Detach()
    {
        _detached.Store(true);
        ReleaseBandwidth();
    }

    public bool IsActive() => !_detached.Load();

    // Go: validateCPUMax.
    private static Errno ValidateCPUMax(long quotaUSec, long periodUSec)
    {
        if (periodUSec < MinCPUPeriodUSec || periodUSec > MaxCPUPeriodUSec)
        {
            return Errno.EINVAL;
        }
        if (quotaUSec != CpuMaxUnlimited && (quotaUSec < MinCPUQuotaUSec || quotaUSec > MaxCPUQuotaUSec))
        {
            return Errno.EINVAL;
        }
        return Errno.NOERRNO;
    }

    // Go: validateCPUMaxBurst.
    private static Errno ValidateCPUMaxBurst(long quotaUSec, long burstUSec)
    {
        if (burstUSec < 0 || burstUSec > MaxCPUQuotaUSec)
        {
            return Errno.EINVAL;
        }
        if (quotaUSec != CpuMaxUnlimited && (burstUSec > quotaUSec || burstUSec > MaxCPUQuotaUSec - quotaUSec))
        {
            return Errno.EINVAL;
        }
        return Errno.NOERRNO;
    }

    // Stores a new value of cpu.max and applies it to the budget (Go: setMax).
    private Errno SetMax(IContext ctx, long quotaUSec, long periodUSec)
    {
        lock (_bandwidthMu)
        {
            Errno err = ValidateCPUMax(quotaUSec, periodUSec);
            if (err == Errno.NOERRNO)
            {
                err = ValidateCPUMaxBurst(quotaUSec, _burstUSec);
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            _maxUSec.Store(quotaUSec);
            _periodUSec.Store(periodUSec);
            if (!IsActive() || _c.Deleted())
            {
                // A removed controller has no tasks.
                return Errno.NOERRNO;
            }
            var (quota, period) = BandwidthLimits(quotaUSec, periodUSec);
            BandwidthNodeLocked(ctx).SetLimits(BandwidthKernel(ctx), quota, period);
            return Errno.NOERRNO;
        }
    }

    // Writes data of at most 1024 bytes; returns the trimmed text.
    private static Errno ReadSmall(IContext ctx, IOSequence src, out byte[] buf, out string str)
    {
        str = "";
        buf = [];
        if (src.NumBytes > 1024)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyAll(ctx, src, out buf, out _);
        if (err == Errno.NOERRNO)
        {
            str = Trim(buf);
        }
        return err;
    }

    // cpu.stat.
    private sealed partial class CpuStat(CpuCtrl cc) : IDynamicBytesSource
    {
        internal CpuCtrl SavedCc => cc;

        public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
        {
            CPUStats cs = cc.CollectCPUStats();
            long usageUSec = (cs.UserTime + cs.SysTime) / 1000;
            long sysUSec = Math.Min(Math.Max(cs.SysTime / 1000, 0), usageUSec);
            long userUSec = usageUSec - sysUSec;
            CPUBandwidthStats bw = cc.BandwidthNode().Stats();
            WKV(buf, "usage_usec"u8, usageUSec);
            WKV(buf, "user_usec"u8, userUSec);
            WKV(buf, "system_usec"u8, sysUSec);
            W(buf, "nice_usec 0\n"u8);
            WKV(buf, "nr_periods"u8, (long)bw.Periods);
            WKV(buf, "nr_throttled"u8, (long)bw.Throttled);
            WKV(buf, "throttled_usec"u8, bw.ThrottledTime / 1000);
            W(buf, "nr_bursts 0\nburst_usec 0\n"u8);
            return Errno.NOERRNO;
        }
    }

    // cpu.max.
    private sealed partial class CpuMax(CpuCtrl cc) : IWritableDynamicBytesSource
    {
        internal CpuCtrl SavedCc => cc;

        public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
        {
            long quota = cc._maxUSec.Load();
            long period = cc._periodUSec.Load();
            W(buf, quota == long.MaxValue ? $"max {period}\n" : $"{quota} {period}\n");
            return Errno.NOERRNO;
        }

        public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
        {
            n = 0;
            Errno err = ReadSmall(ctx, src, out byte[] buf, out string str);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            string[] fields = Fields(str);
            if (fields.Length < 1 || fields.Length > 2)
            {
                return Errno.EINVAL;
            }
            long quota;
            if (fields[0] == "max")
            {
                quota = long.MaxValue;
            }
            else if (!ParseInt(fields[0], 64, out quota) || quota <= 0)
            {
                return Errno.EINVAL;
            }
            long period;
            if (fields.Length == 2)
            {
                if (!ParseInt(fields[1], 64, out period) || period <= 0)
                {
                    return Errno.EINVAL;
                }
            }
            else
            {
                period = cc._periodUSec.Load();
            }
            err = cc.SetMax(ctx, quota, period);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            n = buf.Length;
            return Errno.NOERRNO;
        }
    }

    // cpu.weight.
    private sealed partial class CpuWeight(CpuCtrl cc) : IWritableDynamicBytesSource
    {
        internal CpuCtrl SavedCc => cc;

        public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
        {
            W(buf, $"{cc._weight.Load()}\n");
            return Errno.NOERRNO;
        }

        public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
        {
            n = 0;
            Errno err = ReadSmall(ctx, src, out byte[] buf, out string str);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (!ParseInt(str, 64, out long val))
            {
                return Errno.EINVAL;
            }
            if (val < 1 || val > 10000)
            {
                return Errno.ERANGE;
            }
            cc._weight.Store(val);
            n = buf.Length;
            return Errno.NOERRNO;
        }
    }

    // cpu.max.burst.
    private sealed partial class CpuMaxBurst(CpuCtrl cc) : IWritableDynamicBytesSource
    {
        internal CpuCtrl SavedCc => cc;

        private AtomicInt64 _burstUSec;

        public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
        {
            W(buf, $"{_burstUSec.Load()}\n");
            return Errno.NOERRNO;
        }

        public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
        {
            n = 0;
            Errno err = ReadSmall(ctx, src, out byte[] buf, out string str);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (str.Length == 0)
            {
                return Errno.EINVAL;
            }
            foreach (char ch in str)
            {
                if (ch < '0' || ch > '9')
                {
                    return Errno.EINVAL;
                }
            }
            if (!ParseUint(str, 64, out ulong val) || val > MaxCPUQuotaUSec)
            {
                return Errno.EINVAL;
            }
            long burst = (long)val;
            lock (cc._bandwidthMu)
            {
                err = ValidateCPUMaxBurst(cc._maxUSec.Load(), burst);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                _burstUSec.Store(burst);
                cc._burstUSec = burst;
            }
            n = buf.Length;
            return Errno.NOERRNO;
        }
    }

    // cpu.idle.
    private sealed partial class CpuIdle : IWritableDynamicBytesSource
    {
        private AtomicBool _idle;

        public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
        {
            W(buf, _idle.Load() ? "1\n" : "0\n");
            return Errno.NOERRNO;
        }

        public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
        {
            n = 0;
            Errno err = ReadSmall(ctx, src, out byte[] buf, out string str);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            switch (str)
            {
                case "0":
                    _idle.Store(false);
                    break;
                case "1":
                    _idle.Store(true);
                    break;
                default:
                    return Errno.EINVAL;
            }
            n = buf.Length;
            return Errno.NOERRNO;
        }
    }
}

/// <summary>The memory controller (Go: memory).</summary>
internal sealed partial class MemoryCtrl(CgroupNode c, MemoryCtrl? parent, uint id) : IController
{
    private readonly CgroupNode _c = c;
    internal readonly MemoryCtrl? Parent = parent;
    internal readonly uint Id = id;
    private AtomicBool _detached;
    private AtomicInt64 _maxBytes = new(long.MaxValue);
    private AtomicInt64 _highBytes = new(long.MaxValue);
    private AtomicBool _oomGroup;

    // OOM bookkeeping (Go: oomState); the memory.max enforcer counts the
    // events (MemoryEnforcer.cs).
    private AtomicUint64 _hitMax, _oom, _oomKill, _oomGroupKill;
    private AtomicUint64 _localHitMax, _localOOM, _localOOMKill, _localOOMGroupKill;
    internal EventFile? EventsFile;
    internal EventFile? LocalEventsFile;

    public bool CanEnter(IContext ctx, KTask t) => true;

    public void CancelEnter(IContext ctx, KTask t)
    {
    }

    public void Enter(IContext ctx, KTask t) => t.SetMemCgID(Id);

    public void Exit(IContext ctx, KTask t) => t.SetMemCgID(0);

    public bool CanAttach(IContext ctx, AttachCtx actx) => true;

    public void CancelAttach(IContext ctx, AttachCtx actx)
    {
    }

    public void Attach(IContext ctx, AttachCtx actx)
    {
        foreach (KTask t in actx.Tasks)
        {
            t.SetMemCgID(Id);
        }
    }

    public InterfaceFile[] InterfaceFiles() =>
    [
        new("memory.events", new MemoryEvents(this, false), 0x124) { IsEvent = true, OnEventCreated = f => EventsFile = f },
        new("memory.current", new MemoryCurrent(this), 0x124),
        new("memory.stat", new MemoryStat(this), 0x124) { ShowAtRoot = true },
        new("memory.max", new MemoryLimit(this, MemoryLimit.Kind.Max), 0x1A4),
        new("memory.high", new MemoryLimit(this, MemoryLimit.Kind.High), 0x1A4),
        new("memory.oom.group", new MemoryOOMGroup(this), 0x1A4) { NsDelegatable = true },
    ];

    public string[] InterfaceFileNames() => ["memory.events", "memory.current", "memory.stat", "memory.max", "memory.high", "memory.oom.group"];

    internal InterfaceFile[] XplatInterfaceFiles() =>
    [
        new("memory.min", new LimitValue(0, LimitValue.Kind.Min), 0x1A4),
        new("memory.low", new LimitValue(0, LimitValue.Kind.Low), 0x1A4),
        new("memory.swap.max", new LimitValue(long.MaxValue, LimitValue.Kind.SwapMax), 0x1A4),
        new("memory.swap.high", new LimitValue(long.MaxValue, LimitValue.Kind.SwapHigh), 0x1A4),
        new("memory.swap.current", new Fixed("0\n", Fixed.Kind.SwapCurrent), 0x124),
        new("memory.swap.peak", new Fixed("0\n", Fixed.Kind.SwapPeak), 0x124),
        new("memory.swap.events", new Fixed("high 0\nmax 0\nfail 0\n", Fixed.Kind.SwapEvents), 0x124) { IsEvent = true },
        new("memory.events.local", new MemoryEvents(this, true), 0x124) { IsEvent = true, OnEventCreated = f => LocalEventsFile = f },
    ];

    public void Detach() => _detached.Store(true);

    public bool IsActive() => !_detached.Load();

    // Collects the memory cgroup IDs of c's subtree. Fs.TreeMu is held (Go: collectMemCgIDs).
    internal static void CollectMemCgIDs(CgroupNode c, HashSet<uint> memCgIDs)
    {
        if (c.Ctrls[(int)Cgroup2Ctrl.Memory] is MemoryCtrl mem)
        {
            memCgIDs.Add(mem.Id);
        }
        foreach (CgroupNode child in c.ChildrenSet)
        {
            CollectMemCgIDs(child, memCgIDs);
        }
    }

    // Go: getUsage.
    internal static ulong GetUsage(KernelT k, HashSet<uint> memCgIDs)
    {
        k.MemoryFile()!.UpdateUsage(memCgIDs);
        ulong total = 0;
        foreach (uint id in memCgIDs)
        {
            total += k.MemoryFile()!.Accounting().CopyPerCg(id).Total;
        }
        return total;
    }

    // Go: sumUsageStats.
    internal static MemoryStats SumUsageStats(KernelT k, HashSet<uint> memCgIDs)
    {
        var sum = default(MemoryStats);
        foreach (uint id in memCgIDs)
        {
            MemoryStats s = k.MemoryFile()!.Accounting().CopyPerCg(id).Stats;
            sum.System += s.System;
            sum.Anonymous += s.Anonymous;
            sum.PageCache += s.PageCache;
            sum.Tmpfs += s.Tmpfs;
            sum.Mapped += s.Mapped;
            sum.Ramdiskfs += s.Ramdiskfs;
        }
        return sum;
    }

    private HashSet<uint> SubtreeIDs()
    {
        var memCgIDs = new HashSet<uint>();
        _c.Fs.TreeMu.RLock();
        try
        {
            CollectMemCgIDs(_c, memCgIDs);
        }
        finally
        {
            _c.Fs.TreeMu.RUnlock();
        }
        return memCgIDs;
    }

    /// <summary>Parses a memory limit: "max" or bytes with an optional k/m/g/t/p/e suffix (Go: parseMemoryLimit).</summary>
    internal static bool ParseMemoryLimit(string str, out long val)
    {
        val = 0;
        if (str == "max")
        {
            val = long.MaxValue;
            return true;
        }
        if (str.Length == 0)
        {
            return false;
        }
        byte[] b = Encoding.UTF8.GetBytes(str);
        int idx = -1;
        for (int i = 0; i < b.Length; i++)
        {
            byte ch = b[i];
            if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z'))
            {
                idx = i;
                break;
            }
        }
        ReadOnlySpan<byte> numStr = idx == -1 ? b : b.AsSpan(0, idx);
        string suffix = idx == -1 ? "" : Encoding.UTF8.GetString(b.AsSpan(idx)).ToLowerInvariant();
        int shift = 0;
        if (suffix != "")
        {
            switch (suffix[0])
            {
                case 'k': shift = 10; break;
                case 'm': shift = 20; break;
                case 'g': shift = 30; break;
                case 't': shift = 40; break;
                case 'p': shift = 50; break;
                case 'e': shift = 60; break;
                default: return false;
            }
            string rem = suffix[1..];
            if (rem != "" && rem != "b" && rem != "ib")
            {
                return false;
            }
        }
        if (numStr.Length == 0)
        {
            return false;
        }
        foreach (byte ch in numStr)
        {
            if (ch < '0' || ch > '9')
            {
                return false;
            }
        }
        if (!GoText.TryParseUint(numStr, 10, out ulong v))
        {
            // Only a range error is possible over digits.
            val = long.MaxValue;
            return true;
        }
        ulong pageMax = (ulong)(long.MaxValue & ~(long)(HostArch.PageSize - 1));
        if (suffix != "")
        {
            if (v > ulong.MaxValue >> shift)
            {
                val = long.MaxValue;
                return true;
            }
            v <<= shift;
        }
        if (v >= pageMax)
        {
            val = long.MaxValue;
            return true;
        }
        val = (long)(v & ~(HostArch.PageSize - 1));
        return true;
    }

    private static void FormatMemoryLimit(long val, ArrayBufferWriter<byte> buf) => W(buf, val == long.MaxValue ? "max\n" : $"{val}\n");

    // Go: writeMemoryLimit.
    private static Errno WriteMemoryLimit(IContext ctx, IOSequence src, ref AtomicInt64 target, out long n)
    {
        n = 0;
        if (src.NumBytes > 1024)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyAll(ctx, src, out byte[] buf, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!ParseMemoryLimit(Trim(buf), out long val))
        {
            return Errno.EINVAL;
        }
        target.Store(val);
        n = buf.Length;
        return Errno.NOERRNO;
    }

    // memory.events and memory.events.local.
    private sealed partial class MemoryEvents(MemoryCtrl m, bool local) : IDynamicBytesSource
    {
        internal MemoryCtrl SavedM => m;

        internal bool SavedLocal => local;

        public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
        {
            ulong max = local ? m._localHitMax.Load() : m._hitMax.Load();
            ulong oom = local ? m._localOOM.Load() : m._oom.Load();
            ulong kill = local ? m._localOOMKill.Load() : m._oomKill.Load();
            ulong groupKill = local ? m._localOOMGroupKill.Load() : m._oomGroupKill.Load();
            W(buf, $"low 0\nhigh 0\nmax {max}\noom {oom}\noom_kill {kill}\noom_group_kill {groupKill}\nsock_throttled 0\n");
            return Errno.NOERRNO;
        }
    }

    // memory.current.
    private sealed partial class MemoryCurrent(MemoryCtrl m) : IDynamicBytesSource
    {
        internal MemoryCtrl SavedM => m;

        public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
        {
            W(buf, $"{GetUsage(KernelT.KernelFromContext(ctx)!, m.SubtreeIDs())}\n");
            return Errno.NOERRNO;
        }
    }

    // memory.stat.
    private sealed partial class MemoryStat(MemoryCtrl m) : IDynamicBytesSource
    {
        internal MemoryCtrl SavedM => m;

        public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
        {
            KernelT? k = KernelT.KernelFromContext(ctx);
            var s = default(MemoryStats);
            if (k?.MemoryFile() is { } mf)
            {
                if (m._c.Parent is null)
                {
                    // The root accounts all sandbox memory, also that of
                    // tasks no memory cgroup owns.
                    mf.UpdateUsage(null);
                    s = mf.Accounting().CopyPerCg(0).Stats;
                }
                else
                {
                    HashSet<uint> ids = m.SubtreeIDs();
                    mf.UpdateUsage(ids);
                    s = SumUsageStats(k, ids);
                }
            }
            ulong anon = s.Anonymous;
            ulong file = s.PageCache + s.Mapped + s.Tmpfs + s.Ramdiskfs;
            (string, ulong)[] kvs =
            [
                ("anon", anon), ("file", file), ("kernel", s.System), ("kernel_stack", 0), ("pagetables", 0), ("sock", 0),
                ("shmem", s.Tmpfs), ("file_mapped", s.Mapped), ("file_dirty", 0), ("file_writeback", 0), ("anon_thp", 0),
                ("inactive_anon", s.Anonymous + s.Tmpfs), ("active_anon", 0), ("inactive_file", s.PageCache + s.Ramdiskfs),
                ("active_file", s.Mapped), ("unevictable", 0), ("slab_reclaimable", 0), ("slab_unreclaimable", 0), ("slab", 0),
            ];
            foreach ((string key, ulong val) in kvs)
            {
                W(buf, $"{key} {val}\n");
            }
            return Errno.NOERRNO;
        }
    }

    // memory.max and memory.high. A finite memory.max is recorded, but the
    // enforcer is not ported.
    private sealed partial class MemoryLimit(MemoryCtrl m, MemoryLimit.Kind kind) : IWritableDynamicBytesSource
    {
        internal MemoryCtrl SavedM => m;

        internal Kind SavedKind => kind;

        public enum Kind
        {
            Max,
            High,
        }

        public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
        {
            FormatMemoryLimit(kind == Kind.Max ? m._maxBytes.Load() : m._highBytes.Load(), buf);
            return Errno.NOERRNO;
        }

        public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n) =>
            kind == Kind.Max ? WriteMax(ctx, src, out n) : WriteMemoryLimit(ctx, src, ref m._highBytes, out n);

        // A finite limit starts the enforcer of memory.max (Go: memoryMax.Write).
        private Errno WriteMax(IContext ctx, IOSequence src, out long n)
        {
            Errno err = WriteMemoryLimit(ctx, src, ref m._maxBytes, out n);
            if (err == Errno.NOERRNO && m._maxBytes.Load() != long.MaxValue)
            {
                m._c.Fs.ArmMemoryEnforcer(KernelT.KernelFromContext(ctx));
            }
            return err;
        }
    }

    // memory.oom.group.
    private sealed partial class MemoryOOMGroup(MemoryCtrl m) : IWritableDynamicBytesSource
    {
        internal MemoryCtrl SavedM => m;

        public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
        {
            W(buf, m._oomGroup.Load() ? "1\n" : "0\n");
            return Errno.NOERRNO;
        }

        public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
        {
            n = 0;
            if (src.NumBytes > 1024)
            {
                return Errno.EINVAL;
            }
            Errno err = CopyAll(ctx, src, out byte[] buf, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (!ParseInt(Trim(buf), 64, out long val) || (val != 0 && val != 1))
            {
                return Errno.EINVAL;
            }
            m._oomGroup.Store(val == 1);
            n = buf.Length;
            return Errno.NOERRNO;
        }
    }

    // memory.min, memory.low, memory.swap.max, and memory.swap.high; kind
    // names the Go type (memoryMin, memoryLow, memorySwapMax, memorySwapHigh).
    private sealed partial class LimitValue(long initial, LimitValue.Kind kind) : IWritableDynamicBytesSource
    {
        public enum Kind
        {
            Min,
            Low,
            SwapMax,
            SwapHigh,
        }

        internal Kind SavedKind => kind;

        private AtomicInt64 _bytes = new(initial);

        public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
        {
            FormatMemoryLimit(_bytes.Load(), buf);
            return Errno.NOERRNO;
        }

        public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n) =>
            WriteMemoryLimit(ctx, src, ref _bytes, out n);
    }

    // Files with fixed contents; kind names the Go type (memorySwapCurrent,
    // memorySwapPeak, memorySwapEvents).
    private sealed partial class Fixed(string text, Fixed.Kind kind) : IDynamicBytesSource
    {
        public enum Kind
        {
            SwapCurrent,
            SwapPeak,
            SwapEvents,
        }

        internal Kind SavedKind => kind;

        public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
        {
            W(buf, text);
            return Errno.NOERRNO;
        }
    }
}

/// <summary>The cpuset controller (Go: cpuset).</summary>
internal sealed partial class CpusetCtrl(CgroupNode c, CpusetCtrl? parent) : IController
{
    internal readonly CpusetCtrl? Parent = parent;
    private AtomicBool _detached;
    internal readonly System.Threading.Lock Mu = new();
    private Bitmap? _cpus;
    private Bitmap? _mems;

    internal CgroupNode Cgroup => c;

    public bool CanEnter(IContext ctx, KTask t) => true;

    public void CancelEnter(IContext ctx, KTask t)
    {
    }

    public void Enter(IContext ctx, KTask t)
    {
    }

    public void Exit(IContext ctx, KTask t)
    {
    }

    public bool CanAttach(IContext ctx, AttachCtx actx) => true;

    public void CancelAttach(IContext ctx, AttachCtx actx)
    {
    }

    public void Attach(IContext ctx, AttachCtx actx)
    {
    }

    public InterfaceFile[] InterfaceFiles() =>
    [
        new("cpuset.cpus", new CpusetList(this, true), 0x1A4),
        new("cpuset.mems", new CpusetList(this, false), 0x1A4),
    ];

    public string[] InterfaceFileNames() => ["cpuset.cpus", "cpuset.mems"];

    public void Detach() => _detached.Store(true);

    public bool IsActive() => !_detached.Load();

    // Intersects eff with the set CPUs, unless they are unset, empty, or
    // disjoint from eff (Linux update_cpumasks_hier) (Go: intersectCPUs).
    internal bool[] IntersectCPUs(bool[] eff, uint cores)
    {
        lock (Mu)
        {
            if (_cpus is null || _cpus.Value.IsEmpty())
            {
                return eff;
            }
            var next = new bool[eff.Length];
            bool any = false;
            _cpus.Value.ForEach(0, cores, idx =>
            {
                if (idx < eff.Length && eff[idx])
                {
                    next[idx] = true;
                    any = true;
                }
                return true;
            });
            return any ? next : eff;
        }
    }

    // cpuset.cpus and cpuset.mems.
    private sealed partial class CpusetList(CpusetCtrl cs, bool cpus) : IWritableDynamicBytesSource
    {
        internal CpusetCtrl SavedCs => cs;

        internal bool SavedCpus => cpus;

        public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
        {
            lock (cs.Mu)
            {
                Bitmap? b = cpus ? cs._cpus : cs._mems;
                W(buf, b is null ? "\n" : BitmapFormat.FormatList(b.Value) + "\n");
            }
            return Errno.NOERRNO;
        }

        public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
        {
            n = 0;
            if (src.NumBytes > (long)HostArch.PageSize)
            {
                return Errno.EINVAL;
            }
            uint max = 1;
            if (cpus)
            {
                KernelT? k = KernelT.KernelFromContext(ctx);
                if (k is null)
                {
                    return Errno.EINVAL;
                }
                max = (uint)k.ApplicationCores();
            }
            Errno err = CopyAll(ctx, src, out byte[] data, out int cnt);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (BitmapFormat.ParseList(Str(data.AsSpan(0, cnt)), max, out Bitmap b) is not null)
            {
                return Errno.EINVAL;
            }
            lock (cs.Mu)
            {
                if (cpus)
                {
                    cs._cpus = b;
                }
                else
                {
                    cs._mems = b;
                }
            }
            n = cnt;
            return Errno.NOERRNO;
        }
    }
}

/// <summary>cpuset.cpus.effective (Go: cpusetCpusEffective).</summary>
internal sealed partial class CpusetCpusEffective(CpusetCtrl cs) : IDynamicBytesSource
{
    internal CpusetCtrl SavedCs => cs;

    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        int cores = 1;
        if (KernelT.KernelFromContext(ctx) is { } k && k.ApplicationCores() > 0)
        {
            cores = (int)k.ApplicationCores();
        }
        var chain = new List<CpusetCtrl>();
        for (CpusetCtrl? cur = cs; cur is not null; cur = cur.Parent)
        {
            chain.Add(cur);
        }
        var eff = new bool[cores];
        Array.Fill(eff, true);
        for (int i = chain.Count - 1; i >= 0; i--)
        {
            eff = chain[i].IntersectCPUs(eff, (uint)cores);
        }
        var b = new StringBuilder();
        bool first = true;
        for (int i = 0; i < eff.Length;)
        {
            if (!eff[i])
            {
                i++;
                continue;
            }
            int start = i;
            while (i + 1 < eff.Length && eff[i + 1])
            {
                i++;
            }
            if (!first)
            {
                b.Append(',');
            }
            first = false;
            b.Append(start);
            if (i > start)
            {
                b.Append('-').Append(i);
            }
            i++;
        }
        W(buf, b.Append('\n').ToString());
        return Errno.NOERRNO;
    }
}

/// <summary>cpuset.mems.effective: a single NUMA node (Go: cpusetMemsEffective).</summary>
internal sealed partial class CpusetMemsEffective : IDynamicBytesSource
{
    // The cpuset, which Go keeps for checkpoints (cpusetMemsEffective.cs).
    internal CpusetCtrl? SavedCs { get; init; }

    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        W(buf, "0\n");
        return Errno.NOERRNO;
    }
}

/// <summary>The io controller (Go: ioCtrl).</summary>
internal sealed partial class IoCtrl(CgroupNode c, IoCtrl? parent) : IController
{
    private const ulong DefaultWeight = 100;
    private const ulong MinWeight = 1;
    private const ulong MaxWeight = 10000;
    private const long MaxWriteLen = 4096;
    private const ulong LimitMax = ulong.MaxValue;

    private sealed class DevStats
    {
        public ulong Rbytes, Wbytes, Rios, Wios, Dbytes, Dios;

        public bool IsZero() => Rbytes == 0 && Wbytes == 0 && Rios == 0 && Wios == 0 && Dbytes == 0 && Dios == 0;
    }

    private struct MaxRule
    {
        public ulong Rbps, Wbps, Riops, Wiops;

        public static MaxRule Default() => new() { Rbps = LimitMax, Wbps = LimitMax, Riops = LimitMax, Wiops = LimitMax };

        public readonly bool IsUnbounded() => Rbps == LimitMax && Wbps == LimitMax && Riops == LimitMax && Wiops == LimitMax;
    }

    internal CgroupNode Cgroup => c;

    private AtomicBool _detached;
    private readonly System.Threading.Lock _mu = new();
    private Dictionary<ulong, DevStats>? _stats;
    private ulong _defaultWeight = DefaultWeight;
    private Dictionary<ulong, ulong>? _weights;
    private Dictionary<ulong, MaxRule>? _maxRules;

    public bool CanEnter(IContext ctx, KTask t) => true;

    public void CancelEnter(IContext ctx, KTask t)
    {
    }

    public void Enter(IContext ctx, KTask t)
    {
    }

    public void Exit(IContext ctx, KTask t)
    {
    }

    public bool CanAttach(IContext ctx, AttachCtx actx) => true;

    public void CancelAttach(IContext ctx, AttachCtx actx)
    {
    }

    public void Attach(IContext ctx, AttachCtx actx)
    {
    }

    public void Detach() => _detached.Store(true);

    public bool IsActive() => !_detached.Load();

    public InterfaceFile[] InterfaceFiles() =>
    [
        new("io.stat", new IoStat(this), 0x124) { ShowAtRoot = true },
        new("io.weight", new IoWeight(this), 0x1A4),
        new("io.max", new IoMax(this), 0x1A4),
    ];

    public string[] InterfaceFileNames() => ["io.stat", "io.weight", "io.max"];

    private static ulong Pack(uint major, uint minor) => ((ulong)major << 32) | minor;

    private static string Unpack(ulong key) => $"{(uint)(key >> 32)}:{(uint)key}";

    private static bool ParseDev(string s, out ulong key)
    {
        key = 0;
        int i = s.IndexOf(':', StringComparison.Ordinal);
        if (i < 0 || i == 0 || i == s.Length - 1)
        {
            return false;
        }
        if (!ParseUint(s[..i], 32, out ulong maj) || !ParseUint(s[(i + 1)..], 32, out ulong min))
        {
            return false;
        }
        key = Pack((uint)maj, (uint)min);
        return true;
    }

    // Charges I/O to this controller and its ancestors (Go: account).
    internal void Account(uint major, uint minor, Blockdev.Op op, ulong nbytes, ulong ios)
    {
        ulong key = Pack(major, minor);
        for (IoCtrl? cur = this; cur is not null; cur = cur._parent)
        {
            lock (cur._mu)
            {
                cur._stats ??= [];
                if (!cur._stats.TryGetValue(key, out DevStats? st))
                {
                    st = new DevStats();
                    cur._stats[key] = st;
                }
                switch (op)
                {
                    case Blockdev.Op.Read:
                        st.Rbytes += nbytes;
                        st.Rios += ios;
                        break;
                    case Blockdev.Op.Write:
                        st.Wbytes += nbytes;
                        st.Wios += ios;
                        break;
                    case Blockdev.Op.Discard:
                        st.Dbytes += nbytes;
                        st.Dios += ios;
                        break;
                }
            }
        }
    }

    private readonly IoCtrl? _parent = parent;

    private static string FormatLimit(ulong v) => v == LimitMax ? "max" : v.ToString(System.Globalization.CultureInfo.InvariantCulture);

    private static Errno ReadFields(IContext ctx, IOSequence src, out string[] fields, out int n)
    {
        fields = [];
        n = 0;
        if (src.NumBytes == 0 || src.NumBytes > MaxWriteLen)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyAll(ctx, src, out byte[] raw, out n);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fields = Fields(Str(raw.AsSpan(0, n)));
        return Errno.NOERRNO;
    }

    // io.stat.
    private sealed partial class IoStat(IoCtrl io) : IDynamicBytesSource
    {
        internal IoCtrl SavedIo => io;

        public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
        {
            var rows = new List<(ulong Key, DevStats St)>();
            lock (io._mu)
            {
                if (io._stats is not null)
                {
                    foreach ((ulong k, DevStats st) in io._stats)
                    {
                        if (!st.IsZero())
                        {
                            rows.Add((k, new DevStats { Rbytes = st.Rbytes, Wbytes = st.Wbytes, Rios = st.Rios, Wios = st.Wios, Dbytes = st.Dbytes, Dios = st.Dios }));
                        }
                    }
                }
            }
            rows.Sort((a, b) => a.Key.CompareTo(b.Key));
            foreach ((ulong k, DevStats st) in rows)
            {
                W(buf, $"{Unpack(k)} rbytes={st.Rbytes} wbytes={st.Wbytes} rios={st.Rios} wios={st.Wios} dbytes={st.Dbytes} dios={st.Dios}\n");
            }
            return Errno.NOERRNO;
        }
    }

    // io.weight.
    private sealed partial class IoWeight(IoCtrl io) : IWritableDynamicBytesSource
    {
        internal IoCtrl SavedIo => io;

        public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
        {
            ulong defW;
            List<KeyValuePair<ulong, ulong>> rows;
            lock (io._mu)
            {
                defW = io._defaultWeight == 0 ? DefaultWeight : io._defaultWeight;
                rows = io._weights is null ? [] : [.. io._weights];
            }
            rows.Sort((a, b) => a.Key.CompareTo(b.Key));
            W(buf, $"default {defW}\n");
            foreach ((ulong k, ulong w) in rows)
            {
                W(buf, $"{Unpack(k)} {w}\n");
            }
            return Errno.NOERRNO;
        }

        private static bool ParseWeight(string s, out ulong w) => ParseUint(s, 64, out w) && w >= MinWeight && w <= MaxWeight;

        public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
        {
            n = 0;
            Errno err = ReadFields(ctx, src, out string[] fields, out int cnt);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (fields.Length == 0 || fields.Length > 2)
            {
                return Errno.EINVAL;
            }
            ulong w;
            if (fields.Length == 1 || fields[0] == "default")
            {
                if (!ParseWeight(fields[^1], out w))
                {
                    return Errno.EINVAL;
                }
                lock (io._mu)
                {
                    io._defaultWeight = w;
                }
                n = cnt;
                return Errno.NOERRNO;
            }
            if (!ParseDev(fields[0], out ulong key))
            {
                return Errno.EINVAL;
            }
            if (fields[1] == "default")
            {
                lock (io._mu)
                {
                    io._weights?.Remove(key);
                }
                n = cnt;
                return Errno.NOERRNO;
            }
            if (!ParseWeight(fields[1], out w))
            {
                return Errno.EINVAL;
            }
            lock (io._mu)
            {
                io._weights ??= [];
                io._weights[key] = w;
            }
            n = cnt;
            return Errno.NOERRNO;
        }
    }

    // io.max.
    private sealed partial class IoMax(IoCtrl io) : IWritableDynamicBytesSource
    {
        internal IoCtrl SavedIo => io;

        public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
        {
            List<KeyValuePair<ulong, MaxRule>> rows;
            lock (io._mu)
            {
                rows = io._maxRules is null ? [] : [.. io._maxRules];
            }
            rows.Sort((a, b) => a.Key.CompareTo(b.Key));
            foreach ((ulong k, MaxRule r) in rows)
            {
                W(buf, $"{Unpack(k)} rbps={FormatLimit(r.Rbps)} wbps={FormatLimit(r.Wbps)} riops={FormatLimit(r.Riops)} wiops={FormatLimit(r.Wiops)}\n");
            }
            return Errno.NOERRNO;
        }

        public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
        {
            n = 0;
            Errno err = ReadFields(ctx, src, out string[] fields, out int cnt);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (fields.Length < 2)
            {
                return Errno.EINVAL;
            }
            if (!ParseDev(fields[0], out ulong key))
            {
                return Errno.EINVAL;
            }
            var updates = new List<(string K, ulong V)>(fields.Length - 1);
            foreach (string tok in fields.AsSpan(1))
            {
                int eq = tok.IndexOf('=', StringComparison.Ordinal);
                if (eq < 0)
                {
                    return Errno.EINVAL;
                }
                string k = tok[..eq];
                string vStr = tok[(eq + 1)..];
                if (k is not ("rbps" or "wbps" or "riops" or "wiops"))
                {
                    return Errno.EINVAL;
                }
                ulong v;
                if (vStr == "max")
                {
                    v = LimitMax;
                }
                else if (!ParseUint(vStr, 64, out v))
                {
                    return Errno.EINVAL;
                }
                updates.Add((k, v));
            }
            lock (io._mu)
            {
                MaxRule rule = io._maxRules is not null && io._maxRules.TryGetValue(key, out MaxRule r) ? r : MaxRule.Default();
                foreach ((string k, ulong v) in updates)
                {
                    switch (k)
                    {
                        case "rbps": rule.Rbps = v; break;
                        case "wbps": rule.Wbps = v; break;
                        case "riops": rule.Riops = v; break;
                        case "wiops": rule.Wiops = v; break;
                    }
                }
                if (rule.IsUnbounded())
                {
                    io._maxRules?.Remove(key);
                }
                else
                {
                    io._maxRules ??= [];
                    io._maxRules[key] = rule;
                }
            }
            n = cnt;
            return Errno.NOERRNO;
        }
    }
}
