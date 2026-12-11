// Port of pkg/sentry/fsimpl/cgroupfs/base.go (controllerCommon), cpu.go,
// cpuacct.go, cpuset.go, devices.go, job.go, memory.go, and pids.go.

using System.Buffers;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Usage;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using CgroupT = Gvx.Sentry.Kernel.Cgroup;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using KTask = Gvx.Sentry.Kernel.Task;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using static Gvx.Sentry.Fsimpl.Cgroup2fs.CgText;

namespace Gvx.Sentry.Fsimpl.Cgroupfs;

/// <summary>A cgroup v1 controller (Go: controller and controllerCommon).</summary>
public abstract partial class V1Controller : ICgroupController
{
    private readonly string _ty;
    internal readonly CgroupfsFilesystem Fs;

    // The controller this one was cloned from; null at the root.
    internal readonly V1Controller? Parent;

    private protected V1Controller(string ty, CgroupfsFilesystem fs)
    {
        _ty = ty;
        Fs = fs;
    }

    private protected V1Controller(V1Controller parent)
    {
        _ty = parent._ty;
        Fs = parent.Fs;
        Parent = parent;
    }

    // A restored controller (Go: the fields of controllerCommon).
    private protected V1Controller(string ty, CgroupfsFilesystem fs, V1Controller? parent)
    {
        _ty = ty;
        Fs = fs;
        Parent = parent;
    }

    /// <inheritdoc/>
    public string Type() => _ty;

    /// <inheritdoc/>
    public uint HierarchyID() => Fs.HierarchyIDField;

    /// <inheritdoc/>
    public ulong NumCgroups() => Fs.NumCgroups.Load();

    /// <inheritdoc/>
    public bool Enabled() => true;

    /// <inheritdoc/>
    public CgroupT EffectiveRootCgroup() => Fs.EffectiveRootCgroup();

    internal abstract V1Controller Clone();

    internal abstract void AddControlFiles(IContext ctx, Credentials creds, CgroupInode c, List<KeyValuePair<string, KInode>> contents);

    // Stateless controllers ignore membership (Go: controllerStateless).
    internal virtual void Enter(KTask t)
    {
    }

    internal virtual void Leave(KTask t)
    {
    }

    internal virtual Errno PrepareMigrate(KTask t, V1Controller src) => Errno.NOERRNO;

    internal virtual void CommitMigrate(KTask t, V1Controller src)
    {
    }

    internal virtual void AbortMigrate(KTask t, V1Controller src)
    {
    }

    // Controllers without resources reject charges (Go: controllerNoResource).
    internal virtual Errno Charge(KTask t, CgroupResourceType res, long value) =>
        throw new InvalidOperationException($"cgroupfs: Attempted to charge a controller with unknown resource {(int)res} for value {value}");
}

/// <summary>The cpu controller: stub CFS values (Go: cpuController).</summary>
internal sealed partial class CpuController : V1Controller
{
    private readonly StrongBoxInt64 _cfsPeriod;
    private readonly StrongBoxInt64 _cfsQuota;
    private readonly StrongBoxInt64 _shares;

    internal CpuController(CgroupfsFilesystem fs, Dictionary<string, long>? defaults) : base(CgroupControllerType.CPU, fs)
    {
        _cfsPeriod = new StrongBoxInt64(this, Consume(defaults, "cpu.cfs_period_us", 100000));
        _cfsQuota = new StrongBoxInt64(this, Consume(defaults, "cpu.cfs_quota_us", -1));
        _shares = new StrongBoxInt64(this, Consume(defaults, "cpu.shares", 1024));
    }

    private CpuController(CpuController c) : base(c)
    {
        _cfsPeriod = new StrongBoxInt64(this, c._cfsPeriod.Value.Load());
        _cfsQuota = new StrongBoxInt64(this, c._cfsQuota.Value.Load());
        _shares = new StrongBoxInt64(this, c._shares.Value.Load());
    }

    internal static long Consume(Dictionary<string, long>? defaults, string name, long dflt) =>
        defaults is not null && defaults.Remove(name, out long v) ? v : dflt;

    internal override V1Controller Clone() => new CpuController(this);

    internal override void AddControlFiles(IContext ctx, Credentials creds, CgroupInode c, List<KeyValuePair<string, KInode>> contents)
    {
        contents.Add(new("cpu.cfs_period_us", Fs.NewStubControllerFile(ctx, creds, _cfsPeriod, true)));
        contents.Add(new("cpu.cfs_quota_us", Fs.NewStubControllerFile(ctx, creds, _cfsQuota, true)));
        contents.Add(new("cpu.shares", Fs.NewStubControllerFile(ctx, creds, _shares, true)));
    }
}

/// <summary>The job controller (Go: jobController).</summary>
internal sealed partial class JobController : V1Controller
{
    private readonly StrongBoxInt64 _id;

    internal JobController(CgroupfsFilesystem fs) : base(CgroupControllerType.Job, fs) => _id = new StrongBoxInt64(this, 0);

    private JobController(JobController c) : base(c) => _id = new StrongBoxInt64(this, c._id.Value.Load());

    internal override V1Controller Clone() => new JobController(this);

    internal override void AddControlFiles(IContext ctx, Credentials creds, CgroupInode c, List<KeyValuePair<string, KInode>> contents) =>
        contents.Add(new("job.id", Fs.NewStubControllerFile(ctx, creds, _id, true)));
}

/// <summary>The memory controller (Go: memoryController).</summary>
internal sealed partial class MemoryController : V1Controller
{
    private readonly StrongBoxInt64 _limitBytes;
    private readonly StrongBoxInt64 _softLimitBytes;
    private readonly StrongBoxInt64 _moveChargeAtImmigrate;
    // Go never sets pressureLevel; memory.pressure_level always reads 0.
    private const long PressureLevel = 0;
    private MemoryCgroup? _memCg;

    internal MemoryController(CgroupfsFilesystem fs, Dictionary<string, long>? defaults) : base(CgroupControllerType.Memory, fs)
    {
        _limitBytes = new StrongBoxInt64(this, CpuController.Consume(defaults, "memory.limit_in_bytes", long.MaxValue));
        _softLimitBytes = new StrongBoxInt64(this, CpuController.Consume(defaults, "memory.soft_limit_in_bytes", long.MaxValue));
        _moveChargeAtImmigrate = new StrongBoxInt64(this, CpuController.Consume(defaults, "memory.move_charge_at_immigrate", 0));
    }

    private MemoryController(MemoryController c) : base(c)
    {
        _limitBytes = new StrongBoxInt64(this, c._limitBytes.Value.Load());
        _softLimitBytes = new StrongBoxInt64(this, c._softLimitBytes.Value.Load());
        _moveChargeAtImmigrate = new StrongBoxInt64(this, c._moveChargeAtImmigrate.Value.Load());
    }

    internal override V1Controller Clone() => new MemoryController(this);

    internal override void AddControlFiles(IContext ctx, Credentials creds, CgroupInode c, List<KeyValuePair<string, KInode>> contents)
    {
        _memCg = new MemoryCgroup(c);
        contents.Add(new("memory.usage_in_bytes", Fs.NewControllerFile(ctx, creds, new UsageInBytes(new MemoryCgroup(c)), true)));
        contents.Add(new("memory.limit_in_bytes", Fs.NewStubControllerFile(ctx, creds, _limitBytes, true)));
        contents.Add(new("memory.soft_limit_in_bytes", Fs.NewStubControllerFile(ctx, creds, _softLimitBytes, true)));
        contents.Add(new("memory.move_charge_at_immigrate", Fs.NewStubControllerFile(ctx, creds, _moveChargeAtImmigrate, true)));
        contents.Add(new("memory.pressure_level", Fs.NewStaticControllerFile(ctx, creds, 0x1A4, $"{PressureLevel}\n")));
    }

    internal override void Enter(KTask t) => t.SetMemCgID(_memCg!.Cg.ID());

    internal override void Leave(KTask t) => t.SetMemCgID(0);

    internal override void CommitMigrate(KTask t, V1Controller src) => t.SetMemCgID(_memCg!.Cg.ID());

    // Collects the IDs of c and its descendants (Go: collectMemCgIDs).
    private static void CollectMemCgIDs(CgroupInode c, HashSet<uint> ids)
    {
        ids.Add(c.ID());
        c.ForEachChildCgroup(child => CollectMemCgIDs(child, ids));
    }

    // memory.usage_in_bytes.
    internal sealed class UsageInBytes(MemoryCgroup memCg) : IDynamicBytesSource
    {
        internal readonly MemoryCgroup MemCg = memCg;

        public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
        {
            KernelT k = KernelT.KernelFromContext(ctx)!;
            var ids = new HashSet<uint>();
            CollectMemCgIDs(MemCg.Cg, ids);
            k.MemoryFile()!.UpdateUsage(ids);
            ulong total = 0;
            foreach (uint id in ids)
            {
                total += k.MemoryFile()!.Accounting().CopyPerCg(id).Total;
            }
            W(buf, $"{total}\n");
            return Errno.NOERRNO;
        }
    }
}

/// <summary>The cpuacct controller (Go: cpuacctController).</summary>
internal sealed partial class CpuacctController : V1Controller
{
    private readonly System.Threading.Lock _mu = new();
    private readonly Dictionary<KTask, CPUStats> _taskCommittedCharges = new(ReferenceEqualityComparer.Instance);
    private CPUStats _usage;

    internal CpuacctController(CgroupfsFilesystem fs) : base(CgroupControllerType.CPUAcct, fs)
    {
    }

    private CpuacctController(CpuacctController c) : base(c)
    {
    }

    internal override V1Controller Clone() => new CpuacctController(this);

    internal override void AddControlFiles(IContext ctx, Credentials creds, CgroupInode c, List<KeyValuePair<string, KInode>> contents)
    {
        var cg = new CpuacctCgroup(c);
        contents.Add(new("cpuacct.stat", Fs.NewControllerFile(ctx, creds, new UsageData(cg, UsageData.Kind.Stat), true)));
        contents.Add(new("cpuacct.usage", Fs.NewControllerFile(ctx, creds, new UsageData(cg, UsageData.Kind.Total), true)));
        contents.Add(new("cpuacct.usage_user", Fs.NewControllerFile(ctx, creds, new UsageData(cg, UsageData.Kind.User), true)));
        contents.Add(new("cpuacct.usage_sys", Fs.NewControllerFile(ctx, creds, new UsageData(cg, UsageData.Kind.Sys), true)));
    }

    internal override void Enter(KTask t)
    {
    }

    internal override void Leave(KTask t)
    {
        CPUStats charge = t.CPUStats();
        lock (_mu)
        {
            _usage.Accumulate(charge.DifferenceSince(_taskCommittedCharges.GetValueOrDefault(t)));
            _taskCommittedCharges.Remove(t);
        }
    }

    internal override void CommitMigrate(KTask t, V1Controller src)
    {
        CPUStats charge = t.CPUStats();
        var srcCtl = (CpuacctController)src;
        lock (srcCtl._mu)
        {
            srcCtl._usage.Accumulate(charge.DifferenceSince(srcCtl._taskCommittedCharges.GetValueOrDefault(t)));
            srcCtl._taskCommittedCharges.Remove(t);
        }
        lock (_mu)
        {
            _taskCommittedCharges[t] = charge;
        }
    }

    // Fs.TasksMu is held (Go: cpuacctCgroup.collectCPUStatsLocked).
    private static void CollectCPUStatsLocked(CgroupInode c, ref CPUStats acc)
    {
        var ctl = (CpuacctController)c.ControllersMap[CgroupControllerType.CPUAcct];
        foreach (KTask t in c.Ts)
        {
            CPUStats charge = t.CPUStats();
            CPUStats outstanding;
            lock (ctl._mu)
            {
                outstanding = charge.DifferenceSince(ctl._taskCommittedCharges.GetValueOrDefault(t));
            }
            acc.Accumulate(outstanding);
        }
        lock (ctl._mu)
        {
            acc.Accumulate(ctl._usage);
        }
        var children = new List<CgroupInode>();
        c.ForEachChildCgroup(children.Add);
        foreach (CgroupInode child in children)
        {
            CollectCPUStatsLocked(child, ref acc);
        }
    }

    private static CPUStats CollectCPUStats(CgroupInode c)
    {
        var cs = default(CPUStats);
        c.Fs.TasksMu.RLock();
        try
        {
            CollectCPUStatsLocked(c, ref cs);
        }
        finally
        {
            c.Fs.TasksMu.RUnlock();
        }
        return cs;
    }

    // cpuacct.stat, cpuacct.usage, cpuacct.usage_user, cpuacct.usage_sys.
    internal sealed class UsageData(CpuacctCgroup cg, UsageData.Kind kind) : IDynamicBytesSource
    {
        internal readonly CpuacctCgroup Cg = cg;
        internal readonly Kind DataKind = kind;

        public enum Kind
        {
            Stat,
            Total,
            User,
            Sys,
        }

        public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
        {
            CPUStats cs = CollectCPUStats(Cg.Cg);
            switch (DataKind)
            {
                case Kind.Stat:
                    W(buf, $"user {Linux.ClockTFromDuration(cs.UserTime).Value}\n");
                    W(buf, $"system {Linux.ClockTFromDuration(cs.SysTime).Value}\n");
                    break;
                case Kind.Total:
                    W(buf, $"{cs.UserTime + cs.SysTime}\n");
                    break;
                case Kind.User:
                    W(buf, $"{cs.UserTime}\n");
                    break;
                case Kind.Sys:
                    W(buf, $"{cs.SysTime}\n");
                    break;
            }
            return Errno.NOERRNO;
        }
    }
}

/// <summary>The cpuset controller (Go: cpusetController).</summary>
internal sealed partial class CpusetController : V1Controller
{
    private readonly uint _maxCpus;
    private readonly uint _maxMems;
    private readonly System.Threading.Lock _mu = new();
    private Bitmap _cpus;
    private Bitmap _mems;

    internal CpusetController(KernelT k, CgroupfsFilesystem fs) : base(CgroupControllerType.CPUSet, fs)
    {
        uint cores = (uint)k.ApplicationCores();
        _cpus = new Bitmap(cores);
        _cpus.FlipRange(0, cores);
        _mems = new Bitmap(1);
        _mems.FlipRange(0, 1);
        _maxCpus = cores;
        // A single NUMA node.
        _maxMems = 1;
    }

    private CpusetController(CpusetController c) : base(c)
    {
        lock (c._mu)
        {
            _cpus = c._cpus.Clone();
            _mems = c._mems.Clone();
        }
        _maxCpus = c._maxCpus;
        _maxMems = c._maxMems;
    }

    internal override V1Controller Clone() => new CpusetController(this);

    internal override void AddControlFiles(IContext ctx, Credentials creds, CgroupInode c, List<KeyValuePair<string, KInode>> contents)
    {
        contents.Add(new("cpuset.cpus", Fs.NewControllerFile(ctx, creds, new ListData(this, true), true, true)));
        contents.Add(new("cpuset.mems", Fs.NewControllerFile(ctx, creds, new ListData(this, false), true, true)));
    }

    // cpuset.cpus and cpuset.mems.
    internal sealed class ListData(CpusetController c, bool cpus) : IWritableDynamicBytesSource
    {
        internal CpusetController Controller => c;

        internal bool Cpus => cpus;

        public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
        {
            lock (c._mu)
            {
                W(buf, BitmapFormat.FormatList(cpus ? c._cpus : c._mems) + "\n");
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
            Span<byte> buf = Cgroupfs.CopyScratchBuffer(ctx);
            Errno err = src.CopyIn(ctx, buf, out int cnt);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            string? perr = BitmapFormat.ParseList(Str(buf[..cnt]), cpus ? c._maxCpus : c._maxMems, out Bitmap b);
            if (perr is not null)
            {
                Log.Warningf($"cgroupfs cpuset controller: Failed to parse bitmap: {perr}");
                return Errno.EINVAL;
            }
            lock (c._mu)
            {
                if (cpus)
                {
                    c._cpus = b;
                }
                else
                {
                    c._mems = b;
                }
            }
            n = cnt;
            return Errno.NOERRNO;
        }
    }
}

/// <summary>The pids controller (Go: pidsController).</summary>
internal sealed partial class PidsController : V1Controller
{
    private const long PidMaxLimit = 4 * 1024 * 1024;
    private const long PidLimitUnlimited = PidMaxLimit + 1;

    private readonly bool _isRoot;
    private readonly System.Threading.Lock _mu = new();

    // Charges reserved by tasks that do not yet belong to the cgroup.
    private long _pendingTotal;
    private readonly Dictionary<KTask, long> _pendingPool = new(ReferenceEqualityComparer.Instance);
    private long _committed;
    private long _max = PidLimitUnlimited;

    private PidsController(CgroupfsFilesystem fs) : base(CgroupControllerType.PIDs, fs) => _isRoot = true;

    private PidsController(PidsController c) : base(c) => _isRoot = false;

    internal static PidsController NewRoot(CgroupfsFilesystem fs) => new(fs);

    internal override V1Controller Clone()
    {
        lock (_mu)
        {
            return new PidsController(this);
        }
    }

    internal override void AddControlFiles(IContext ctx, Credentials creds, CgroupInode c, List<KeyValuePair<string, KInode>> contents)
    {
        contents.Add(new("pids.current", Fs.NewControllerFile(ctx, creds, new Current(this), true)));
        if (!_isRoot)
        {
            contents.Add(new("pids.max", Fs.NewControllerFile(ctx, creds, new Max(this), true, true)));
        }
    }

    internal override void Enter(KTask t)
    {
        lock (_mu)
        {
            if (_pendingPool.TryGetValue(t, out long pending))
            {
                if (pending == 1)
                {
                    _pendingPool.Remove(t);
                }
                else
                {
                    _pendingPool[t] = pending - 1;
                }
                _pendingTotal--;
                if (_pendingTotal < 0)
                {
                    throw new InvalidOperationException($"cgroupfs: pids controller has negative pending charge: {_committed}\n");
                }
            }
            _committed++;
        }
    }

    internal override void Leave(KTask t)
    {
        lock (_mu)
        {
            if (_committed <= 0)
            {
                throw new InvalidOperationException("cgroupfs: pids controller committed charge underflow on Leave");
            }
            _committed--;
        }
    }

    internal override Errno PrepareMigrate(KTask t, V1Controller src)
    {
        var srcC = (PidsController)src;
        lock (srcC._mu)
        {
            // A task holding pending charges cannot migrate.
            return srcC._pendingPool.ContainsKey(t) ? Errno.EAGAIN : Errno.NOERRNO;
        }
    }

    internal override void CommitMigrate(KTask t, V1Controller src)
    {
        lock (_mu)
        {
            _committed++;
        }
        var srcC = (PidsController)src;
        lock (srcC._mu)
        {
            if (srcC._committed <= 0)
            {
                throw new InvalidOperationException("cgroupfs: pids controller committed charge underflow on CommitMigrate for task on the source cgroup");
            }
            srcC._committed--;
        }
    }

    internal override Errno Charge(KTask t, CgroupResourceType res, long value)
    {
        if (res != CgroupResourceType.PID)
        {
            throw new InvalidOperationException($"cgroupfs: pids controller invalid resource type {(int)res}");
        }
        lock (_mu)
        {
            if (value < 0)
            {
                if (_pendingTotal + value < 0)
                {
                    throw new InvalidOperationException($"cgroupfs: pids controller pending pool would be negative if charge was allowed: current pool: {_pendingTotal}, proposed charge: {value}");
                }
                if (!_pendingPool.TryGetValue(t, out long pending))
                {
                    throw new InvalidOperationException("cgroupfs: pids controller attempted to remove pending charge for Task, but task didn't have pending charges");
                }
                if (pending + value < 0)
                {
                    throw new InvalidOperationException($"cgroupfs: pids controller attempted to remove pending charge for Task, but task didn't have enough pending charges; current charges: {pending}, proposed charge: {value}");
                }
                pending += value;
                if (pending == 0)
                {
                    _pendingPool.Remove(t);
                }
                else
                {
                    _pendingPool[t] = pending;
                }
                _pendingTotal += value;
                return Errno.NOERRNO;
            }
            long n = _committed + _pendingTotal + value;
            if (n > _max)
            {
                Log.Debugf($"cgroupfs: pids controller charge denied due to limit: requested: {value}, current: {_committed + _pendingTotal} (pending: {_pendingTotal}, committed: {_committed}), max: {_max}");
                return Errno.EAGAIN;
            }
            _pendingPool[t] = _pendingPool.GetValueOrDefault(t) + value;
            _pendingTotal += value;
            return Errno.NOERRNO;
        }
    }

    // pids.current.
    internal sealed class Current(PidsController c) : IDynamicBytesSource
    {
        internal PidsController Controller => c;

        public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
        {
            lock (c._mu)
            {
                W(buf, $"{c._committed + c._pendingTotal}\n");
            }
            return Errno.NOERRNO;
        }
    }

    // pids.max.
    internal sealed class Max(PidsController c) : IWritableDynamicBytesSource
    {
        internal PidsController Controller => c;

        public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
        {
            lock (c._mu)
            {
                W(buf, c._max > PidMaxLimit ? "max\n" : $"{c._max}\n");
            }
            return Errno.NOERRNO;
        }

        public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
        {
            n = 0;
            Span<byte> buf = Cgroupfs.CopyScratchBuffer(ctx);
            Errno err = src.CopyIn(ctx, buf, out int ncpy);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (Trim(buf[..ncpy]) == "max")
            {
                lock (c._mu)
                {
                    c._max = PidLimitUnlimited;
                }
                n = ncpy;
                return Errno.NOERRNO;
            }
            err = Cgroupfs.ParseInt64FromString(ctx, src, out long val, out long len);
            if (err != Errno.NOERRNO)
            {
                return Errno.EINVAL;
            }
            if (val < 0 || val > PidMaxLimit)
            {
                return Errno.EINVAL;
            }
            lock (c._mu)
            {
                c._max = val;
            }
            n = len;
            return Errno.NOERRNO;
        }
    }
}

/// <summary>The devices controller (Go: devicesController).</summary>
internal sealed partial class DevicesController : V1Controller
{
    private const int CanRead = 1;
    private const int CanWrite = 2;
    private const int CanMknod = 4;
    private const long WildcardDeviceNumber = -1;

    internal readonly record struct DeviceID(string ControllerType, long Major, long Minor);

    private readonly System.Threading.Lock _mu = new();
    private bool _defaultAllow;

    // The exception rules to the default; Go walks its map in random order
    // when listing.
    private readonly Dictionary<DeviceID, string> _deviceRules;

    internal DevicesController(CgroupfsFilesystem fs) : base(CgroupControllerType.Devices, fs)
    {
        _defaultAllow = true;
        _deviceRules = [];
    }

    private DevicesController(DevicesController c) : base(c)
    {
        lock (c._mu)
        {
            _defaultAllow = c._defaultAllow;
            _deviceRules = new Dictionary<DeviceID, string>(c._deviceRules);
        }
    }

    internal override V1Controller Clone() => new DevicesController(this);

    internal override void AddControlFiles(IContext ctx, Credentials creds, CgroupInode c, List<KeyValuePair<string, KInode>> contents)
    {
        contents.Add(new("devices.allow", Fs.NewControllerFile(ctx, creds, new RuleData(this, true), true, true)));
        contents.Add(new("devices.deny", Fs.NewControllerFile(ctx, creds, new RuleData(this, false), true, true)));
        contents.Add(new("devices.list", Fs.NewControllerFile(ctx, creds, new ListData(this), true)));
    }

    private static bool ValidType(string d) => d is "a" or "c" or "b";

    private static bool ValidPerm(string p)
    {
        foreach (char c in p)
        {
            if (c is not ('r' or 'w' or 'm'))
            {
                return false;
            }
        }
        return true;
    }

    private static int ToBinary(string p)
    {
        int perm = 0;
        foreach (char c in p)
        {
            perm |= c switch
            {
                'r' => CanRead,
                'w' => CanWrite,
                'm' => CanMknod,
                _ => 0,
            };
        }
        return perm;
    }

    private static string FromBinary(int i) =>
        ((i & CanRead) != 0 ? "r" : "") + ((i & CanWrite) != 0 ? "w" : "") + ((i & CanMknod) != 0 ? "m" : "");

    private void AddRule(DeviceID id, string p) =>
        _deviceRules[id] = FromBinary(ToBinary(_deviceRules.GetValueOrDefault(id, "")) | ToBinary(p));

    private void RemoveRule(DeviceID id, string p)
    {
        // A wildcard rule covering id keeps it.
        foreach (DeviceID w in new[]
        {
            new DeviceID(id.ControllerType, id.Major, WildcardDeviceNumber),
            new DeviceID(id.ControllerType, WildcardDeviceNumber, id.Minor),
            new DeviceID(id.ControllerType, WildcardDeviceNumber, WildcardDeviceNumber),
        })
        {
            if (id == w)
            {
                continue;
            }
            if (_deviceRules.ContainsKey(w))
            {
                return;
            }
        }
        if (_deviceRules.TryGetValue(id, out string? existing))
        {
            string np = FromBinary(ToBinary(existing) & ~ToBinary(p));
            if (np.Length == 0)
            {
                _deviceRules.Remove(id);
            }
            else
            {
                _deviceRules[id] = np;
            }
        }
    }

    private Errno ApplyRule(DeviceID id, string p, bool allow)
    {
        if (!ValidType(id.ControllerType))
        {
            return Errno.EINVAL;
        }
        if (id.ControllerType == "a")
        {
            _defaultAllow = allow;
            _deviceRules.Clear();
            return Errno.NOERRNO;
        }
        if (!ValidPerm(p))
        {
            return Errno.EINVAL;
        }
        if (_deviceRules.Count == 0)
        {
            _defaultAllow = allow;
        }
        if (allow == _defaultAllow)
        {
            AddRule(id, p);
        }
        else
        {
            RemoveRule(id, p);
        }
        return Errno.NOERRNO;
    }

    private static string RuleString(DeviceID id, string p) => $"{id.ControllerType} {DeviceNumber(id.Major)}:{DeviceNumber(id.Minor)} {p}";

    private static string DeviceNumber(long n) => n == WildcardDeviceNumber ? "*" : n.ToString(System.Globalization.CultureInfo.InvariantCulture);

    private Errno Write(IContext ctx, IOSequence src, bool allow, out long n)
    {
        n = 0;
        lock (_mu)
        {
            if (src.NumBytes > (long)HostArch.PageSize)
            {
                return Errno.EINVAL;
            }
            Span<byte> buf = Cgroupfs.CopyScratchBuffer(ctx);
            Errno err = src.CopyIn(ctx, buf, out int cnt);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            string rule = Str(buf[..cnt]);
            string[] fields = rule.Split([' ', ':'], StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length != 1 && fields.Length != 4)
            {
                return Errno.EINVAL;
            }
            if (fields.Length == 4)
            {
                string perm = fields[3];
                int nl = perm.IndexOf('\n', StringComparison.Ordinal);
                if (nl != -1)
                {
                    perm = perm[..nl];
                }
                if (perm.Length > 3)
                {
                    perm = perm[..3];
                }
                if (!ToDeviceNumber(fields[1], out long major) || !ToDeviceNumber(fields[2], out long minor))
                {
                    return Errno.EINVAL;
                }
                err = ApplyRule(new DeviceID(fields[0], major, minor), perm, allow);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            else
            {
                if (fields[0] != "a")
                {
                    return Errno.EINVAL;
                }
                err = ApplyRule(new DeviceID("a", 0, 0), "", allow);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            n = cnt;
            return Errno.NOERRNO;
        }
    }

    private static bool ToDeviceNumber(string s, out long v)
    {
        if (s == "*")
        {
            v = WildcardDeviceNumber;
            return true;
        }
        return ParseInt(s, 64, out v);
    }

    // devices.allow and devices.deny: write-only.
    internal sealed class RuleData(DevicesController c, bool allow) : IWritableDynamicBytesSource
    {
        internal DevicesController Controller => c;

        internal bool Allow => allow;

        public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf) => Errno.NOERRNO;

        public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n) => c.Write(ctx, src, allow, out n);
    }

    // devices.list.
    internal sealed class ListData(DevicesController c) : IDynamicBytesSource
    {
        internal DevicesController Controller => c;

        public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
        {
            lock (c._mu)
            {
                if (c._defaultAllow && c._deviceRules.Count > 0)
                {
                    foreach ((DeviceID id, string p) in c._deviceRules)
                    {
                        W(buf, RuleString(id, p) + "\n");
                    }
                }
                else if (c._defaultAllow || c._deviceRules.Count != 0)
                {
                    W(buf, RuleString(new DeviceID("a", WildcardDeviceNumber, WildcardDeviceNumber), "rwm"));
                }
            }
            return Errno.NOERRNO;
        }
    }
}

/// <summary>A cgroup seen by the cpuacct files (Go: cpuacctCgroup).</summary>
internal sealed partial class CpuacctCgroup(CgroupInode c)
{
    internal readonly CgroupInode Cg = c;
}

/// <summary>A cgroup seen by the memory controller (Go: memoryCgroup).</summary>
internal sealed partial class MemoryCgroup(CgroupInode c)
{
    internal readonly CgroupInode Cg = c;
}
