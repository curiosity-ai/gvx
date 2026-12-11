// Port of pkg/sentry/fsimpl/cgroup2fs/controllers.go and pids.go.

using System.Buffers;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using AtomicBool = Gvx.AtomicBitops.Bool;
using AtomicUint64 = Gvx.AtomicBitops.Uint64;
using KTask = Gvx.Sentry.Kernel.Task;
using static Gvx.Sentry.Fsimpl.Cgroup2fs.CgText;

namespace Gvx.Sentry.Fsimpl.Cgroup2fs;

/// <summary>An interface file of a controller (Go: interfaceFile).</summary>
internal sealed class InterfaceFile(string name, IDynamicBytesSource source, ushort perm)
{
    public readonly string Name = name;
    public readonly IDynamicBytesSource Source = source;
    public readonly ushort Perm = perm;
    public bool IsEvent;
    public Action<EventFile>? OnEventCreated;
    public bool ShowAtRoot;
    public IController? Ctrl;
    public bool NsDelegatable;
}

/// <summary>The tasks of an administrative migration (Go: attachCtx).</summary>
internal sealed class AttachCtx
{
    public readonly List<KTask> Tasks = [];
    public readonly Dictionary<KTask, CgroupNode> OldNodes = new(ReferenceEqualityComparer.Instance);
}

/// <summary>A cgroup v2 controller (Go: controller).</summary>
internal interface IController
{
    bool CanEnter(IContext ctx, KTask t);

    void CancelEnter(IContext ctx, KTask t);

    void Enter(IContext ctx, KTask t);

    void Exit(IContext ctx, KTask t);

    bool CanAttach(IContext ctx, AttachCtx actx);

    void CancelAttach(IContext ctx, AttachCtx actx);

    void Attach(IContext ctx, AttachCtx actx);

    InterfaceFile[] InterfaceFiles();

    string[] InterfaceFileNames();

    void Detach();

    bool IsActive();
}

/// <summary>Controller names and the Tier 2 interface files (Go: ctrlNames, xplatInterfaceFiles).</summary>
internal static class Xplat
{
    private static readonly string[] s_names = ["cpu", "memory", "pids", "cpuset", "io"];

    public static string CtrlTypeStr(Cgroup2Ctrl c) => s_names[(int)c];

    public static bool TryCtrlName(string name, out Cgroup2Ctrl c)
    {
        int i = Array.IndexOf(s_names, name);
        c = (Cgroup2Ctrl)Math.Max(i, 0);
        return i >= 0;
    }

    // Go: xplatInterfaceFiles.
    public static InterfaceFile[] InterfaceFiles(IController ctrl) => ctrl switch
    {
        MemoryCtrl m => m.XplatInterfaceFiles(),
        CpuCtrl c => c.XplatInterfaceFiles(),
        CpusetCtrl cs =>
        [
            new("cpuset.cpus.effective", new CpusetCpusEffective(cs), 0x124) { ShowAtRoot = true },
            new("cpuset.mems.effective", new CpusetMemsEffective { SavedCs = cs }, 0x124) { ShowAtRoot = true },
        ],
        _ => [],
    };

    // Go: xplatInterfaceFileNames.
    public static string[] InterfaceFileNames(IController ctrl) => ctrl switch
    {
        MemoryCtrl => ["memory.min", "memory.low", "memory.swap.max", "memory.swap.high", "memory.swap.current", "memory.swap.peak", "memory.swap.events", "memory.events.local"],
        CpuCtrl => ["cpu.max.burst", "cpu.idle"],
        CpusetCtrl => ["cpuset.cpus.effective", "cpuset.mems.effective"],
        _ => [],
    };
}

/// <summary>The pids controller (Go: pids).</summary>
internal sealed partial class Pids(CgroupNode c, Pids? parent) : IController
{
    public const long PidMaxLimit = 4 * 1024 * 1024;
    public const long PidLimitUnlimited = PidMaxLimit + 1;

    private readonly CgroupNode _c = c;
    private readonly Pids? _parent = parent;
    private AtomicBool _detached;

    internal readonly System.Threading.Lock Mu = new();
    internal long Committed;
    internal long Max = PidLimitUnlimited;
    internal long Peak;

    private AtomicUint64 _localMaxHits;
    private AtomicUint64 _hierMaxHits;
    private EventFile? _eventsFile;
    private EventFile? _eventsLocalFile;

    public bool CanEnter(IContext ctx, KTask t)
    {
        Pids? failedAt = null;
        for (Pids? curr = this; curr is not null; curr = curr._parent)
        {
            lock (curr.Mu)
            {
                curr.Committed++;
                if (curr.Max != PidLimitUnlimited && curr.Committed > curr.Max)
                {
                    failedAt = curr;
                    break;
                }
                if (curr.Committed > curr.Peak)
                {
                    curr.Peak = curr.Committed;
                }
            }
        }
        if (failedAt is null)
        {
            return true;
        }
        for (Pids? q = this; !ReferenceEquals(q, failedAt); q = q!._parent)
        {
            lock (q!.Mu)
            {
                q.Committed--;
            }
        }
        lock (failedAt.Mu)
        {
            failedAt.Committed--;
        }
        failedAt._localMaxHits.Add(1);
        failedAt._eventsLocalFile?.Notify(ctx);
        for (Pids? curr = failedAt; curr is not null; curr = curr._parent)
        {
            curr._hierMaxHits.Add(1);
            curr._eventsFile?.Notify(ctx);
        }
        return false;
    }

    public void CancelEnter(IContext ctx, KTask t) => Uncharge();

    public void Enter(IContext ctx, KTask t)
    {
    }

    public void Exit(IContext ctx, KTask t) => Uncharge();

    private void Uncharge()
    {
        for (Pids? curr = this; curr is not null; curr = curr._parent)
        {
            lock (curr.Mu)
            {
                if (curr.Committed > 0)
                {
                    curr.Committed--;
                }
            }
        }
    }

    /// <summary>The pids controller in effect for cg (Go: getPidsCtrl).</summary>
    public static Pids? Of(CgroupNode? cg) => cg?.ClosestCtrls?[(int)Cgroup2Ctrl.PIDs] as Pids;

    public bool CanAttach(IContext ctx, AttachCtx actx) => true;

    public void CancelAttach(IContext ctx, AttachCtx actx)
    {
    }

    public void Attach(IContext ctx, AttachCtx actx)
    {
        // Ordered like Go's map by first insertion; only nonzero sums matter.
        var netChange = new Dictionary<Pids, long>(ReferenceEqualityComparer.Instance);
        foreach (KTask t in actx.Tasks)
        {
            Pids? oldPidsCtrl = Of(actx.OldNodes[t]);
            for (Pids? curr = this; curr is not null; curr = curr._parent)
            {
                netChange[curr] = netChange.GetValueOrDefault(curr) + 1;
            }
            for (Pids? curr = oldPidsCtrl; curr is not null; curr = curr._parent)
            {
                netChange[curr] = netChange.GetValueOrDefault(curr) - 1;
            }
        }
        foreach ((Pids curr, long change) in netChange)
        {
            if (change != 0)
            {
                curr.Charge(change);
            }
        }
    }

    public void Charge(long n)
    {
        lock (Mu)
        {
            Committed += n;
            if (Committed > Peak)
            {
                Peak = Committed;
            }
        }
    }

    public InterfaceFile[] InterfaceFiles() =>
    [
        new("pids.events", new PidsEvents(this, false), 0x124) { IsEvent = true, OnEventCreated = f => _eventsFile = f },
        new("pids.events.local", new PidsEvents(this, true), 0x124) { IsEvent = true, OnEventCreated = f => _eventsLocalFile = f },
        new("pids.current", new PidsValue(this, PidsValue.Kind.Current), 0x124),
        new("pids.max", new PidsMax(this), 0x1A4),
        new("pids.peak", new PidsValue(this, PidsValue.Kind.Peak), 0x124),
    ];

    public string[] InterfaceFileNames() => ["pids.events", "pids.events.local", "pids.current", "pids.max", "pids.peak"];

    public void Detach() => _detached.Store(true);

    public bool IsActive() => !_detached.Load();

    internal ulong MaxHits(bool local) => local ? _localMaxHits.Load() : _hierMaxHits.Load();

    // pids.events and pids.events.local.
    private sealed partial class PidsEvents(Pids p, bool local) : IDynamicBytesSource
    {
        internal Pids SavedP => p;

        internal bool SavedLocal => local;

        public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
        {
            W(buf, $"max {p.MaxHits(local)}\n");
            return Errno.NOERRNO;
        }
    }

    // pids.current and pids.peak.
    private sealed partial class PidsValue(Pids p, PidsValue.Kind kind) : IDynamicBytesSource
    {
        internal Pids SavedP => p;

        internal Kind SavedKind => kind;

        public enum Kind
        {
            Current,
            Peak,
        }

        public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
        {
            long v;
            lock (p.Mu)
            {
                v = kind == Kind.Current ? p.Committed : p.Peak;
            }
            W(buf, $"{v}\n");
            return Errno.NOERRNO;
        }
    }

    // pids.max.
    private sealed partial class PidsMax(Pids p) : IWritableDynamicBytesSource
    {
        internal Pids SavedP => p;

        public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
        {
            long max;
            lock (p.Mu)
            {
                max = p.Max;
            }
            W(buf, max == PidLimitUnlimited ? "max\n" : $"{max}\n");
            return Errno.NOERRNO;
        }

        public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
        {
            n = 0;
            Errno err = CopyAll(ctx, src, out byte[] data, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            string str = Trim(data);
            if (str == "max")
            {
                lock (p.Mu)
                {
                    p.Max = PidLimitUnlimited;
                }
                n = data.Length;
                return Errno.NOERRNO;
            }
            if (!ParseInt(str, 64, out long val) || val < 0 || val > PidMaxLimit)
            {
                return Errno.EINVAL;
            }
            lock (p.Mu)
            {
                p.Max = val;
            }
            n = data.Length;
            return Errno.NOERRNO;
        }
    }
}
