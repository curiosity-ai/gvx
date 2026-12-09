// The stateify code of pkg/sentry/fsimpl/cgroupfs (cgroupfs_state_autogen.go):
// live objects to the state model and back. Go embeds controllerCommon and
// the kernfs inode helpers where the port uses inheritance, and its stub
// control files point at int64 fields inside the controllers: the port's
// StrongBoxInt64 maps to the controller model's inline atomicbitops.Int64.

using Gvx.Sentry.Kernel;
using Gvx.Sentry.StateModel;
using Gvx.State;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KTask = Gvx.Sentry.Kernel.Task;
using L = Gvx.Sentry.StateModel.ModelLoader;
using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Cgroupfs;
using MA = Gvx.Sentry.StateModel.Atomicbitops;
using MK = Gvx.Sentry.StateModel.Sentry.Fsimpl.Kernfs;
using MUsage = Gvx.Sentry.StateModel.Sentry.Usage;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Fsimpl.Cgroupfs;

public sealed partial class FilesystemType
{
    internal M.FilesystemType ToModel(ModelSaver s) =>
        s.TryGet(this, out M.FilesystemType m) ? m : s.Add(this, new M.FilesystemType());

    internal static FilesystemType? Load(ModelLoader l, M.FilesystemType? m) => l.Obj(m, _ => new FilesystemType(), static (_, _) => { });
}

public sealed partial class CgroupfsFilesystem
{
    internal M.Filesystem ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Filesystem m))
        {
            return m;
        }
        m = s.Add(this, new M.Filesystem());
        FillKernfsModel(s, m.Filesystem_);
        m.devMinor = DevMinor;
        m.hierarchyID = HierarchyIDField;
        m.hierarchyName = S.S(HierarchyName);
        int n = Controllers.Length;
        if (n > 0)
        {
            // Go appends the controllers one at a time, then sorts them in place.
            long cap = 0;
            for (long i = 1; i <= n; i++)
            {
                if (i > cap)
                {
                    cap = GoSliceGrowth.Cap(cap, i, 16, noscan: false);
                }
            }
            var arr = new object?[cap];
            for (int i = 0; i < n; i++)
            {
                arr[i] = Controllers[i].ToModel(s);
            }
            m.controllers = new GoSlice<object?>(arr, n);
        }
        var k = new object?[KControllers.Length];
        for (int i = 0; i < k.Length; i++)
        {
            k[i] = s.Iface(KControllers[i]);
        }
        m.kcontrollers = k;
        m.numCgroups = S.U64(NumCgroups.Load());
        m.root = Root?.ToModel(s);
        m.effectiveRoot = EffectiveRoot?.ToModel(s);
        return m;
    }

    internal static CgroupfsFilesystem? Load(ModelLoader l, M.Filesystem? m) => l.Obj(m, m =>
    {
        var fs = new CgroupfsFilesystem(m.devMinor, L.Str(m.hierarchyName));
        fs.AddKernfsModel(l, m.Filesystem_);
        return fs;
    }, (fs, m) =>
    {
        fs.FillKernfsFromModel(l, m.Filesystem_);
        fs.HierarchyIDField = m.hierarchyID;
        var ctls = new V1Controller[m.controllers.Length];
        for (int i = 0; i < ctls.Length; i++)
        {
            ctls[i] = (V1Controller)ModelLoad.Iface(l, m.controllers.Span[i])!;
        }
        fs.Controllers = ctls;
        var k = new Kernel.ICgroupController[m.kcontrollers.Length];
        for (int i = 0; i < k.Length; i++)
        {
            k[i] = (Kernel.ICgroupController)ModelLoad.Iface(l, m.kcontrollers.Span[i])!;
        }
        fs.KControllers = k;
        fs.NumCgroups.Store(m.numCgroups.value);
        fs.Root = KDentry.Load(l, m.root);
        fs.EffectiveRoot = KDentry.Load(l, m.effectiveRoot);
    });
}

public sealed partial class CgroupInode
{
    internal M.CgroupInode ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.CgroupInode m))
        {
            return m;
        }
        m = s.Add(this, new M.CgroupInode());
        M.Dir d = m.dir;
        d.InodeAttrs = AttrsModel();
        d.InodeWatches = WatchesModel(s);
        d.OrderedChildren = ChildrenModel(s);
        d.locks = _locks.ToModel(s);
        d.fs = Fs.ToModel(s);
        d.cgi = m;
        m.id = IdField;
        m.controllers = [];
        foreach ((string ty, V1Controller ctl) in ControllersMap)
        {
            m.controllers[S.S(ty)] = ctl.ToModel(s);
        }
        m.ts = S.Set(Ts, t => t.ToModel(s));
        return m;
    }

    internal static CgroupInode? Load(ModelLoader l, M.CgroupInode? m) => l.Obj(m, m =>
    {
        var c = new CgroupInode(CgroupfsFilesystem.Load(l, m.dir.fs)!);
        global::Gvx.Sentry.Vfs.FileLocks.AddInline(l, m.dir.locks, c._locks);
        return c;
    }, (c, m) =>
    {
        c.AttrsFromModel(m.dir.InodeAttrs);
        c.WatchesFromModel(l, m.dir.InodeWatches);
        c.ChildrenFromModel(l, m.dir.OrderedChildren);
        c.IdField = m.id;
        // The port walks the controllers in type order (Go: map order).
        if (m.controllers is not null)
        {
            foreach (ByteString ty in m.controllers.Keys.OrderBy(k => L.Str(k), StringComparer.Ordinal))
            {
                c.ControllersMap[L.Str(ty)] = (V1Controller)ModelLoad.Iface(l, m.controllers[ty])!;
            }
        }
        if (m.ts is not null)
        {
            foreach (Sentry.StateModel.Sentry.Kernel.Task t in m.ts.Keys)
            {
                c.Ts.Add(KTask.Load(l, t)!);
            }
        }
    });
}

public abstract partial class V1Controller
{
    /// <summary>The model of this controller (Go: the controller's savable type).</summary>
    internal abstract object ToModel(ModelSaver s);

    // Go controllerCommon.
    private protected M.ControllerCommon CommonModel(ModelSaver s) => new()
    {
        ty = S.S(_ty),
        fs = Fs.ToModel(s),
        parent = Parent?.ToModel(s),
    };

    private protected static string CommonType(M.ControllerCommon m) => L.Str(m.ty);

    private protected static CgroupfsFilesystem CommonFs(ModelLoader l, M.ControllerCommon m) => CgroupfsFilesystem.Load(l, m.fs)!;

    private protected static V1Controller? CommonParent(ModelLoader l, M.ControllerCommon m) => (V1Controller?)ModelLoad.Iface(l, m.parent);

    // Fills the inline model of a stub control file's value.
    private protected static void BoxModel(ModelSaver s, StrongBoxInt64 box, MA.Int64 m)
    {
        m.value = box.Value.Load();
        s.Add(box, m);
    }

    // The live value of the inline model of a stub control file's value.
    private protected StrongBoxInt64 BoxLoad(ModelLoader l, MA.Int64 m) => l.Add(m, new StrongBoxInt64(this, m.value));

    internal static V1Controller? Load(ModelLoader l, object? m) => m switch
    {
        null => null,
        M.CpuController c => l.Obj(c, c => new CpuController(l, c), static (_, _) => { }),
        M.CpuacctController c => l.Obj(c, c => new CpuacctController(l, c), (x, c) => x.FillFromModel(l, c)),
        M.CpusetController c => l.Obj(c, c => new CpusetController(l, c), static (_, _) => { }),
        M.DevicesController c => l.Obj(c, c => new DevicesController(l, c), static (_, _) => { }),
        M.JobController c => l.Obj(c, c => new JobController(l, c), static (_, _) => { }),
        M.MemoryController c => l.Obj(c, c => new MemoryController(l, c), (x, c) => x.FillFromModel(l, c)),
        M.PidsController c => l.Obj(c, c => new PidsController(l, c), (x, c) => x.FillFromModel(l, c)),
        _ => throw new StateException($"{m.GetType().FullName} is not a cgroup v1 controller"),
    };

    // The live tasks of a Go map[*kernel.Task]V.
    private protected static IEnumerable<(KTask Task, TV Value)> TaskMap<TV>(ModelLoader l, Dictionary<Sentry.StateModel.Sentry.Kernel.Task, TV>? m)
    {
        if (m is null)
        {
            yield break;
        }
        foreach ((Sentry.StateModel.Sentry.Kernel.Task t, TV v) in m)
        {
            yield return (KTask.Load(l, t)!, v);
        }
    }
}

internal sealed partial class CpuController
{
    internal override object ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.CpuController m))
        {
            return m;
        }
        m = s.Add(this, new M.CpuController());
        m.controllerCommon = CommonModel(s);
        BoxModel(s, _cfsPeriod, m.cfsPeriod);
        BoxModel(s, _cfsQuota, m.cfsQuota);
        BoxModel(s, _shares, m.shares);
        return m;
    }

    internal CpuController(ModelLoader l, M.CpuController m)
        : base(CommonType(m.controllerCommon), CommonFs(l, m.controllerCommon), CommonParent(l, m.controllerCommon))
    {
        _cfsPeriod = BoxLoad(l, m.cfsPeriod);
        _cfsQuota = BoxLoad(l, m.cfsQuota);
        _shares = BoxLoad(l, m.shares);
    }
}

internal sealed partial class JobController
{
    internal override object ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.JobController m))
        {
            return m;
        }
        m = s.Add(this, new M.JobController());
        m.controllerCommon = CommonModel(s);
        BoxModel(s, _id, m.id);
        return m;
    }

    internal JobController(ModelLoader l, M.JobController m)
        : base(CommonType(m.controllerCommon), CommonFs(l, m.controllerCommon), CommonParent(l, m.controllerCommon)) =>
        _id = BoxLoad(l, m.id);
}

internal sealed partial class MemoryController
{
    internal override object ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.MemoryController m))
        {
            return m;
        }
        m = s.Add(this, new M.MemoryController());
        m.controllerCommon = CommonModel(s);
        BoxModel(s, _limitBytes, m.limitBytes);
        BoxModel(s, _softLimitBytes, m.softLimitBytes);
        BoxModel(s, _moveChargeAtImmigrate, m.moveChargeAtImmigrate);
        m.pressureLevel = PressureLevel;
        m.memCg = _memCg?.ToModel(s);
        return m;
    }

    internal MemoryController(ModelLoader l, M.MemoryController m)
        : base(CommonType(m.controllerCommon), CommonFs(l, m.controllerCommon), CommonParent(l, m.controllerCommon))
    {
        _limitBytes = BoxLoad(l, m.limitBytes);
        _softLimitBytes = BoxLoad(l, m.softLimitBytes);
        _moveChargeAtImmigrate = BoxLoad(l, m.moveChargeAtImmigrate);
        if (m.pressureLevel != PressureLevel)
        {
            throw new StateException("cgroupfs memory pressure levels are not restored by the port");
        }
    }

    internal void FillFromModel(ModelLoader l, M.MemoryController m) => _memCg = MemoryCgroup.Load(l, m.memCg);
}

internal sealed partial class CpuacctController
{
    internal override object ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.CpuacctController m))
        {
            return m;
        }
        m = s.Add(this, new M.CpuacctController());
        m.controllerCommon = CommonModel(s);
        lock (_mu)
        {
            m.taskCommittedCharges = [];
            foreach ((KTask t, Usage.CPUStats c) in _taskCommittedCharges)
            {
                m.taskCommittedCharges[t.ToModel(s)] = c.ToModel();
            }
            m.usage = _usage.ToModel();
        }
        return m;
    }

    internal CpuacctController(ModelLoader l, M.CpuacctController m)
        : base(CommonType(m.controllerCommon), CommonFs(l, m.controllerCommon), CommonParent(l, m.controllerCommon))
    {
    }

    internal void FillFromModel(ModelLoader l, M.CpuacctController m)
    {
        foreach ((KTask t, MUsage.CPUStats c) in TaskMap(l, m.taskCommittedCharges))
        {
            _taskCommittedCharges[t] = Stats(c);
        }
        _usage = Stats(m.usage);
    }

    private static Usage.CPUStats Stats(MUsage.CPUStats c) =>
        new() { UserTime = c.UserTime, SysTime = c.SysTime, VoluntarySwitches = c.VoluntarySwitches };
}

internal sealed partial class CpusetController
{
    internal override object ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.CpusetController m))
        {
            return m;
        }
        m = s.Add(this, new M.CpusetController());
        m.controllerCommon = CommonModel(s);
        m.maxCpus = _maxCpus;
        m.maxMems = _maxMems;
        lock (_mu)
        {
            m.cpus = BitmapModel(_cpus);
            m.mems = BitmapModel(_mems);
        }
        return m;
    }

    internal CpusetController(ModelLoader l, M.CpusetController m)
        : base(CommonType(m.controllerCommon), CommonFs(l, m.controllerCommon), CommonParent(l, m.controllerCommon))
    {
        _maxCpus = m.maxCpus;
        _maxMems = m.maxMems;
        _cpus = BitmapFromModel(m.cpus);
        _mems = BitmapFromModel(m.mems);
    }

    private static Sentry.StateModel.Bitmap.Bitmap BitmapModel(Gvx.Bitmap b)
    {
        (uint ones, ulong[] blocks, int len) = b.SaveState();
        return new Sentry.StateModel.Bitmap.Bitmap { numOnes = ones, bitBlock = new GoSlice<ulong>(blocks, len) };
    }

    private static Gvx.Bitmap BitmapFromModel(Sentry.StateModel.Bitmap.Bitmap? b) =>
        b is null
            ? throw new StateException("cgroupfs cpuset controllers without bitmaps are not restored by the port")
            : Gvx.Bitmap.FromState(b.numOnes, b.bitBlock.Array ?? [], b.bitBlock.Length);
}

internal sealed partial class DevicesController
{
    internal override object ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.DevicesController m))
        {
            return m;
        }
        m = s.Add(this, new M.DevicesController());
        m.controllerCommon = CommonModel(s);
        lock (_mu)
        {
            m.defaultAllow = _defaultAllow;
            m.deviceRules = [];
            foreach ((DeviceID id, string p) in _deviceRules)
            {
                m.deviceRules[new M.DeviceID { controllerType = S.S(id.ControllerType), major = id.Major, minor = id.Minor }] = S.S(p);
            }
        }
        return m;
    }

    internal DevicesController(ModelLoader l, M.DevicesController m)
        : base(CommonType(m.controllerCommon), CommonFs(l, m.controllerCommon), CommonParent(l, m.controllerCommon))
    {
        _defaultAllow = m.defaultAllow;
        _deviceRules = [];
        if (m.deviceRules is not null)
        {
            foreach ((M.DeviceID id, ByteString p) in m.deviceRules)
            {
                _deviceRules[new DeviceID(L.Str(id.controllerType), id.major, id.minor)] = L.Str(p);
            }
        }
    }
}

internal sealed partial class PidsController
{
    internal override object ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.PidsController m))
        {
            return m;
        }
        m = s.Add(this, new M.PidsController());
        m.controllerCommon = CommonModel(s);
        m.isRoot = _isRoot;
        lock (_mu)
        {
            m.pendingTotal = _pendingTotal;
            m.pendingPool = [];
            foreach ((KTask t, long v) in _pendingPool)
            {
                m.pendingPool[t.ToModel(s)] = v;
            }
            m.committed = _committed;
            m.max = _max;
        }
        return m;
    }

    internal PidsController(ModelLoader l, M.PidsController m)
        : base(CommonType(m.controllerCommon), CommonFs(l, m.controllerCommon), CommonParent(l, m.controllerCommon))
    {
        _isRoot = m.isRoot;
        _pendingTotal = m.pendingTotal;
        _committed = m.committed;
        _max = m.max;
    }

    internal void FillFromModel(ModelLoader l, M.PidsController m)
    {
        foreach ((KTask t, long v) in TaskMap(l, m.pendingPool))
        {
            _pendingPool[t] = v;
        }
    }
}

internal sealed partial class MemoryCgroup
{
    internal M.MemoryCgroup ToModel(ModelSaver s) =>
        s.TryGet(this, out M.MemoryCgroup m) ? m : s.Add(this, new M.MemoryCgroup { cgroupInode = Cg.ToModel(s) });

    internal static MemoryCgroup? Load(ModelLoader l, M.MemoryCgroup? m) =>
        l.Obj(m, m => new MemoryCgroup(CgroupInode.Load(l, m.cgroupInode)!), static (_, _) => { });
}

internal sealed partial class CpuacctCgroup
{
    internal M.CpuacctCgroup ToModel(ModelSaver s) =>
        s.TryGet(this, out M.CpuacctCgroup m) ? m : s.Add(this, new M.CpuacctCgroup { cgroupInode = Cg.ToModel(s) });

    internal static CpuacctCgroup? Load(ModelLoader l, M.CpuacctCgroup? m) =>
        l.Obj(m, m => new CpuacctCgroup(CgroupInode.Load(l, m.cgroupInode)!), static (_, _) => { });
}

/// <summary>The cgroupfs objects that Go interfaces hold.</summary>
internal static class CgroupfsModels
{
    // The model of a control file derived from kernfs.DynamicBytesFile.
    private static TM Dyn<TM>(ModelSaver s, Kernfs.DynamicBytesFile f, Func<TM, MK.DynamicBytesFile> dbf, Action<TM> fill)
        where TM : class, new()
    {
        if (s.TryGet(f, out TM m))
        {
            return m;
        }
        m = s.Add(f, new TM());
        f.DynamicBytesFileModel(s, dbf(m));
        fill(m);
        return m;
    }

    // The live control file of a model derived from kernfs.DynamicBytesFile.
    private static TL? LoadDyn<TM, TL>(ModelLoader l, TM? m, Func<TM, TL> create, Func<TM, MK.DynamicBytesFile> dbf)
        where TM : class
        where TL : Kernfs.DynamicBytesFile => l.Obj(m, m =>
        {
            TL f = create(m);
            f.AddDynamicBytesFileModel(l, dbf(m));
            return f;
        }, (f, m) => f.DynamicBytesFileFromModel(l, dbf(m)));

    // The model of a value the stub control file points to.
    private static MA.Int64 BoxModel(ModelSaver s, StrongBoxInt64 box)
    {
        box.Owner.ToModel(s);
        return s.TryGet(box, out MA.Int64 m) ? m : throw new StateException("a cgroupfs stub control file's value is not in its controller");
    }

    // The model of a data source (Go: a pointer to a single-field struct).
    private static TM Source<TM>(ModelSaver s, object live, Action<TM> fill)
        where TM : class, new()
    {
        if (s.TryGet(live, out TM m))
        {
            return m;
        }
        m = s.Add(live, new TM());
        fill(m);
        return m;
    }

    /// <summary>The model of a cgroupfs object, or null if live is not one.</summary>
    internal static object? Model(ModelSaver s, object live) => live switch
    {
        FilesystemType t => t.ToModel(s),
        CgroupfsFilesystem f => f.ToModel(s),
        CgroupInode c => c.ToModel(s),
        V1Controller c => c.ToModel(s),
        StubControllerFile f => Dyn<M.StubControllerFile>(s, f, m => m.controllerFile.DynamicBytesFile, m =>
        {
            m.controllerFile.allowBackgroundAccess = f.AllowBackground;
            m.data = BoxModel(s, f.DataBox);
        }),
        ControllerFile f => Dyn<M.ControllerFile>(s, f, m => m.DynamicBytesFile, m => m.allowBackgroundAccess = f.AllowBackground),
        StaticControllerFile f => Dyn<M.StaticControllerFile>(s, f, m => m.DynamicBytesFile,
            m => m.StaticData = new Sentry.StateModel.Sentry.Vfs.StaticData { Data = f.StaticDataField }),
        CgroupProcsData d => Source<M.CgroupProcsData>(s, d, m => m.cgroupInode = d.Cg.ToModel(s)),
        TasksData d => Source<M.TasksData>(s, d, m => m.cgroupInode = d.Cg.ToModel(s)),
        CpuacctController.UsageData d => d.DataKind switch
        {
            CpuacctController.UsageData.Kind.Stat => Source<M.CpuacctStatData>(s, d, m => m.cpuacctCgroup = d.Cg.ToModel(s)),
            CpuacctController.UsageData.Kind.Total => Source<M.CpuacctUsageData>(s, d, m => m.cpuacctCgroup = d.Cg.ToModel(s)),
            CpuacctController.UsageData.Kind.User => Source<M.CpuacctUsageUserData>(s, d, m => m.cpuacctCgroup = d.Cg.ToModel(s)),
            _ => Source<M.CpuacctUsageSysData>(s, d, m => m.cpuacctCgroup = d.Cg.ToModel(s)),
        },
        CpusetController.ListData d => d.Cpus
            ? Source<M.CpusData>(s, d, m => m.c = (M.CpusetController)d.Controller.ToModel(s))
            : Source<M.MemsData>(s, d, m => m.c = (M.CpusetController)d.Controller.ToModel(s)),
        DevicesController.RuleData d => d.Allow
            ? Source<M.AllowedDevicesData>(s, d, m => m.c = (M.DevicesController)d.Controller.ToModel(s))
            : Source<M.DeniedDevicesData>(s, d, m => m.c = (M.DevicesController)d.Controller.ToModel(s)),
        DevicesController.ListData d => Source<M.ControlledDevicesData>(s, d, m => m.c = (M.DevicesController)d.Controller.ToModel(s)),
        MemoryController.UsageInBytes d => Source<M.MemoryUsageInBytesData>(s, d, m => m.memCg = d.MemCg.ToModel(s)),
        PidsController.Current d => Source<M.PidsCurrentData>(s, d, m => m.c = (M.PidsController)d.Controller.ToModel(s)),
        PidsController.Max d => Source<M.PidsMaxData>(s, d, m => m.c = (M.PidsController)d.Controller.ToModel(s)),
        _ => null,
    };

    /// <summary>The live object of a cgroupfs model, or null if m is not one.</summary>
    internal static object? Live(ModelLoader l, object m) => m switch
    {
        M.FilesystemType t => FilesystemType.Load(l, t),
        M.Filesystem f => CgroupfsFilesystem.Load(l, f),
        M.CgroupInode c => CgroupInode.Load(l, c),
        M.CpuController or M.CpuacctController or M.CpusetController or M.DevicesController or M.JobController or M.MemoryController
            or M.PidsController => V1Controller.Load(l, m),
        M.StubControllerFile f => LoadStub(l, f),
        M.ControllerFile f => LoadDyn(l, f, m => new ControllerFile(m.allowBackgroundAccess), m => m.DynamicBytesFile),
        M.StaticControllerFile f => LoadDyn(l, f, m => new StaticControllerFile(m.StaticData.Data), m => m.DynamicBytesFile),
        M.CgroupProcsData d => l.Obj(d, d => new CgroupProcsData(CgroupInode.Load(l, d.cgroupInode)!), static (_, _) => { }),
        M.TasksData d => l.Obj(d, d => new TasksData(CgroupInode.Load(l, d.cgroupInode)!), static (_, _) => { }),
        M.CpuacctStatData d => Usage(l, d, d.cpuacctCgroup, CpuacctController.UsageData.Kind.Stat),
        M.CpuacctUsageData d => Usage(l, d, d.cpuacctCgroup, CpuacctController.UsageData.Kind.Total),
        M.CpuacctUsageUserData d => Usage(l, d, d.cpuacctCgroup, CpuacctController.UsageData.Kind.User),
        M.CpuacctUsageSysData d => Usage(l, d, d.cpuacctCgroup, CpuacctController.UsageData.Kind.Sys),
        M.CpusData d => l.Obj(d, d => new CpusetController.ListData((CpusetController)V1Controller.Load(l, d.c)!, true), static (_, _) => { }),
        M.MemsData d => l.Obj(d, d => new CpusetController.ListData((CpusetController)V1Controller.Load(l, d.c)!, false), static (_, _) => { }),
        M.AllowedDevicesData d => l.Obj(d, d => new DevicesController.RuleData((DevicesController)V1Controller.Load(l, d.c)!, true), static (_, _) => { }),
        M.DeniedDevicesData d => l.Obj(d, d => new DevicesController.RuleData((DevicesController)V1Controller.Load(l, d.c)!, false), static (_, _) => { }),
        M.ControlledDevicesData d => l.Obj(d, d => new DevicesController.ListData((DevicesController)V1Controller.Load(l, d.c)!), static (_, _) => { }),
        M.MemoryUsageInBytesData d => l.Obj(d, d => new MemoryController.UsageInBytes(MemoryCgroup.Load(l, d.memCg)!), static (_, _) => { }),
        M.PidsCurrentData d => l.Obj(d, d => new PidsController.Current((PidsController)V1Controller.Load(l, d.c)!), static (_, _) => { }),
        M.PidsMaxData d => l.Obj(d, d => new PidsController.Max((PidsController)V1Controller.Load(l, d.c)!), static (_, _) => { }),
        _ => null,
    };

    private static CpuacctController.UsageData? Usage(ModelLoader l, object m, M.CpuacctCgroup? cg, CpuacctController.UsageData.Kind kind) =>
        l.Obj(m, _ => new CpuacctController.UsageData(CpuacctCgroup.Load(l, cg)!, kind), static (_, _) => { });

    // A stub control file points into its controller, which may not exist yet.
    private static StubControllerFile? LoadStub(ModelLoader l, M.StubControllerFile m)
    {
        StubControllerFile? f = LoadDyn(l, m, m => new StubControllerFile(null!, m.controllerFile.allowBackgroundAccess), m => m.controllerFile.DynamicBytesFile);
        if (f is not null && f.DataBox is null)
        {
            MA.Int64 data = m.data ?? throw new StateException("cgroupfs stub control files without a value are not restored by the port");
            l.Late(() => f.DataBox = l.Inline<StrongBoxInt64>(data));
        }
        return f;
    }
}
