// The save side of pkg/sentry/fsimpl/cgroup2fs's stateify code: live
// objects to the state model.

using Gvx.Sentry.StateModel;
using Gvx.State;
using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Cgroup2fs;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Fsimpl.Cgroup2fs;

public sealed partial class FilesystemType
{
    internal M.FilesystemType ToModel(ModelSaver s) =>
        s.TryGet(this, out M.FilesystemType m) ? m : s.Add(this, new M.FilesystemType());
}

public sealed partial class Cgroup2Filesystem
{
    internal M.Filesystem ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Filesystem m))
        {
            return m;
        }
        m = s.Add(this, new M.Filesystem());
        FillKernfsModel(s, m.Filesystem_);
        m.rootCreds = RootCreds.ToModel(s);
        m.devMinor = DevMinor;
        m.root = Root?.ToModel(s);
        m.mounted = S.U32(Mounted.Load());
        m.nsDelegate = S.B(NsDelegate.Load());
        m.nextMemCgroupID = S.U32(_nextMemCgroupID.Load());
        return m;
    }

    /// <summary>
    /// The root's cross-platform state (Go cgroupRootXplatState): the CPU
    /// budgets of the tree and the measured CPU time of each task that ran
    /// (Go: memoryStat.beforeSave and Kernel.SaveTaskCPUMeters), the kernel
    /// log ring, the reported memory, and the enforcer's time limits.
    /// </summary>
    internal M.CgroupRootXplatState RootXplatModel(ModelSaver s)
    {
        if (s.TryGet(_rootXplatKey, out M.CgroupRootXplatState m))
        {
            return m;
        }
        m = s.Add(_rootXplatKey, new M.CgroupRootXplatState());
        m.cpuBandwidths = [];
        foreach (CpuCtrl cc in CpuCtrls(false))
        {
            if (cc.LoadedBandwidthNode is { } node)
            {
                m.cpuBandwidths[cc.ToModel(s)] = node.ToModel(s);
            }
        }
        Kernel.Kernel? k = SaveKernel() ?? Kernel.Kernel.KernelFromContext(s.Ctx);
        if (k is not null)
        {
            m.klog = k.LookupKernelLog()?.ToModel(s);
            m.klogBufLen = k.KernelLogBufLen();
            if (k.ReportedMemory(out ulong total))
            {
                m.reportedMemory = total;
            }
        }
        MemoryEnforcerOptions opts = MemEnforcer.Opts;
        m.enforcerOpts = new M.MemoryEnforcerOptions { PollInterval = opts.PollInterval, IdlePollInterval = opts.IdlePollInterval, ScanRatio = opts.ScanRatio };
        if (k?.TaskSet()?.Root is { } root)
        {
            foreach (Kernel.Task t in root.TasksList())
            {
                long ns = t.CPUTimeMeasured();
                if (ns > 0)
                {
                    m.taskCPUMeters ??= [];
                    m.taskCPUMeters[t.ToModel(s)] = ns;
                }
            }
        }
        return m;
    }

    private readonly object _rootXplatKey = new();
}

public sealed partial class Cgroup2Filesystem : Vfs.IFilesystemImplPrepareSave, Vfs.IFilesystemImplBeforeResume
{
    /// <summary>Records the Kernel and quiesces the memory.max enforcer (Go: PrepareSave).</summary>
    public void PrepareSave(IContext ctx)
    {
        if (Kernel.Kernel.KernelFromContext(ctx) is { } k)
        {
            SetSaveKernel(k);
        }
        MemEnforcer.Pause();
    }

    /// <summary>Allows the enforcer again and restarts it when a cgroup has a limit (Go: BeforeResume).</summary>
    public void BeforeResume(IContext ctx)
    {
        MemEnforcer.Unpause();
        if ((Kernel.Kernel.KernelFromContext(ctx) ?? SaveKernel()) is { } k && LimitedMemory().Count > 0)
        {
            ArmMemoryEnforcer(k);
        }
    }
}

public sealed partial class CgroupNode
{
    internal M.Cgroup ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Cgroup m))
        {
            return m;
        }
        m = s.Add(this, new M.Cgroup());
        m.InodeAttrs = AttrsModel();
        m.InodeWatches = WatchesModel(s);
        m.OrderedChildren = ChildrenModel(s);
        m.locks = _locks.ToModel(s);
        m.fs = Fs.ToModel(s);
        m.parent = Parent?.ToModel(s);
        m.eventsFile = EventsFile?.ToModel(s);
        m.path = S.S(PathField);
        m.level = Level;
        m.deleted = S.B(_deleted.Load());
        m.children = S.Set(ChildrenSet, c => c.ToModel(s));
        m.subtreeCtrls = (bool[])SubtreeCtrls.Clone();
        m.tasks = S.Set(Tasks, t => t.ToModel(s));
        m.tasksCount = S.I64(TasksCount.Load());
        m.ctrls = Array.ConvertAll(Ctrls, c => s.Iface(c));
        m.closestCtrls = _closestCtrls is null ? null : (s.TryGet(_closestCtrls, out object?[] cc) ? cc : s.Add(_closestCtrls, Array.ConvertAll(_closestCtrls, c => s.Iface(c))));
        m.nrPopulatedChildren = S.I64(NrPopulatedChildren.Load());
        m.maxDescendants = S.I64(MaxDescendants.Load());
        m.maxDepth = S.I64(MaxDepth.Load());
        m.nrDescendants = S.I64(NrDescendants.Load());
        m.killSeq = _killSeq;
        m.freezeRequested = _freezeRequested;
        m.nrFreezeCredits = S.I64(_nrFreezeCredits.Load());
        m.nrChildrenWithCredits = S.I64(_nrChildrenWithCredits.Load());
        m.xattrs = _xattrs.ToModel();
        if (_bpf is not null)
        {
            throw new StateException("cgroup BPF programs are not saved by the port");
        }
        return m;
    }
}

public sealed partial class EventFile
{
    internal M.EventFile ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.EventFile m))
        {
            return m;
        }
        m = s.Add(this, new M.EventFile());
        DynamicBytesFileModel(s, m.DynamicBytesFile);
        m.c = _c.ToModel(s);
        m.notifyQueue = Kernel.KernelModelExtensions.ToModel(NotifyQueue, s);
        m.eventSeq = S.U64(EventSeq.Load());
        return m;
    }
}

internal sealed partial class EventFD
{
    internal new M.EventFD ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.EventFD m))
        {
            return m;
        }
        m = s.Add(this, new M.EventFD());
        FillDynamicBytesFDModel(s, m.DynamicBytesFD);
        m.ep = SavedEp.ToModel(s);
        m.lastEventSeq = S.U64(_lastEventSeq.Load());
        m.data = s.Iface(SavedData);
        return m;
    }
}

internal sealed partial class InterfaceFD
{
    internal new M.InterfaceFD ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.InterfaceFD m))
        {
            return m;
        }
        m = s.Add(this, new M.InterfaceFD());
        FillDynamicBytesFDModel(s, m.DynamicBytesFD);
        m.ns = Ns?.ToModel(s);
        return m;
    }
}

internal sealed partial class CgroupType
{
    internal M.CgroupType ToModel(ModelSaver s) =>
        s.TryGet(this, out M.CgroupType m) ? m : Fill(s.Add(this, new M.CgroupType()), s);

    private M.CgroupType Fill(M.CgroupType m, ModelSaver s)
    {
        m.c = SavedC.ToModel(s);
        return m;
    }
}

internal sealed partial class CgroupKill
{
    internal M.CgroupKill ToModel(ModelSaver s) =>
        s.TryGet(this, out M.CgroupKill m) ? m : Fill(s.Add(this, new M.CgroupKill()), s);

    private M.CgroupKill Fill(M.CgroupKill m, ModelSaver s)
    {
        m.c = SavedC.ToModel(s);
        return m;
    }
}

internal sealed partial class CgroupFreeze
{
    internal M.CgroupFreeze ToModel(ModelSaver s) =>
        s.TryGet(this, out M.CgroupFreeze m) ? m : Fill(s.Add(this, new M.CgroupFreeze()), s);

    private M.CgroupFreeze Fill(M.CgroupFreeze m, ModelSaver s)
    {
        m.c = SavedC.ToModel(s);
        return m;
    }
}

internal sealed partial class CgroupEvents
{
    internal M.CgroupEvents ToModel(ModelSaver s) =>
        s.TryGet(this, out M.CgroupEvents m) ? m : Fill(s.Add(this, new M.CgroupEvents()), s);

    private M.CgroupEvents Fill(M.CgroupEvents m, ModelSaver s)
    {
        m.c = SavedC.ToModel(s);
        return m;
    }
}

internal sealed partial class CgroupInterfaceFile
{
    internal M.CgroupInterfaceFile ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.CgroupInterfaceFile m))
        {
            return m;
        }
        m = s.Add(this, new M.CgroupInterfaceFile());
        DynamicBytesFileModel(s, m.DynamicBytesFile);
        m.c = SavedC.ToModel(s);
        return m;
    }
}

internal sealed partial class CgroupSourceReadOnly
{
    internal M.CgroupSourceReadOnly ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.CgroupSourceReadOnly m))
        {
            return m;
        }
        m = s.Add(this, new M.CgroupSourceReadOnly());
        m.c = Saved.C.ToModel(s);
        m.ctrl = s.Iface(Saved.Ctrl);
        m.src = s.Iface(Saved.Src);
        return m;
    }
}

internal sealed partial class CgroupSourceWritable
{
    internal M.CgroupSourceWritable ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.CgroupSourceWritable m))
        {
            return m;
        }
        m = s.Add(this, new M.CgroupSourceWritable());
        m.c = Saved.C.ToModel(s);
        m.ctrl = s.Iface(Saved.Ctrl);
        m.src = s.Iface(Saved.Src);
        m.nsDelegatable = Saved.NsDelegatable;
        return m;
    }
}

internal sealed partial class CgroupProcs
{
    internal M.CgroupProcs ToModel(ModelSaver s) =>
        s.TryGet(this, out M.CgroupProcs m) ? m : Fill(s.Add(this, new M.CgroupProcs()), s);

    private M.CgroupProcs Fill(M.CgroupProcs m, ModelSaver s)
    {
        m.c = SavedC.ToModel(s);
        return m;
    }
}

internal sealed partial class CgroupControllers
{
    internal M.CgroupControllers ToModel(ModelSaver s) =>
        s.TryGet(this, out M.CgroupControllers m) ? m : Fill(s.Add(this, new M.CgroupControllers()), s);

    private M.CgroupControllers Fill(M.CgroupControllers m, ModelSaver s)
    {
        m.c = SavedC.ToModel(s);
        return m;
    }
}

internal sealed partial class CgroupSubtreeControl
{
    internal M.CgroupSubtreeControl ToModel(ModelSaver s) =>
        s.TryGet(this, out M.CgroupSubtreeControl m) ? m : Fill(s.Add(this, new M.CgroupSubtreeControl()), s);

    private M.CgroupSubtreeControl Fill(M.CgroupSubtreeControl m, ModelSaver s)
    {
        m.c = SavedC.ToModel(s);
        return m;
    }
}

internal sealed partial class CgroupStat
{
    internal M.CgroupStat ToModel(ModelSaver s) =>
        s.TryGet(this, out M.CgroupStat m) ? m : Fill(s.Add(this, new M.CgroupStat()), s);

    private M.CgroupStat Fill(M.CgroupStat m, ModelSaver s)
    {
        m.c = SavedC.ToModel(s);
        return m;
    }
}

internal sealed partial class CgroupMaxDescendants
{
    internal M.CgroupMaxDescendants ToModel(ModelSaver s) =>
        s.TryGet(this, out M.CgroupMaxDescendants m) ? m : Fill(s.Add(this, new M.CgroupMaxDescendants()), s);

    private M.CgroupMaxDescendants Fill(M.CgroupMaxDescendants m, ModelSaver s)
    {
        m.c = SavedC.ToModel(s);
        return m;
    }
}

internal sealed partial class CgroupMaxDepth
{
    internal M.CgroupMaxDepth ToModel(ModelSaver s) =>
        s.TryGet(this, out M.CgroupMaxDepth m) ? m : Fill(s.Add(this, new M.CgroupMaxDepth()), s);

    private M.CgroupMaxDepth Fill(M.CgroupMaxDepth m, ModelSaver s)
    {
        m.c = SavedC.ToModel(s);
        return m;
    }
}

internal sealed partial class Pids
{
    internal M.Pids ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Pids m))
        {
            return m;
        }
        m = s.Add(this, new M.Pids());
        m.c = _c.ToModel(s);
        m.parent = _parent?.ToModel(s);
        m.detached = S.B(_detached.Load());
        m.committed = Interlocked.Read(ref Committed);
        m.max = Interlocked.Read(ref Max);
        m.peak = Interlocked.Read(ref Peak);
        m.localMaxHits = S.U64(_localMaxHits.Load());
        m.hierMaxHits = S.U64(_hierMaxHits.Load());
        m.eventsFile = _eventsFile?.ToModel(s);
        m.eventsLocalFile = _eventsLocalFile?.ToModel(s);
        return m;
    }

    private sealed partial class PidsEvents
    {
        internal object ToModel(ModelSaver s)
        {
            if (SavedLocal)
            {
                return s.TryGet(this, out M.PidsEventsLocal l) ? l : s.Add(this, new M.PidsEventsLocal { p = SavedP.ToModel(s) });
            }
            return s.TryGet(this, out M.PidsEvents m) ? m : s.Add(this, new M.PidsEvents { p = SavedP.ToModel(s) });
        }
    }

    private sealed partial class PidsValue
    {
        internal object ToModel(ModelSaver s)
        {
            if (SavedKind == Kind.Peak)
            {
                return s.TryGet(this, out M.PidsPeak pk) ? pk : s.Add(this, new M.PidsPeak { p = SavedP.ToModel(s) });
            }
            return s.TryGet(this, out M.PidsCurrent m) ? m : s.Add(this, new M.PidsCurrent { p = SavedP.ToModel(s) });
        }
    }

    private sealed partial class PidsMax
    {
        internal M.PidsMax ToModel(ModelSaver s) =>
            s.TryGet(this, out M.PidsMax m) ? m : s.Add(this, new M.PidsMax { p = SavedP.ToModel(s) });
    }

    internal static object? SourceModel(ModelSaver s, object src) => src switch
    {
        PidsEvents e => e.ToModel(s),
        PidsValue v => v.ToModel(s),
        PidsMax x => x.ToModel(s),
        _ => null,
    };
}

internal sealed partial class CpuCtrl
{
    internal M.Cpu ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Cpu m))
        {
            return m;
        }
        m = s.Add(this, new M.Cpu());
        m.c = _c.ToModel(s);
        m.parent = _parent?.ToModel(s);
        m.detached = S.B(_detached.Load());
        m.baselineCharges = [];
        foreach ((Kernel.Task t, Usage.CPUStats st) in _baselineCharges)
        {
            m.baselineCharges[t.ToModel(s)] = new StateModel.Sentry.Usage.CPUStats { UserTime = st.UserTime, SysTime = st.SysTime, VoluntarySwitches = st.VoluntarySwitches };
        }
        m.usage = new StateModel.Sentry.Usage.CPUStats { UserTime = UsageField.UserTime, SysTime = UsageField.SysTime, VoluntarySwitches = UsageField.VoluntarySwitches };
        m.weight = S.I64(_weight.Load());
        m.maxUSec = S.I64(_maxUSec.Load());
        m.periodUSec = S.I64(_periodUSec.Load());
        return m;
    }

    private sealed partial class CpuStat
    {
        internal M.CpuStat ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.CpuStat m))
            {
                return m;
            }
            m = s.Add(this, new M.CpuStat());
            m.cc = SavedCc.ToModel(s);
            return m;
        }
    }

    private sealed partial class CpuMax
    {
        internal M.CpuMax ToModel(ModelSaver s) =>
            s.TryGet(this, out M.CpuMax m) ? m : s.Add(this, new M.CpuMax { cc = SavedCc.ToModel(s) });
    }

    private sealed partial class CpuWeight
    {
        internal M.CpuWeight ToModel(ModelSaver s) =>
            s.TryGet(this, out M.CpuWeight m) ? m : s.Add(this, new M.CpuWeight { cc = SavedCc.ToModel(s) });
    }

    private sealed partial class CpuMaxBurst
    {
        internal M.CpuMaxBurst ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.CpuMaxBurst m))
            {
                return m;
            }
            m = s.Add(this, new M.CpuMaxBurst());
            m.cc = SavedCc.ToModel(s);
            m.burstUSec = S.I64(_burstUSec.Load());
            return m;
        }
    }

    private sealed partial class CpuIdle
    {
        internal M.CpuIdle ToModel(ModelSaver s) =>
            s.TryGet(this, out M.CpuIdle m) ? m : s.Add(this, new M.CpuIdle { idle = S.B(_idle.Load()) });
    }

    internal static object? SourceModel(ModelSaver s, object src) => src switch
    {
        CpuStat c => c.ToModel(s),
        CpuMax x => x.ToModel(s),
        CpuWeight x => x.ToModel(s),
        CpuMaxBurst x => x.ToModel(s),
        CpuIdle x => x.ToModel(s),
        _ => null,
    };
}

internal sealed partial class MemoryCtrl
{
    internal M.Memory ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Memory m))
        {
            return m;
        }
        m = s.Add(this, new M.Memory());
        m.c = _c.ToModel(s);
        m.parent = Parent?.ToModel(s);
        m.id = Id;
        m.detached = S.B(_detached.Load());
        m.maxBytes = S.I64(_maxBytes.Load());
        m.highBytes = S.I64(_highBytes.Load());
        m.oomGroup = S.B(_oomGroup.Load());
        return m;
    }

    private M.OomState OomModel(ModelSaver s)
    {
        Dictionary<StateModel.Sentry.Kernel.ThreadGroup, GoEmpty>? pending = null;
        if (OomPending is not null)
        {
            pending = [];
            foreach (Kernel.ThreadGroup tg in OomPending.Keys)
            {
                pending[tg.ToModel(s)] = default;
            }
        }
        return new M.OomState
        {
            pending = pending,
            eventsFile = EventsFile?.ToModel(s),
            localEventsFile = LocalEventsFile?.ToModel(s),
            gate = new M.OomGate { disarmed = Gate.Disarmed, overChecks = Gate.OverChecks },
            hitMax = S.U64(_hitMax.Load()),
            oom = S.U64(_oom.Load()),
            oomKill = S.U64(_oomKill.Load()),
            oomGroupKill = S.U64(_oomGroupKill.Load()),
            localHitMax = S.U64(_localHitMax.Load()),
            localOOM = S.U64(_localOOM.Load()),
            localOOMKill = S.U64(_localOOMKill.Load()),
            localOOMGroupKill = S.U64(_localOOMGroupKill.Load()),
        };
    }

    private sealed partial class MemoryStat
    {
        internal M.MemoryStat ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.MemoryStat m))
            {
                return m;
            }
            m = s.Add(this, new M.MemoryStat());
            m.m = SavedM.ToModel(s);
            m.oom = SavedM.OomModel(s);
            // Go: memoryStat.beforeSave keeps the root state on the root cgroup only.
            m.root = SavedM.Parent is null ? SavedM._c.Fs.RootXplatModel(s) : null;
            return m;
        }
    }

    private sealed partial class MemoryEvents
    {
        internal object ToModel(ModelSaver s)
        {
            if (SavedLocal)
            {
                return s.TryGet(this, out M.MemoryEventsLocal l) ? l : s.Add(this, new M.MemoryEventsLocal { m = SavedM.ToModel(s) });
            }
            return s.TryGet(this, out M.MemoryEvents m) ? m : s.Add(this, new M.MemoryEvents { m = SavedM.ToModel(s) });
        }
    }

    private sealed partial class MemoryCurrent
    {
        internal M.MemoryCurrent ToModel(ModelSaver s) =>
            s.TryGet(this, out M.MemoryCurrent m) ? m : s.Add(this, new M.MemoryCurrent { m = SavedM.ToModel(s) });
    }

    private sealed partial class MemoryLimit
    {
        internal object ToModel(ModelSaver s)
        {
            if (SavedKind == Kind.High)
            {
                return s.TryGet(this, out M.MemoryHigh h) ? h : s.Add(this, new M.MemoryHigh { m = SavedM.ToModel(s) });
            }
            return s.TryGet(this, out M.MemoryMax m) ? m : s.Add(this, new M.MemoryMax { m = SavedM.ToModel(s) });
        }
    }

    private sealed partial class MemoryOOMGroup
    {
        internal M.MemoryOOMGroup ToModel(ModelSaver s) =>
            s.TryGet(this, out M.MemoryOOMGroup m) ? m : s.Add(this, new M.MemoryOOMGroup { m = SavedM.ToModel(s) });
    }

    private sealed partial class LimitValue
    {
        internal object ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out object m))
            {
                return m;
            }
            StateModel.Atomicbitops.Int64 bytes = S.I64(_bytes.Load());
            return SavedKind switch
            {
                Kind.Min => s.Add(this, new M.MemoryMin { bytes = bytes }),
                Kind.Low => s.Add(this, new M.MemoryLow { bytes = bytes }),
                Kind.SwapMax => s.Add(this, new M.MemorySwapMax { bytes = bytes }),
                _ => s.Add(this, new M.MemorySwapHigh { bytes = bytes }),
            };
        }
    }

    private sealed partial class Fixed
    {
        internal object ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out object m))
            {
                return m;
            }
            return SavedKind switch
            {
                Kind.SwapCurrent => s.Add(this, new M.MemorySwapCurrent()),
                Kind.SwapPeak => s.Add(this, new M.MemorySwapPeak()),
                _ => s.Add(this, new M.MemorySwapEvents()),
            };
        }
    }

    internal static object? SourceModel(ModelSaver s, object src) => src switch
    {
        MemoryStat ms => ms.ToModel(s),
        MemoryEvents x => x.ToModel(s),
        MemoryCurrent x => x.ToModel(s),
        MemoryLimit x => x.ToModel(s),
        MemoryOOMGroup x => x.ToModel(s),
        LimitValue x => x.ToModel(s),
        Fixed x => x.ToModel(s),
        _ => null,
    };
}

internal sealed partial class CpusetCtrl
{
    internal M.Cpuset ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Cpuset m))
        {
            return m;
        }
        m = s.Add(this, new M.Cpuset());
        m.c = Cgroup.ToModel(s);
        m.parent = Parent?.ToModel(s);
        m.detached = S.B(_detached.Load());
        m.cpus = BitmapModel(_cpus);
        m.mems = BitmapModel(_mems);
        return m;
    }

    private static StateModel.Bitmap.Bitmap? BitmapModel(Gvx.Bitmap? b)
    {
        if (b is not { } v)
        {
            return null;
        }
        (uint ones, ulong[] blocks, int len) = v.SaveState();
        return new StateModel.Bitmap.Bitmap { numOnes = ones, bitBlock = new GoSlice<ulong>(blocks, len) };
    }

    private sealed partial class CpusetList
    {
        internal object ToModel(ModelSaver s)
        {
            if (SavedCpus)
            {
                return s.TryGet(this, out M.CpusetCpus c) ? c : s.Add(this, new M.CpusetCpus { cs = SavedCs.ToModel(s) });
            }
            return s.TryGet(this, out M.CpusetMems m) ? m : s.Add(this, new M.CpusetMems { cs = SavedCs.ToModel(s) });
        }
    }

    internal static object? SourceModel(ModelSaver s, object src) => src is CpusetList x ? x.ToModel(s) : null;
}

internal sealed partial class CpusetCpusEffective
{
    internal M.CpusetCpusEffective ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.CpusetCpusEffective m))
        {
            return m;
        }
        m = s.Add(this, new M.CpusetCpusEffective());
        m.cs = SavedCs.ToModel(s);
        return m;
    }
}

internal sealed partial class CpusetMemsEffective
{
    internal M.CpusetMemsEffective ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.CpusetMemsEffective m))
        {
            return m;
        }
        m = s.Add(this, new M.CpusetMemsEffective());
        m.cs = SavedCs?.ToModel(s);
        return m;
    }
}

internal sealed partial class IoCtrl
{
    internal M.IoCtrl ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.IoCtrl m))
        {
            return m;
        }
        m = s.Add(this, new M.IoCtrl());
        m.c = Cgroup.ToModel(s);
        m.parent = _parent?.ToModel(s);
        m.detached = S.B(_detached.Load());
        if (_stats is not null)
        {
            m.stats = [];
            lock (_mu)
            {
                foreach ((ulong key, DevStats st) in _stats)
                {
                    m.stats[key] = new M.IoDevStats { rbytes = st.Rbytes, wbytes = st.Wbytes, rios = st.Rios, wios = st.Wios, dbytes = st.Dbytes, dios = st.Dios };
                }
            }
        }
        m.defaultWeight = _defaultWeight;
        if (_weights is not null)
        {
            m.weights = new Dictionary<ulong, ulong>(_weights);
        }
        if (_maxRules is not null)
        {
            m.maxRules = [];
            foreach ((ulong key, MaxRule r) in _maxRules)
            {
                m.maxRules[key] = new M.IoMaxRule { rbps = r.Rbps, wbps = r.Wbps, riops = r.Riops, wiops = r.Wiops };
            }
        }
        return m;
    }

    private sealed partial class IoWeight
    {
        internal M.IoWeight ToModel(ModelSaver s) =>
            s.TryGet(this, out M.IoWeight m) ? m : s.Add(this, new M.IoWeight { io = SavedIo.ToModel(s) });
    }

    private sealed partial class IoMax
    {
        internal M.IoMax ToModel(ModelSaver s) =>
            s.TryGet(this, out M.IoMax m) ? m : s.Add(this, new M.IoMax { io = SavedIo.ToModel(s) });
    }

    private sealed partial class IoStat
    {
        internal M.IoStat ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.IoStat m))
            {
                return m;
            }
            m = s.Add(this, new M.IoStat());
            m.io = SavedIo.ToModel(s);
            return m;
        }
    }

    internal static object? SourceModel(ModelSaver s, object src) => src switch
    {
        IoStat io => io.ToModel(s),
        IoWeight x => x.ToModel(s),
        IoMax x => x.ToModel(s),
        _ => null,
    };
}
