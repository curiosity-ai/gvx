// The load side of pkg/sentry/fsimpl/cgroup2fs's stateify code
// (cgroup2fs_state_autogen.go, save_restore.go's loadClosestCtrls, the
// afterLoad hooks of io_xplat.go and memory_xplat.go, and CompleteRestore):
// the state model to live objects.

using Gvx.Errors;
using Gvx.Sentry.StateModel;
using Gvx.State;
using KTask = Gvx.Sentry.Kernel.Task;
using L = Gvx.Sentry.StateModel.ModelLoader;
using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Cgroup2fs;

namespace Gvx.Sentry.Fsimpl.Cgroup2fs;

public sealed partial class FilesystemType
{
    internal static FilesystemType? Load(ModelLoader l, M.FilesystemType? m) => l.Obj(m, _ => new FilesystemType(), static (_, _) => { });
}

public sealed partial class Cgroup2Filesystem : Vfs.IFilesystemImplSaveRestoreExtension
{
    internal static Cgroup2Filesystem? Load(ModelLoader l, M.Filesystem? m) => l.Obj(m, m =>
    {
        var fs = new Cgroup2Filesystem(Kernel.Auth.Credentials.Load(l, m.rootCreds)!, m.devMinor);
        fs.AddKernfsModel(l, m.Filesystem_);
        return fs;
    }, (fs, m) =>
    {
        fs.FillKernfsFromModel(l, m.Filesystem_);
        fs.Root = Kernfs.Dentry.Load(l, m.root);
        fs.Mounted.Store(m.mounted.value);
        fs.NsDelegate.Store(L.B(m.nsDelegate));
        fs._nextMemCgroupID.Store(m.nextMemCgroupID.value);
    });

    /// <summary>
    /// Rebinds the I/O accountant (Go: CompleteRestore). The port enforces no
    /// memory or CPU limits, so there is no enforcer state to restore.
    /// </summary>
    public Errno CompleteRestore(IContext ctx)
    {
        BindIOAccountant(VFSFilesystem().VirtualFilesystem());
        return Errno.NOERRNO;
    }
}

public sealed partial class CgroupNode
{
    private CgroupNode(ModelLoader l, M.Cgroup m)
        : this(Cgroup2Filesystem.Load(l, m.fs)!, L.Str(m.path), Load(l, m.parent))
    {
        l.Add(m.locks, _locks);
    }

    internal static CgroupNode? Load(ModelLoader l, M.Cgroup? m) => l.Obj(m, m => new CgroupNode(l, m), (c, m) => c.Fill(l, m));

    private void Fill(ModelLoader l, M.Cgroup m)
    {
        AttrsFromModel(m.InodeAttrs);
        WatchesFromModel(m.InodeWatches);
        ChildrenFromModel(l, m.OrderedChildren);
        if (m.level != Level)
        {
            throw new StateException($"cgroup {PathField} has level {m.level}; its parents give {Level}");
        }
        _deleted.Store(L.B(m.deleted));
        if (m.children is not null)
        {
            foreach (M.Cgroup c in m.children.Keys)
            {
                ChildrenSet.Add(Load(l, c)!);
            }
        }
        m.subtreeCtrls.CopyTo(SubtreeCtrls, 0);
        if (m.tasks is not null)
        {
            foreach (StateModel.Sentry.Kernel.Task t in m.tasks.Keys)
            {
                Tasks.Add(KTask.Load(l, t)!);
            }
        }
        TasksCount.Store(m.tasksCount.value);
        for (int i = 0; i < Ctrls.Length; i++)
        {
            Ctrls[i] = (IController?)ModelLoad.Iface(l, m.ctrls[i]);
        }
        // Go: loadClosestCtrls. Cgroups share one set.
        if (m.closestCtrls is not null)
        {
            _closestCtrls = l.Obj(m.closestCtrls, cc => Array.ConvertAll(cc, c => (IController?)ModelLoad.Iface(l, c)), static (_, _) => { });
        }
        NrPopulatedChildren.Store(m.nrPopulatedChildren.value);
        MaxDescendants.Store(m.maxDescendants.value);
        MaxDepth.Store(m.maxDepth.value);
        NrDescendants.Store(m.nrDescendants.value);
        _killSeq = m.killSeq;
        _freezeRequested = m.freezeRequested;
        _nrFreezeCredits.Store(m.nrFreezeCredits.value);
        _nrChildrenWithCredits.Store(m.nrChildrenWithCredits.value);
        _xattrs.FromModel(m.xattrs);
        if (m.bpf is not null)
        {
            throw new StateException("cgroup BPF programs are not restored by the port");
        }
    }
}

internal sealed partial class CgroupInterfaceFile
{
    internal static CgroupInterfaceFile? Load(ModelLoader l, M.CgroupInterfaceFile? m) =>
        l.Obj(m, m => new CgroupInterfaceFile(CgroupNode.Load(l, m.c)!), (f, m) => f.DynamicBytesFileFromModel(l, m.DynamicBytesFile));
}

internal sealed partial class CgroupSourceReadOnly
{
    internal static CgroupSourceReadOnly? Load(ModelLoader l, M.CgroupSourceReadOnly? m) => l.Obj(m, m => new CgroupSourceReadOnly(
        CgroupNode.Load(l, m.c)!,
        (IController?)ModelLoad.Iface(l, m.ctrl),
        (Vfs.IDynamicBytesSource)ModelLoad.Iface(l, m.src)!), static (_, _) => { });
}

internal sealed partial class CgroupSourceWritable
{
    internal static CgroupSourceWritable? Load(ModelLoader l, M.CgroupSourceWritable? m) => l.Obj(m, m => new CgroupSourceWritable(
        CgroupNode.Load(l, m.c)!,
        (IController?)ModelLoad.Iface(l, m.ctrl),
        (Vfs.IWritableDynamicBytesSource)ModelLoad.Iface(l, m.src)!,
        m.nsDelegatable), static (_, _) => { });
}

internal sealed partial class CgroupProcs
{
    internal static CgroupProcs? Load(ModelLoader l, M.CgroupProcs? m) =>
        l.Obj(m, m => new CgroupProcs(CgroupNode.Load(l, m.c)!), static (_, _) => { });
}

internal sealed partial class CgroupControllers
{
    internal static CgroupControllers? Load(ModelLoader l, M.CgroupControllers? m) =>
        l.Obj(m, m => new CgroupControllers(CgroupNode.Load(l, m.c)!), static (_, _) => { });
}

internal sealed partial class CgroupSubtreeControl
{
    internal static CgroupSubtreeControl? Load(ModelLoader l, M.CgroupSubtreeControl? m) =>
        l.Obj(m, m => new CgroupSubtreeControl(CgroupNode.Load(l, m.c)!), static (_, _) => { });
}

internal sealed partial class CgroupStat
{
    internal static CgroupStat? Load(ModelLoader l, M.CgroupStat? m) =>
        l.Obj(m, m => new CgroupStat(CgroupNode.Load(l, m.c)!), static (_, _) => { });
}

internal sealed partial class CgroupMaxDescendants
{
    internal static CgroupMaxDescendants? Load(ModelLoader l, M.CgroupMaxDescendants? m) =>
        l.Obj(m, m => new CgroupMaxDescendants(CgroupNode.Load(l, m.c)!), static (_, _) => { });
}

internal sealed partial class CgroupMaxDepth
{
    internal static CgroupMaxDepth? Load(ModelLoader l, M.CgroupMaxDepth? m) =>
        l.Obj(m, m => new CgroupMaxDepth(CgroupNode.Load(l, m.c)!), static (_, _) => { });
}

internal sealed partial class Pids
{
    internal static Pids? Load(ModelLoader l, M.Pids? m) => l.Obj(m, m => new Pids(CgroupNode.Load(l, m.c)!, Load(l, m.parent)), (p, m) =>
    {
        p._detached.Store(L.B(m.detached));
        Interlocked.Exchange(ref p.Committed, m.committed);
        Interlocked.Exchange(ref p.Max, m.max);
        Interlocked.Exchange(ref p.Peak, m.peak);
        p._localMaxHits.Store(m.localMaxHits.value);
        p._hierMaxHits.Store(m.hierMaxHits.value);
        if (m.eventsFile is not null || m.eventsLocalFile is not null)
        {
            throw new StateException("cgroup event files are not restored by the port");
        }
    });
}

internal sealed partial class CpuCtrl
{
    internal static CpuCtrl? Load(ModelLoader l, M.Cpu? m) => l.Obj(m, m => new CpuCtrl(CgroupNode.Load(l, m.c)!, Load(l, m.parent)), (c, m) =>
    {
        c._detached.Store(L.B(m.detached));
        if (m.baselineCharges is not null)
        {
            foreach ((StateModel.Sentry.Kernel.Task t, StateModel.Sentry.Usage.CPUStats st) in m.baselineCharges)
            {
                c._baselineCharges[KTask.Load(l, t)!] = new Usage.CPUStats { UserTime = st.UserTime, SysTime = st.SysTime, VoluntarySwitches = st.VoluntarySwitches };
            }
        }
        c.UsageField = new Usage.CPUStats { UserTime = m.usage.UserTime, SysTime = m.usage.SysTime, VoluntarySwitches = m.usage.VoluntarySwitches };
        c._weight.Store(m.weight.value);
        c._maxUSec.Store(m.maxUSec.value);
        c._periodUSec.Store(m.periodUSec.value);
    });

    private sealed partial class CpuStat
    {
        internal static CpuStat? Load(ModelLoader l, M.CpuStat? m) => l.Obj(m, m => new CpuStat(CpuCtrl.Load(l, m.cc)!), static (_, _) => { });
    }

    internal static object? SourceFromModel(ModelLoader l, object m) => m is M.CpuStat c ? CpuStat.Load(l, c) : null;
}

internal sealed partial class MemoryCtrl
{
    internal static MemoryCtrl? Load(ModelLoader l, M.Memory? m) => l.Obj(m, m => new MemoryCtrl(CgroupNode.Load(l, m.c)!, Load(l, m.parent), m.id), (c, m) =>
    {
        c._detached.Store(L.B(m.detached));
        c._maxBytes.Store(m.maxBytes.value);
        c._highBytes.Store(m.highBytes.value);
        c._oomGroup.Store(L.B(m.oomGroup));
    });

    // Go: memoryStat.afterLoad copies the OOM state into the memory controller.
    private void OomFromModel(M.OomState o)
    {
        if (o.pending is { Count: > 0 })
        {
            throw new StateException("pending OOM kills are not restored by the port");
        }
        _hitMax.Store(o.hitMax.value);
        _oom.Store(o.oom.value);
        _oomKill.Store(o.oomKill.value);
        _oomGroupKill.Store(o.oomGroupKill.value);
        _localHitMax.Store(o.localHitMax.value);
        _localOOM.Store(o.localOOM.value);
        _localOOMKill.Store(o.localOOMKill.value);
        _localOOMGroupKill.Store(o.localOOMGroupKill.value);
    }

    private sealed partial class MemoryStat
    {
        internal static MemoryStat? Load(ModelLoader l, M.MemoryStat? m) => l.Obj(m, m => new MemoryStat(MemoryCtrl.Load(l, m.m)!), (s, m) =>
        {
            M.OomState oom = m.oom;
            l.AfterLoad(() => s.SavedM.OomFromModel(oom));
        });
    }

    internal static object? SourceFromModel(ModelLoader l, object m) => m is M.MemoryStat s ? MemoryStat.Load(l, s) : null;
}

internal sealed partial class CpusetCtrl
{
    internal static CpusetCtrl? Load(ModelLoader l, M.Cpuset? m) => l.Obj(m, m => new CpusetCtrl(CgroupNode.Load(l, m.c)!, Load(l, m.parent)), (c, m) =>
    {
        c._detached.Store(L.B(m.detached));
        c._cpus = BitmapFromModel(m.cpus);
        c._mems = BitmapFromModel(m.mems);
    });

    private static Gvx.Bitmap? BitmapFromModel(StateModel.Bitmap.Bitmap? b) =>
        b is null ? null : Gvx.Bitmap.FromState(b.numOnes, b.bitBlock.Array ?? [], b.bitBlock.Length);
}

internal sealed partial class CpusetCpusEffective
{
    internal static CpusetCpusEffective? Load(ModelLoader l, M.CpusetCpusEffective? m) =>
        l.Obj(m, m => new CpusetCpusEffective(CpusetCtrl.Load(l, m.cs)!), static (_, _) => { });
}

internal sealed partial class CpusetMemsEffective
{
    internal static CpusetMemsEffective? Load(ModelLoader l, M.CpusetMemsEffective? m) =>
        l.Obj(m, m => new CpusetMemsEffective { SavedCs = CpusetCtrl.Load(l, m.cs) }, static (_, _) => { });
}

internal sealed partial class IoCtrl
{
    internal static IoCtrl? Load(ModelLoader l, M.IoCtrl? m) => l.Obj(m, m => new IoCtrl(CgroupNode.Load(l, m.c)!, Load(l, m.parent)), (c, m) =>
    {
        c._detached.Store(L.B(m.detached));
        if (m.stats is { Count: > 0 } || m.maxRules is { Count: > 0 })
        {
            throw new StateException("cgroup io statistics and limits are not restored by the port");
        }
        c._defaultWeight = m.defaultWeight;
        c._weights = m.weights is null ? null : new Dictionary<ulong, ulong>(m.weights);
    });

    private sealed partial class IoStat
    {
        internal static IoStat? Load(ModelLoader l, M.IoStat? m) => l.Obj(m, m => new IoStat(IoCtrl.Load(l, m.io)!), static (_, _) => { });
    }

    internal static object? SourceFromModel(ModelLoader l, object m) => m is M.IoStat s ? IoStat.Load(l, s) : null;
}
