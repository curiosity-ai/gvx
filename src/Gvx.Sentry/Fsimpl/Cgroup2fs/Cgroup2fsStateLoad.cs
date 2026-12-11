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

    /// <summary>The restored kernel properties that CompleteRestore applies (Go: pendingRestore).</summary>
    internal RestoredKernelProps? PendingKernelProps;

    /// <summary>The restored budgets that CompleteRestore activates (Go: pendingRestore.cpuBandwidths).</summary>
    internal readonly List<Kernel.CPUBandwidth> PendingBandwidths = [];

    /// <summary>
    /// Rebinds the I/O accountant and activates the restored CPU budgets (Go:
    /// CompleteRestore).
    /// </summary>
    public Errno CompleteRestore(IContext ctx)
    {
        BindIOAccountant(VFSFilesystem().VirtualFilesystem());
        Kernel.Kernel? k = Kernel.Kernel.KernelFromContext(ctx) ?? SaveKernel();
        long now = k?.BandwidthNow() ?? Kernel.BandwidthClock.Host.Now();
        if (k is not null)
        {
            PendingKernelProps?.Apply(k);
        }
        PendingKernelProps = null;
        foreach (Kernel.CPUBandwidth node in PendingBandwidths)
        {
            node.ActivateRestored(k, now);
        }
        PendingBandwidths.Clear();
        foreach (CpuCtrl cc in CpuCtrls(true))
        {
            cc.BandwidthNode().ActivateRestored(k, now);
        }
        if (k is not null)
        {
            k.ActivateRestoredSandboxCPUBandwidth(now);
            SetSaveKernel(k);
            if (LimitedMemory().Count > 0)
            {
                ArmMemoryEnforcer(k);
            }
        }
        return Errno.NOERRNO;
    }
}

/// <summary>The kernel properties of a saved root state (Go: applyRestoredKernelProps).</summary>
internal sealed record RestoredKernelProps(Kernel.KernelLog? Klog, long KlogBufLen, ulong ReportedMemory)
{
    public void Apply(Kernel.Kernel k)
    {
        if (ReportedMemory > 0)
        {
            k.SetReportedMemory(ReportedMemory);
        }
        if (Klog is not null)
        {
            k.AttachKernelLog(Klog);
        }
        else if (KlogBufLen > 0)
        {
            _ = k.SetKernelLogBufLen(KlogBufLen);
        }
    }
}

public sealed partial class CgroupNode
{
    private CgroupNode(ModelLoader l, M.Cgroup m)
        : this(Cgroup2Filesystem.Load(l, m.fs)!, L.Str(m.path), Load(l, m.parent))
    {
        global::Gvx.Sentry.Vfs.FileLocks.AddInline(l, m.locks, _locks);
    }

    internal static CgroupNode? Load(ModelLoader l, M.Cgroup? m) => l.Obj(m, m => new CgroupNode(l, m), (c, m) => c.Fill(l, m));

    private void Fill(ModelLoader l, M.Cgroup m)
    {
        AttrsFromModel(m.InodeAttrs);
        WatchesFromModel(l, m.InodeWatches);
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
        EventsFile = EventFile.Load(l, m.eventsFile);
        if (m.bpf is not null)
        {
            throw new StateException("cgroup BPF programs are not restored by the port");
        }
    }
}

public sealed partial class EventFile
{
    internal static EventFile? Load(ModelLoader l, M.EventFile? m) => l.Obj(m, m =>
    {
        var f = new EventFile(CgroupNode.Load(l, m.c)!);
        f.AddDynamicBytesFileModel(l, m.DynamicBytesFile);
        return f;
    }, (f, m) =>
    {
        f.DynamicBytesFileFromModel(l, m.DynamicBytesFile);
        Vfs.VfsObjectModels.LoadQueue(l, m.notifyQueue, f.NotifyQueue);
        f.EventSeq.Store(m.eventSeq.value);
    });
}

internal sealed partial class EventFD
{
    internal static EventFD? Load(ModelLoader l, M.EventFD? m) => l.Obj(m, m =>
    {
        var fd = new EventFD(EventFile.Load(l, m.ep)!, (Vfs.IDynamicBytesSource)ModelLoad.Iface(l, m.data)!);
        fd.AddDynamicBytesFDModel(l, m.DynamicBytesFD);
        return fd;
    }, (fd, m) =>
    {
        fd.FillDynamicBytesFDFromModel(l, m.DynamicBytesFD);
        fd._lastEventSeq.Store(m.lastEventSeq.value);
    });
}

internal sealed partial class InterfaceFD
{
    internal static InterfaceFD? Load(ModelLoader l, M.InterfaceFD? m) => l.Obj(m, m =>
    {
        var fd = new InterfaceFD();
        fd.AddDynamicBytesFDModel(l, m.DynamicBytesFD);
        return fd;
    }, (fd, m) =>
    {
        fd.FillDynamicBytesFDFromModel(l, m.DynamicBytesFD);
        fd.Ns = Kernel.CgroupNamespace.Load(l, m.ns);
    });
}

internal sealed partial class CgroupType
{
    internal static CgroupType? Load(ModelLoader l, M.CgroupType? m) =>
        l.Obj(m, m => new CgroupType(CgroupNode.Load(l, m.c)!), static (_, _) => { });
}

internal sealed partial class CgroupKill
{
    internal static CgroupKill? Load(ModelLoader l, M.CgroupKill? m) =>
        l.Obj(m, m => new CgroupKill(CgroupNode.Load(l, m.c)!), static (_, _) => { });
}

internal sealed partial class CgroupFreeze
{
    internal static CgroupFreeze? Load(ModelLoader l, M.CgroupFreeze? m) =>
        l.Obj(m, m => new CgroupFreeze(CgroupNode.Load(l, m.c)!), static (_, _) => { });
}

internal sealed partial class CgroupEvents
{
    internal static CgroupEvents? Load(ModelLoader l, M.CgroupEvents? m) =>
        l.Obj(m, m => new CgroupEvents(CgroupNode.Load(l, m.c)!), static (_, _) => { });
}

internal sealed partial class CgroupInterfaceFile
{
    internal static CgroupInterfaceFile? Load(ModelLoader l, M.CgroupInterfaceFile? m) =>
        l.Obj(m, m =>
        {
            var f = new CgroupInterfaceFile(CgroupNode.Load(l, m.c)!);
            f.AddDynamicBytesFileModel(l, m.DynamicBytesFile);
            return f;
        }, (f, m) => f.DynamicBytesFileFromModel(l, m.DynamicBytesFile));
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
        p._eventsFile = EventFile.Load(l, m.eventsFile);
        p._eventsLocalFile = EventFile.Load(l, m.eventsLocalFile);
    });

    private sealed partial class PidsEvents
    {
        internal static PidsEvents? Load(ModelLoader l, M.PidsEvents? m) =>
            l.Obj(m, m => new PidsEvents(Pids.Load(l, m.p)!, false), static (_, _) => { });

        internal static PidsEvents? Load(ModelLoader l, M.PidsEventsLocal? m) =>
            l.Obj(m, m => new PidsEvents(Pids.Load(l, m.p)!, true), static (_, _) => { });
    }

    private sealed partial class PidsValue
    {
        internal static PidsValue? Load(ModelLoader l, M.PidsCurrent? m) =>
            l.Obj(m, m => new PidsValue(Pids.Load(l, m.p)!, Kind.Current), static (_, _) => { });

        internal static PidsValue? Load(ModelLoader l, M.PidsPeak? m) =>
            l.Obj(m, m => new PidsValue(Pids.Load(l, m.p)!, Kind.Peak), static (_, _) => { });
    }

    private sealed partial class PidsMax
    {
        internal static PidsMax? Load(ModelLoader l, M.PidsMax? m) =>
            l.Obj(m, m => new PidsMax(Pids.Load(l, m.p)!), static (_, _) => { });
    }

    internal static object? SourceFromModel(ModelLoader l, object m) => m switch
    {
        M.PidsEvents x => PidsEvents.Load(l, x),
        M.PidsEventsLocal x => PidsEvents.Load(l, x),
        M.PidsCurrent x => PidsValue.Load(l, x),
        M.PidsPeak x => PidsValue.Load(l, x),
        M.PidsMax x => PidsMax.Load(l, x),
        _ => null,
    };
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

    private sealed partial class CpuMax
    {
        internal static CpuMax? Load(ModelLoader l, M.CpuMax? m) => l.Obj(m, m => new CpuMax(CpuCtrl.Load(l, m.cc)!), static (_, _) => { });
    }

    private sealed partial class CpuWeight
    {
        internal static CpuWeight? Load(ModelLoader l, M.CpuWeight? m) => l.Obj(m, m => new CpuWeight(CpuCtrl.Load(l, m.cc)!), static (_, _) => { });
    }

    private sealed partial class CpuMaxBurst
    {
        internal static CpuMaxBurst? Load(ModelLoader l, M.CpuMaxBurst? m) => l.Obj(m, m => new CpuMaxBurst(CpuCtrl.Load(l, m.cc)!), (b, m) =>
        {
            b._burstUSec.Store(m.burstUSec.value);
            // Go: cpuMaxBurst.afterLoad restores the burst mirror on the
            // controller.
            l.AfterLoad(() =>
            {
                lock (b.SavedCc._bandwidthMu)
                {
                    b.SavedCc._burstUSec = b._burstUSec.Load();
                }
            });
        });
    }

    private sealed partial class CpuIdle
    {
        internal static CpuIdle? Load(ModelLoader l, M.CpuIdle? m) => l.Obj(m, _ => new CpuIdle(), (c, m) => c._idle.Store(L.B(m.idle)));
    }

    internal static object? SourceFromModel(ModelLoader l, object m) => m switch
    {
        M.CpuStat c => CpuStat.Load(l, c),
        M.CpuMax x => CpuMax.Load(l, x),
        M.CpuWeight x => CpuWeight.Load(l, x),
        M.CpuMaxBurst x => CpuMaxBurst.Load(l, x),
        M.CpuIdle x => CpuIdle.Load(l, x),
        _ => null,
    };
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
        Gate = new OomGate { Disarmed = o.gate.disarmed, OverChecks = o.gate.overChecks };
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
            if (oom.pending is { } pending)
            {
                s.SavedM.OomPending = new Dictionary<Kernel.ThreadGroup, bool>(ReferenceEqualityComparer.Instance);
                foreach (StateModel.Sentry.Kernel.ThreadGroup tgm in pending.Keys)
                {
                    s.SavedM.OomPending[Kernel.ThreadGroup.Load(l, tgm)!] = true;
                }
            }
            s.SavedM.EventsFile = EventFile.Load(l, oom.eventsFile);
            s.SavedM.LocalEventsFile = EventFile.Load(l, oom.localEventsFile);
            l.AfterLoad(() => s.SavedM.OomFromModel(oom));
            if (m.root is { } root)
            {
                // Go: memoryStat.afterLoad restores the enforcer's time limits
                // and applies the kernel properties, again in CompleteRestore.
                var fs0 = s.SavedM._c.Fs;
                fs0.MemEnforcer.Opts = new MemoryEnforcerOptions
                {
                    PollInterval = root.enforcerOpts.PollInterval,
                    IdlePollInterval = root.enforcerOpts.IdlePollInterval,
                    ScanRatio = root.enforcerOpts.ScanRatio,
                };
                var props = new RestoredKernelProps(Kernel.KernelLog.Load(l, root.klog), root.klogBufLen, root.reportedMemory);
                fs0.PendingKernelProps = props;
                l.AfterLoad(() =>
                {
                    if (Kernel.Kernel.KernelFromContext(l.Ctx) is { } k)
                    {
                        fs0.SetSaveKernel(k);
                        props.Apply(k);
                    }
                });
            }
            if (m.root?.taskCPUMeters is { } meters)
            {
                // Go: Kernel.LoadTaskCPUMeters, from afterLoad and CompleteRestore.
                l.AfterLoad(() =>
                {
                    foreach ((StateModel.Sentry.Kernel.Task tm, long ns) in meters)
                    {
                        if (ns > 0)
                        {
                            Kernel.Task.Load(l, tm)!.SetCPUTimeMeasured(ns);
                        }
                    }
                });
            }
            if (m.root?.cpuBandwidths is { } bws)
            {
                // Go: memoryStat.afterLoad stores the budgets and keeps them
                // for CompleteRestore.
                var fs = s.SavedM._c.Fs;
                foreach ((M.Cpu cm, StateModel.Sentry.Kernel.CPUBandwidth? nm) in bws)
                {
                    CpuCtrl cc = CpuCtrl.Load(l, cm)!;
                    Kernel.CPUBandwidth? node = Kernel.CPUBandwidth.Load(l, nm);
                    cc.StoreBandwidthNode(node);
                    if (node is not null)
                    {
                        fs.PendingBandwidths.Add(node);
                    }
                }
            }
        });
    }

    private sealed partial class MemoryEvents
    {
        internal static MemoryEvents? Load(ModelLoader l, M.MemoryEvents? m) =>
            l.Obj(m, m => new MemoryEvents(MemoryCtrl.Load(l, m.m)!, false), static (_, _) => { });

        internal static MemoryEvents? Load(ModelLoader l, M.MemoryEventsLocal? m) =>
            l.Obj(m, m => new MemoryEvents(MemoryCtrl.Load(l, m.m)!, true), static (_, _) => { });
    }

    private sealed partial class MemoryCurrent
    {
        internal static MemoryCurrent? Load(ModelLoader l, M.MemoryCurrent? m) =>
            l.Obj(m, m => new MemoryCurrent(MemoryCtrl.Load(l, m.m)!), static (_, _) => { });
    }

    private sealed partial class MemoryLimit
    {
        internal static MemoryLimit? Load(ModelLoader l, M.MemoryMax? m) =>
            l.Obj(m, m => new MemoryLimit(MemoryCtrl.Load(l, m.m)!, Kind.Max), static (_, _) => { });

        internal static MemoryLimit? Load(ModelLoader l, M.MemoryHigh? m) =>
            l.Obj(m, m => new MemoryLimit(MemoryCtrl.Load(l, m.m)!, Kind.High), static (_, _) => { });
    }

    private sealed partial class MemoryOOMGroup
    {
        internal static MemoryOOMGroup? Load(ModelLoader l, M.MemoryOOMGroup? m) =>
            l.Obj(m, m => new MemoryOOMGroup(MemoryCtrl.Load(l, m.m)!), static (_, _) => { });
    }

    private sealed partial class LimitValue
    {
        internal static LimitValue? Load<TM>(ModelLoader l, TM m, Kind kind, StateModel.Atomicbitops.Int64 bytes)
            where TM : class =>
            l.Obj(m, _ => new LimitValue(0, kind), (v, _) => v._bytes.Store(bytes.value));
    }

    private sealed partial class Fixed
    {
        internal static Fixed? Load<TM>(ModelLoader l, TM m, string text, Kind kind)
            where TM : class =>
            l.Obj(m, _ => new Fixed(text, kind), static (_, _) => { });
    }

    internal static object? SourceFromModel(ModelLoader l, object m) => m switch
    {
        M.MemoryStat s => MemoryStat.Load(l, s),
        M.MemoryEvents x => MemoryEvents.Load(l, x),
        M.MemoryEventsLocal x => MemoryEvents.Load(l, x),
        M.MemoryCurrent x => MemoryCurrent.Load(l, x),
        M.MemoryMax x => MemoryLimit.Load(l, x),
        M.MemoryHigh x => MemoryLimit.Load(l, x),
        M.MemoryOOMGroup x => MemoryOOMGroup.Load(l, x),
        M.MemoryMin x => LimitValue.Load(l, x, LimitValue.Kind.Min, x.bytes),
        M.MemoryLow x => LimitValue.Load(l, x, LimitValue.Kind.Low, x.bytes),
        M.MemorySwapMax x => LimitValue.Load(l, x, LimitValue.Kind.SwapMax, x.bytes),
        M.MemorySwapHigh x => LimitValue.Load(l, x, LimitValue.Kind.SwapHigh, x.bytes),
        M.MemorySwapCurrent x => Fixed.Load(l, x, "0\n", Fixed.Kind.SwapCurrent),
        M.MemorySwapPeak x => Fixed.Load(l, x, "0\n", Fixed.Kind.SwapPeak),
        M.MemorySwapEvents x => Fixed.Load(l, x, "high 0\nmax 0\nfail 0\n", Fixed.Kind.SwapEvents),
        _ => null,
    };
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

    private sealed partial class CpusetList
    {
        internal static CpusetList? Load(ModelLoader l, M.CpusetCpus? m) =>
            l.Obj(m, m => new CpusetList(CpusetCtrl.Load(l, m.cs)!, true), static (_, _) => { });

        internal static CpusetList? Load(ModelLoader l, M.CpusetMems? m) =>
            l.Obj(m, m => new CpusetList(CpusetCtrl.Load(l, m.cs)!, false), static (_, _) => { });
    }

    internal static object? SourceFromModel(ModelLoader l, object m) => m switch
    {
        M.CpusetCpus x => CpusetList.Load(l, x),
        M.CpusetMems x => CpusetList.Load(l, x),
        _ => null,
    };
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
        if (m.stats is not null)
        {
            c._stats = [];
            foreach ((ulong key, M.IoDevStats? st) in m.stats)
            {
                c._stats[key] = st is null ? new DevStats() : new DevStats { Rbytes = st.rbytes, Wbytes = st.wbytes, Rios = st.rios, Wios = st.wios, Dbytes = st.dbytes, Dios = st.dios };
            }
        }
        c._defaultWeight = m.defaultWeight;
        c._weights = m.weights is null ? null : new Dictionary<ulong, ulong>(m.weights);
        if (m.maxRules is not null)
        {
            c._maxRules = [];
            foreach ((ulong key, M.IoMaxRule r) in m.maxRules)
            {
                c._maxRules[key] = new MaxRule { Rbps = r.rbps, Wbps = r.wbps, Riops = r.riops, Wiops = r.wiops };
            }
        }
    });

    private sealed partial class IoWeight
    {
        internal static IoWeight? Load(ModelLoader l, M.IoWeight? m) => l.Obj(m, m => new IoWeight(IoCtrl.Load(l, m.io)!), static (_, _) => { });
    }

    private sealed partial class IoMax
    {
        internal static IoMax? Load(ModelLoader l, M.IoMax? m) => l.Obj(m, m => new IoMax(IoCtrl.Load(l, m.io)!), static (_, _) => { });
    }

    private sealed partial class IoStat
    {
        internal static IoStat? Load(ModelLoader l, M.IoStat? m) => l.Obj(m, m => new IoStat(IoCtrl.Load(l, m.io)!), static (_, _) => { });
    }

    internal static object? SourceFromModel(ModelLoader l, object m) => m switch
    {
        M.IoStat s => IoStat.Load(l, s),
        M.IoWeight x => IoWeight.Load(l, x),
        M.IoMax x => IoMax.Load(l, x),
        _ => null,
    };
}
