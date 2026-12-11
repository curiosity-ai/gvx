// The stateify code of pkg/sentry/fsimpl/proc, continued: file descriptor
// directories, task files and symlinks, /proc/sys, and the dynamic files
// of the static tree.

using Gvx.Sentry.StateModel;
using Gvx.State;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using L = Gvx.Sentry.StateModel.ModelLoader;
using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Proc;
using MK = Gvx.Sentry.StateModel.Sentry.Fsimpl.Kernfs;
using MKernel = Gvx.Sentry.StateModel.Sentry.Kernel;
using PIDNamespace = Gvx.Sentry.Kernel.PIDNamespace;
using S = Gvx.Sentry.StateModel.ModelSaver;
using ThreadGroupT = Gvx.Sentry.Kernel.ThreadGroup;

namespace Gvx.Sentry.Fsimpl.Proc;

internal abstract partial class FdDirBase
{
    // Fills the fdDir that the model of the derived directory holds inline.
    private protected M.FdDir FdDirModel(ModelSaver s, M.FdDir m)
    {
        m.locks = Locks.ToModel(s);
        m.fs = Fs.ToModel(s);
        m.task = Task.ToModel(s);
        m.produceSymlink = _produceSymlink;
        return m;
    }

    private protected long RefsValue() => _refs.ReadRefs();

    private protected void LoadRefsValue(long v) => _refs.LoadRefs(this, v);
}

internal sealed partial class FdDirInode
{
    internal M.FdDirInode ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.FdDirInode m))
        {
            return m;
        }
        m = s.Add(this, new M.FdDirInode());
        FdDirModel(s, m.fdDir);
        m.fdDirInodeRefs = new M.FdDirInodeRefs { refCount = S.I64(RefsValue()) };
        m.InodeAttrs = AttrsModel();
        m.InodeWatches = WatchesModel(s);
        m.OrderedChildren = ChildrenModel(s);
        return m;
    }

    internal static FdDirInode? Load(ModelLoader l, M.FdDirInode? m) => l.Obj(m, m =>
    {
        var i = new FdDirInode(ProcFilesystem.Load(l, m.fdDir.fs)!, KTask.Load(l, m.fdDir.task)!);
        global::Gvx.Sentry.Vfs.FileLocks.AddInline(l, m.fdDir.locks, i.Locks);
        return i;
    }, (i, m) =>
    {
        i.LoadRefsValue(m.fdDirInodeRefs.refCount.value);
        i.AttrsFromModel(m.InodeAttrs);
        i.WatchesFromModel(l, m.InodeWatches);
        i.ChildrenFromModel(l, m.OrderedChildren);
    });
}

internal sealed partial class FdInfoDirInode
{
    internal M.FdInfoDirInode ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.FdInfoDirInode m))
        {
            return m;
        }
        m = s.Add(this, new M.FdInfoDirInode());
        FdDirModel(s, m.fdDir);
        m.fdInfoDirInodeRefs = new M.FdInfoDirInodeRefs { refCount = S.I64(RefsValue()) };
        m.InodeAttrs = AttrsModel();
        m.InodeWatches = WatchesModel(s);
        m.OrderedChildren = ChildrenModel(s);
        return m;
    }

    internal static FdInfoDirInode? Load(ModelLoader l, M.FdInfoDirInode? m) => l.Obj(m, m =>
    {
        var i = new FdInfoDirInode(ProcFilesystem.Load(l, m.fdDir.fs)!, KTask.Load(l, m.fdDir.task)!);
        global::Gvx.Sentry.Vfs.FileLocks.AddInline(l, m.fdDir.locks, i.Locks);
        return i;
    }, (i, m) =>
    {
        i.LoadRefsValue(m.fdInfoDirInodeRefs.refCount.value);
        i.AttrsFromModel(m.InodeAttrs);
        i.WatchesFromModel(l, m.InodeWatches);
        i.ChildrenFromModel(l, m.OrderedChildren);
    });
}

internal sealed partial class CommInode
{
    internal M.CommInode ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.CommInode m))
        {
            return m;
        }
        m = s.Add(this, new M.CommInode());
        DynamicBytesFileModel(s, m.DynamicBytesFile);
        m.task = _task.ToModel(s);
        return m;
    }

    internal static CommInode? Load(ModelLoader l, M.CommInode? m) => l.Obj(m, m =>
    {
        var i = new CommInode(KTask.Load(l, m.task)!);
        i.AddDynamicBytesFileModel(l, m.DynamicBytesFile);
        return i;
    }, (i, m) => i.DynamicBytesFileFromModel(l, m.DynamicBytesFile));
}

internal sealed partial class CommData
{
    // Go's commData embeds a kernfs.DynamicBytesFile that stays zero: it is
    // only the data source of a commInode.
    internal M.CommData ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.CommData m))
        {
            return m;
        }
        m = s.Add(this, new M.CommData());
        m.task = SavedTask.ToModel(s);
        return m;
    }

    internal static CommData? Load(ModelLoader l, M.CommData? m) => l.Obj(m, m => new CommData(KTask.Load(l, m.task)!), static (_, _) => { });
}

internal sealed partial class MemInode
{
    internal M.MemInode ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.MemInode m))
        {
            return m;
        }
        m = s.Add(this, new M.MemInode());
        m.InodeAttrs = AttrsModel();
        m.InodeWatches = WatchesModel(s);
        m.task = _task.ToModel(s);
        m.locks = Locks.ToModel(s);
        return m;
    }

    internal static MemInode? Load(ModelLoader l, M.MemInode? m) => l.Obj(m, m =>
    {
        var i = new MemInode(KTask.Load(l, m.task)!);
        global::Gvx.Sentry.Vfs.FileLocks.AddInline(l, m.locks, i.Locks);
        return i;
    }, (i, m) =>
    {
        i.AttrsFromModel(m.InodeAttrs);
        i.WatchesFromModel(l, m.InodeWatches);
    });
}

internal sealed partial class StatusInode
{
    internal M.StatusInode ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.StatusInode m))
        {
            return m;
        }
        m = s.Add(this, new M.StatusInode());
        m.InodeAttrs = AttrsModel();
        m.InodeWatches = WatchesModel(s);
        m.task = Task.ToModel(s);
        m.pidns = Pidns.ToModel(s);
        m.locks = Locks.ToModel(s);
        return m;
    }

    internal static StatusInode? Load(ModelLoader l, M.StatusInode? m) => l.Obj(m, m =>
    {
        var i = new StatusInode(KTask.Load(l, m.task)!, PIDNamespace.Load(l, m.pidns)!);
        global::Gvx.Sentry.Vfs.FileLocks.AddInline(l, m.locks, i.Locks);
        return i;
    }, (i, m) =>
    {
        i.AttrsFromModel(m.InodeAttrs);
        i.WatchesFromModel(l, m.InodeWatches);
    });
}

internal sealed partial class CheckpointInode
{
    internal M.CheckpointInode ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.CheckpointInode m))
        {
            return m;
        }
        m = s.Add(this, new M.CheckpointInode());
        m.InodeAttrs = AttrsModel();
        m.InodeWatches = WatchesModel(s);
        m.locks = Locks.ToModel(s);
        // Go keeps the kernel; the port finds it in the context.
        m.k = (MKernel.Kernel?)s.Kernel;
        m.rdevMajor = _rdevMajor;
        m.saveTriggerEnabled = _saveTriggerEnabled;
        return m;
    }

    internal static CheckpointInode? Load(ModelLoader l, M.CheckpointInode? m) => l.Obj(m, m =>
    {
        var i = new CheckpointInode { _rdevMajor = m.rdevMajor, _saveTriggerEnabled = m.saveTriggerEnabled, K = l.Kernel, IsCheckpoint = true };
        global::Gvx.Sentry.Vfs.FileLocks.AddInline(l, m.locks, i.Locks);
        return i;
    }, (i, m) =>
    {
        i.AttrsFromModel(m.InodeAttrs);
        i.WatchesFromModel(l, m.InodeWatches);
    });
}

internal sealed partial class NamespaceSymlink
{
    internal new M.NamespaceSymlink ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.NamespaceSymlink m))
        {
            return m;
        }
        m = s.Add(this, new M.NamespaceSymlink());
        FillStaticSymlinkModel(s, m.StaticSymlink);
        m.task = _task.ToModel(s);
        m.nsType = _nsType;
        return m;
    }

    internal static NamespaceSymlink? Load(ModelLoader l, M.NamespaceSymlink? m) =>
        l.Obj(m, m => new NamespaceSymlink(KTask.Load(l, m.task)!, (int)m.nsType), (i, m) => i.FillStaticSymlinkFromModel(l, m.StaticSymlink));
}

internal sealed partial class CwdSymlink
{
    internal M.CwdSymlink ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.CwdSymlink m))
        {
            return m;
        }
        m = s.Add(this, new M.CwdSymlink());
        m.InodeAttrs = AttrsModel();
        m.InodeWatches = WatchesModel(s);
        m.fs = _fs.ToModel(s);
        m.task = _task.ToModel(s);
        return m;
    }

    internal static CwdSymlink? Load(ModelLoader l, M.CwdSymlink? m) => l.Obj(m, m => new CwdSymlink(ProcFilesystem.Load(l, m.fs)!, KTask.Load(l, m.task)!), (i, m) =>
    {
        i.AttrsFromModel(m.InodeAttrs);
        i.WatchesFromModel(l, m.InodeWatches);
    });
}

internal sealed partial class ExeSymlink
{
    internal M.ExeSymlink ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.ExeSymlink m))
        {
            return m;
        }
        m = s.Add(this, new M.ExeSymlink());
        m.InodeAttrs = AttrsModel();
        m.InodeWatches = WatchesModel(s);
        m.fs = _fs.ToModel(s);
        m.task = _task.ToModel(s);
        return m;
    }

    internal static ExeSymlink? Load(ModelLoader l, M.ExeSymlink? m) => l.Obj(m, m => new ExeSymlink(ProcFilesystem.Load(l, m.fs)!, KTask.Load(l, m.task)!), (i, m) =>
    {
        i.AttrsFromModel(m.InodeAttrs);
        i.WatchesFromModel(l, m.InodeWatches);
    });
}

internal sealed partial class RootSymlink
{
    internal M.RootSymlink ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.RootSymlink m))
        {
            return m;
        }
        m = s.Add(this, new M.RootSymlink());
        m.InodeAttrs = AttrsModel();
        m.InodeWatches = WatchesModel(s);
        m.fs = _fs.ToModel(s);
        m.task = _task.ToModel(s);
        return m;
    }

    internal static RootSymlink? Load(ModelLoader l, M.RootSymlink? m) => l.Obj(m, m => new RootSymlink(ProcFilesystem.Load(l, m.fs)!, KTask.Load(l, m.task)!), (i, m) =>
    {
        i.AttrsFromModel(m.InodeAttrs);
        i.WatchesFromModel(l, m.InodeWatches);
    });
}

internal sealed partial class SelfSymlink
{
    private SelfSymlink(PIDNamespace pidns) => _pidns = pidns;

    internal M.SelfSymlink ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.SelfSymlink m))
        {
            return m;
        }
        m = s.Add(this, new M.SelfSymlink());
        m.InodeAttrs = AttrsModel();
        m.InodeWatches = WatchesModel(s);
        m.pidns = _pidns.ToModel(s);
        return m;
    }

    internal static SelfSymlink? Load(ModelLoader l, M.SelfSymlink? m) => l.Obj(m, m => new SelfSymlink(PIDNamespace.Load(l, m.pidns)!), (i, m) =>
    {
        i.AttrsFromModel(m.InodeAttrs);
        i.WatchesFromModel(l, m.InodeWatches);
    });
}

internal sealed partial class ThreadSelfSymlink
{
    private ThreadSelfSymlink(PIDNamespace pidns) => _pidns = pidns;

    internal M.ThreadSelfSymlink ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.ThreadSelfSymlink m))
        {
            return m;
        }
        m = s.Add(this, new M.ThreadSelfSymlink());
        m.InodeAttrs = AttrsModel();
        m.InodeWatches = WatchesModel(s);
        m.pidns = _pidns.ToModel(s);
        return m;
    }

    internal static ThreadSelfSymlink? Load(ModelLoader l, M.ThreadSelfSymlink? m) => l.Obj(m, m => new ThreadSelfSymlink(PIDNamespace.Load(l, m.pidns)!), (i, m) =>
    {
        i.AttrsFromModel(m.InodeAttrs);
        i.WatchesFromModel(l, m.InodeWatches);
    });
}

internal partial class LazySysDir
{
    internal new M.LazySysDir ToModel(ModelSaver s)
    {
        if (GetType() != typeof(LazySysDir))
        {
            throw new StateException($"{GetType().FullName} is not saved by the port");
        }
        if (s.TryGet(this, out M.LazySysDir m))
        {
            return m;
        }
        m = s.Add(this, new M.LazySysDir());
        FillLazyModel(s, m);
        return m;
    }

    // Go's netConfDir and netLinkDir point to their lazySysDir, a separate
    // object in the checkpoint; the port's derive from LazySysDir. The key
    // of that object's model.
    private protected readonly object LazyKey = new();

    // The model of the lazySysDir that a derived directory points to.
    private protected M.LazySysDir BaseLazyModel(ModelSaver s)
    {
        if (s.TryGet(LazyKey, out M.LazySysDir m))
        {
            return m;
        }
        m = s.Add(LazyKey, new M.LazySysDir());
        FillLazyModel(s, m);
        return m;
    }

    private void FillLazyModel(ModelSaver s, M.LazySysDir m)
    {
        FillStaticDirectoryModel(s, m.StaticDirectory);
        m.fs = Fs.ToModel(s);
        m.k = (MKernel.Kernel?)s.Iface(K);
        m.creds = Creds.ToModel(s);
        m.path = S.S(Path);
        m.populated = S.B(_populated);
    }

    // The fill of a lazySysDir model into this directory.
    private protected void FillLazyFromModel(ModelLoader l, M.LazySysDir m)
    {
        FillStaticDirectoryFromModel(l, m.StaticDirectory);
        _populated = L.B(m.populated);
    }

    internal static LazySysDir? Load(ModelLoader l, M.LazySysDir? m) => l.Obj(m, m =>
    {
        var d = new LazySysDir(ProcFilesystem.Load(l, m.fs)!, l.Kernel!, Kernel.Auth.Credentials.Load(l, m.creds)!, L.Str(m.path));
        d.AddStaticDirectoryModel(l, m.StaticDirectory);
        return d;
    }, (d, m) => d.FillLazyFromModel(l, m));
}

internal sealed partial class NetConfDir
{
    internal M.NetConfDir ToNetModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.NetConfDir m))
        {
            return m;
        }
        m = s.Add(this, new M.NetConfDir());
        m.lazySysDir = BaseLazyModel(s);
        m.stack = s.Iface(_stack);
        return m;
    }

    internal static NetConfDir? LoadNet(ModelLoader l, M.NetConfDir? m) => l.Obj(m, m =>
    {
        M.LazySysDir b = m.lazySysDir ?? throw new StateException("a netConfDir without its lazySysDir");
        var d = new NetConfDir(ProcFilesystem.Load(l, b.fs)!, l.Kernel!, Kernel.Auth.Credentials.Load(l, b.creds)!, L.Str(b.path),
            (Inet.IStack)ModelLoad.Iface(l, m.stack)!);
        d.AddStaticDirectoryModel(l, b.StaticDirectory);
        l.Add(b, d);
        return d;
    }, (d, m) => d.FillLazyFromModel(l, m.lazySysDir!));
}

internal sealed partial class NetLinkDir
{
    internal M.NetLinkDir ToNetModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.NetLinkDir m))
        {
            return m;
        }
        m = s.Add(this, new M.NetLinkDir());
        m.lazySysDir = BaseLazyModel(s);
        m.stack = s.Iface(_stack);
        m.id = Id;
        m.link = S.S(_link);
        return m;
    }

    internal static NetLinkDir? LoadNet(ModelLoader l, M.NetLinkDir? m) => l.Obj(m, m =>
    {
        M.LazySysDir b = m.lazySysDir ?? throw new StateException("a netLinkDir without its lazySysDir");
        var d = new NetLinkDir(ProcFilesystem.Load(l, b.fs)!, l.Kernel!, Kernel.Auth.Credentials.Load(l, b.creds)!, L.Str(b.path),
            (Inet.IStack)ModelLoad.Iface(l, m.stack)!, m.id, L.Str(m.link));
        d.AddStaticDirectoryModel(l, b.StaticDirectory);
        l.Add(b, d);
        return d;
    }, (d, m) => d.FillLazyFromModel(l, m.lazySysDir!));
}

internal sealed partial class CpuInfoData
{
    private CpuInfoData(double freqMHz) => _freqMHz = freqMHz;

    internal double FreqMHz => _freqMHz;

    /// <summary>A restored file with the frequency recorded at mount time.</summary>
    internal static CpuInfoData Restored(double freqMHz) => new(freqMHz);
}

internal sealed partial class ValueStore
{
    internal M.ValueStore ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.ValueStore m))
        {
            return m;
        }
        m = s.Add(this, new M.ValueStore());
        lock (_mu)
        {
            m.values = ProcModels.StrMap(_values);
        }
        return m;
    }

    internal static ValueStore? Load(ModelLoader l, M.ValueStore? m) => l.Obj(m, _ => new ValueStore(), (v, m) =>
    {
        v._values = ProcModels.StrMap(m.values);
        // Go: afterLoad attaches the store to the restored kernel.
        if (l.Kernel is { } k)
        {
            SysNode.AttachNodeStore(k, v);
        }
    });
}

/// <summary>The models of procfs objects that Go holds in interfaces.</summary>
internal static partial class ProcModels
{
    /// <summary>A Go map[string]string, or null.</summary>
    internal static Dictionary<ByteString, ByteString>? StrMap(Dictionary<string, string>? live)
    {
        if (live is null)
        {
            return null;
        }
        var d = new Dictionary<ByteString, ByteString>(live.Count);
        foreach ((string k, string v) in live)
        {
            d[S.S(k)] = S.S(v);
        }
        return d;
    }

    /// <summary>The live form of a Go map[string]string model.</summary>
    internal static Dictionary<string, string>? StrMap(Dictionary<ByteString, ByteString>? m)
    {
        if (m is null)
        {
            return null;
        }
        var d = new Dictionary<string, string>(m.Count);
        foreach ((ByteString k, ByteString v) in m)
        {
            d[L.Str(k)] = L.Str(v);
        }
        return d;
    }

    // The model of a DynamicBytesFile-based file whose model is TM.
    private static TM Dyn<TM>(ModelSaver s, Kernfs.DynamicBytesFile f, Func<TM, MK.DynamicBytesFile> dbf, Action<TM>? fill = null)
        where TM : class, new()
    {
        if (s.TryGet(f, out TM m))
        {
            return m;
        }
        m = s.Add(f, new TM());
        f.DynamicBytesFileModel(s, dbf(m));
        fill?.Invoke(m);
        return m;
    }

    // The live file of the model of a DynamicBytesFile-based file.
    private static TL? LoadDyn<TM, TL>(ModelLoader l, TM? m, Func<TM, TL> create, Func<TM, MK.DynamicBytesFile> dbf, Action<TL, TM>? fill = null)
        where TM : class
        where TL : Kernfs.DynamicBytesFile => l.Obj(m, m =>
        {
            TL f = create(m);
            f.AddDynamicBytesFileModel(l, dbf(m));
            return f;
        }, (f, m) =>
        {
            f.DynamicBytesFileFromModel(l, dbf(m));
            fill?.Invoke(f, m);
        });

    private static MK.DynamicBytesFile SetAttr(M.DynamicBytesFileSetAttr a) => a.DynamicBytesFile;

    // The int32 an atomicInt32File points to: a field of the kernel's or the
    // VirtualFilesystem's model, or the file's own int32.
    private static Sentry.StateModel.Atomicbitops.Int32 AtomicTarget(ModelSaver s, AtomicInt32File f) => f.SavedTarget switch
    {
        Kernel.Kernel => ((MKernel.Kernel)s.Kernel!).MaxFDLimit,
        Vfs.VirtualFilesystem v => s.TryGet(v, out Sentry.StateModel.Sentry.Vfs.VirtualFilesystem mv)
            ? mv.MountMax
            : throw new StateException("the VirtualFilesystem of mount-max is not the kernel's"),
        StrongBoxInt32 b => s.TryGet(b, out Sentry.StateModel.Atomicbitops.Int32 x) ? x : s.Add(b, S.I32(b.Load())),
        _ => throw new StateException($"an atomicInt32File of {f.SavedTarget.GetType().Name} is not saved by the port"),
    };

    // The live file of an atomicInt32File model. The pointer's target is
    // known by the file's bounds: nr_open (8 to the FD limit) points to the
    // kernel's MaxFDLimit and mount-max (1 to MaxInt32) to the
    // VirtualFilesystem's MountMax; the others own their int32.
    private static AtomicInt32File AtomicFromModel(ModelLoader l, M.AtomicInt32File m)
    {
        KernelT k = l.Kernel!;
        if (m.min == 8 && m.max == Kernel.KernelConsts.MaxFdLimit)
        {
            return new AtomicInt32File(() => k.MaxFDLimit.Load(), v => k.MaxFDLimit.Store(v), m.min, m.max, k);
        }
        if (m.min == 1 && m.max == int.MaxValue)
        {
            Vfs.VirtualFilesystem vfs = k.VFS();
            return new AtomicInt32File(() => Volatile.Read(ref vfs.MountMax), v => Volatile.Write(ref vfs.MountMax, v), m.min, m.max, vfs);
        }
        Sentry.StateModel.Atomicbitops.Int32 mv = m.val ?? throw new StateException("an atomicInt32File without a value");
        if (!l.TryGet(mv, out StrongBoxInt32 box))
        {
            box = new StrongBoxInt32(mv.value);
            l.Add(mv, box);
        }
        return new AtomicInt32File(box.Load, box.Store, m.min, m.max, box);
    }

    // The live inet.Stack of a /proc/[pid]/net file's model.
    private static Inet.IStack NetStack(ModelLoader l, object? m) =>
        (Inet.IStack?)ModelLoad.Iface(l, m) ?? throw new StateException("a /proc/net file without a network stack");

    /// <summary>The model of a procfs object, or null if live is not one.</summary>
    internal static object? Model(ModelSaver s, object live) => live switch
    {
        ProcFilesystem f => f.ToModel(s),
        TasksInode i => i.ToModel(s),
        TaskInode i => i.ToModel(s),
        FdInfoInode i => i.ToModel(s),
        TaskOwnedInode i => i.ToModel(s),
        SubtasksInode i => i.ToModel(s),
        FdSymlink i => i.ToModel(s),
        FdInfoData f => Dyn<M.FdInfoData>(s, f, m => m.DynamicBytesFile, m =>
        {
            m.fs = f.SavedFs.ToModel(s);
            m.task = f.SavedTask.ToModel(s);
            m.fd = f.SavedFd;
        }),
        ChildrenData f => Dyn<M.ChildrenData>(s, f, m => m.DynamicBytesFile, m =>
        {
            m.task = f.SavedTask.ToModel(s);
            m.pidns = f.SavedPidns.ToModel(s);
        }),
        FdDirInode i => i.ToModel(s),
        FdInfoDirInode i => i.ToModel(s),
        CommInode i => i.ToModel(s),
        CommData d => d.ToModel(s),
        MemInode i => i.ToModel(s),
        StatusInode i => i.ToModel(s),
        CheckpointInode i => i.AnyModel(s),
        NamespaceSymlink i => i.ToModel(s),
        CwdSymlink i => i.ToModel(s),
        ExeSymlink i => i.ToModel(s),
        RootSymlink i => i.ToModel(s),
        SelfSymlink i => i.ToModel(s),
        ThreadSelfSymlink i => i.ToModel(s),
        NetConfDir d => d.ToNetModel(s),
        NetLinkDir d => d.ToNetModel(s),
        LazySysDir d => d.ToModel(s),
        ValueStore v => v.ToModel(s),
        CmdLineData f => Dyn<M.CmdLineData>(s, f, m => SetAttr(m.dynamicBytesFileSetAttr)),
        CgroupsData f => Dyn<M.CgroupsData>(s, f, m => SetAttr(m.dynamicBytesFileSetAttr)),
        DevicesData f => Dyn<M.DevicesData>(s, f, m => SetAttr(m.dynamicBytesFileSetAttr)),
        DiskstatsData f => Dyn<M.DiskstatsData>(s, f, m => SetAttr(m.dynamicBytesFileSetAttr)),
        PartitionsData f => Dyn<M.PartitionsData>(s, f, m => SetAttr(m.dynamicBytesFileSetAttr)),
        LoadavgData f => Dyn<M.LoadavgData>(s, f, m => SetAttr(m.dynamicBytesFileSetAttr)),
        MeminfoData f => Dyn<M.MeminfoData>(s, f, m => SetAttr(m.dynamicBytesFileSetAttr)),
        SentryMeminfoData f => Dyn<M.SentryMeminfoData>(s, f, m => SetAttr(m.dynamicBytesFileSetAttr)),
        StatData f => Dyn<M.StatData>(s, f, m => SetAttr(m.dynamicBytesFileSetAttr)),
        UptimeData f => Dyn<M.UptimeData>(s, f, m => SetAttr(m.dynamicBytesFileSetAttr)),
        VersionData f => Dyn<M.VersionData>(s, f, m => SetAttr(m.dynamicBytesFileSetAttr)),
        CpuInfoData f => Dyn<M.CpuInfoData>(s, f, m => SetAttr(m.dynamicBytesFileSetAttr), m => m.freqMHz = f.FreqMHz),
        SpecEnvironData f => Dyn<M.SpecEnvironData>(s, f, m => SetAttr(m.dynamicBytesFileSetAttr), m =>
        {
            m.k = (MKernel.Kernel?)s.Kernel;
            m.containerName = S.S(f.SavedContainerName);
        }),
        TaskCgroupData f => Dyn<M.TaskCgroupData>(s, f, m => SetAttr(m.dynamicBytesFileSetAttr), m => m.task = f.SavedTask.ToModel(s)),
        FilesystemsData f => Dyn<M.FilesystemsData>(s, f, m => m.DynamicBytesFile),
        HostnameData f => Dyn<M.HostnameData>(s, f, m => m.DynamicBytesFile),
        DomainnameData f => Dyn<M.DomainnameData>(s, f, m => m.DynamicBytesFile),
        StaticFile f => Dyn<M.StaticFile>(s, f, m => m.DynamicBytesFile, m => m.StaticData = new Sentry.StateModel.Sentry.Vfs.StaticData { Data = f.SavedData }),
        ConntrackMaxFile f => Dyn<M.ConntrackMaxFile>(s, f, m => m.DynamicBytesFile, m => m.stack = s.Iface(f.SavedStack)),
        ConntrackCountFile f => Dyn<M.ConntrackCountFile>(s, f, m => m.DynamicBytesFile, m =>
        {
            m.stack = s.Iface(f.SavedStack);
            m.buckets = f.SavedBuckets;
        }),
        SysctlFile f => Dyn<M.SysctlFile>(s, f, m => m.DynamicBytesFile, m =>
        {
            m.id = f.SavedId;
            m.nodeValues = f.SavedNodeValues?.ToModel(s);
        }),
        KmsgSysctl f => Dyn<M.KmsgSysctl>(s, f, m => m.DynamicBytesFile, m => m.kind = (long)f.SavedKind),
        CmdlineData f => Dyn<M.CmdlineData>(s, f, m => m.DynamicBytesFile, m => m.task = f.SavedTask.ToModel(s)),
        CoredumpFilterData f => Dyn<M.CoredumpFilterData>(s, f, m => m.DynamicBytesFile, m => m.task = f.SavedTask.ToModel(s)),
        IdMapData f => Dyn<M.IdMapData>(s, f, m => m.DynamicBytesFile, m =>
        {
            m.task = f.SavedTask.ToModel(s);
            m.gids = f.SavedGids;
        }),
        IoData f => Dyn<M.IoData>(s, f, m => m.DynamicBytesFile, m =>
        {
            m.task = f.SavedTask.ToModel(s);
            // Go: newIO keeps the thread group or the task as the ioUsage.
            m.ioUsage = f.SavedIsThreadGroup ? f.SavedTask.ThreadGroup().ToModel(s) : f.SavedTask.ToModel(s);
        }),
        LimitsData f => Dyn<M.LimitsData>(s, f, m => m.DynamicBytesFile, m => m.task = f.SavedTask.ToModel(s)),
        MmFile f => Dyn<M.MmFile>(s, f, m => m.DynamicBytesFile, m =>
        {
            m.ftype = (long)f.SavedFtype;
            m.task = f.SavedTask.ToModel(s);
        }),
        MountInfoData f => Dyn<M.MountInfoData>(s, f, m => m.DynamicBytesFile, m =>
        {
            m.fs = f.SavedFs.ToModel(s);
            m.task = f.SavedTask.ToModel(s);
        }),
        MountsData f => Dyn<M.MountsData>(s, f, m => m.DynamicBytesFile, m =>
        {
            m.fs = f.SavedFs.ToModel(s);
            m.task = f.SavedTask.ToModel(s);
        }),
        OomScoreAdj f => Dyn<M.OomScoreAdj>(s, f, m => m.DynamicBytesFile, m => m.task = f.SavedTask.ToModel(s)),
        SetgroupsData f => Dyn<M.SetgroupsData>(s, f, m => m.DynamicBytesFile, m => m.task = f.SavedTask.ToModel(s)),
        StatmData f => Dyn<M.StatmData>(s, f, m => m.DynamicBytesFile, m => m.task = f.SavedTask.ToModel(s)),
        TaskStatData f => Dyn<M.TaskStatData>(s, f, m => m.DynamicBytesFile, m =>
        {
            m.task = f.SavedTask.ToModel(s);
            m.tgstats = f.SavedTgstats;
            m.pidns = f.SavedPidns.ToModel(s);
        }),
        AtomicInt32File f => Dyn<M.AtomicInt32File>(s, f, m => m.DynamicBytesFile, m =>
        {
            m.min = f.SavedMin;
            m.max = f.SavedMax;
            m.val = AtomicTarget(s, f);
        }),
        MmapMinAddrData f => Dyn<M.MmapMinAddrData>(s, f, m => m.DynamicBytesFile, m => m.k = (MKernel.Kernel?)s.Kernel),
        UuidData f => Dyn<M.UuidData>(s, f, m => m.DynamicBytesFile),
        MaxUserNamespacesData f => Dyn<M.MaxUserNamespacesData>(s, f, m => m.DynamicBytesFile),
        FileNrData f => Dyn<M.FileNrData>(s, f, m => m.DynamicBytesFile, m => m.vfs = s.TryGet(f.SavedVfs, out Sentry.StateModel.Sentry.Vfs.VirtualFilesystem v) ? v : throw new StateException("the VirtualFilesystem of file-nr is not the kernel's")),
        Ipv6KeepAddrOnDown f => Dyn<M.Ipv6KeepAddrOnDown>(s, f, m => m.DynamicBytesFile, m => m.stack = s.Iface(f.SavedStack)),
        TcpSackData f => Dyn<M.TcpSackData>(s, f, m => m.DynamicBytesFile, m => m.stack = s.Iface(f.SavedStack)),
        TcpRecoveryData f => Dyn<M.TcpRecoveryData>(s, f, m => m.DynamicBytesFile, m => m.stack = s.Iface(f.SavedStack)),
        TcpMemData f => Dyn<M.TcpMemData>(s, f, m => m.DynamicBytesFile, m =>
        {
            // Go: tcpRMem is 0 and tcpWMem 1.
            m.dir = f.SavedWrite ? 1 : 0;
            m.stack = s.Iface(f.SavedStack);
        }),
        IpForwarding f => Dyn<M.IpForwarding>(s, f, m => m.DynamicBytesFile, m =>
        {
            m.stack = s.Iface(f.SavedStack);
            m.protocol = (uint)f.SavedProtocol;
            m.enabled = f.SavedEnabled;
        }),
        RouteLocalnetData f => Dyn<M.RouteLocalnetData>(s, f, m => m.DynamicBytesFile, m => m.stack = s.Iface(f.SavedStack)),
        RouteLocalnetLinkData f => Dyn<M.RouteLocalnetLinkData>(s, f, m => m.DynamicBytesFile, m =>
        {
            m.stack = s.Iface(f.SavedStack);
            m.id = f.SavedId;
        }),
        LinkRPFilter f => Dyn<M.LinkRPFilter>(s, f, m => m.DynamicBytesFile, m =>
        {
            m.stack = s.Iface(f.SavedStack);
            m.id = f.SavedId;
        }),
        LinkForwarding f => Dyn<M.LinkForwarding>(s, f, m => m.DynamicBytesFile, m =>
        {
            m.stack = s.Iface(f.SavedStack);
            m.id = f.SavedId;
        }),
        LinkConfFile f => Dyn<M.LinkConfFile>(s, f, m => m.DynamicBytesFile, m =>
        {
            m.stack = s.Iface(f.SavedStack);
            m.id = f.SavedId;
            m.dir = S.S(f.SavedDir);
            m.conf = new M.ConfInt { name = S.S(f.SavedConf.Name), def = f.SavedConf.Def };
        }),
        NsRPFilter f => Dyn<M.NsRPFilter>(s, f, m => m.DynamicBytesFile, m =>
        {
            m.stack = s.Iface(f.SavedStack);
            m.isDefault = f.SavedIsDefault;
        }),
        NsBridgeNetfilter f => Dyn<M.NsBridgeNetfilter>(s, f, m => m.DynamicBytesFile, m =>
        {
            m.stack = s.Iface(f.SavedStack);
            m.protocol = (uint)f.SavedProtocol;
        }),
        BoolSysctlFile f => Dyn<M.BoolSysctlFile>(s, f, m => m.DynamicBytesFile, m =>
            m.val = s.TryGet(f.SavedVal, out StateModel.Atomicbitops.Int32 v) ? v : s.Add(f.SavedVal, S.I32(f.SavedVal.Load()))),
        PortRange f => Dyn<M.PortRange>(s, f, m => m.DynamicBytesFile, m => m.stack = s.Iface(f.SavedStack)),
        NsForwarding f => Dyn<M.NsForwarding>(s, f, m => m.DynamicBytesFile, m =>
        {
            m.stack = s.Iface(f.SavedStack);
            m.protocol = (uint)f.SavedProtocol;
            m.isDefault = f.SavedIsDefault;
        }),
        IfInet6 f => Dyn<M.Ifinet6>(s, f, m => m.DynamicBytesFile, m => m.stack = s.Iface(f.SavedStack)),
        NetDevData f => Dyn<M.NetDevData>(s, f, m => m.DynamicBytesFile, m => m.stack = s.Iface(f.SavedStack)),
        NetSnmpData f => Dyn<M.NetSnmpData>(s, f, m => m.DynamicBytesFile, m => m.stack = s.Iface(f.SavedStack)),
        NetRouteData f => Dyn<M.NetRouteData>(s, f, m => m.DynamicBytesFile, m => m.stack = s.Iface(f.SavedStack)),
        // Go's newTaskNetDir leaves the stack of netStatData nil.
        NetStatData f => Dyn<M.NetStatData>(s, f, m => m.DynamicBytesFile),
        NetUnixData f => Dyn<M.NetUnixData>(s, f, m => m.DynamicBytesFile, m => m.kernel = (MKernel.Kernel?)s.Kernel),
        NetUDPData f => Dyn<M.NetUDPData>(s, f, m => m.DynamicBytesFile, m => m.kernel = (MKernel.Kernel?)s.Kernel),
        NetTCPData f when f.SavedFamily == Abi.Linux.AF_INET6 => Dyn<M.NetTCP6Data>(s, f, m => m.DynamicBytesFile, m => m.kernel = (MKernel.Kernel?)s.Kernel),
        NetTCPData f => Dyn<M.NetTCPData>(s, f, m => m.DynamicBytesFile, m => m.kernel = (MKernel.Kernel?)s.Kernel),
        _ => FdModel(s, live),
    };

    /// <summary>The live object of a procfs model, or null if m is not one.</summary>
    internal static object? Live(ModelLoader l, object m) => m switch
    {
        M.Filesystem f => ProcFilesystem.Load(l, f),
        M.TasksInode i => TasksInode.Load(l, i),
        M.TaskInode i => TaskInode.Load(l, i),
        M.TaskOwnedInode i => TaskOwnedInode.Load(l, i),
        M.FdInfoInode i => FdInfoInode.Load(l, i),
        M.FdSymlink i => FdSymlink.Load(l, i),
        M.FdInfoData d => LoadDyn(l, d, m => new FdInfoData(ProcFilesystem.Load(l, m.fs)!, KTask.Load(l, m.task)!, m.fd), m => m.DynamicBytesFile),
        M.ChildrenData d => LoadDyn(l, d, m => new ChildrenData(KTask.Load(l, m.task)!, PIDNamespace.Load(l, m.pidns)!), m => m.DynamicBytesFile),
        M.SubtasksInode i => SubtasksInode.Load(l, i),
        M.FdDirInode i => FdDirInode.Load(l, i),
        M.FdInfoDirInode i => FdInfoDirInode.Load(l, i),
        M.CommInode i => CommInode.Load(l, i),
        M.CommData d => CommData.Load(l, d),
        M.MemInode i => MemInode.Load(l, i),
        M.StatusInode i => StatusInode.Load(l, i),
        M.CheckpointInode i => CheckpointInode.Load(l, i),
        M.NamespaceSymlink i => NamespaceSymlink.Load(l, i),
        M.CwdSymlink i => CwdSymlink.Load(l, i),
        M.ExeSymlink i => ExeSymlink.Load(l, i),
        M.RootSymlink i => RootSymlink.Load(l, i),
        M.SelfSymlink i => SelfSymlink.Load(l, i),
        M.ThreadSelfSymlink i => ThreadSelfSymlink.Load(l, i),
        M.NetConfDir d => NetConfDir.LoadNet(l, d),
        M.NetLinkDir d => NetLinkDir.LoadNet(l, d),
        M.LazySysDir d => LazySysDir.Load(l, d),
        M.ValueStore v => ValueStore.Load(l, v),
        M.CmdLineData d => LoadDyn(l, d, _ => new CmdLineData(), m => SetAttr(m.dynamicBytesFileSetAttr)),
        M.CgroupsData d => LoadDyn(l, d, _ => new CgroupsData(), m => SetAttr(m.dynamicBytesFileSetAttr)),
        M.DevicesData d => LoadDyn(l, d, _ => new DevicesData(), m => SetAttr(m.dynamicBytesFileSetAttr)),
        M.DiskstatsData d => LoadDyn(l, d, _ => new DiskstatsData(), m => SetAttr(m.dynamicBytesFileSetAttr)),
        M.PartitionsData d => LoadDyn(l, d, _ => new PartitionsData(), m => SetAttr(m.dynamicBytesFileSetAttr)),
        M.LoadavgData d => LoadDyn(l, d, _ => new LoadavgData(), m => SetAttr(m.dynamicBytesFileSetAttr)),
        M.MeminfoData d => LoadDyn(l, d, _ => new MeminfoData(), m => SetAttr(m.dynamicBytesFileSetAttr)),
        M.SentryMeminfoData d => LoadDyn(l, d, _ => new SentryMeminfoData(), m => SetAttr(m.dynamicBytesFileSetAttr)),
        M.StatData d => LoadDyn(l, d, _ => new StatData(), m => SetAttr(m.dynamicBytesFileSetAttr)),
        M.UptimeData d => LoadDyn(l, d, _ => new UptimeData(), m => SetAttr(m.dynamicBytesFileSetAttr)),
        M.VersionData d => LoadDyn(l, d, _ => new VersionData(), m => SetAttr(m.dynamicBytesFileSetAttr)),
        M.CpuInfoData d => LoadDyn(l, d, m => CpuInfoData.Restored(m.freqMHz), m => SetAttr(m.dynamicBytesFileSetAttr)),
        M.SpecEnvironData d => LoadDyn(l, d, m => new SpecEnvironData(l.Kernel!, L.Str(m.containerName)), m => SetAttr(m.dynamicBytesFileSetAttr)),
        M.TaskCgroupData d => LoadDyn(l, d, m => new TaskCgroupData(KTask.Load(l, m.task)!), m => SetAttr(m.dynamicBytesFileSetAttr)),
        M.FilesystemsData d => LoadDyn(l, d, _ => new FilesystemsData(), m => m.DynamicBytesFile),
        M.HostnameData d => LoadDyn(l, d, _ => new HostnameData(), m => m.DynamicBytesFile),
        M.DomainnameData d => LoadDyn(l, d, _ => new DomainnameData(), m => m.DynamicBytesFile),
        M.StaticFile d => LoadDyn(l, d, m => new StaticFile(m.StaticData.Data), m => m.DynamicBytesFile),
        M.ConntrackMaxFile d => LoadDyn(l, d, m => new ConntrackMaxFile((Inet.IStack?)ModelLoad.Iface(l, m.stack)), m => m.DynamicBytesFile),
        M.ConntrackCountFile d => LoadDyn(l, d, m => new ConntrackCountFile((Inet.IStack?)ModelLoad.Iface(l, m.stack), m.buckets), m => m.DynamicBytesFile),
        M.SysctlFile d => LoadDyn(l, d, m => new SysctlFile((int)m.id, ValueStore.Load(l, m.nodeValues)), m => m.DynamicBytesFile),
        M.KmsgSysctl d => LoadDyn(l, d, m => new KmsgSysctl((KmsgSysctlKind)m.kind), m => m.DynamicBytesFile),
        M.CmdlineData d => LoadDyn(l, d, m => new CmdlineData(KTask.Load(l, m.task)!), m => m.DynamicBytesFile),
        M.CoredumpFilterData d => LoadDyn(l, d, m => new CoredumpFilterData(KTask.Load(l, m.task)!), m => m.DynamicBytesFile),
        M.IdMapData d => LoadDyn(l, d, m => new IdMapData(KTask.Load(l, m.task)!, m.gids), m => m.DynamicBytesFile),
        M.IoData d => LoadDyn(l, d, m => new IoData(KTask.Load(l, m.task)!, m.ioUsage is Sentry.StateModel.Sentry.Kernel.ThreadGroup), m => m.DynamicBytesFile),
        M.LimitsData d => LoadDyn(l, d, m => new LimitsData(KTask.Load(l, m.task)!), m => m.DynamicBytesFile),
        M.MmFile d => LoadDyn(l, d, m => new MmFile(KTask.Load(l, m.task)!, (MmFileType)m.ftype), m => m.DynamicBytesFile),
        M.MountInfoData d => LoadDyn(l, d, m => new MountInfoData(ProcFilesystem.Load(l, m.fs)!, KTask.Load(l, m.task)!), m => m.DynamicBytesFile),
        M.MountsData d => LoadDyn(l, d, m => new MountsData(ProcFilesystem.Load(l, m.fs)!, KTask.Load(l, m.task)!), m => m.DynamicBytesFile),
        M.OomScoreAdj d => LoadDyn(l, d, m => new OomScoreAdj(KTask.Load(l, m.task)!), m => m.DynamicBytesFile),
        M.SetgroupsData d => LoadDyn(l, d, m => new SetgroupsData(KTask.Load(l, m.task)!), m => m.DynamicBytesFile),
        M.StatmData d => LoadDyn(l, d, m => new StatmData(KTask.Load(l, m.task)!), m => m.DynamicBytesFile),
        M.TaskStatData d => LoadDyn(l, d, m => new TaskStatData(KTask.Load(l, m.task)!, PIDNamespace.Load(l, m.pidns)!, m.tgstats), m => m.DynamicBytesFile),
        M.AtomicInt32File d => LoadDyn(l, d, m => AtomicFromModel(l, m), m => m.DynamicBytesFile),
        M.MmapMinAddrData d => LoadDyn(l, d, _ => new MmapMinAddrData(l.Kernel!), m => m.DynamicBytesFile),
        M.UuidData d => LoadDyn(l, d, _ => new UuidData(), m => m.DynamicBytesFile),
        M.MaxUserNamespacesData d => LoadDyn(l, d, _ => new MaxUserNamespacesData(), m => m.DynamicBytesFile),
        M.FileNrData d => LoadDyn(l, d, m => new FileNrData(l.Inline<Vfs.VirtualFilesystem>(m.vfs!)), m => m.DynamicBytesFile),
        M.Ipv6KeepAddrOnDown d => LoadDyn(l, d, m => new Ipv6KeepAddrOnDown(NetStack(l, m.stack)), m => m.DynamicBytesFile),
        M.TcpSackData d => LoadDyn(l, d, m => new TcpSackData(NetStack(l, m.stack)), m => m.DynamicBytesFile),
        M.TcpRecoveryData d => LoadDyn(l, d, m => new TcpRecoveryData(NetStack(l, m.stack)), m => m.DynamicBytesFile),
        M.TcpMemData d => LoadDyn(l, d, m => new TcpMemData(NetStack(l, m.stack), m.dir != 0), m => m.DynamicBytesFile),
        M.IpForwarding d => LoadDyn(l, d, m => new IpForwarding(NetStack(l, m.stack), (Gvx.Tcpip.NetworkProtocolNumber)m.protocol), m => m.DynamicBytesFile,
            (f, m) => f.SavedEnabled = m.enabled),
        M.RouteLocalnetData d => LoadDyn(l, d, m => new RouteLocalnetData(NetStack(l, m.stack)), m => m.DynamicBytesFile),
        M.RouteLocalnetLinkData d => LoadDyn(l, d, m => new RouteLocalnetLinkData(NetStack(l, m.stack), m.id), m => m.DynamicBytesFile),
        M.LinkRPFilter d => LoadDyn(l, d, m => new LinkRPFilter(NetStack(l, m.stack), m.id), m => m.DynamicBytesFile),
        M.LinkForwarding d => LoadDyn(l, d, m => new LinkForwarding(NetStack(l, m.stack), m.id), m => m.DynamicBytesFile),
        M.LinkConfFile d => LoadDyn(l, d, m => new LinkConfFile(NetStack(l, m.stack), m.id, L.Str(m.dir), new ConfInt(L.Str(m.conf.name), m.conf.def)), m => m.DynamicBytesFile),
        M.NsRPFilter d => LoadDyn(l, d, m => new NsRPFilter(m.stack is null ? null : NetStack(l, m.stack), m.isDefault), m => m.DynamicBytesFile),
        M.NsBridgeNetfilter d => LoadDyn(l, d, m => new NsBridgeNetfilter(NetStack(l, m.stack), (Gvx.Tcpip.NetworkProtocolNumber)m.protocol), m => m.DynamicBytesFile),
        M.BoolSysctlFile d => LoadDyn(l, d, m => new BoolSysctlFile(l.Obj(m.val, v => new StrongBoxInt32(v.value), static (_, _) => { })!), m => m.DynamicBytesFile),
        M.PortRange d => LoadDyn(l, d, m => new PortRange(NetStack(l, m.stack)), m => m.DynamicBytesFile),
        M.NsForwarding d => LoadDyn(l, d, m => new NsForwarding((Inet.IStack?)ModelLoad.Iface(l, m.stack), (Gvx.Tcpip.NetworkProtocolNumber)m.protocol, m.isDefault), m => m.DynamicBytesFile),
        M.Ifinet6 d => LoadDyn(l, d, m => new IfInet6(NetStack(l, m.stack)), m => m.DynamicBytesFile),
        M.NetDevData d => LoadDyn(l, d, m => new NetDevData(NetStack(l, m.stack)), m => m.DynamicBytesFile),
        M.NetSnmpData d => LoadDyn(l, d, m => new NetSnmpData(NetStack(l, m.stack)), m => m.DynamicBytesFile),
        M.NetRouteData d => LoadDyn(l, d, m => new NetRouteData(NetStack(l, m.stack)), m => m.DynamicBytesFile),
        M.NetStatData d => LoadDyn(l, d, _ => new NetStatData(), m => m.DynamicBytesFile),
        M.NetUnixData d => LoadDyn(l, d, _ => new NetUnixData(l.Kernel!), m => m.DynamicBytesFile),
        M.NetUDPData d => LoadDyn(l, d, _ => new NetUDPData(l.Kernel!), m => m.DynamicBytesFile),
        M.NetTCPData d => LoadDyn(l, d, _ => new NetTCPData(l.Kernel!, Abi.Linux.AF_INET), m => m.DynamicBytesFile),
        M.NetTCP6Data d => LoadDyn(l, d, _ => new NetTCPData(l.Kernel!, Abi.Linux.AF_INET6), m => m.DynamicBytesFile),
        _ => FdLive(l, m),
    };
}
