// The stateify code of the procfs file descriptions that are not kernfs
// ones (checkpoint.go and task_files.go: checkpointFD, fsCheckpointFile,
// memFD, statusFD, and namespaceFD), and of fsCheckpointInode and
// namespaceInode: live objects to the state model and back.

using Gvx.Sentry.StateModel;
using Gvx.Sentry.Vfs;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Proc;
using MKernel = Gvx.Sentry.StateModel.Sentry.Kernel;
using MV = Gvx.Sentry.StateModel.Sentry.Vfs;
using PIDNamespace = Gvx.Sentry.Kernel.PIDNamespace;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Fsimpl.Proc;

internal sealed partial class CheckpointInode
{
    // Go: fsCheckpointInode, the inode of /proc/gvisor/fscheckpoint.
    internal M.FsCheckpointInode ToFSModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.FsCheckpointInode m))
        {
            return m;
        }
        m = s.Add(this, new M.FsCheckpointInode());
        m.InodeAttrs = AttrsModel();
        m.InodeWatches = WatchesModel(s);
        m.locks = Locks.ToModel(s);
        // Go keeps the kernel; the port finds it in the context.
        m.k = (MKernel.Kernel?)s.Kernel;
        m.rdevMajor = _rdevMajor;
        return m;
    }

    internal static CheckpointInode? LoadFS(ModelLoader l, M.FsCheckpointInode? m) => l.Obj(m, m =>
    {
        var i = new CheckpointInode { _rdevMajor = m.rdevMajor, K = l.Kernel, IsCheckpoint = false };
        global::Gvx.Sentry.Vfs.FileLocks.AddInline(l, m.locks, i.Locks);
        return i;
    }, (i, m) =>
    {
        i.AttrsFromModel(m.InodeAttrs);
        i.WatchesFromModel(l, m.InodeWatches);
    });

    /// <summary>The model of this inode: Go's checkpointInode or fsCheckpointInode.</summary>
    internal object AnyModel(ModelSaver s) => IsCheckpoint ? ToModel(s) : ToFSModel(s);
}

internal sealed partial class CheckpointFD
{
    internal M.CheckpointFD ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.CheckpointFD m))
        {
            return m;
        }
        m = s.Add(this, new M.CheckpointFD());
        _vfsfd.FillModel(s, m.vfsfd);
        m.k = (MKernel.Kernel?)s.Kernel;
        m.inode = Inode.AnyModel(s);
        m.countToWaitFor = _countToWaitFor;
        m.waiters = Gvx.Sentry.Kernel.KernelModelExtensions.ToModel(_waiters);
        lock (_mu)
        {
            m.result = S.S(_result);
            m.off = _off;
        }
        return m;
    }

    internal static CheckpointFD? Load(ModelLoader l, M.CheckpointFD? m) => l.Obj(m, m =>
    {
        var fd = new CheckpointFD((CheckpointInode)ModelLoad.Iface(l, m.inode)!);
        l.Add(m.vfsfd, fd._vfsfd);
        return fd;
    }, (fd, m) =>
    {
        fd._vfsfd.FromModel(l, m.vfsfd);
        fd._result = ModelLoader.Str(m.result);
        fd._off = m.off;
        fd._countToWaitFor = m.countToWaitFor;
        // Go: afterLoad registers the wait again.
        KernelT k = l.Kernel!;
        l.AfterLoad(() => fd.InitKey(k, fd._countToWaitFor));
    });
}

internal sealed partial class FSCheckpointFD
{
    internal M.FsCheckpointFile ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.FsCheckpointFile m))
        {
            return m;
        }
        m = s.Add(this, new M.FsCheckpointFile());
        _vfsfd.FillModel(s, m.vfsfd);
        m.k = (MKernel.Kernel?)s.Kernel;
        m.inode = Inode.ToFSModel(s);
        m.q = Gvx.Sentry.Kernel.KernelModelExtensions.ToModel(_q);
        // Go: beforeSave. The result is unknown while a filesystem save runs.
        m.resultSaved = Volatile.Read(ref _state) switch
        {
            FsSaveStarted => S.S("unknown\n"),
            FsSaveFinished => S.S(_result),
            _ => default,
        };
        lock (_mu)
        {
            m.off = _off;
        }
        return m;
    }

    internal static FSCheckpointFD? Load(ModelLoader l, M.FsCheckpointFile? m) => l.Obj(m, m =>
    {
        var fd = new FSCheckpointFD(CheckpointInode.LoadFS(l, m.inode)!, l.Kernel!);
        l.Add(m.vfsfd, fd._vfsfd);
        return fd;
    }, (fd, m) =>
    {
        fd._vfsfd.FromModel(l, m.vfsfd);
        fd._off = m.off;
        // Go: afterLoad.
        string saved = ModelLoader.Str(m.resultSaved);
        if (saved.Length > 0)
        {
            fd._result = saved;
            Volatile.Write(ref fd._state, FsSaveFinished);
            l.AfterLoad(() => fd._q.Notify(Waiter.EventMask.ReadableEvents));
        }
    });
}

internal sealed partial class MemFD
{
    internal M.MemFD ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.MemFD m))
        {
            return m;
        }
        m = s.Add(this, new M.MemFD());
        _vfsfd.FillModel(s, m.vfsfd);
        m.LockFD = new MV.LockFD { locks = Locks()?.ToModel(s) };
        m.inode = _inode.ToModel(s);
        m.mm = MM?.ToModel(s);
        lock (_mu)
        {
            m.offset = _offset;
        }
        return m;
    }

    internal static MemFD? Load(ModelLoader l, M.MemFD? m) => l.Obj(m, m =>
    {
        var fd = new MemFD(m.mm is null ? null : Mm.MemoryManager.Load(l, m.mm));
        // The inode registers its locks.
        fd._inode = MemInode.Load(l, m.inode)!;
        fd.InitLocks(Vfs.FileLocks.Load(l, m.LockFD.locks)!);
        l.Add(m.vfsfd, fd._vfsfd);
        return fd;
    }, (fd, m) =>
    {
        fd._vfsfd.FromModel(l, m.vfsfd);
        fd._offset = m.offset;
    });
}

internal sealed partial class StatusFD
{
    internal M.StatusFD ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.StatusFD m))
        {
            return m;
        }
        m = s.Add(this, new M.StatusFD());
        _vfsfd.FillModel(s, m.vfsfd);
        FillDynamicBytesModel(s, ref m.DynamicBytesFileDescriptionImpl, m.vfsfd);
        m.LockFD = new MV.LockFD { locks = Locks()?.ToModel(s) };
        m.inode = Inode.ToModel(s);
        m.task = Inode.Task.ToModel(s);
        m.pidns = Inode.Pidns.ToModel(s);
        m.userns = UserNS.ToModel(s);
        return m;
    }

    internal static StatusFD? Load(ModelLoader l, M.StatusFD? m) => l.Obj(m, m =>
    {
        var fd = new StatusFD(StatusInode.Load(l, m.inode)!, Kernel.Auth.UserNamespace.Load(l, m.userns)!);
        fd.InitLocks(Vfs.FileLocks.Load(l, m.LockFD.locks)!);
        l.Add(m.vfsfd, fd._vfsfd);
        return fd;
    }, (fd, m) =>
    {
        fd._vfsfd.FromModel(l, m.vfsfd);
        fd.DynamicBytesFromModel(l, m.DynamicBytesFileDescriptionImpl, fd._vfsfd);
    });
}

internal sealed partial class NamespaceInode
{
    internal M.NamespaceInode ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.NamespaceInode m))
        {
            return m;
        }
        m = s.Add(this, new M.NamespaceInode());
        m.InodeAttrs = AttrsModel();
        m.InodeWatches = WatchesModel(s);
        m.locks = Locks.ToModel(s);
        return m;
    }

    internal static NamespaceInode? Load(ModelLoader l, M.NamespaceInode? m) => l.Obj(m, m =>
    {
        var i = new NamespaceInode();
        global::Gvx.Sentry.Vfs.FileLocks.AddInline(l, m.locks, i.Locks);
        return i;
    }, (i, m) =>
    {
        i.AttrsFromModel(m.InodeAttrs);
        i.WatchesFromModel(l, m.InodeWatches);
    });
}

internal sealed partial class NamespaceFD
{
    internal M.NamespaceFD ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.NamespaceFD m))
        {
            return m;
        }
        m = s.Add(this, new M.NamespaceFD());
        _vfsfd.FillModel(s, m.vfsfd);
        m.LockFD = new MV.LockFD { locks = Locks()?.ToModel(s) };
        m.inode = Inode.ToModel(s);
        return m;
    }

    internal static NamespaceFD? Load(ModelLoader l, M.NamespaceFD? m) => l.Obj(m, m =>
    {
        var fd = new NamespaceFD(NamespaceInode.Load(l, m.inode)!);
        fd.InitLocks(Vfs.FileLocks.Load(l, m.LockFD.locks)!);
        l.Add(m.vfsfd, fd._vfsfd);
        return fd;
    }, (fd, m) => fd._vfsfd.FromModel(l, m.vfsfd));
}

internal static partial class ProcModels
{
    /// <summary>The models of procfs file descriptions that are not kernfs ones, or null.</summary>
    internal static object? FdModel(ModelSaver s, object live) => live switch
    {
        CheckpointFD fd => fd.ToModel(s),
        FSCheckpointFD fd => fd.ToModel(s),
        MemFD fd => fd.ToModel(s),
        StatusFD fd => fd.ToModel(s),
        NamespaceFD fd => fd.ToModel(s),
        NamespaceInode i => i.ToModel(s),
        _ => null,
    };

    /// <summary>The vfsfd of a procfs file description's model, or null.</summary>
    internal static MV.FileDescription? VfsfdModel(ModelSaver s, FileDescriptionImpl impl) => impl switch
    {
        CheckpointFD fd => fd.ToModel(s).vfsfd,
        FSCheckpointFD fd => fd.ToModel(s).vfsfd,
        MemFD fd => fd.ToModel(s).vfsfd,
        StatusFD fd => fd.ToModel(s).vfsfd,
        NamespaceFD fd => fd.ToModel(s).vfsfd,
        _ => null,
    };

    /// <summary>The live forms of the models of FdModel, or null.</summary>
    internal static object? FdLive(ModelLoader l, object m) => m switch
    {
        M.CheckpointFD fd => CheckpointFD.Load(l, fd),
        M.FsCheckpointFile fd => FSCheckpointFD.Load(l, fd),
        M.FsCheckpointInode i => CheckpointInode.LoadFS(l, i),
        M.MemFD fd => MemFD.Load(l, fd),
        M.StatusFD fd => StatusFD.Load(l, fd),
        M.NamespaceFD fd => NamespaceFD.Load(l, fd),
        M.NamespaceInode i => NamespaceInode.Load(l, i),
        _ => null,
    };
}
