// The stateify code of pkg/sentry/fsimpl/proc (proc_state_autogen.go,
// proc_xplat_state_autogen.go, and save_restore.go): the filesystem, the
// static tree, /proc/sys, and the per-task directories.

using Gvx.Sentry.StateModel;
using Gvx.State;
using KCreds = Gvx.Sentry.Kernel.Auth.Credentials;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using KTask = Gvx.Sentry.Kernel.Task;
using L = Gvx.Sentry.StateModel.ModelLoader;
using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Proc;
using MK = Gvx.Sentry.StateModel.Sentry.Fsimpl.Kernfs;
using MKernel = Gvx.Sentry.StateModel.Sentry.Kernel;
using PIDNamespace = Gvx.Sentry.Kernel.PIDNamespace;
using S = Gvx.Sentry.StateModel.ModelSaver;
using ThreadGroupT = Gvx.Sentry.Kernel.ThreadGroup;

namespace Gvx.Sentry.Fsimpl.Proc;

internal sealed partial class ProcFilesystem : Vfs.IFilesystemImplPrepareSave
{
    /// <summary>
    /// Inodes of /proc/[pid] directories are often kept alive only by the
    /// dentry cache; a save drops the cache so that they are recreated on
    /// demand after a restore (Go: PrepareSave).
    /// </summary>
    public void PrepareSave(IContext ctx) => EvictCachedDentries(ctx);

    internal M.Filesystem ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Filesystem m))
        {
            return m;
        }
        m = s.Add(this, new M.Filesystem());
        FillKernfsModel(s, m.Filesystem_);
        m.devMinor = DevMinor;
        return m;
    }

    internal static ProcFilesystem? Load(ModelLoader l, M.Filesystem? m) => l.Obj(m, m =>
    {
        var fs = new ProcFilesystem(m.devMinor);
        fs.AddKernfsModel(l, m.Filesystem_);
        return fs;
    }, (fs, m) => fs.FillKernfsFromModel(l, m.Filesystem_));
}

internal sealed partial class TasksInode
{
    internal M.TasksInode ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.TasksInode m))
        {
            return m;
        }
        m = s.Add(this, new M.TasksInode());
        m.InodeAttrs = AttrsModel();
        m.InodeWatches = WatchesModel(s);
        m.OrderedChildren = ChildrenModel(s);
        m.tasksInodeRefs = new M.TasksInodeRefs { refCount = S.I64(_refs.ReadRefs()) };
        m.locks = _locks.ToModel(s);
        m.fs = Fs.ToModel(s);
        m.pidns = Pidns.ToModel(s);
        m.fakeCgroupControllers = ProcModels.StrMap(FakeCgroupControllers);
        return m;
    }

    internal static TasksInode? Load(ModelLoader l, M.TasksInode? m) => l.Obj(m, m =>
    {
        var i = new TasksInode(ProcFilesystem.Load(l, m.fs)!, PIDNamespace.Load(l, m.pidns)!, ProcModels.StrMap(m.fakeCgroupControllers));
        global::Gvx.Sentry.Vfs.FileLocks.AddInline(l, m.locks, i._locks);
        return i;
    }, (i, m) =>
    {
        i._refs.LoadRefs(i, m.tasksInodeRefs.refCount.value);
        i.AttrsFromModel(m.InodeAttrs);
        i.WatchesFromModel(l, m.InodeWatches);
        i.ChildrenFromModel(l, m.OrderedChildren);
    });
}

internal sealed partial class TaskInode
{
    internal M.TaskInode ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.TaskInode m))
        {
            return m;
        }
        m = s.Add(this, new M.TaskInode());
        m.InodeAttrs = AttrsModel();
        m.InodeWatches = WatchesModel(s);
        m.OrderedChildren = ChildrenModel(s);
        m.taskInodeRefs = new M.TaskInodeRefs { refCount = S.I64(_refs.ReadRefs()) };
        m.locks = _locks.ToModel(s);
        m.task = Task.ToModel(s);
        lock (_dentriesMu)
        {
            if (_dentries is not null)
            {
                m.dentries = new Dictionary<MK.Dentry, GoEmpty>(ReferenceEqualityComparer.Instance);
                foreach (KDentry d in _dentries.Keys)
                {
                    m.dentries[d.ToModel(s)] = default;
                }
            }
        }
        return m;
    }

    internal static TaskInode? Load(ModelLoader l, M.TaskInode? m) => l.Obj(m, m =>
    {
        var i = new TaskInode(KTask.Load(l, m.task)!);
        global::Gvx.Sentry.Vfs.FileLocks.AddInline(l, m.locks, i._locks);
        return i;
    }, (i, m) =>
    {
        i._refs.LoadRefs(i, m.taskInodeRefs.refCount.value);
        i.AttrsFromModel(m.InodeAttrs);
        i.WatchesFromModel(l, m.InodeWatches);
        i.ChildrenFromModel(l, m.OrderedChildren);
        if (m.dentries is null)
        {
            i._dentries = null;
            return;
        }
        i._dentries = new Dictionary<KDentry, byte>(ReferenceEqualityComparer.Instance);
        foreach (MK.Dentry d in m.dentries.Keys)
        {
            i._dentries[KDentry.Load(l, d)!] = 0;
        }
    });
}

internal partial class TaskOwnedInode
{
    internal M.TaskOwnedInode ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.TaskOwnedInode m))
        {
            return m;
        }
        if (GetType() != typeof(TaskOwnedInode))
        {
            throw new StateException($"{GetType().FullName} is not saved by the port");
        }
        m = s.Add(this, new M.TaskOwnedInode());
        m.Inode = s.Iface(Inner);
        m.owner = Owner.ToModel(s);
        return m;
    }

    internal static TaskOwnedInode? Load(ModelLoader l, M.TaskOwnedInode? m) => l.Obj(m,
        m => new TaskOwnedInode((KInode)ModelLoad.Iface(l, m.Inode)!, KTask.Load(l, m.owner)!), static (_, _) => { });
}

internal sealed partial class SubtasksInode
{
    internal M.SubtasksInode ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.SubtasksInode m))
        {
            return m;
        }
        m = s.Add(this, new M.SubtasksInode());
        m.InodeAttrs = AttrsModel();
        m.InodeWatches = WatchesModel(s);
        m.OrderedChildren = ChildrenModel(s);
        m.subtasksInodeRefs = new M.SubtasksInodeRefs { refCount = S.I64(_refs.ReadRefs()) };
        m.locks = _locks.ToModel(s);
        m.fs = _fs.ToModel(s);
        m.task = _task.ToModel(s);
        m.pidns = _pidns.ToModel(s);
        m.cgroupControllers = ProcModels.StrMap(_cgroupControllers);
        return m;
    }

    internal static SubtasksInode? Load(ModelLoader l, M.SubtasksInode? m) => l.Obj(m, m =>
    {
        var i = new SubtasksInode(ProcFilesystem.Load(l, m.fs)!, KTask.Load(l, m.task)!, PIDNamespace.Load(l, m.pidns)!, ProcModels.StrMap(m.cgroupControllers));
        global::Gvx.Sentry.Vfs.FileLocks.AddInline(l, m.locks, i._locks);
        return i;
    }, (i, m) =>
    {
        i._refs.LoadRefs(i, m.subtasksInodeRefs.refCount.value);
        i.AttrsFromModel(m.InodeAttrs);
        i.WatchesFromModel(l, m.InodeWatches);
        i.ChildrenFromModel(l, m.OrderedChildren);
    });
}

