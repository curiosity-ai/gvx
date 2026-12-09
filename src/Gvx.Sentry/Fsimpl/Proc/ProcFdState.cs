// The stateify code of procfs fd symlinks, fdinfo files, and children files
// (task_fds.go, task_files.go, proc_state_autogen.go): live objects to the
// state model and back.

using Gvx.Sentry.StateModel;
using KTask = Gvx.Sentry.Kernel.Task;
using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Proc;
using PIDNamespace = Gvx.Sentry.Kernel.PIDNamespace;

namespace Gvx.Sentry.Fsimpl.Proc;

internal sealed partial class FdSymlink
{
    internal M.FdSymlink ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.FdSymlink m))
        {
            return m;
        }
        m = s.Add(this, new M.FdSymlink());
        m.InodeAttrs = AttrsModel();
        m.InodeWatches = WatchesModel(s);
        m.fs = _fs.ToModel(s);
        m.task = _task.ToModel(s);
        m.fd = _fd;
        return m;
    }

    internal static FdSymlink? Load(ModelLoader l, M.FdSymlink? m) =>
        l.Obj(m, m => new FdSymlink(ProcFilesystem.Load(l, m.fs)!, KTask.Load(l, m.task)!, m.fd), (i, m) =>
        {
            i.AttrsFromModel(m.InodeAttrs);
            i.WatchesFromModel(l, m.InodeWatches);
        });
}

internal sealed partial class FdInfoInode
{
    internal new M.FdInfoInode ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.FdInfoInode m))
        {
            return m;
        }
        m = s.Add(this, new M.FdInfoInode());
        m.taskOwnedInode.Inode = s.Iface(Inner);
        m.taskOwnedInode.owner = Owner.ToModel(s);
        return m;
    }

    internal static FdInfoInode? Load(ModelLoader l, M.FdInfoInode? m) => l.Obj(m,
        m => new FdInfoInode((Kernfs.Inode)ModelLoad.Iface(l, m.taskOwnedInode.Inode)!, KTask.Load(l, m.taskOwnedInode.owner)!),
        static (_, _) => { });
}
