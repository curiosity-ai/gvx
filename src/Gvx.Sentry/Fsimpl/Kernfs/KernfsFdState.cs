// The stateify code of kernfs file descriptions and static symbolic links
// (pkg/sentry/fsimpl/kernfs/kernfs_state_autogen.go): GenericDirectoryFD,
// DynamicBytesFD, and StaticSymlink.

using Gvx.Sentry.StateModel;
using Gvx.State;
using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Kernfs;
using MV = Gvx.Sentry.StateModel.Sentry.Vfs;

namespace Gvx.Sentry.Fsimpl.Kernfs;

public partial class StaticSymlink
{
    internal M.StaticSymlink ToModel(ModelSaver s)
    {
        if (GetType() != typeof(StaticSymlink))
        {
            throw new StateException($"{GetType().FullName} is not saved by the port");
        }
        if (s.TryGet(this, out M.StaticSymlink m))
        {
            return m;
        }
        m = s.Add(this, new M.StaticSymlink());
        m.InodeAttrs = AttrsModel();
        m.InodeWatches = WatchesModel(s);
        m.target = _target;
        return m;
    }

    internal static StaticSymlink? Load(ModelLoader l, M.StaticSymlink? m) => l.Obj(m, _ => new StaticSymlink(), (i, m) =>
    {
        i.AttrsFromModel(m.InodeAttrs);
        i.WatchesFromModel(m.InodeWatches);
        i._target = m.target;
    });
}

public partial class GenericDirectoryFD
{
    internal M.GenericDirectoryFD ToModel(ModelSaver s)
    {
        if (GetType() != typeof(GenericDirectoryFD))
        {
            throw new StateException($"{GetType().FullName} is not saved by the port");
        }
        if (s.TryGet(this, out M.GenericDirectoryFD m))
        {
            return m;
        }
        m = s.Add(this, new M.GenericDirectoryFD());
        _vfsfd.FillModel(s, m.vfsfd);
        m.LockFD = new MV.LockFD { locks = Locks()?.ToModel(s) };
        m.seekEnd = (long)_seekEnd;
        // The children are inline in the directory inode's model.
        ModelDispatch.Iface(s, ((Dentry)_vfsfd.Dentry().Impl()).Inode());
        m.children = s.TryGet(_children, out M.OrderedChildren c) ? c : throw new StateException("kernfs directory FD children are not its inode's");
        lock (_mu)
        {
            m.off = _off;
        }
        return m;
    }

    internal static GenericDirectoryFD? Load(ModelLoader l, M.GenericDirectoryFD? m) => l.Obj(m, m =>
    {
        // Create the directory inode first, which registers its locks.
        ModelLoad.Iface(l, ((M.Dentry)m.vfsfd.vd.dentry!.impl!).inode);
        var fd = new GenericDirectoryFD();
        fd.InitLocks(Vfs.FileLocks.Load(l, m.LockFD.locks)!);
        l.Add(m.vfsfd, fd._vfsfd);
        return fd;
    }, (fd, m) =>
    {
        fd._vfsfd.FromModel(l, m.vfsfd);
        fd._seekEnd = (SeekEndConfig)m.seekEnd;
        fd._off = m.off;
        l.Late(() => fd._children = l.Inline<OrderedChildren>(m.children!));
    });
}

public partial class DynamicBytesFD
{
    internal M.DynamicBytesFD ToModel(ModelSaver s)
    {
        if (GetType() != typeof(DynamicBytesFD))
        {
            throw new StateException($"{GetType().FullName} is not saved by the port");
        }
        if (s.TryGet(this, out M.DynamicBytesFD m))
        {
            return m;
        }
        m = s.Add(this, new M.DynamicBytesFD());
        _vfsfd.FillModel(s, m.vfsfd);
        FillDynamicBytesModel(s, ref m.DynamicBytesFileDescriptionImpl, m.vfsfd);
        m.LockFD = new MV.LockFD { locks = Locks()?.ToModel(s) };
        m.inode = s.Iface(_inode);
        return m;
    }

    internal static DynamicBytesFD? Load(ModelLoader l, M.DynamicBytesFD? m) => l.Obj(m, m =>
    {
        // Create the inode first, which registers its locks.
        ModelLoad.Iface(l, m.inode);
        var fd = new DynamicBytesFD();
        fd.InitLocks(Vfs.FileLocks.Load(l, m.LockFD.locks)!);
        l.Add(m.vfsfd, fd._vfsfd);
        return fd;
    }, (fd, m) =>
    {
        fd._vfsfd.FromModel(l, m.vfsfd);
        fd._inode = (Inode)ModelLoad.Iface(l, m.inode)!;
        fd.DynamicBytesFromModel(l, m.DynamicBytesFileDescriptionImpl, fd._vfsfd);
    });
}
