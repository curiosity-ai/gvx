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
        FillStaticSymlinkModel(s, m);
        return m;
    }

    /// <summary>Fills m, the kernfs.StaticSymlink of this symlink's model.</summary>
    internal void FillStaticSymlinkModel(ModelSaver s, M.StaticSymlink m)
    {
        m.InodeAttrs = AttrsModel();
        m.InodeWatches = WatchesModel(s);
        m.target = _target;
    }

    /// <summary>Loads m, the kernfs.StaticSymlink of this symlink's model.</summary>
    internal void FillStaticSymlinkFromModel(ModelLoader l, M.StaticSymlink m)
    {
        AttrsFromModel(m.InodeAttrs);
        WatchesFromModel(l, m.InodeWatches);
        _target = m.target;
    }

    internal static StaticSymlink? Load(ModelLoader l, M.StaticSymlink? m) =>
        l.Obj(m, _ => new StaticSymlink(), (i, m) => i.FillStaticSymlinkFromModel(l, m));
}

public partial class StaticDirectory
{
    internal M.StaticDirectory ToModel(ModelSaver s)
    {
        if (GetType() != typeof(StaticDirectory))
        {
            throw new StateException($"{GetType().FullName} is not saved by the port");
        }
        if (s.TryGet(this, out M.StaticDirectory m))
        {
            return m;
        }
        m = s.Add(this, new M.StaticDirectory());
        FillStaticDirectoryModel(s, m);
        return m;
    }

    /// <summary>Fills m, the kernfs.StaticDirectory of this directory's model.</summary>
    internal void FillStaticDirectoryModel(ModelSaver s, M.StaticDirectory m)
    {
        m.InodeAttrs = AttrsModel();
        m.InodeWatches = WatchesModel(s);
        m.OrderedChildren = ChildrenModel(s);
        m.StaticDirectoryRefs = new M.StaticDirectoryRefs { refCount = ModelSaver.I64(_refs.ReadRefs()) };
        m.locks = _locks.ToModel(s);
        m.fdOpts = new M.GenericDirectoryFDOptions { SeekEnd = (long)_fdOpts.SeekEnd };
    }

    /// <summary>Registers the inline models of m that file descriptions point to.</summary>
    internal void AddStaticDirectoryModel(ModelLoader l, M.StaticDirectory m) => global::Gvx.Sentry.Vfs.FileLocks.AddInline(l, m.locks, _locks);

    /// <summary>Loads m, the kernfs.StaticDirectory of this directory's model.</summary>
    internal void FillStaticDirectoryFromModel(ModelLoader l, M.StaticDirectory m)
    {
        _refs.LoadRefs(this, m.StaticDirectoryRefs.refCount.value);
        AttrsFromModel(m.InodeAttrs);
        WatchesFromModel(l, m.InodeWatches);
        ChildrenFromModel(l, m.OrderedChildren);
        _fdOpts = new GenericDirectoryFDOptions { SeekEnd = (SeekEndConfig)m.fdOpts.SeekEnd };
    }

    internal static StaticDirectory? Load(ModelLoader l, M.StaticDirectory? m) => l.Obj(m, m =>
    {
        var d = new StaticDirectory();
        d.AddStaticDirectoryModel(l, m);
        return d;
    }, (d, m) => d.FillStaticDirectoryFromModel(l, m));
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
        FillDynamicBytesFDModel(s, m);
        return m;
    }

    /// <summary>Fills m, the kernfs.DynamicBytesFD of this FD's model.</summary>
    internal void FillDynamicBytesFDModel(ModelSaver s, M.DynamicBytesFD m)
    {
        _vfsfd.FillModel(s, m.vfsfd);
        FillDynamicBytesModel(s, ref m.DynamicBytesFileDescriptionImpl, m.vfsfd);
        m.LockFD = new MV.LockFD { locks = Locks()?.ToModel(s) };
        m.inode = s.Iface(_inode);
    }

    /// <summary>Registers the inline models of m; creates the inode first, which registers its locks.</summary>
    internal void AddDynamicBytesFDModel(ModelLoader l, M.DynamicBytesFD m)
    {
        ModelLoad.Iface(l, m.inode);
        InitLocks(Vfs.FileLocks.Load(l, m.LockFD.locks)!);
        l.Add(m.vfsfd, _vfsfd);
    }

    /// <summary>Loads m, the kernfs.DynamicBytesFD of this FD's model.</summary>
    internal void FillDynamicBytesFDFromModel(ModelLoader l, M.DynamicBytesFD m)
    {
        _vfsfd.FromModel(l, m.vfsfd);
        _inode = (Inode)ModelLoad.Iface(l, m.inode)!;
        DynamicBytesFromModel(l, m.DynamicBytesFileDescriptionImpl, _vfsfd);
    }

    internal static DynamicBytesFD? Load(ModelLoader l, M.DynamicBytesFD? m) => l.Obj(m, m =>
    {
        var fd = new DynamicBytesFD();
        fd.AddDynamicBytesFDModel(l, m);
        return fd;
    }, (fd, m) => fd.FillDynamicBytesFDFromModel(l, m));
}

public partial class PollableDynamicBytesFD
{
    internal new M.PollableDynamicBytesFD ToModel(ModelSaver s)
    {
        if (GetType() != typeof(PollableDynamicBytesFD))
        {
            throw new StateException($"{GetType().FullName} is not saved by the port");
        }
        if (s.TryGet(this, out M.PollableDynamicBytesFD m))
        {
            return m;
        }
        m = s.Add(this, new M.PollableDynamicBytesFD());
        FillDynamicBytesFDModel(s, m.DynamicBytesFD);
        // The poller is inline in the model of its holder (the kernel or a
        // mount namespace).
        m.poller = _poller.ToModel(s);
        m.pollSnapshot = ModelSaver.U64(Volatile.Read(ref _pollSnapshot));
        return m;
    }

    internal static PollableDynamicBytesFD? Load(ModelLoader l, M.PollableDynamicBytesFD? m) => l.Obj(m, m =>
    {
        var fd = new PollableDynamicBytesFD();
        fd.AddDynamicBytesFDModel(l, m.DynamicBytesFD);
        return fd;
    }, (fd, m) =>
    {
        fd.FillDynamicBytesFDFromModel(l, m.DynamicBytesFD);
        Volatile.Write(ref fd._pollSnapshot, m.pollSnapshot.value);
        l.Late(() => fd._poller = l.Inline<Vfs.DynamicBytesPoller>(m.poller!));
    });
}
