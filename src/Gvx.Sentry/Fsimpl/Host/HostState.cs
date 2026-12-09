// The stateify code of pkg/sentry/fsimpl/host (host_state_autogen.go and
// save_restore.go): imported host files other than TTYs.

using Gvx.Sentry.StateModel;
using Gvx.State;
using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Host;
using MV = Gvx.Sentry.StateModel.Sentry.Vfs;
using ResourceID = Gvx.Sentry.Checkpoint.ResourceID;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Fsimpl.Host;

internal sealed partial class HostFilesystem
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
        return m;
    }

    internal static HostFilesystem? Load(ModelLoader l, M.Filesystem? m) => l.Obj(m, m =>
    {
        var fs = new HostFilesystem(m.devMinor);
        fs.AddKernfsModel(l, m.Filesystem_);
        return fs;
    }, (fs, m) => fs.FillKernfsFromModel(l, m.Filesystem_));
}

internal sealed partial class HostInode
{
    internal M.Inode ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Inode m))
        {
            return m;
        }
        if (Tty is not null)
        {
            throw new StateException("host TTYs are not saved by the port");
        }
        // Go: beforeSave.
        BeforeSave();
        m = s.Add(this, new M.Inode());
        m.InodeWatches = WatchesModel(s);
        m.locks = Locks.ToModel(s);
        m.inodeRefs = new M.InodeRefs { refCount = S.I64(_refs.ReadRefs()) };
        m.restoreKey = new StateModel.Sentry.Checkpoint.ResourceID { ContainerName = S.S(RestoreKey.ContainerName), Path = S.S(RestoreKey.Path) };
        m.ino = InoNum;
        m.ftype = Ftype;
        m.epollable = Epollable;
        m.seekable = Seekable;
        m.savable = Savable;
        m.restorable = Restorable;
        m.@readonly = Readonly;
        m.devMinor = DevMinorNum;
        m.virtualOwner = VirtualOwner.ToModel();
        lock (_mapsMu)
        {
            m.mappings = _mappings.ToModel(s);
        }
        m.mmapFile = MmapFile.ToModel();
        m.haveBuf = S.U32(_haveBuf.Load());
        lock (_bufMu)
        {
            if (_buf is not null)
            {
                if (_bufOff != 0)
                {
                    throw new StateException("a partly read host pipe buffer is not saved by the port");
                }
                m.buf = new GoSlice<byte>((byte[])_buf.Clone(), _bufEnd);
            }
        }
        return m;
    }

    internal static HostInode? Load(ModelLoader l, M.Inode? m) => l.Obj(m, m =>
    {
        if (m.tty is not null || m.ttyNode is not null)
        {
            throw new StateException("host TTYs are not restored by the port");
        }
        var i = new HostInode
        {
            HostFD = -1,
            RestoreKey = new ResourceID(L(m.restoreKey.ContainerName), L(m.restoreKey.Path)),
            InoNum = m.ino,
            Ftype = m.ftype,
            DevMinorNum = m.devMinor,
            Epollable = m.epollable,
            Seekable = m.seekable,
            Savable = m.savable,
            Restorable = m.restorable,
            Readonly = m.@readonly,
        };
        global::Gvx.Sentry.Vfs.FileLocks.AddInline(l, m.locks, i.Locks);
        return i;
    }, (i, m) =>
    {
        i._refs.LoadRefs(i, m.inodeRefs.refCount.value);
        i.WatchesFromModel(l, m.InodeWatches);
        i.VirtualOwner.FromModel(m.virtualOwner);
        i._mappings.FromModel(l, m.mappings);
        i.MmapFile.FromModel(m.mmapFile);
        i._haveBuf.Store(m.haveBuf.value);
        if (m.buf.Array is { } arr)
        {
            // Go loads the slice with its capacity.
            i._buf = arr;
            i._bufOff = 0;
            i._bufEnd = m.buf.Length;
        }
        // Go: afterLoad, with the host FDs of the restore.
        l.AfterLoad(() =>
        {
            var fdmap = l.Ctx.Value(Vfs.Vfs.CtxRestoreFilesystemFDMap) as IReadOnlyDictionary<ResourceID, int>;
            i.AfterLoad(fdmap ?? new Dictionary<ResourceID, int>());
        });
    });

    private static string L(ByteString s) => ModelLoader.Str(s);
}

internal sealed partial class VirtualOwner
{
    internal M.VirtualOwner ToModel() => new()
    {
        enabled = Enabled,
        uid = S.U32(_uid.Load()),
        gid = S.U32(_gid.Load()),
        mode = S.U32(_mode.Load()),
    };

    internal void FromModel(M.VirtualOwner m)
    {
        Enabled = m.enabled;
        _uid.Store(m.uid.value);
        _gid.Store(m.gid.value);
        _mode.Store(m.mode.value);
    }
}

public partial class HostFileDescription
{
    internal M.FileDescription ToModel(ModelSaver s)
    {
        if (GetType() != typeof(HostFileDescription))
        {
            throw new StateException($"{GetType().FullName} is not saved by the port");
        }
        if (s.TryGet(this, out M.FileDescription m))
        {
            return m;
        }
        m = s.Add(this, new M.FileDescription());
        Vfsfd.FillModel(s, m.vfsfd);
        m.LockFD = new MV.LockFD { locks = Locks()?.ToModel(s) };
        m.inode = Inode.ToModel(s);
        lock (_offsetMu)
        {
            m.offset = _offset;
        }
        return m;
    }

    internal static HostFileDescription? Load(ModelLoader l, M.FileDescription? m) => l.Obj(m, m =>
    {
        var fd = new HostFileDescription(HostInode.Load(l, m.inode)!);
        fd.InitLocks(Vfs.FileLocks.Load(l, m.LockFD.locks)!);
        l.Add(m.vfsfd, fd.Vfsfd);
        return fd;
    }, (fd, m) =>
    {
        fd.Vfsfd.FromModel(l, m.vfsfd);
        fd._offset = m.offset;
    });
}

/// <summary>Interface dispatch of the host file models.</summary>
internal static class HostModels
{
    internal static object? Model(ModelSaver s, object live) => live switch
    {
        HostFilesystem f => f.ToModel(s),
        HostInode i => i.ToModel(s),
        HostFileDescription fd => fd.ToModel(s),
        FilesystemType => s.IfaceByValue(live),
        _ => null,
    };

    internal static object? Live(ModelLoader l, object m) => m switch
    {
        M.Filesystem f => HostFilesystem.Load(l, f),
        M.Inode i => HostInode.Load(l, i),
        M.FileDescription fd => HostFileDescription.Load(l, fd),
        _ => null,
    };
}
