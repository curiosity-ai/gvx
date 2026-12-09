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
                // A partly read buffer is a slice from the first unread byte
                // (Go: i.buf = i.buf[n:]).
                m.buf = new GoSlice<byte>((byte[])_buf.Clone(), _bufOff, _bufEnd - _bufOff);
            }
        }
        m.tty = Tty?.ToModel(s);
        lock (TermiosMu)
        {
            m.termios = Devpts.LineDiscipline.TermiosModel(Termios);
        }
        lock (_ttyNodeMu)
        {
            m.ttyNode = _ttyNode switch
            {
                null => null,
                Devpts.ExternalReplica er => er.ToModel(s),
                _ => throw new StateException($"TTY node {_ttyNode.GetType().FullName} is not saved by the port"),
            };
        }
        return m;
    }

    internal static HostInode? Load(ModelLoader l, M.Inode? m) => l.Obj(m, m =>
    {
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
            // Go loads the slice with its capacity; a graph stream may give
            // a slice that starts inside its array.
            i._buf = arr;
            i._bufOff = m.buf.Offset;
            i._bufEnd = m.buf.Offset + m.buf.Length;
        }
        i.Tty = Kernel.TTY.Load(l, m.tty);
        i.Termios = Devpts.LineDiscipline.TermiosFromModel(m.termios);
        i._ttyNode = m.ttyNode switch
        {
            null => null,
            StateModel.Sentry.Fsimpl.Devpts.ExternalReplica er => Devpts.ExternalReplica.Load(l, er),
            _ => throw new StateException($"TTY node {m.ttyNode.GetType().FullName} is not restored by the port"),
        };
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
        FillModel(s, m);
        return m;
    }

    private protected void FillModel(ModelSaver s, M.FileDescription m)
    {
        Vfsfd.FillModel(s, m.vfsfd);
        m.LockFD = new MV.LockFD { locks = Locks()?.ToModel(s) };
        m.inode = Inode.ToModel(s);
        lock (_offsetMu)
        {
            m.offset = _offset;
        }
    }

    internal static HostFileDescription? Load(ModelLoader l, M.FileDescription? m) => l.Obj(m, m =>
    {
        var fd = new HostFileDescription(HostInode.Load(l, m.inode)!);
        fd.AddFromModel(l, m);
        return fd;
    }, (fd, m) => fd.FillFromModel(l, m));

    private protected void AddFromModel(ModelLoader l, M.FileDescription m)
    {
        InitLocks(Vfs.FileLocks.Load(l, m.LockFD.locks)!);
        l.Add(m.vfsfd, Vfsfd);
    }

    private protected void FillFromModel(ModelLoader l, M.FileDescription m)
    {
        Vfsfd.FromModel(l, m.vfsfd);
        _offset = m.offset;
    }
}

public sealed partial class TTYFileDescription
{
    internal M.TTYFileDescription ToTtyModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.TTYFileDescription m))
        {
            return m;
        }
        m = s.Add(this, new M.TTYFileDescription());
        FillModel(s, m.fileDescription);
        return m;
    }

    internal static TTYFileDescription? Load(ModelLoader l, M.TTYFileDescription? m) => l.Obj(m, m =>
    {
        var fd = new TTYFileDescription(HostInode.Load(l, m.fileDescription.inode)!);
        fd.AddFromModel(l, m.fileDescription);
        return fd;
    }, (fd, m) => fd.FillFromModel(l, m.fileDescription));
}

/// <summary>Interface dispatch of the host file models.</summary>
internal static class HostModels
{
    internal static object? Model(ModelSaver s, object live) => live switch
    {
        HostFilesystem f => f.ToModel(s),
        HostInode i => i.ToModel(s),
        TTYFileDescription fd => fd.ToTtyModel(s),
        HostFileDescription fd => fd.ToModel(s),
        FilesystemType => s.IfaceByValue(live),
        _ => null,
    };

    internal static object? Live(ModelLoader l, object m) => m switch
    {
        M.Filesystem f => HostFilesystem.Load(l, f),
        M.Inode i => HostInode.Load(l, i),
        M.FileDescription fd => HostFileDescription.Load(l, fd),
        M.TTYFileDescription fd => TTYFileDescription.Load(l, fd),
        _ => null,
    };
}
