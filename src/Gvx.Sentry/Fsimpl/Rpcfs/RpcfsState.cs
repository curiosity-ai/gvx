// The stateify code of pkg/sentry/fsimpl/rpcfs (rpcfs_state_autogen.go): the
// filesystem, its dentries, and its file descriptions convert to the
// generated state model and back. A restored filesystem has no client; its
// CompleteRestore (SaveRestore.cs) attaches the one the restore context
// names, or leaves it detached.

using Gvx.Sentry.StateModel;
using Gvx.Sentry.Vfs;
using Gvx.State;
using L = Gvx.Sentry.StateModel.ModelLoader;
using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Rpcfs;
using MV = Gvx.Sentry.StateModel.Sentry.Vfs;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Fsimpl.Rpcfs;

/// <summary>The interface dispatch of the rpcfs models (ModelDispatch and ModelLoad).</summary>
internal static class RpcfsModels
{
    /// <summary>The model of a live rpcfs object that a Go interface holds, or null.</summary>
    internal static object? Model(ModelSaver s, object live) => live switch
    {
        RpcfsFilesystem f => f.ToModel(s),
        RpcfsDentry d => d.ToModel(s),
        RegularFD fd => fd.ToModel(s),
        DirFD fd => fd.ToModel(s),
        // Go holds the filesystem type by value.
        FilesystemType => s.IfaceByValue(live),
        _ => null,
    };

    /// <summary>The live object of an rpcfs model that a Go interface holds, or null.</summary>
    internal static object? Live(ModelLoader l, object m) => m switch
    {
        M.Filesystem f => RpcfsFilesystem.Load(l, f),
        M.Dentry d => RpcfsDentry.Load(l, d),
        M.RegularFD fd => RegularFD.Load(l, fd),
        M.DirFD fd => DirFD.Load(l, fd),
        _ => null,
    };

    /// <summary>The model of an rpcfs file description's vfs.FileDescription, or null.</summary>
    internal static MV.FileDescription? VfsfdModel(ModelSaver s, FileDescriptionImpl impl) => impl switch
    {
        RegularFD fd => fd.ToModel(s).fileDescription.vfsfd,
        DirFD fd => fd.ToModel(s).fileDescription.vfsfd,
        _ => null,
    };

    internal static void FillFD(ModelSaver s, M.FileDescription m, FileDescription vfsfd, FileLocks? locks, RpcfsDentry d)
    {
        vfsfd.FillModel(s, m.vfsfd);
        m.LockFD = new MV.LockFD { locks = locks?.ToModel(s) };
        m.dentry = d.ToModel(s);
    }
}

internal sealed partial class RpcfsFilesystem
{
    // A restored filesystem: detached until CompleteRestore attaches a client.
    private RpcfsFilesystem(string target, string label, bool readOnly, bool singleFile, uint devMinor, long maxChunk)
    {
        Target = target;
        Label = label;
        ReadOnly = readOnly;
        SingleFile = singleFile;
        DevMinor = devMinor;
        _maxChunk = maxChunk;
    }

    internal M.Filesystem ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Filesystem m))
        {
            return m;
        }
        m = s.Add(this, new M.Filesystem());
        Vfsfs.FillModel(s, m.vfsfs);
        lock (ClientMu)
        {
            m.target = S.S(Target);
            m.label = S.S(Label);
            m.maxChunk = _maxChunk;
        }
        m.readOnly = ReadOnly;
        m.singleFile = SingleFile;
        m.devMinor = DevMinor;
        m.root = Root?.ToModel(s);
        lock (_watchMu)
        {
            m.watched = [];
            foreach ((RpcfsDentry d, string rel) in _watched)
            {
                m.watched[d.ToModel(s)] = S.S(rel);
            }
        }
        return m;
    }

    internal static RpcfsFilesystem? Load(ModelLoader l, M.Filesystem? m) => l.Obj(m, m =>
    {
        var fs = new RpcfsFilesystem(L.Str(m.target), L.Str(m.label), m.readOnly, m.singleFile, m.devMinor, m.maxChunk);
        l.Add(m.vfsfs, fs.Vfsfs);
        return fs;
    }, (fs, m) =>
    {
        fs.Vfsfs.FromModel(l, m.vfsfs);
        fs.Root = RpcfsDentry.Load(l, m.root);
        if (m.watched is not null)
        {
            foreach ((M.Dentry d, ByteString rel) in m.watched)
            {
                fs._watched[RpcfsDentry.Load(l, d)!] = L.Str(rel);
            }
        }
    });
}

internal sealed partial class RpcfsDentry
{
    internal M.Dentry ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Dentry m))
        {
            return m;
        }
        m = s.Add(this, new M.Dentry());
        Vfsd.FillModel(s, m.vfsd);
        m.refs = S.I64(Refs);
        m.fs = Fs.ToModel(s);
        m.parent = Parent?.ToModel(s);
        m.name = S.S(Name);
        m.dead = Dead;
        if (Children is not null)
        {
            m.children = [];
            foreach ((string name, RpcfsDentry child) in Children)
            {
                m.children[S.S(name)] = child.ToModel(s);
            }
        }
        m.mode = S.U32(Mode);
        m.uid = S.U32(Uid);
        m.gid = S.U32(Gid);
        m.ino = S.U64(Ino);
        m.watches = WatchesSet.ToModel(s);
        m.locks = Locks.ToModel(s);
        return m;
    }

    internal static RpcfsDentry? Load(ModelLoader l, M.Dentry? m) => l.Obj(m, m =>
    {
        var d = new RpcfsDentry(RpcfsFilesystem.Load(l, m.fs)!, null, L.Str(m.name));
        l.Add(m.vfsd, d.Vfsd);
        FileLocks.AddInline(l, m.locks, d.Locks);
        return d;
    }, (d, m) =>
    {
        d.Vfsd.FromModel(l, m.vfsd);
        d.SetRefs(m.refs.value);
        d.Parent = Load(l, m.parent);
        d.Dead = m.dead;
        if (m.children is not null)
        {
            d.Children = new Dictionary<string, RpcfsDentry>(StringComparer.Ordinal);
            foreach ((ByteString name, M.Dentry? child) in m.children)
            {
                d.Children[L.Str(name)] = Load(l, child)!;
            }
        }
        d.Mode = m.mode.value;
        d.Uid = m.uid.value;
        d.Gid = m.gid.value;
        d.Ino = m.ino.value;
        // The dentry holds its watches inline, so the loaded set fills it.
        d.WatchesSet.Ws = Vfs.Watches.Load(l, m.watches)?.Ws;
    });
}

internal sealed partial class RegularFD
{
    internal M.RegularFD ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.RegularFD m))
        {
            return m;
        }
        m = s.Add(this, new M.RegularFD());
        RpcfsModels.FillFD(s, m.fileDescription, Vfsfd, Locks(), _d);
        lock (_mu)
        {
            m.off = _off;
        }
        return m;
    }

    internal static RegularFD? Load(ModelLoader l, M.RegularFD? m) => l.Obj(m, m =>
    {
        var fd = new RegularFD(RpcfsDentry.Load(l, m.fileDescription.dentry)!);
        l.Add(m.fileDescription.vfsfd, fd.Vfsfd);
        return fd;
    }, (fd, m) =>
    {
        fd.Vfsfd.FromModel(l, m.fileDescription.vfsfd);
        fd._off = m.off;
    });
}

internal sealed partial class DirFD
{
    internal M.DirFD ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.DirFD m))
        {
            return m;
        }
        m = s.Add(this, new M.DirFD());
        RpcfsModels.FillFD(s, m.fileDescription, Vfsfd, Locks(), _d);
        lock (_mu)
        {
            m.off = _off;
            if (_entries is not null)
            {
                // Go builds the list with make(len(raw)+2) and appends.
                var a = new MV.Dirent[_entries.Capacity];
                for (int i = 0; i < _entries.Count; i++)
                {
                    Dirent e = _entries[i];
                    a[i] = new MV.Dirent { Name = e.Name, Type = e.Type, Ino = e.Ino, NextOff = e.NextOff };
                }
                m.entries = new GoSlice<MV.Dirent>(a, _entries.Count);
            }
            m.loaded = _loaded;
        }
        return m;
    }

    internal static DirFD? Load(ModelLoader l, M.DirFD? m) => l.Obj(m, m =>
    {
        var fd = new DirFD(RpcfsDentry.Load(l, m.fileDescription.dentry)!);
        l.Add(m.fileDescription.vfsfd, fd.Vfsfd);
        return fd;
    }, (fd, m) =>
    {
        fd.Vfsfd.FromModel(l, m.fileDescription.vfsfd);
        fd._off = m.off;
        if (m.entries.Array is not null)
        {
            var list = new List<Dirent>(m.entries.Array.Length);
            foreach (MV.Dirent e in m.entries.Span)
            {
                list.Add(new Dirent { Name = e.Name, Type = e.Type, Ino = e.Ino, NextOff = e.NextOff });
            }
            fd._entries = list;
        }
        fd._loaded = m.loaded;
    });
}
