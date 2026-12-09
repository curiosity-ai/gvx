// The stateify code of pkg/sentry/fsimpl/ext4lite (ext4lite_state_autogen.go
// and the save and load methods of mmap.go): the filesystem, its dentries
// and inodes, and its file descriptions convert to the generated state
// model and back. A restored filesystem has no volume until
// CompleteRestore (SaveRestore.cs) rebinds its inodes.

using Gvx.Errors;
using Gvx.Sentry.Kernel.Pipe;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.StateModel;
using Gvx.State;
using L = Gvx.Sentry.StateModel.ModelLoader;
using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Ext4lite;
using MV = Gvx.Sentry.StateModel.Sentry.Vfs;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

/// <summary>The interface dispatch of the ext4lite models (ModelDispatch and ModelLoad).</summary>
internal static class Ext4Models
{
    /// <summary>The model of a live ext4lite object that a Go interface holds, or null.</summary>
    internal static object? Model(ModelSaver s, object live) => live switch
    {
        Ext4Filesystem f => f.ToModel(s),
        Ext4Dentry d => d.ToModel(s),
        RegularFD fd => fd.ToModel(s),
        DirFD fd => fd.ToModel(s),
        // Go holds the filesystem type by value.
        FilesystemType => s.IfaceByValue(live),
        _ => null,
    };

    /// <summary>The live object of an ext4lite model that a Go interface holds, or null.</summary>
    internal static object? Live(ModelLoader l, object m) => m switch
    {
        M.Filesystem f => Ext4Filesystem.Load(l, f),
        M.Dentry d => Ext4Dentry.Load(l, d),
        M.RegularFD fd => RegularFD.Load(l, fd),
        M.DirFD fd => DirFD.Load(l, fd),
        _ => null,
    };
}

internal sealed partial class Ext4Filesystem
{
    // A restored filesystem; CompleteRestore binds its volume.
    private Ext4Filesystem(string uniqueID, bool readOnly)
    {
        UniqueID = uniqueID;
        ReadOnly = readOnly;
    }

    internal M.Filesystem ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Filesystem m))
        {
            return m;
        }
        m = s.Add(this, new M.Filesystem());
        Vfsfs.FillModel(s, m.vfsfs);
        m.uniqueID = S.S(UniqueID);
        m.readOnly = ReadOnly;
        m.devSectors = DevSectors;
        VolumeIdentity id = SavedIdentity;
        m.savedIdentity = new M.VolumeIdentity
        {
            uuid = id.Uuid is null ? new byte[16] : (byte[])id.Uuid.Clone(),
            hasJournal = id.HasJournal,
            journalSeq = id.JournalSeq,
            mntCount = id.MntCount,
            wtime = id.Wtime,
            blocksCount = id.BlocksCount,
            freeBlocks = id.FreeBlocks,
            freeInodes = id.FreeInodes,
            lastOrphan = id.LastOrphan,
            clean = id.Clean,
        };
        m.dev = Dev?.ToModel(s);
        m.root = Root?.ToModel(s);
        Mu.Lock();
        try
        {
            m.inodes = [];
            foreach ((uint ino, Ext4Inode i) in Inodes)
            {
                m.inodes[ino] = i.ToModel(s);
            }
            m.dentryCount = DentryCount;
            m.pruneAt = PruneAt;
        }
        finally
        {
            Mu.Unlock();
        }
        return m;
    }

    internal static Ext4Filesystem? Load(ModelLoader l, M.Filesystem? m) => l.Obj(m, m =>
    {
        var fs = new Ext4Filesystem(L.Str(m.uniqueID), m.readOnly);
        l.Add(m.vfsfs, fs.Vfsfs);
        return fs;
    }, (fs, m) =>
    {
        fs.Vfsfs.FromModel(l, m.vfsfs);
        fs.DevSectors = m.devSectors;
        M.VolumeIdentity id = m.savedIdentity;
        fs.SavedIdentity = new VolumeIdentity((byte[])id.uuid.Clone(), id.hasJournal, id.journalSeq, id.mntCount, id.wtime,
            id.blocksCount, id.freeBlocks, id.freeInodes, id.lastOrphan, id.clean);
        fs.Dev = Blockdev.Device.Load(l, m.dev);
        fs.Root = Ext4Dentry.Load(l, m.root)!;
        if (m.inodes is not null)
        {
            foreach ((uint ino, M.Inode? im) in m.inodes)
            {
                fs.Inodes[ino] = Ext4Inode.Load(l, im)!;
            }
        }
        fs.DentryCount = (int)m.dentryCount;
        fs.PruneAt = (int)m.pruneAt;
    });
}

internal sealed partial class Ext4Inode
{
    // A restored inode; CompleteRestore binds its node.
    private Ext4Inode(Ext4Filesystem fs, uint ino, ushort kind, VFSPipe? pipe)
    {
        Fs = fs;
        Ino = ino;
        Kind = kind;
        Data = new FileData(this);
        Pipe = pipe;
        _target = new Lazy<(ByteString, Errno)>(ReadTarget);
    }

    internal M.Inode ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Inode m))
        {
            return m;
        }
        m = s.Add(this, new M.Inode());
        m.fs = Fs.ToModel(s);
        m.ino = Ino;
        m.kind = Kind;
        m.refs = Refs;
        m.tmpLinkable = TmpLinkable;
        m.locks = Locks.ToModel(s);
        m.watches = Watches.ToModel(s);
        m.writeCount = WriteCount.ToModel();
        m.data = Data.ToModel(s, m);
        m.pipe = Pipe?.ToModel(s);
        m.ep = s.Iface(Ep);
        return m;
    }

    internal static Ext4Inode? Load(ModelLoader l, M.Inode? m) => l.Obj(m, m =>
    {
        var ino = new Ext4Inode(Ext4Filesystem.Load(l, m.fs)!, m.ino, m.kind, VFSPipe.Load(l, m.pipe));
        Vfs.FileLocks.AddInline(l, m.locks, ino.Locks);
        return ino;
    }, (ino, m) =>
    {
        ino.Refs = (int)m.refs;
        ino.TmpLinkable = m.tmpLinkable;
        ino.WriteCount.FromModel(m.writeCount);
        // The inode holds its watches inline, so the loaded set fills it.
        ino.Watches.Ws = Vfs.Watches.Load(l, m.watches)?.Ws;
        ino.Data.FromModel(l, m.data);
        ino.Ep = (IBoundEndpoint?)ModelLoad.Iface(l, m.ep);
    });
}

internal sealed partial class FileData
{
    internal M.FileData ToModel(ModelSaver s, M.Inode owner)
    {
        var m = new M.FileData { ino = owner };
        lock (MapsMu)
        {
            m.mappings = Mappings.ToModel(s);
        }
        lock (DataMu)
        {
            m.writableMaps = WritableMaps;
            // Go: saveWbErrErrno.
            m.wbErrErrno = (int)WBErr;
        }
        return m;
    }

    internal void FromModel(ModelLoader l, M.FileData m)
    {
        Mappings.FromModel(l, m.mappings);
        WritableMaps = m.writableMaps;
        WBErr = (Errno)m.wbErrErrno;
        // Go: afterLoad.
        if (!Mappings.IsEmpty() || WritableMaps > 0)
        {
            Chunks = [];
            Active.Store(true);
        }
    }
}

internal sealed partial class Ext4Dentry
{
    internal M.Dentry ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Dentry m))
        {
            return m;
        }
        m = s.Add(this, new M.Dentry());
        Vfsd.FillModel(s, m.vfsd);
        m.refs = S.I64(ReadRefs());
        m.fs = Fs.ToModel(s);
        m.parent = Parent?.ToModel(s);
        m.name = Name;
        m.inode = Inode.ToModel(s);
        if (Children is not null)
        {
            m.children = [];
            foreach ((ByteString name, Ext4Dentry child) in Children)
            {
                m.children[name] = child.ToModel(s);
            }
        }
        m.dead = Dead;
        return m;
    }

    internal static Ext4Dentry? Load(ModelLoader l, M.Dentry? m) => l.Obj(m, m =>
    {
        var d = new Ext4Dentry(Ext4Filesystem.Load(l, m.fs)!, null, m.name, Ext4Inode.Load(l, m.inode)!);
        l.Add(m.vfsd, d.Vfsd);
        return d;
    }, (d, m) =>
    {
        d.Vfsd.FromModel(l, m.vfsd);
        Volatile.Write(ref d._refs, m.refs.value);
        d.Parent = Load(l, m.parent);
        if (m.children is not null)
        {
            d.Children = new Dictionary<ByteString, Ext4Dentry>(Kernfs.NameComparer.Instance);
            foreach ((ByteString name, M.Dentry? child) in m.children)
            {
                d.Children[name] = Load(l, child)!;
            }
        }
        d.Dead = m.dead;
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
        Ext4FdModel.Fill(s, m.fileDescription, Vfsfd, Locks(), _d);
        lock (_mu)
        {
            m.off = _off;
        }
        return m;
    }

    internal static RegularFD? Load(ModelLoader l, M.RegularFD? m) => l.Obj(m, m =>
    {
        var fd = new RegularFD(Ext4FdModel.Dentry(l, m.fileDescription));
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
        Ext4FdModel.Fill(s, m.fileDescription, Vfsfd, Locks(), _d);
        lock (_mu)
        {
            m.pos = _pos;
        }
        return m;
    }

    internal static DirFD? Load(ModelLoader l, M.DirFD? m) => l.Obj(m, m =>
    {
        var fd = new DirFD(Ext4FdModel.Dentry(l, m.fileDescription));
        l.Add(m.fileDescription.vfsfd, fd.Vfsfd);
        return fd;
    }, (fd, m) =>
    {
        fd.Vfsfd.FromModel(l, m.fileDescription.vfsfd);
        fd._pos = m.pos;
    });
}

/// <summary>The ext4lite.fileDescription that the models of the descriptions hold inline.</summary>
internal static class Ext4FdModel
{
    internal static void Fill(ModelSaver s, M.FileDescription m, Vfs.FileDescription vfsfd, Vfs.FileLocks? locks, Ext4Dentry d)
    {
        vfsfd.FillModel(s, m.vfsfd);
        m.LockFD = new MV.LockFD { locks = locks?.ToModel(s) };
        m.dentry = d.ToModel(s);
    }

    // Go finds the dentry through the description's.
    internal static Ext4Dentry Dentry(ModelLoader l, M.FileDescription m) => Ext4Dentry.Load(l, m.dentry)!;
}
