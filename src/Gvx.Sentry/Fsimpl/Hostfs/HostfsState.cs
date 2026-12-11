// The stateify code of pkg/sentry/fsimpl/hostfs (hostfs_state_autogen.go and
// the beforeSave and afterLoad methods of directory.go): the filesystem, its
// dentries and inodes, and its file descriptions convert to the generated
// state model and back. A restored filesystem has no workspace until
// CompleteRestore (SaveRestore.cs) attaches the one the restore context
// names. Workspace strings hold one char per byte, so names convert as
// Latin-1.

using System.Text;
using Gvx.Abi;
using Gvx.Sentry.Kernel.Pipe;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.StateModel;
using Gvx.State;
using L = Gvx.Sentry.StateModel.ModelLoader;
using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Hostfs;
using MCheckpoint = Gvx.Sentry.StateModel.Sentry.Checkpoint;
using MTime = Gvx.Sentry.StateModel.Time.Time;
using MV = Gvx.Sentry.StateModel.Sentry.Vfs;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>The interface dispatch of the hostfs models (ModelDispatch and ModelLoad).</summary>
internal static class HostfsModels
{
    /// <summary>The model of a live hostfs object that a Go interface holds, or null.</summary>
    internal static object? Model(ModelSaver s, object live) => live switch
    {
        HostfsFilesystem f => f.ToModel(s),
        HostfsDentry d => d.ToModel(s),
        RegularFD fd => fd.ToModel(s),
        DirFD fd => fd.ToModel(s),
        // Go holds the filesystem type by value.
        FilesystemType => s.IfaceByValue(live),
        _ => null,
    };

    /// <summary>The live object of a hostfs model that a Go interface holds, or null.</summary>
    internal static object? Live(ModelLoader l, object m) => m switch
    {
        M.Filesystem f => HostfsFilesystem.Load(l, f),
        M.Dentry d => HostfsDentry.Load(l, d),
        M.RegularFD fd => RegularFD.Load(l, fd),
        M.DirFD fd => DirFD.Load(l, fd),
        _ => null,
    };

    // A workspace string (one char per byte) as Go string bytes.
    internal static ByteString Str(string? s) => string.IsNullOrEmpty(s) ? default : new ByteString(Encoding.Latin1.GetBytes(s));

    // Go string bytes as a workspace string.
    internal static string Str(ByteString b) => b.IsEmpty ? "" : Encoding.Latin1.GetString(b.Span);

    internal static M.HostID ID(HostID id) => new() { dev = id.Dev, ino = id.Ino };

    internal static HostID ID(M.HostID m) => new(m.dev, m.ino);

    private static M.FileKey Key(FileKey k) => new() { dev = k.Dev, ino = k.Ino, ino2 = k.Ino2, btime = k.Btime };

    private static FileKey Key(M.FileKey m) => new(m.dev, m.ino, m.ino2, m.btime);

    // Go's absolute seconds of the Unix epoch, counted from year 1.
    private const long UnixToInternal = (1969 * 365 + 1969 / 4 - 1969 / 100 + 1969 / 400) * 86400L;

    // A host time as Go's time.Unix gives it (zone Local, which the
    // MarshalBinary form records as its offset; the oracle pins it to UTC).
    private static MTime Time(long ns)
    {
        long sec = Math.DivRem(ns, 1_000_000_000L, out long rem);
        if (rem < 0)
        {
            sec--;
            rem += 1_000_000_000L;
        }
        var b = new byte[15];
        b[0] = 1;
        System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(b.AsSpan(1), sec + UnixToInternal);
        System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(b.AsSpan(9), (int)rem);
        int offMin = (int)(TimeZoneInfo.Local.GetUtcOffset(DateTimeOffset.FromUnixTimeSeconds(Math.Clamp(sec, -62135596800L, 253402300799L))).TotalMinutes);
        System.Buffers.Binary.BinaryPrimitives.WriteInt16BigEndian(b.AsSpan(13), (short)offMin);
        return new MTime { value = new ByteString(b) };
    }

    // The Unix nanoseconds of a saved time.Time; the zero time gives 0.
    private static long Time(MTime m)
    {
        ReadOnlySpan<byte> b = m.value.Span;
        if (b.Length < 15)
        {
            throw new StateException("time.Time: invalid binary form");
        }
        long s = System.Buffers.Binary.BinaryPrimitives.ReadInt64BigEndian(b[1..]);
        int ns = System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(b[9..]);
        return s == 0 && ns == 0 ? 0 : ((s - UnixToInternal) * 1_000_000_000L) + ns;
    }

    internal static M.HostInfo Info(in HostInfo i) => new()
    {
        kind = (byte)i.Kind,
        id = ID(i.Id),
        fid = Key(i.Fid),
        fidOK = i.FidOK,
        size = i.Size,
        blocks = i.Blocks,
        nlink = i.Nlink,
        perm = i.Perm,
        uid = i.Uid,
        gid = i.Gid,
        atime = Time(i.Atime),
        mtime = Time(i.Mtime),
        ctime = Time(i.Ctime),
        btime = Time(i.Btime),
    };

    internal static HostInfo Info(in M.HostInfo m) => new()
    {
        Kind = (HostKind)m.kind,
        Id = ID(m.id),
        Fid = Key(m.fid),
        FidOK = m.fidOK,
        Size = m.size,
        Blocks = m.blocks,
        Nlink = m.nlink,
        Perm = m.perm,
        Uid = m.uid,
        Gid = m.gid,
        Atime = Time(m.atime),
        Mtime = Time(m.mtime),
        Ctime = Time(m.ctime),
        Btime = Time(m.btime),
    };

    private static M.POSIXAttr Attr(in POSIXAttr a)
    {
        var m = new M.POSIXAttr
        {
            Mode = a.Mode,
            UID = a.UID,
            GID = a.GID,
            Symlink = Str(a.Symlink),
            Atime = a.Atime,
            Mtime = a.Mtime,
            Ctime = a.Ctime,
            Rdev = a.Rdev,
        };
        if (a.Xattrs is not null)
        {
            m.Xattrs = [];
            foreach ((string k, byte[] v) in a.Xattrs)
            {
                m.Xattrs[Str(k)] = v;
            }
        }
        return m;
    }

    private static POSIXAttr Attr(in M.POSIXAttr m)
    {
        var a = new POSIXAttr
        {
            Mode = m.Mode,
            UID = m.UID,
            GID = m.GID,
            Symlink = Str(m.Symlink),
            Atime = m.Atime,
            Mtime = m.Mtime,
            Ctime = m.Ctime,
            Rdev = m.Rdev,
        };
        if (m.Xattrs is not null)
        {
            a.Xattrs = new Dictionary<string, byte[]>(StringComparer.Ordinal);
            foreach ((ByteString k, GoSlice<byte> v) in m.Xattrs)
            {
                a.Xattrs[Str(k)] = v.Span.ToArray();
            }
        }
        return a;
    }

    internal static M.Entry Entry(in Entry e) => new()
    {
        attr = Attr(e.Attr),
        info = Info(e.Info),
        @virtual = e.Virtual,
        key = new M.RecKey { kind = (byte)e.Key.Kind, id = Key(e.Key.Id), path = Str(e.Key.Path), name = Str(e.Key.Name) },
    };

    internal static Entry Entry(in M.Entry m) => new()
    {
        Attr = Attr(m.attr),
        Info = Info(m.info),
        Virtual = m.@virtual,
        Key = new RecKey((RecKind)m.key.kind, Key(m.key.id), m.key.path.IsEmpty ? null : Str(m.key.path), m.key.name.IsEmpty ? null : Str(m.key.name)),
    };

    internal static void FillFD(ModelSaver s, M.FileDescription m, Vfs.FileDescription vfsfd, Vfs.FileLocks? locks, HostfsDentry d)
    {
        vfsfd.FillModel(s, m.vfsfd);
        m.LockFD = new MV.LockFD { locks = locks?.ToModel(s) };
        m.dentry = d.ToModel(s);
    }
}

internal sealed partial class HostfsFilesystem
{
    // A restored filesystem; CompleteRestore attaches its workspace.
    private HostfsFilesystem()
    {
        Ws = null!;
    }

    internal M.Filesystem ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Filesystem m))
        {
            return m;
        }
        m = s.Add(this, new M.Filesystem());
        Vfsfs.FillModel(s, m.vfsfs);
        m.ownsWS = OwnsWS;
        m.devMinor = DevMinor;
        m.uniqueID = new MCheckpoint.ResourceID { ContainerName = S.S(UniqueID.ContainerName), Path = S.S(UniqueID.Path) };
        m.singleFile = SingleFileMount;
        m.root = Root?.ToModel(s);
        Mu.Lock();
        try
        {
            m.inodes = [];
            foreach ((HostID id, Inode ino) in _inodes)
            {
                m.inodes[HostfsModels.ID(id)] = ino.ToModel(s);
            }
            m.liveInodes = [];
            foreach (Inode ino in _liveInodes)
            {
                m.liveInodes[ino.ToModel(s)] = default;
            }
            m.dentryCount = _dentryCount;
            m.pruneAt = _pruneAt;
        }
        finally
        {
            Mu.Unlock();
        }
        lock (_openFDsMu)
        {
            m.openFDs = [];
            foreach (RegularFD fd in _openFDs)
            {
                m.openFDs[fd.ToModel(s)] = default;
            }
        }
        return m;
    }

    internal static HostfsFilesystem? Load(ModelLoader l, M.Filesystem? m) => l.Obj(m, m =>
    {
        var fs = new HostfsFilesystem();
        l.Add(m.vfsfs, fs.Vfsfs);
        return fs;
    }, (fs, m) =>
    {
        fs.Vfsfs.FromModel(l, m.vfsfs);
        fs.OwnsWS = m.ownsWS;
        fs.DevMinor = m.devMinor;
        fs.UniqueID = new Checkpoint.ResourceID(L.Str(m.uniqueID.ContainerName), L.Str(m.uniqueID.Path));
        fs.SingleFileMount = m.singleFile;
        fs.Root = HostfsDentry.Load(l, m.root)!;
        if (m.inodes is not null)
        {
            foreach ((M.HostID id, M.Inode? im) in m.inodes)
            {
                fs._inodes[HostfsModels.ID(id)] = Inode.Load(l, im)!;
            }
        }
        if (m.liveInodes is not null)
        {
            foreach (M.Inode im in m.liveInodes.Keys)
            {
                fs._liveInodes.Add(Inode.Load(l, im)!);
            }
        }
        fs._dentryCount = (int)m.dentryCount;
        fs._pruneAt = (int)m.pruneAt;
        if (m.openFDs is not null)
        {
            foreach (M.RegularFD fm in m.openFDs.Keys)
            {
                fs._openFDs.Add(RegularFD.Load(l, fm)!);
            }
        }
    });
}

internal sealed partial class Inode
{
    // A restored inode; CompleteRestore refreshes it from the host.
    private Inode(HostfsFilesystem fs, HostKind kind, VFSPipe? pipe)
    {
        Fs = fs;
        Kind = kind;
        Data = new FileData(this);
        Pipe = pipe;
    }

    internal M.Inode ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Inode m))
        {
            return m;
        }
        m = s.Add(this, new M.Inode());
        m.fs = Fs.ToModel(s);
        lock (_attrMu)
        {
            m.id = HostfsModels.ID(_id);
            m.@virtual = _virtual;
            m.ino = _ino;
            m.cur = HostfsModels.Entry(_cur);
        }
        m.kind = (byte)Kind;
        m.refs = Refs;
        m.locks = Locks.ToModel(s);
        m.watches = Watches.ToModel(s);
        m.writeCount = WriteCount.ToModel();
        m.data = Data.ToModel(s, m);
        m.unlinked = S.B(Unlinked);
        m.tmp = Tmp is { } t ? new M.TmpFile { parent = t.Parent?.ToModel(s), leaf = HostfsModels.Str(t.Leaf), linkable = t.Linkable } : null;
        m.savedRel = HostfsModels.Str(SavedRel);
        m.savedTmpRel = HostfsModels.Str(SavedTmpRel);
        m.special = new M.SpecialState { pipe = Pipe?.ToModel(s), ep = s.Iface(Ep) };
        return m;
    }

    internal static Inode? Load(ModelLoader l, M.Inode? m) => l.Obj(m, m =>
    {
        var ino = new Inode(HostfsFilesystem.Load(l, m.fs)!, (HostKind)m.kind, VFSPipe.Load(l, m.special.pipe));
        Vfs.FileLocks.AddInline(l, m.locks, ino.Locks);
        return ino;
    }, (ino, m) =>
    {
        ino._id = HostfsModels.ID(m.id);
        ino._virtual = m.@virtual;
        ino._ino = m.ino;
        ino._cur = HostfsModels.Entry(m.cur);
        ino.Refs = (int)m.refs;
        // The inode holds its watches inline, so the loaded set fills it.
        ino.Watches.Ws = Vfs.Watches.Load(l, m.watches)?.Ws;
        ino.WriteCount.FromModel(m.writeCount);
        ino.Data.FromModel(l, m.data);
        ino.SetUnlinked(L.B(m.unlinked));
        if (m.tmp is { } t)
        {
            ino.Tmp = new TmpFile { Parent = HostfsDentry.Load(l, t.parent), Leaf = HostfsModels.Str(t.leaf), Linkable = t.linkable };
        }
        ino.SavedRel = HostfsModels.Str(m.savedRel);
        ino.SavedTmpRel = HostfsModels.Str(m.savedTmpRel);
        ino.Ep = (IBoundEndpoint?)ModelLoad.Iface(l, m.special.ep);
    });
}

internal sealed partial class FileData
{
    internal M.FileData ToModel(ModelSaver s, M.Inode owner)
    {
        var m = new M.FileData { ino = owner };
        lock (MapsMu)
        {
            // Go saves the set that PrepareSave took (savedMappings), which
            // shares its nodes with the live set.
            m.savedMappings = Mappings.ToModel(s);
        }
        lock (DataMu)
        {
            m.size = _size;
            m.savedWritableMaps = SavedWritableMaps;
            m.src = Src?.ToModel(s);
        }
        return m;
    }

    internal void FromModel(ModelLoader l, M.FileData m)
    {
        Mappings.FromModel(l, m.savedMappings);
        _size = m.size;
        SavedWritableMaps = m.savedWritableMaps;
        Src = HostfsDentry.Load(l, m.src);
    }
}

internal sealed partial class HostfsDentry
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
        m.name = HostfsModels.Str(Name);
        m.relPath = HostfsModels.Str(RelPath);
        m.inode = Inode.ToModel(s);
        if (Children is not null)
        {
            m.children = [];
            foreach ((string name, HostfsDentry child) in Children)
            {
                m.children[HostfsModels.Str(name)] = child.ToModel(s);
            }
        }
        m.dead = Dead;
        return m;
    }

    internal static HostfsDentry? Load(ModelLoader l, M.Dentry? m) => l.Obj(m, m =>
    {
        var d = new HostfsDentry(HostfsFilesystem.Load(l, m.fs)!, null, HostfsModels.Str(m.name), HostfsModels.Str(m.relPath), Hostfs.Inode.Load(l, m.inode)!);
        l.Add(m.vfsd, d.Vfsd);
        return d;
    }, (d, m) =>
    {
        d.Vfsd.FromModel(l, m.vfsd);
        Volatile.Write(ref d._refs, m.refs.value);
        d.Parent = Load(l, m.parent);
        if (m.children is not null)
        {
            d.Children = new Dictionary<string, HostfsDentry>(StringComparer.Ordinal);
            foreach ((ByteString name, M.Dentry? child) in m.children)
            {
                d.Children[HostfsModels.Str(name)] = Load(l, child)!;
            }
        }
        d.Dead = m.dead;
    });
}

internal sealed partial class RegularFD
{
    // A restored description; CompleteRestore reopens its host file.
    private RegularFD(HostfsDentry d, int hostFlags)
    {
        _d = d;
        _hostFlags = hostFlags;
        InitLocks(d.Inode.Locks);
    }

    internal M.RegularFD ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.RegularFD m))
        {
            return m;
        }
        m = s.Add(this, new M.RegularFD());
        HostfsModels.FillFD(s, m.fileDescription, Vfsfd, Locks(), _d);
        m.hostFlags = _hostFlags;
        m.savedRel = HostfsModels.Str(SavedRel);
        lock (_mu)
        {
            m.off = _off;
        }
        m.dirSynced = Volatile.Read(ref _dirSynced) != 0;
        return m;
    }

    internal static RegularFD? Load(ModelLoader l, M.RegularFD? m) => l.Obj(m, m =>
    {
        var fd = new RegularFD(HostfsDentry.Load(l, m.fileDescription.dentry)!, (int)m.hostFlags);
        l.Add(m.fileDescription.vfsfd, fd.Vfsfd);
        return fd;
    }, (fd, m) =>
    {
        fd.Vfsfd.FromModel(l, m.fileDescription.vfsfd);
        fd.SavedRel = HostfsModels.Str(m.savedRel);
        fd._off = m.off;
        fd._dirSynced = m.dirSynced ? 1 : 0;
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
        HostfsModels.FillFD(s, m.fileDescription, Vfsfd, Locks(), _d);
        // Go: beforeSave.
        _ = _cursor.SeekDir(0, Linux.SEEK_CUR, out long off);
        m.savedCursorOff = off;
        return m;
    }

    internal static DirFD? Load(ModelLoader l, M.DirFD? m) => l.Obj(m, m =>
    {
        var fd = new DirFD(HostfsDentry.Load(l, m.fileDescription.dentry)!);
        l.Add(m.fileDescription.vfsfd, fd.Vfsfd);
        return fd;
    }, (fd, m) =>
    {
        fd.Vfsfd.FromModel(l, m.fileDescription.vfsfd);
        // Go: afterLoad.
        if (m.savedCursorOff > 0)
        {
            _ = fd._cursor.SeekDir(m.savedCursorOff, Linux.SEEK_SET, out _);
        }
    });
}
