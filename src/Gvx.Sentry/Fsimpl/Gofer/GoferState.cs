// The stateify code of pkg/sentry/fsimpl/gofer (gofer_state_autogen.go and
// the afterLoad, saveParent, and loadParent methods of save_restore.go): the
// filesystem, its dentries, inodes, and file descriptions convert to the
// generated state model and back. A restored filesystem has no client and
// its inodes have no control FDs until CompleteRestore (SaveRestore.cs).
//
// Go embeds the inode in lisafsInode and directfsInode and points dentries
// at the embedded struct; the port subclasses Inode, so the model of a
// LisafsInode is a lisafsInode whose inline inode is what dentries point to.
// Go links dentries and special file FDs into intrusive lists; the port
// uses LinkedList nodes, which save as Go's list elements.

using Gvx.Errors;
using Gvx.Sentry.Kernel.Pipe;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.StateModel;
using Gvx.State;
using L = Gvx.Sentry.StateModel.ModelLoader;
using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Gofer;
using MC = Gvx.Sentry.StateModel.Sentry.Checkpoint;
using MV = Gvx.Sentry.StateModel.Sentry.Vfs;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Fsimpl.Gofer;

/// <summary>The interface dispatch of the gofer models (ModelDispatch and ModelLoad).</summary>
internal static class GoferModels
{
    /// <summary>The model of a live gofer object that a Go interface holds, or null.</summary>
    internal static object? Model(ModelSaver s, object live) => live switch
    {
        Filesystem f => f.ToModel(s),
        Dentry d => d.ToModel(s),
        RegularFileFD fd => fd.ToModel(s),
        DirectoryFD fd => fd.ToModel(s),
        SpecialFileFD fd => fd.ToModel(s),
        GoferEndpoint ep => ep.ToModel(s),
        FilesystemType => s.TryGet(live, out M.FilesystemType t) ? t : s.Add(live, new M.FilesystemType()),
        _ => null,
    };

    /// <summary>The live object of a gofer model that a Go interface holds, or null.</summary>
    internal static object? Live(ModelLoader l, object m) => m switch
    {
        M.Filesystem f => Filesystem.Load(l, f),
        M.Dentry d => Dentry.Load(l, d),
        M.RegularFileFD fd => RegularFileFD.Load(l, fd),
        M.DirectoryFD fd => DirectoryFD.Load(l, fd),
        M.SpecialFileFD fd => SpecialFileFD.Load(l, fd),
        M.Endpoint ep => GoferEndpoint.Load(l, ep),
        M.FilesystemType t => l.Obj(t, _ => new FilesystemType(), static (_, _) => { }),
        _ => null,
    };

    // The model of a dentry list: Go's list heads point to elements inside
    // the dentries (cacheEntry or syncableListEntry).
    internal static M.DentryList ListModel(ModelSaver s, LinkedList<Dentry> list, bool cache)
    {
        LinkedListNode<Dentry>? first = list.First;
        LinkedListNode<Dentry>? last = list.Last;
        return new M.DentryList
        {
            head = first is null ? null : Elem(first.Value.ToModel(s), cache),
            tail = last is null ? null : Elem(last.Value.ToModel(s), cache),
        };
    }

    internal static M.DentryListElem Elem(M.Dentry d, bool cache) => cache ? d.cacheEntry : d.syncableListEntry;

    // Fills the element of d in a list from its node's neighbours.
    internal static void FillElem(ModelSaver s, M.DentryListElem e, M.Dentry d, LinkedListNode<Dentry> node, bool cache)
    {
        e.d = d;
        if (node.List is null)
        {
            return;
        }
        e.dentryEntry = new M.DentryEntry
        {
            next = node.Next is null ? null : Elem(node.Next.Value.ToModel(s), cache),
            prev = node.Previous is null ? null : Elem(node.Previous.Value.ToModel(s), cache),
        };
    }

    // Rebuilds a dentry list from its head element.
    internal static void LoadList(ModelLoader l, M.DentryList m, LinkedList<Dentry> list, bool cache)
    {
        for (M.DentryListElem? e = m.head; e is not null; e = e.dentryEntry.next)
        {
            Dentry d = Dentry.Load(l, e.d)!;
            list.AddLast(cache ? d.CacheEntry : d.SyncableListEntry);
        }
    }
}

public sealed partial class FilesystemType;

internal sealed partial class Filesystem
{
    internal M.Filesystem ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Filesystem m))
        {
            return m;
        }
        m = s.Add(this, new M.Filesystem());
        Vfsfs.FillModel(s, m.vfsfs);
        FilesystemOptions o = Opts;
        m.opts = new M.FilesystemOptions
        {
            fd = o.Fd,
            aname = S.S(o.Aname),
            interop = (uint)o.Interop,
            dfltuid = o.Dfltuid.Value,
            dfltgid = o.Dfltgid.Value,
            dcache = o.Dcache,
            forcePageCache = o.ForcePageCache,
            limitHostFDTranslation = o.LimitHostFDTranslation,
            overlayfsStaleRead = o.OverlayfsStaleRead,
            regularFilesUseSpecialFileFD = o.RegularFilesUseSpecialFileFD,
            disableFifoOpen = o.DisableFifoOpen,
            charDevicePolicy = (long)o.CharDevicePolicy,
            virtualInodeNumbers = o.VirtualInodeNumbers,
            directfs = new M.DirectfsOpts { enabled = o.DirectfsEnabled },
        };
        m.iopts = new M.InternalFilesystemOptions
        {
            UniqueID = new MC.ResourceID { ContainerName = S.S(Iopts.UniqueID.ContainerName), Path = S.S(Iopts.UniqueID.Path) },
            LeakConnection = Iopts.LeakConnection,
            OpenSocketsByConnecting = Iopts.OpenSocketsByConnecting,
        };
        m.clock = s.Iface(Clock);
        m.devMinor = DevMinor;
        m.root = Root.ToModel(s);
        m.dentryCache = DentryCache.ToModel(s);
        lock (SyncMu)
        {
            m.syncableDentries = GoferModels.ListModel(s, SyncableDentries, cache: false);
            LinkedListNode<SpecialFileFD>? first = SpecialFileFDs.First;
            LinkedListNode<SpecialFileFD>? last = SpecialFileFDs.Last;
            m.specialFileFDs = new M.SpecialFDList { head = first?.Value.ToModel(s), tail = last?.Value.ToModel(s) };
        }
        DevMu.RLock();
        m.devMinorByHostDev = new Dictionary<ulong, uint>(DevMinorByHostDev);
        DevMu.RUnlock();
        m.lastIno = S.U64(Volatile.Read(ref _lastIno));
        if (SavedDentryRW is not null)
        {
            m.savedDentryRW = [];
            foreach ((Dentry d, (bool read, bool write)) in SavedDentryRW)
            {
                m.savedDentryRW[d.ToModel(s)] = new M.SavedDentryRW { read = read, write = write };
            }
        }
        m.savedDeletedOpenDentries = S.Set(SavedDeletedOpenDentries, d => d.ToModel(s));
        m.released = S.I32(Volatile.Read(ref Released));
        return m;
    }

    internal static Filesystem? Load(ModelLoader l, M.Filesystem? m) => l.Obj(m, m =>
    {
        M.FilesystemOptions o = m.opts;
        var opts = new FilesystemOptions
        {
            Fd = (int)o.fd,
            Aname = L.Str(o.aname),
            Interop = (InteropMode)o.interop,
            Dfltuid = new global::Gvx.Sentry.Kernel.Auth.KUID(o.dfltuid),
            Dfltgid = new global::Gvx.Sentry.Kernel.Auth.KGID(o.dfltgid),
            Dcache = o.dcache,
            ForcePageCache = o.forcePageCache,
            LimitHostFDTranslation = o.limitHostFDTranslation,
            OverlayfsStaleRead = o.overlayfsStaleRead,
            RegularFilesUseSpecialFileFD = o.regularFilesUseSpecialFileFD,
            DisableFifoOpen = o.disableFifoOpen,
            CharDevicePolicy = (CharDevicePolicy)o.charDevicePolicy,
            VirtualInodeNumbers = o.virtualInodeNumbers,
            DirectfsEnabled = o.directfs.enabled,
        };
        var iopts = new InternalFilesystemOptions
        {
            UniqueID = new global::Gvx.Sentry.Checkpoint.ResourceID(L.Str(m.iopts.UniqueID.ContainerName), L.Str(m.iopts.UniqueID.Path)),
            LeakConnection = m.iopts.LeakConnection,
            OpenSocketsByConnecting = m.iopts.OpenSocketsByConnecting,
        };
        // Go: afterLoad sets mf from the context.
        var fs = new Filesystem(global::Gvx.Sentry.Pgalloc.MemoryFile.FromContext(l.Ctx)!, opts, iopts, global::Gvx.Sentry.Ktime.KtimeLoad.ClockFromModel(l, m.clock), m.devMinor);
        l.Add(m.vfsfs, fs.Vfsfs);
        return fs;
    }, (fs, m) =>
    {
        fs.Vfsfs.FromModel(l, m.vfsfs);
        fs.Root = Dentry.Load(l, m.root)!;
        fs.DentryCache = DentryCache.Load(l, m.dentryCache)!;
        GoferModels.LoadList(l, m.syncableDentries, fs.SyncableDentries, cache: false);
        for (M.SpecialFileFD? e = m.specialFileFDs.head; e is not null; e = e.specialFDEntry.next)
        {
            fs.SpecialFileFDs.AddLast(SpecialFileFD.Load(l, e)!.Entry);
        }
        if (m.devMinorByHostDev is not null)
        {
            foreach ((ulong dev, uint minor) in m.devMinorByHostDev)
            {
                fs.DevMinorByHostDev[dev] = minor;
            }
        }
        Volatile.Write(ref fs._lastIno, m.lastIno.value);
        if (m.savedDentryRW is not null)
        {
            fs.SavedDentryRW = new(ReferenceEqualityComparer.Instance);
            foreach ((M.Dentry d, M.SavedDentryRW rw) in m.savedDentryRW)
            {
                fs.SavedDentryRW[Dentry.Load(l, d)!] = (rw.read, rw.write);
            }
        }
        if (m.savedDeletedOpenDentries is not null)
        {
            fs.SavedDeletedOpenDentries = new(ReferenceEqualityComparer.Instance);
            foreach (M.Dentry d in m.savedDeletedOpenDentries.Keys)
            {
                fs.SavedDeletedOpenDentries.Add(Dentry.Load(l, d)!);
            }
        }
        Volatile.Write(ref fs.Released, m.released.value);
    });
}

internal sealed partial class DentryCache
{
    internal M.DentryCache ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.DentryCache m))
        {
            return m;
        }
        m = s.Add(this, new M.DentryCache());
        m.isGlobal = IsGlobal;
        lock (Mu)
        {
            m.maxCachedDentries = MaxCachedDentries;
            m.dentries = GoferModels.ListModel(s, Dentries, cache: true);
            m.dentriesLen = DentriesLen;
        }
        return m;
    }

    internal static DentryCache? Load(ModelLoader l, M.DentryCache? m) => l.Obj(m, m => new DentryCache(), (c, m) =>
    {
        c.IsGlobal = m.isGlobal;
        c.MaxCachedDentries = m.maxCachedDentries;
        GoferModels.LoadList(l, m.dentries, c.Dentries, cache: true);
        c.DentriesLen = m.dentriesLen;
    });
}

internal sealed partial class Dentry
{
    internal M.Dentry ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Dentry m))
        {
            return m;
        }
        m = s.Add(this, new M.Dentry());
        // Go: beforeSave.
        if (Vfsd.IsDead() && (Fs.SavedDeletedOpenDentries is null || !Fs.SavedDeletedOpenDentries.Contains(this)))
        {
            throw new InvalidOperationException($"gofer.dentry({GoText.Quote(Fstree.DebugPathname(Fs, this))}).beforeSave: dead dentry is not saved in fs.savedDeletedOpenDentries (deleted={(IsDeleted() ? "true" : "false")}, synthetic={(Inode.IsSynthetic() ? "true" : "false")})");
        }
        Vfsd.FillModel(s, m.vfsd);
        m.refs = S.I64(Volatile.Read(ref Refs));
        m.parent = Parent?.ToModel(s);
        m.name = Name;
        m.inode = Inode.ToModel(s);
        m.deleted = S.U32((uint)Volatile.Read(ref _deleted));
        lock (CachingMu)
        {
            m.cached = Cached;
        }
        GoferModels.FillElem(s, m.cacheEntry, m, CacheEntry, cache: true);
        GoferModels.FillElem(s, m.syncableListEntry, m, SyncableListEntry, cache: false);
        lock (ChildrenMu)
        {
            if (Children is not null)
            {
                m.children = [];
                foreach ((ByteString name, Dentry? child) in Children)
                {
                    m.children[name] = child?.ToModel(s);
                }
            }
            m.syntheticChildren = SyntheticChildren;
        }
        m.forMountpoint = ForMountpoint;
        return m;
    }

    internal static Dentry? Load(ModelLoader l, M.Dentry? m) => l.Obj(m, m =>
    {
        var d = new Dentry(Inode.Load(l, m.inode!));
        l.Add(m.vfsd, d.Vfsd);
        return d;
    }, (d, m) =>
    {
        d.Vfsd.FromModel(l, m.vfsd);
        Volatile.Write(ref d.Refs, m.refs.value);
        d.Parent = Load(l, m.parent);
        d.Name = m.name;
        Volatile.Write(ref d._deleted, (int)m.deleted.value);
        d.Cached = m.cached;
        if (m.children is not null)
        {
            d.Children = new Dictionary<ByteString, Dentry?>(Kernfs.NameComparer.Instance);
            foreach ((ByteString name, M.Dentry? child) in m.children)
            {
                d.Children[name] = Load(l, child);
                if (child is null)
                {
                    d.NegativeChildren++;
                }
            }
        }
        d.SyntheticChildren = (int)m.syntheticChildren;
        d.ForMountpoint = m.forMountpoint;
    });
}

internal partial class Inode
{
    internal M.Inode ToModel(ModelSaver s)
    {
        if (s.TryGetBase(this, out M.Inode m))
        {
            return m;
        }
        object? impl;
        switch (this)
        {
            case LisafsInode li:
                var lm = s.Add(li, new M.LisafsInode());
                m = lm.inode;
                impl = lm;
                break;
            case DirectfsInode di:
                var dm = s.Add(di, new M.DirectfsInode());
                dm.controlFD = di.ControlFD;
                m = dm.inode;
                impl = dm;
                break;
            default:
                m = new M.Inode();
                impl = null;
                break;
        }
        s.AddBase(this, m);
        m.fs = Fs.ToModel(s);
        m.inoKey = new M.InoKey { ino = InoKey.Ino, devMinor = InoKey.DevMinor, devMajor = InoKey.DevMajor };
        m.rdevMajor = RdevMajor;
        m.rdevMinor = RdevMinor;
        m.ino = Ino;
        m.devMinor = DevMinor;
        m.mode = S.U32(Mode);
        m.uid = S.U32(Uid);
        m.gid = S.U32(Gid);
        m.blockSize = S.U32(BlockSize);
        m.atime = S.I64(Atime);
        m.mtime = S.I64(Mtime);
        m.ctime = S.I64(Ctime);
        m.btime = S.I64(Btime);
        m.btimeValid = S.B(BtimeValid);
        m.size = S.U64(Size);
        m.atimeDirty = S.U32(AtimeDirty);
        m.mtimeDirty = S.U32(MtimeDirty);
        m.nlink = S.U32(Nlink);
        lock (MapsMu)
        {
            m.mappings = Mappings.ToModel(s);
        }
        DataMu.RLock();
        try
        {
            m.cache = Cache.ToModel();
            m.dirty = Dirty.ToModel();
            m.savedDeletedData = SavedDeletedData;
            m.haveTarget = HaveTarget;
            m.target = Target;
        }
        finally
        {
            DataMu.RUnlock();
        }
        m.mmapFile = MmapFile.ToModel();
        m.endpoint = s.Iface(Endpoint);
        m.pipe = Pipe?.ToModel(s);
        m.locks = Locks.ToModel(s);
        m.writeCount = WriteCount.ToModel();
        m.watches = Watches.ToModel(s);
        if (LandlockLookup() is not null)
        {
            throw new StateException("Landlock objects of gofer inodes are not saved by the port");
        }
        m.refs = new M.InodeRefs { refCount = S.I64(Volatile.Read(ref _refs)) };
        m.impl = impl;
        return m;
    }

    internal static Inode Load(ModelLoader l, M.Inode m)
    {
        if (l.TryGet(m, out Inode live))
        {
            return live;
        }
        Filesystem fs = Filesystem.Load(l, m.fs)!;
        Inode i = m.impl switch
        {
            M.LisafsInode => new LisafsInode(fs, default),
            // Go: afterLoad sets controlFD to -1.
            M.DirectfsInode => new DirectfsInode(fs, -1),
            null => new Inode(fs),
            _ => throw new StateException($"gofer inode implementation {m.impl.GetType().FullName} is not restored by the port"),
        };
        l.Add(m, i);
        if (m.impl is not null)
        {
            l.Add(m.impl, i);
        }
        Vfs.FileLocks.AddInline(l, m.locks, i.Locks);
        l.Fill(() => i.FillFromModel(l, m));
        return i;
    }

    private void FillFromModel(ModelLoader l, M.Inode m)
    {
        InoKey = new InoKey(m.inoKey.ino, m.inoKey.devMinor, m.inoKey.devMajor);
        RdevMajor = m.rdevMajor;
        RdevMinor = m.rdevMinor;
        Ino = m.ino;
        DevMinor = m.devMinor;
        Mode = m.mode.value;
        Uid = m.uid.value;
        Gid = m.gid.value;
        BlockSize = m.blockSize.value;
        Atime = m.atime.value;
        Mtime = m.mtime.value;
        Ctime = m.ctime.value;
        Btime = m.btime.value;
        BtimeValid = L.B(m.btimeValid);
        Size = m.size.value;
        AtimeDirty = m.atimeDirty.value;
        MtimeDirty = m.mtimeDirty.value;
        Nlink = m.nlink.value;
        Mappings.FromModel(l, m.mappings);
        Cache.FromModel(m.cache);
        Dirty.FromModel(m.dirty);
        SavedDeletedData = m.savedDeletedData.Array is null ? null : m.savedDeletedData.Span.ToArray();
        // Go: afterLoad leaves the host FDs at -1.
        MmapFile.FromModel(m.mmapFile);
        HaveTarget = m.haveTarget;
        Target = m.target;
        Endpoint = (IBoundEndpoint?)ModelLoad.Iface(l, m.endpoint);
        Pipe = VFSPipe.Load(l, m.pipe);
        WriteCount.FromModel(m.writeCount);
        // The inode holds its watches inline, so the loaded set fills it.
        Watches.Ws = Vfs.Watches.Load(l, m.watches)?.Ws;
        Volatile.Write(ref _refs, m.refs.refCount.value);
    }
}

internal abstract partial class GoferFD
{
    // Fills m, the gofer.fileDescription that the model of the implementation holds inline.
    internal void FillFdModel(ModelSaver s, M.FileDescription m)
    {
        Vfsfd.FillModel(s, m.vfsfd);
        m.LockFD = new MV.LockFD { locks = Locks()?.ToModel(s) };
    }

    // Go finds the dentry through the file description's.
    internal static Vfs.FileLocks FdLocks(ModelLoader l, M.FileDescription m)
    {
        var d = (Dentry)ModelLoad.Iface(l, m.vfsfd.vd.dentry!.impl)!;
        return d.Inode.Locks;
    }
}

internal sealed partial class RegularFileFD
{
    internal M.RegularFileFD ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.RegularFileFD m))
        {
            return m;
        }
        m = s.Add(this, new M.RegularFileFD());
        FillFdModel(s, m.fileDescription);
        lock (_mu)
        {
            m.off = _off;
        }
        return m;
    }

    internal static RegularFileFD? Load(ModelLoader l, M.RegularFileFD? m) => l.Obj(m, m =>
    {
        var fd = new RegularFileFD(FdLocks(l, m.fileDescription));
        l.Add(m.fileDescription.vfsfd, fd.Vfsfd);
        return fd;
    }, (fd, m) =>
    {
        fd.Vfsfd.FromModel(l, m.fileDescription.vfsfd);
        fd._off = m.off;
    });
}

internal sealed partial class DirectoryFD
{
    internal M.DirectoryFD ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.DirectoryFD m))
        {
            return m;
        }
        m = s.Add(this, new M.DirectoryFD());
        FillFdModel(s, m.fileDescription);
        lock (_mu)
        {
            m.off = _off;
            if (_dirents is not null)
            {
                var ds = new MV.Dirent[_dirents.Count];
                for (int i = 0; i < ds.Length; i++)
                {
                    Vfs.Dirent d = _dirents[i];
                    ds[i] = new MV.Dirent { Name = d.Name, Type = d.Type, Ino = d.Ino, NextOff = d.NextOff };
                }
                m.dirents = ds;
            }
        }
        return m;
    }

    internal static DirectoryFD? Load(ModelLoader l, M.DirectoryFD? m) => l.Obj(m, m =>
    {
        var fd = new DirectoryFD(FdLocks(l, m.fileDescription));
        l.Add(m.fileDescription.vfsfd, fd.Vfsfd);
        return fd;
    }, (fd, m) =>
    {
        fd.Vfsfd.FromModel(l, m.fileDescription.vfsfd);
        fd._off = m.off;
        if (m.dirents.Array is not null)
        {
            fd._dirents = new List<Vfs.Dirent>(m.dirents.Length);
            foreach (MV.Dirent d in m.dirents.Span)
            {
                fd._dirents.Add(new Vfs.Dirent { Name = d.Name, Type = d.Type, Ino = d.Ino, NextOff = d.NextOff });
            }
        }
    });
}

internal sealed partial class SpecialFileFD
{
    internal M.SpecialFileFD ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.SpecialFileFD m))
        {
            return m;
        }
        m = s.Add(this, new M.SpecialFileFD());
        FillFdModel(s, m.fileDescription);
        m.specialFDEntry = new M.SpecialFDEntry { next = Entry.Next?.Value.ToModel(s), prev = Entry.Previous?.Value.ToModel(s) };
        m.isRegularFile = _isRegularFile;
        m.seekable = _seekable;
        if (!_queue.IsEmpty)
        {
            throw new StateException("waiters of gofer special files are not saved by the port");
        }
        s.Add(_queue, m.queue);
        lock (_mu)
        {
            m.off = _off;
        }
        lock (_bufMu)
        {
            m.haveBuf = S.U32(Volatile.Read(ref _haveBuf));
            m.buf = _buf;
        }
        m.mmapFile = _mmapFile.ToModel();
        return m;
    }

    internal static SpecialFileFD? Load(ModelLoader l, M.SpecialFileFD? m) => l.Obj(m, m =>
    {
        // Go: afterLoad sets the handle's host FD to -1.
        var fd = new SpecialFileFD(Handle.NoHandle, FdLocks(l, m.fileDescription), m.isRegularFile, m.seekable);
        l.Add(m.fileDescription.vfsfd, fd.Vfsfd);
        l.Add(m.queue, fd._queue);
        return fd;
    }, (fd, m) =>
    {
        fd.Vfsfd.FromModel(l, m.fileDescription.vfsfd);
        if (m.queue.list.head is not null)
        {
            throw new StateException("waiters of gofer special files are not restored by the port");
        }
        fd._off = m.off;
        Volatile.Write(ref fd._haveBuf, m.haveBuf.value);
        fd._buf = m.buf.Array is null ? null : m.buf.Span.ToArray();
        fd._mmapFile.FromModel(m.mmapFile);
    });
}

internal sealed partial class GoferEndpoint
{
    internal M.Endpoint ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Endpoint m))
        {
            return m;
        }
        m = s.Add(this, new M.Endpoint());
        m.dentry = _dentry.ToModel(s);
        m.path = _path;
        return m;
    }

    internal static GoferEndpoint? Load(ModelLoader l, M.Endpoint? m) => l.Obj(m, m => new GoferEndpoint(Dentry.Load(l, m.dentry)!, m.path), static (_, _) => { });
}
