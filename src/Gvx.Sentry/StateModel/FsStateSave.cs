// The save side of the stateify code of kernfs, nsfs, mqfs, pipefs,
// sockfs, vfs's anonymous filesystem, and tmpfs: live objects to the state
// model. Go embeds structs where the port uses inheritance, so a live
// object's model often holds the models of its base classes inline.

using Gvx.Sentry.StateModel;
using Gvx.State;
using MV = Gvx.Sentry.StateModel.Sentry.Vfs;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Fsimpl.Kernfs
{
    using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Kernfs;

    public abstract partial class Inode
    {
        /// <summary>The kernfs.InodeAttrs of this inode.</summary>
        internal M.InodeAttrs AttrsModel() => new()
        {
            devMajor = _devMajor,
            devMinor = _devMinor,
            ino = S.U64(Volatile.Read(ref _ino)),
            mode = S.U32(Volatile.Read(ref _mode)),
            uid = S.U32(Volatile.Read(ref _uid)),
            gid = S.U32(Volatile.Read(ref _gid)),
            nlink = S.U32(Volatile.Read(ref _nlink)),
            blockSize = S.U32(Volatile.Read(ref _blockSize)),
            atime = S.I64(Volatile.Read(ref _atime)),
            mtime = S.I64(Volatile.Read(ref _mtime)),
            ctime = S.I64(Volatile.Read(ref _ctime)),
        };

        /// <summary>The kernfs.InodeWatches of this inode.</summary>
        internal M.InodeWatches WatchesModel(ModelSaver s) =>
            new() { watches = _watches?.ToModel(s) ?? default };
    }

    public abstract partial class OrderedChildrenInode
    {
        /// <summary>The kernfs.OrderedChildren of this inode.</summary>
        internal M.OrderedChildren ChildrenModel(ModelSaver s) => Children.ToModel(s);
    }

    public sealed partial class OrderedChildren
    {
        /// <summary>The model, which the model of the inode holds inline; directory FDs point to it.</summary>
        internal M.OrderedChildren ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.OrderedChildren m))
            {
                return m;
            }
            m = s.Add(this, new M.OrderedChildren { writable = _writable });
            m.order = new M.SlotList { head = _head?.ToModel(s), tail = _tail?.ToModel(s) };
            if (_set is not null)
            {
                m.set = [];
                foreach ((ByteString name, Slot slot) in _set)
                {
                    m.set[name] = slot.ToModel(s);
                }
            }
            return m;
        }
    }

    internal sealed partial class Slot
    {
        internal M.Slot ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.Slot m))
            {
                return m;
            }
            m = s.Add(this, new M.Slot());
            m.name = Name;
            m.inode = s.Iface(Inode);
            m.@static = Static;
            m.slotEntry = new M.SlotEntry { next = Next?.ToModel(s), prev = Prev?.ToModel(s) };
            return m;
        }
    }

    public partial class DynamicBytesFile
    {
        /// <summary>The kernfs.DynamicBytesFile that the model of a derived file holds inline.</summary>
        internal M.DynamicBytesFile DynamicBytesFileModel(ModelSaver s, M.DynamicBytesFile m)
        {
            m.InodeAttrs = AttrsModel();
            m.InodeWatches = WatchesModel(s);
            m.locks = _locks.ToModel(s);
            m.data = s.Iface(_data);
            m.dataSourceProvider = s.Iface(_dataSourceProvider);
            return m;
        }
    }

    public sealed partial class Dentry
    {
        internal M.Dentry ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.Dentry m))
            {
                return m;
            }
            m = s.Add(this, new M.Dentry());
            _vfsd.FillModel(s, m.vfsd);
            m.refs = S.I64(Interlocked.Read(ref RefsField));
            m.fs = s.KernfsFilesystemModel(Fs);
            m.flags = S.U32(Volatile.Read(ref _flags));
            m.parent = _parent?.ToModel(s);
            m.name = Name;
            m.cached = Cached;
            m.dentryEntry = new M.DentryEntry { next = LruNext?.ToModel(s), prev = LruPrev?.ToModel(s) };
            if (Children is not null)
            {
                m.children = [];
                foreach ((ByteString name, Dentry child) in Children)
                {
                    m.children[name] = child.ToModel(s);
                }
            }
            m.inode = s.Iface(_inode);
            m.deleted = S.U32(Volatile.Read(ref _deleted));
            return m;
        }
    }

    public abstract partial class Filesystem
    {
        /// <summary>Fills m, the kernfs.Filesystem that the model of the derived filesystem holds inline.</summary>
        internal void FillKernfsModel(ModelSaver s, M.Filesystem m)
        {
            _vfsfs.FillModel(s, m.vfsfs);
            lock (_deferredDecRefsMu)
            {
                if (_deferredDecRefs.Count > 0)
                {
                    throw new StateException("kernfs has deferred reference drops; the port cannot save them");
                }
                // Go keeps an empty, non-nil slice after the first drop.
                m.deferredDecRefs = _deferredDecRefsUsed ? new GoSlice<object?>(new object?[1], 0) : default;
            }
            m.nextInoMinusOne = S.U64(Volatile.Read(ref _nextInoMinusOne));
            m.cachedDentries = new M.DentryList { head = CachedDentries.Front()?.ToModel(s), tail = CachedDentries.Back()?.ToModel(s) };
            m.cachedDentriesLen = CachedDentriesLen;
            m.MaxCachedDentries = MaxCachedDentries;
            m.NoNegativeDentries = NoNegativeDentries;
            m.root = _root?.ToModel(s);
        }
    }
}

namespace Gvx.Sentry.Fsimpl.Nsfs
{
    using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Nsfs;

    internal sealed partial class NsfsFilesystem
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
    }

    public sealed partial class Inode
    {
        internal M.Inode ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.Inode m))
            {
                return m;
            }
            m = s.Add(this, new M.Inode());
            m.InodeAttrs = AttrsModel();
            m.InodeWatches = WatchesModel(s);
            m.inodeRefs = new M.InodeRefs { refCount = S.I64(_refs.ReadRefs()) };
            m.locks = Locks.ToModel(s);
            m.@namespace = s.Iface(_namespace);
            m.mnt = _mnt.ToModel(s);
            return m;
        }
    }
}

namespace Gvx.Sentry.Fsimpl.Mqfs
{
    using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Mqfs;

    internal sealed partial class MqFilesystem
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
    }

    public sealed partial class FilesystemType
    {
        internal M.FilesystemType ToModel(ModelSaver s) =>
            s.TryGet(this, out M.FilesystemType m) ? m : s.Add(this, new M.FilesystemType());
    }

    public sealed partial class RegistryImpl
    {
        internal M.RegistryImpl ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.RegistryImpl m))
            {
                return m;
            }
            m = s.Add(this, new M.RegistryImpl());
            m.root = Root.ToModel(s);
            m.fs = Fs.ToModel(s);
            m.mount = _mount.ToModel(s);
            return m;
        }
    }

    internal sealed partial class RootInode
    {
        internal M.RootInode ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.RootInode m))
            {
                return m;
            }
            m = s.Add(this, new M.RootInode());
            m.rootInodeRefs = new M.RootInodeRefs { refCount = S.I64(_refs.ReadRefs()) };
            m.InodeAttrs = AttrsModel();
            m.InodeWatches = WatchesModel(s);
            m.OrderedChildren = ChildrenModel(s);
            m.locks = _locks.ToModel(s);
            return m;
        }
    }
}

namespace Gvx.Sentry.Fsimpl.Pipefs
{
    using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Pipefs;

    internal sealed partial class PipefsFilesystem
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
    }
}

namespace Gvx.Sentry.Fsimpl.Sockfs
{
    using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Sockfs;

    internal sealed partial class SockfsFilesystem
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
    }
}

namespace Gvx.Sentry.Vfs
{
    internal sealed partial class AnonFilesystem
    {
        internal MV.AnonFilesystem ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out MV.AnonFilesystem m))
            {
                return m;
            }
            m = s.Add(this, new MV.AnonFilesystem());
            Vfsfs.FillModel(s, m.vfsfs);
            m.devMinor = devMinor;
            return m;
        }
    }
}

namespace Gvx.Sentry.Fsimpl.Tmpfs
{
    using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Tmpfs;

    public sealed partial class FilesystemType
    {
        internal M.FilesystemType ToModel(ModelSaver s) =>
            s.TryGet(this, out M.FilesystemType m) ? m : s.Add(this, new M.FilesystemType());
    }

    internal sealed partial class Filesystem : Vfs.IFilesystemImplPrepareSave
    {
        /// <summary>Registers a private MemoryFile in the save's CtxMemoryFileMap (Go: PrepareSave).</summary>
        public void PrepareSave(IContext ctx)
        {
            Checkpoint.ResourceID resourceID = Mf.ResourceID();
            if (!resourceID.Ok())
            {
                return;
            }
            Dictionary<Checkpoint.ResourceID, Pgalloc.MemoryFile> mfmap = Pgalloc.MemoryFile.MemoryFileMapFromContext(ctx)
                ?? throw new StateException("CtxMemoryFileMap was not provided");
            if (!mfmap.TryAdd(resourceID, Mf))
            {
                throw new StateException($"memory file for {GoText.Quote(resourceID.ToString())} already exists in CtxMemoryFileMap");
            }
        }

        internal M.Filesystem ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.Filesystem m))
            {
                return m;
            }
            m = s.Add(this, new M.Filesystem());
            Vfsfs.FillModel(s, m.vfsfs);
            // saveMf: the main MemoryFile has the empty resource ID.
            Checkpoint.ResourceID rid = Mf.ResourceID();
            m.mf = new StateModel.Sentry.Checkpoint.ResourceID { ContainerName = S.S(rid.ContainerName), Path = S.S(rid.Path) };
            m.clock = s.Iface(Clock);
            m.devMinor = DevMinor;
            m.mopts = S.S(_mopts);
            m.usage = (long)Usage;
            m.huge = Huge;
            m.nextInoMinusOne = S.U64(Volatile.Read(ref _nextInoMinusOne));
            m.root = Root.ToModel(s);
            m.maxFilenameLen = MaxFilenameLen;
            m.maxSizeInPages = MaxSizeInPages;
            m.maxInodes = MaxInodes;
            m.pagesUsed = S.U64(Volatile.Read(ref _pagesUsed));
            m.inodesUsed = S.U64(Volatile.Read(ref _inodesUsed));
            m.allowXattrPrefix = S.Set(_allowXattrPrefix, p => S.S(p));
            m.tarNanosecondTimestamps = TarNanosecondTimestamps;
            m.ovlWhiteout = OvlWhiteout?.ToModel(s);
            return m;
        }
    }

    internal sealed partial class Dentry
    {
        /// <summary>The model: a directory's own dentry is inline in the directory's model.</summary>
        internal M.Dentry ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.Dentry m))
            {
                return m;
            }
            if (Inode is Directory dir && ReferenceEquals(dir.Dentry, this))
            {
                dir.ToModel(s);
                return s.TryGet(this, out m) ? m : throw new StateException("tmpfs directory dentry");
            }
            return FillModel(s, s.Add(this, new M.Dentry()));
        }

        internal M.Dentry FillModel(ModelSaver s, M.Dentry m)
        {
            Vfsd.FillModel(s, m.vfsd);
            m.parent = _parent?.ToModel(s);
            m.name = Name;
            m.dentryEntry = new M.DentryEntry { next = ListNext?.ToModel(s), prev = ListPrev?.ToModel(s) };
            m.inode = Inode?.InodeModel(s);
            return m;
        }
    }

    internal abstract partial class Inode
    {
        /// <summary>The model of the inode: the inode field of its implementation's model.</summary>
        internal M.Inode InodeModel(ModelSaver s)
        {
            if (s.TryGetBase(this, out M.Inode m))
            {
                return m;
            }
            return this switch
            {
                RegularFile f => f.ToModel(s).inode,
                Directory d => d.ToModel(s).inode,
                SocketFile f => f.ToModel(s).inode,
                Symlink f => f.ToModel(s).inode,
                DeviceFile f => f.ToModel(s).inode,
                NamedPipe f => f.ToModel(s).inode,
                _ => throw new StateException($"tmpfs {GetType().Name} inodes are not saved by the port"),
            };
        }

        /// <summary>Fills m, the tmpfs.inode that the model of the implementation holds inline.</summary>
        internal void FillInodeModel(ModelSaver s, M.Inode m, object impl)
        {
            s.AddBase(this, m);
            m.fs = Fs.ToModel(s);
            m.refs = new M.InodeRefs { refCount = S.I64(_refs.ReadRefs()) };
            m.xattrs = Xattrs.ToModel();
            m.mode = S.U32(Volatile.Read(ref _mode));
            if (_accessACL is not null || _defaultACL is not null)
            {
                throw new StateException("POSIX ACLs are not saved by the port");
            }
            m.nlink = S.U32(Volatile.Read(ref _nlink));
            m.uid = S.U32(Volatile.Read(ref _uid));
            m.gid = S.U32(Volatile.Read(ref _gid));
            m.ino = Ino;
            m.atime = S.I64(Volatile.Read(ref _atime));
            m.btime = S.I64(Volatile.Read(ref _btime));
            m.ctime = S.I64(Volatile.Read(ref _ctime));
            m.mtime = S.I64(Volatile.Read(ref _mtime));
            m.locks = Locks.ToModel(s);
            m.writeCount = WriteCountObj.ToModel();
            m.watches = _watches?.ToModel(s) ?? default;
            m.impl = impl;
        }
    }

    internal sealed partial class RegularFile
    {
        internal M.RegularFile ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.RegularFile m))
            {
                return m;
            }
            m = s.Add(this, new M.RegularFile());
            FillInodeModel(s, m.inode, m);
            m.memoryUsageKind = (long)MemoryUsageKind;
            m.mappings = Mappings.ToModel(s);
            m.writableMappingPages = WritableMappingPages;
            m.data = Data.ToModel();
            m.seals = Seals;
            m.initiallyUnlinked = InitiallyUnlinked;
            m.memfd = Memfd;
            m.huge = Huge;
            m.size = S.U64(Volatile.Read(ref _size));
            return m;
        }
    }

    internal sealed partial class SocketFile
    {
        internal M.SocketFile ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.SocketFile m))
            {
                return m;
            }
            m = s.Add(this, new M.SocketFile());
            FillInodeModel(s, m.inode, m);
            m.ep = s.Iface(Ep);
            return m;
        }
    }

    internal sealed partial class Symlink
    {
        internal M.Symlink ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.Symlink m))
            {
                return m;
            }
            m = s.Add(this, new M.Symlink());
            FillInodeModel(s, m.inode, m);
            m.target = Target;
            return m;
        }
    }

    internal sealed partial class DeviceFile
    {
        internal M.DeviceFile ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.DeviceFile m))
            {
                return m;
            }
            m = s.Add(this, new M.DeviceFile());
            FillInodeModel(s, m.inode, m);
            m.kind = (uint)Kind;
            m.major = Major;
            m.minor = Minor;
            return m;
        }
    }

    internal sealed partial class Directory
    {
        internal M.Directory ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.Directory m))
            {
                return m;
            }
            m = s.Add(this, new M.Directory());
            s.Add(Dentry, m.dentry);
            FillInodeModel(s, m.inode, m);
            Dentry.FillModel(s, m.dentry);
            if (ChildMap is not null)
            {
                m.childMap = [];
                foreach ((ByteString name, Dentry child) in ChildMap)
                {
                    m.childMap[name] = child.ToModel(s);
                }
            }
            m.numChildren = S.I64(Interlocked.Read(ref _numChildren));
            m.childList = new M.DentryList { head = _head?.ToModel(s), tail = _tail?.ToModel(s) };
            return m;
        }
    }

    internal abstract partial class TmpfsFD
    {
        /// <summary>Fills m, the tmpfs.fileDescription that the model of the implementation holds inline.</summary>
        internal void FillFdModel(ModelSaver s, M.FileDescription m)
        {
            Vfsfd.FillModel(s, m.vfsfd);
            m.LockFD = new MV.LockFD { locks = Locks()?.ToModel(s) };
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
            m.off = Interlocked.Read(ref _off);
            return m;
        }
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
            lock (((Directory)Inode).IterMu)
            {
                m.iter = _iter?.ToModel(s);
                m.off = _off;
            }
            return m;
        }
    }
}
