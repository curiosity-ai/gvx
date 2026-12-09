// The load side of the stateify code of kernfs, nsfs, mqfs, pipefs, sockfs,
// vfs's anonymous filesystem, and tmpfs: the state model to live objects.
// Go embeds structs where the port uses inheritance, so a model often
// holds the models of a live object's base classes inline; a live object
// registers those inline models when it is created.

using Gvx.Sentry.StateModel;
using Gvx.State;
using L = Gvx.Sentry.StateModel.ModelLoader;
using MV = Gvx.Sentry.StateModel.Sentry.Vfs;

namespace Gvx.Sentry.Fsimpl.Kernfs
{
    using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Kernfs;

    public abstract partial class Inode
    {
        /// <summary>Loads the kernfs.InodeAttrs of this inode.</summary>
        internal void AttrsFromModel(M.InodeAttrs a)
        {
            _devMajor = a.devMajor;
            _devMinor = a.devMinor;
            Volatile.Write(ref _ino, a.ino.value);
            Volatile.Write(ref _mode, a.mode.value);
            Volatile.Write(ref _uid, a.uid.value);
            Volatile.Write(ref _gid, a.gid.value);
            Volatile.Write(ref _nlink, a.nlink.value);
            Volatile.Write(ref _blockSize, a.blockSize.value);
            Volatile.Write(ref _atime, a.atime.value);
            Volatile.Write(ref _mtime, a.mtime.value);
            Volatile.Write(ref _ctime, a.ctime.value);
        }

        /// <summary>Loads the kernfs.InodeWatches of this inode.</summary>
        internal void WatchesFromModel(ModelLoader l, M.InodeWatches w)
        {
            _watches = Vfs.Watches.Load(l, w.watches);
        }
    }

    public abstract partial class OrderedChildrenInode
    {
        /// <summary>Loads the kernfs.OrderedChildren of this inode.</summary>
        internal void ChildrenFromModel(ModelLoader l, M.OrderedChildren m) => Children.FromModel(l, m);
    }

    public sealed partial class OrderedChildren
    {
        internal void FromModel(ModelLoader l, M.OrderedChildren m)
        {
            // Directory FDs point to the model, which the inode's holds inline.
            l.Add(m, this);
            _writable = m.writable;
            Slot? prev = null;
            for (M.Slot? s = m.order.head; s is not null; s = s.slotEntry.next)
            {
                Slot slot = Slot.Load(l, s);
                slot.Prev = prev;
                if (prev is null)
                {
                    _head = slot;
                }
                else
                {
                    prev.Next = slot;
                }
                prev = slot;
            }
            _tail = prev;
            if (m.set is not null)
            {
                _set = new Dictionary<ByteString, Slot>(NameComparer.Instance);
                foreach ((ByteString name, M.Slot? slot) in m.set)
                {
                    _set[name] = Slot.Load(l, slot!);
                }
            }
        }
    }

    internal sealed partial class Slot
    {
        internal static Slot Load(ModelLoader l, M.Slot m) =>
            l.Obj(m, m => new Slot(m.name, (Inode)ModelLoad.Iface(l, m.inode)!, m.@static), static (_, _) => { })!;
    }

    public partial class DynamicBytesFile
    {
        /// <summary>Registers the inline models of m, the kernfs.DynamicBytesFile of a derived file's model.</summary>
        internal void AddDynamicBytesFileModel(ModelLoader l, M.DynamicBytesFile m)
        {
            if (!l.TryGet(m.locks, out Vfs.FileLocks _))
            {
                global::Gvx.Sentry.Vfs.FileLocks.AddInline(l, m.locks, _locks);
            }
        }

        /// <summary>Loads the kernfs.DynamicBytesFile that the model of a derived file holds inline.</summary>
        internal void DynamicBytesFileFromModel(ModelLoader l, M.DynamicBytesFile m)
        {
            AttrsFromModel(m.InodeAttrs);
            WatchesFromModel(l, m.InodeWatches);
            AddDynamicBytesFileModel(l, m);
            _data = (Vfs.IDynamicBytesSource?)ModelLoad.Iface(l, m.data);
            _dataSourceProvider = (IDataSourceProvider?)ModelLoad.Iface(l, m.dataSourceProvider);
        }
    }

    public sealed partial class Dentry
    {
        internal static Dentry? Load(ModelLoader l, M.Dentry? m) => l.Obj(m, m =>
        {
            var d = new Dentry();
            l.Add(m.vfsd, d._vfsd);
            return d;
        }, (d, m) => d.Fill(l, m));

        private void Fill(ModelLoader l, M.Dentry m)
        {
            _vfsd.FromModel(l, m.vfsd);
            Volatile.Write(ref RefsField, m.refs.value);
            Fs = Filesystem.FromModel(l, m.fs)!;
            Volatile.Write(ref _flags, m.flags.value);
            // Go: loadParent.
            _parent = Load(l, m.parent);
            Name = m.name;
            Cached = m.cached;
            LruNext = Load(l, m.dentryEntry.next);
            LruPrev = Load(l, m.dentryEntry.prev);
            if (m.children is not null)
            {
                Children = new Dictionary<ByteString, Dentry>(NameComparer.Instance);
                foreach ((ByteString name, M.Dentry? child) in m.children)
                {
                    Children[name] = Load(l, child)!;
                }
            }
            _inode = (Inode)ModelLoad.Iface(l, m.inode)!;
            Volatile.Write(ref _deleted, m.deleted.value);
            // Go: afterLoad.
            if (m.refs.value >= 0)
            {
                Refs.Refs.Register(this);
            }
        }
    }

    public abstract partial class Filesystem
    {
        /// <summary>The live kernfs.Filesystem of m, which the model of the derived filesystem holds inline.</summary>
        internal static Filesystem? FromModel(ModelLoader l, M.Filesystem? m)
        {
            if (m is null)
            {
                return null;
            }
            if (l.TryGet(m, out Filesystem fs))
            {
                return fs;
            }
            ModelLoad.Iface(l, m.vfsfs.impl);
            return l.Inline<Filesystem>(m);
        }

        /// <summary>Registers the inline models of m, the kernfs.Filesystem of the derived filesystem's model.</summary>
        internal void AddKernfsModel(ModelLoader l, M.Filesystem m)
        {
            l.Add(m, this);
            l.Add(m.vfsfs, _vfsfs);
        }

        /// <summary>Loads m, the kernfs.Filesystem that the model of the derived filesystem holds inline.</summary>
        internal void FillKernfsFromModel(ModelLoader l, M.Filesystem m)
        {
            _vfsfs.FromModel(l, m.vfsfs);
            if (m.deferredDecRefs.Length != 0)
            {
                throw new StateException("kernfs deferred reference drops are not restored by the port");
            }
            _deferredDecRefsUsed = m.deferredDecRefs.Array is not null;
            Volatile.Write(ref _nextInoMinusOne, m.nextInoMinusOne.value);
            // The dentries link themselves; the list holds the ends.
            CachedDentries.SetEnds(Dentry.Load(l, m.cachedDentries.head), Dentry.Load(l, m.cachedDentries.tail));
            CachedDentriesLen = m.cachedDentriesLen;
            MaxCachedDentries = m.MaxCachedDentries;
            NoNegativeDentries = m.NoNegativeDentries;
            _root = Dentry.Load(l, m.root);
        }
    }

    internal partial struct DentryList
    {
        /// <summary>Sets the ends of a list whose dentries are already linked.</summary>
        internal void SetEnds(Dentry? head, Dentry? tail)
        {
            _head = head;
            _tail = tail;
        }
    }
}

namespace Gvx.Sentry.Fsimpl.Nsfs
{
    using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Nsfs;

    internal sealed partial class NsfsFilesystem
    {
        internal static NsfsFilesystem? Load(ModelLoader l, M.Filesystem? m) => l.Obj(m, m =>
        {
            var fs = new NsfsFilesystem(m.devMinor);
            fs.AddKernfsModel(l, m.Filesystem_);
            return fs;
        }, (fs, m) => fs.FillKernfsFromModel(l, m.Filesystem_));
    }

    public sealed partial class Inode
    {
        private Inode(ModelLoader l, M.Inode m)
        {
            global::Gvx.Sentry.Vfs.FileLocks.AddInline(l, m.locks, Locks);
            // A user namespace is an nsfs namespace through its adapter.
            _namespace = m.@namespace is StateModel.Sentry.Kernel.Auth.UserNamespace u
                ? new Kernel.UserNamespaceAdapter(Kernel.Auth.UserNamespace.Load(l, u)!)
                : (Vfs.INamespace)ModelLoad.Iface(l, m.@namespace)!;
            _mnt = Vfs.Mount.Load(l, m.mnt)!;
        }

        internal static Inode? Load(ModelLoader l, M.Inode? m) => l.Obj(m, m => new Inode(l, m), (i, m) =>
        {
            i.AttrsFromModel(m.InodeAttrs);
            i.WatchesFromModel(l, m.InodeWatches);
            i._refs.LoadRefs(i, m.inodeRefs.refCount.value);
        });
    }
}

namespace Gvx.Sentry.Fsimpl.Mqfs
{
    using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Mqfs;

    internal sealed partial class MqFilesystem
    {
        internal static MqFilesystem? Load(ModelLoader l, M.Filesystem? m) => l.Obj(m, m =>
        {
            var fs = new MqFilesystem(m.devMinor);
            fs.AddKernfsModel(l, m.Filesystem_);
            return fs;
        }, (fs, m) => fs.FillKernfsFromModel(l, m.Filesystem_));
    }

    public sealed partial class FilesystemType
    {
        internal static FilesystemType? Load(ModelLoader l, M.FilesystemType? m) => l.Obj(m, _ => new FilesystemType(), static (_, _) => { });
    }

    public sealed partial class RegistryImpl
    {
        internal static RegistryImpl? Load(ModelLoader l, M.RegistryImpl? m) => l.Obj(m, m => new RegistryImpl(
            Kernfs.Dentry.Load(l, m.root)!,
            MqFilesystem.Load(l, m.fs)!,
            Vfs.Mount.Load(l, m.mount)!), static (_, _) => { });
    }

    internal sealed partial class RootInode
    {
        internal static RootInode? Load(ModelLoader l, M.RootInode? m) => l.Obj(m, m =>
        {
            var i = new RootInode();
            global::Gvx.Sentry.Vfs.FileLocks.AddInline(l, m.locks, i._locks);
            return i;
        }, (i, m) =>
        {
            i._refs.LoadRefs(i, m.rootInodeRefs.refCount.value);
            i.AttrsFromModel(m.InodeAttrs);
            i.WatchesFromModel(l, m.InodeWatches);
            i.ChildrenFromModel(l, m.OrderedChildren);
        });
    }
}

namespace Gvx.Sentry.Fsimpl.Pipefs
{
    using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Pipefs;

    internal sealed partial class PipefsFilesystem
    {
        internal static PipefsFilesystem? Load(ModelLoader l, M.Filesystem? m) => l.Obj(m, m =>
        {
            var fs = new PipefsFilesystem(m.devMinor);
            fs.AddKernfsModel(l, m.Filesystem_);
            return fs;
        }, (fs, m) => fs.FillKernfsFromModel(l, m.Filesystem_));
    }
}

namespace Gvx.Sentry.Fsimpl.Sockfs
{
    using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Sockfs;

    internal sealed partial class SockfsFilesystem
    {
        internal static SockfsFilesystem? Load(ModelLoader l, M.Filesystem? m) => l.Obj(m, m =>
        {
            var fs = new SockfsFilesystem(m.devMinor);
            fs.AddKernfsModel(l, m.Filesystem_);
            return fs;
        }, (fs, m) => fs.FillKernfsFromModel(l, m.Filesystem_));
    }
}

namespace Gvx.Sentry.Vfs
{
    internal sealed partial class AnonFilesystem
    {
        internal static AnonFilesystem? Load(ModelLoader l, MV.AnonFilesystem? m) => l.Obj(m, m =>
        {
            var fs = new AnonFilesystem(m.devMinor);
            l.Add(m.vfsfs, fs.Vfsfs);
            return fs;
        }, (fs, m) => fs.Vfsfs.FromModel(l, m.vfsfs));
    }
}

namespace Gvx.Sentry.Fsimpl.Tmpfs
{
    using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Tmpfs;

    public sealed partial class FilesystemType
    {
        internal static FilesystemType? Load(ModelLoader l, M.FilesystemType? m) => l.Obj(m, _ => new FilesystemType(), static (_, _) => { });
    }

    internal sealed partial class Filesystem
    {
        internal static Filesystem? Load(ModelLoader l, M.Filesystem? m) => l.Obj(m, m =>
        {
            // Go: loadMf.
            var rid = new Checkpoint.ResourceID(L.Str(m.mf.ContainerName), L.Str(m.mf.Path));
            Pgalloc.MemoryFile mf;
            if (!rid.Ok())
            {
                mf = Pgalloc.MemoryFile.FromContext(l.Ctx)!;
            }
            else
            {
                Dictionary<Checkpoint.ResourceID, Pgalloc.MemoryFile> mfmap = Pgalloc.MemoryFile.MemoryFileMapFromContext(l.Ctx)
                    ?? throw new StateException("CtxMemoryFileMap was not provided");
                if (!mfmap.TryGetValue(rid, out mf!))
                {
                    throw new StateException($"Memory file for {GoText.Quote(rid.ToString())} not found in CtxMemoryFileMap");
                }
            }
            var fs = new Filesystem(
                mf,
                Ktime.KtimeLoad.ClockFromModel(l, m.clock),
                m.devMinor,
                L.Str(m.mopts),
                (Usage.MemoryKind)m.usage,
                m.huge,
                m.maxSizeInPages,
                m.maxInodes,
                m.allowXattrPrefix is null ? [] : [.. m.allowXattrPrefix.Keys.Select(L.Str)]);
            l.Add(m.vfsfs, fs.Vfsfs);
            return fs;
        }, (fs, m) => fs.Fill(l, m));

        private void Fill(ModelLoader l, M.Filesystem m)
        {
            Vfsfs.FromModel(l, m.vfsfs);
            Volatile.Write(ref _nextInoMinusOne, m.nextInoMinusOne.value);
            Root = Dentry.Load(l, m.root)!;
            MaxFilenameLen = (int)m.maxFilenameLen;
            Volatile.Write(ref _pagesUsed, m.pagesUsed.value);
            Volatile.Write(ref _inodesUsed, m.inodesUsed.value);
            TarNanosecondTimestamps = m.tarNanosecondTimestamps;
            OvlWhiteout = DeviceFile.Load(l, m.ovlWhiteout);
        }
    }

    internal sealed partial class Dentry
    {
        private Dentry(ModelLoader l, M.Dentry m, Inode? inode)
            : this(inode)
        {
            l.Add(m.vfsd, Vfsd);
        }

        internal static Dentry? Load(ModelLoader l, M.Dentry? m)
        {
            if (m is null)
            {
                return null;
            }
            if (l.TryGet(m, out Dentry d))
            {
                return d;
            }
            // A directory's own dentry is inline in the directory's model.
            if (m.inode?.impl is M.Directory dir && ReferenceEquals(dir.dentry, m))
            {
                ModelLoad.Iface(l, dir);
                return l.Inline<Dentry>(m);
            }
            return l.Obj(m, m => new Dentry(l, m, Inode.FromModel(l, m.inode)), (d, m) => d.FillFromModel(l, m));
        }

        internal void FillFromModel(ModelLoader l, M.Dentry m)
        {
            Vfsd.FromModel(l, m.vfsd);
            _parent = Load(l, m.parent);
            Name = m.name;
            ListNext = Load(l, m.dentryEntry.next);
            ListPrev = Load(l, m.dentryEntry.prev);
        }
    }

    internal abstract partial class Inode
    {
        /// <summary>The live inode of m, the tmpfs.inode that its implementation's model holds inline.</summary>
        internal static Inode? FromModel(ModelLoader l, M.Inode? m)
        {
            if (m is null)
            {
                return null;
            }
            if (l.TryGet(m, out Inode i))
            {
                return i;
            }
            ModelLoad.Iface(l, m.impl);
            return l.Inline<Inode>(m);
        }

        /// <summary>Registers the inline models of m, the tmpfs.inode of the implementation's model.</summary>
        internal void AddInodeModel(ModelLoader l, M.Inode m)
        {
            l.Add(m, this);
            global::Gvx.Sentry.Vfs.FileLocks.AddInline(l, m.locks, Locks);
        }

        /// <summary>Loads m, the tmpfs.inode that the model of the implementation holds inline.</summary>
        internal void FillInodeFromModel(ModelLoader l, M.Inode m)
        {
            Fs = Filesystem.Load(l, m.fs)!;
            _refs.LoadRefs(this, m.refs.refCount.value);
            Xattrs.FromModel(m.xattrs);
            Volatile.Write(ref _mode, m.mode.value);
            if (m.accessACL is not null || m.defaultACL is not null)
            {
                throw new StateException("POSIX ACLs are not restored by the port");
            }
            Volatile.Write(ref _nlink, m.nlink.value);
            Volatile.Write(ref _uid, m.uid.value);
            Volatile.Write(ref _gid, m.gid.value);
            Ino = m.ino;
            Volatile.Write(ref _atime, m.atime.value);
            Volatile.Write(ref _btime, m.btime.value);
            Volatile.Write(ref _ctime, m.ctime.value);
            Volatile.Write(ref _mtime, m.mtime.value);
            WriteCountObj.FromModel(m.writeCount);
            _watches = Vfs.Watches.Load(l, m.watches);
        }
    }

    internal sealed partial class RegularFile
    {
        internal static RegularFile? Load(ModelLoader l, M.RegularFile? m) => l.Obj(m, m =>
        {
            var f = new RegularFile();
            f.AddInodeModel(l, m.inode);
            return f;
        }, (f, m) =>
        {
            f.FillInodeFromModel(l, m.inode);
            f.MemoryUsageKind = (Usage.MemoryKind)m.memoryUsageKind;
            f.Mappings.FromModel(l, m.mappings);
            f.WritableMappingPages = m.writableMappingPages;
            f.Data.FromModel(m.data);
            f.Seals = m.seals;
            f.InitiallyUnlinked = m.initiallyUnlinked;
            f.Memfd = m.memfd;
            f.Huge = m.huge;
            Volatile.Write(ref f._size, m.size.value);
        });
    }

    internal sealed partial class SocketFile
    {
        internal static SocketFile? Load(ModelLoader l, M.SocketFile? m) => l.Obj(m, m =>
        {
            var f = new SocketFile((global::Gvx.Sentry.Socket.Unix.Transport.IBoundEndpoint?)ModelLoad.Iface(l, m.ep));
            f.AddInodeModel(l, m.inode);
            return f;
        }, (f, m) => f.FillInodeFromModel(l, m.inode));
    }

    internal sealed partial class Symlink
    {
        internal static Symlink? Load(ModelLoader l, M.Symlink? m) => l.Obj(m, m =>
        {
            var f = new Symlink(m.target);
            f.AddInodeModel(l, m.inode);
            return f;
        }, (f, m) => f.FillInodeFromModel(l, m.inode));
    }

    internal sealed partial class DeviceFile
    {
        internal static DeviceFile? Load(ModelLoader l, M.DeviceFile? m) => l.Obj(m, m =>
        {
            var f = new DeviceFile((Vfs.DeviceKind)m.kind, m.major, m.minor);
            f.AddInodeModel(l, m.inode);
            return f;
        }, (f, m) => f.FillInodeFromModel(l, m.inode));
    }

    internal sealed partial class Directory
    {
        private Directory(ModelLoader l, M.Directory m)
            : this()
        {
            AddInodeModel(l, m.inode);
            l.Add(m.dentry, Dentry);
            l.Add(m.dentry.vfsd, Dentry.Vfsd);
        }

        internal static Directory? Load(ModelLoader l, M.Directory? m) => l.Obj(m, m => new Directory(l, m), (d, m) =>
        {
            d.FillInodeFromModel(l, m.inode);
            d.Dentry.FillFromModel(l, m.dentry);
            if (m.childMap is not null)
            {
                d.ChildMap = new Dictionary<ByteString, Dentry>(Kernfs.NameComparer.Instance);
                foreach ((ByteString name, M.Dentry? child) in m.childMap)
                {
                    d.ChildMap[name] = Dentry.Load(l, child)!;
                }
            }
            Interlocked.Exchange(ref d._numChildren, m.numChildren.value);
            d._head = Dentry.Load(l, m.childList.head);
            d._tail = Dentry.Load(l, m.childList.tail);
        });
    }

    internal sealed partial class RegularFileFD
    {
        internal static RegularFileFD? Load(ModelLoader l, M.RegularFileFD? m) => l.Obj(m, m =>
        {
            M.FileDescription fdm = m.fileDescription;
            // Go finds the dentry through the file description's.
            var d = (Dentry)ModelLoad.Iface(l, fdm.vfsfd.vd.dentry!.impl)!;
            var locks = Vfs.FileLocks.Load(l, fdm.LockFD.locks)!;
            var fd = new RegularFileFD(d, locks);
            l.Add(fdm.vfsfd, fd.Vfsfd);
            return fd;
        }, (fd, m) =>
        {
            fd.Vfsfd.FromModel(l, m.fileDescription.vfsfd);
            Interlocked.Exchange(ref fd._off, m.off);
        });
    }

    internal sealed partial class DirectoryFD
    {
        internal static DirectoryFD? Load(ModelLoader l, M.DirectoryFD? m) => l.Obj(m, m =>
        {
            M.FileDescription fdm = m.fileDescription;
            // Go finds the dentry through the file description's.
            var d = (Dentry)ModelLoad.Iface(l, fdm.vfsfd.vd.dentry!.impl)!;
            var locks = Vfs.FileLocks.Load(l, fdm.LockFD.locks)!;
            var fd = new DirectoryFD(d, locks);
            l.Add(fdm.vfsfd, fd.Vfsfd);
            return fd;
        }, (fd, m) =>
        {
            fd.Vfsfd.FromModel(l, m.fileDescription.vfsfd);
            fd._iter = Dentry.Load(l, m.iter);
            fd._off = m.off;
        });
    }
}
