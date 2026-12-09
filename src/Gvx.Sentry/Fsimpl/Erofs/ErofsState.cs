// The stateify code of pkg/sentry/fsimpl/erofs (erofs_state_autogen.go and
// save_restore.go): the filesystem, its dentries, inodes, inode buckets, and
// file descriptions convert to the generated state model and back. A
// restored filesystem takes its image descriptor from the
// CtxRestoreFilesystemFDMap of the load context by unique ID, reopens the
// image, and checks that the superblock matches the saved one.

using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Sentry.Checkpoint;
using Gvx.Sentry.StateModel;
using Gvx.State;
using Microsoft.Win32.SafeHandles;
using ErofsImage = Gvx.Erofs.Image;
using L = Gvx.Sentry.StateModel.ModelLoader;
using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Erofs;
using MBlockdev = Gvx.Sentry.StateModel.Sentry.Blockdev;
using MCheckpoint = Gvx.Sentry.StateModel.Sentry.Checkpoint;
using MErofs = Gvx.Sentry.StateModel.Erofs;
using MMemmap = Gvx.Sentry.StateModel.Sentry.Memmap;
using MV = Gvx.Sentry.StateModel.Sentry.Vfs;
using S = Gvx.Sentry.StateModel.ModelSaver;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Erofs;

/// <summary>The interface dispatch of the EROFS models (ModelDispatch and ModelLoad).</summary>
internal static class ErofsModels
{
    /// <summary>The model of a live EROFS object that a Go interface holds, or null.</summary>
    internal static object? Model(ModelSaver s, object live) => live switch
    {
        Filesystem f => f.ToModel(s),
        Dentry d => d.ToModel(s),
        RegularFileFD fd => fd.ToModel(s),
        DirectoryFD fd => fd.ToModel(s),
        _ => null,
    };

    /// <summary>The live object of an EROFS model that a Go interface holds, or null.</summary>
    internal static object? Live(ModelLoader l, object m) => m switch
    {
        M.Filesystem f => Filesystem.Load(l, f),
        M.Dentry d => Dentry.Load(l, d),
        M.RegularFileFD fd => RegularFileFD.Load(l, fd),
        M.DirectoryFD fd => DirectoryFD.Load(l, fd),
        _ => null,
    };

    internal static MErofs.SuperBlock SuperBlockModel(in Gvx.Erofs.SuperBlock sb)
    {
        var m = new MErofs.SuperBlock
        {
            Magic = sb.Magic,
            Checksum = sb.Checksum,
            FeatureCompat = sb.FeatureCompat,
            BlockSizeBits = sb.BlockSizeBits,
            ExtSlots = sb.ExtSlots,
            RootNid = sb.RootNid,
            Inodes = sb.Inodes,
            BuildTime = sb.BuildTime,
            BuildTimeNsec = sb.BuildTimeNsec,
            Blocks = sb.Blocks,
            MetaBlockAddr = sb.MetaBlockAddr,
            XattrBlockAddr = sb.XattrBlockAddr,
            FeatureIncompat = sb.FeatureIncompat,
            Union1 = sb.Union1,
            ExtraDevices = sb.ExtraDevices,
            DevTableSlotOff = sb.DevTableSlotOff,
        };
        Gvx.Erofs.Bytes16 uuid = sb.UUID, name = sb.VolumeName;
        Gvx.Erofs.Bytes38 reserved = sb.Reserved;
        ((ReadOnlySpan<byte>)uuid).CopyTo(m.UUID);
        ((ReadOnlySpan<byte>)name).CopyTo(m.VolumeName);
        ((ReadOnlySpan<byte>)reserved).CopyTo(m.Reserved);
        return m;
    }

    // The saved image: its superblock. Go shares one *erofs.Image.
    internal static MErofs.Image ImageModel(ModelSaver s, ErofsImage image)
    {
        if (s.TryGet(image, out MErofs.Image m))
        {
            return m;
        }
        return s.Add(image, new MErofs.Image { sb = SuperBlockModel(image.SuperBlock) });
    }

    internal static MErofs.Inode InodeModel(ModelSaver s, ErofsImage image, in Gvx.Erofs.Inode ino)
    {
        Gvx.Erofs.InodeFields f = ino.Fields();
        return new MErofs.Inode
        {
            image = ImageModel(s, image),
            dataOff = f.DataOff,
            idataOff = f.IdataOff,
            blocks = f.Blocks,
            format = f.Format,
            chunkFormat = f.ChunkFormat,
            mode = f.Mode,
            nid = f.Nid,
            size = f.Size,
            mtime = f.Mtime,
            mtimeNsec = f.MtimeNsec,
            uid = f.Uid,
            gid = f.Gid,
            nlink = f.Nlink,
            xattrOff = f.XattrOff,
            xattrIsize = f.XattrIsize,
            rdev = f.Rdev,
        };
    }

    internal static MMemmap.FileRange Range(Memmap.FileRange fr) => new() { Start = fr.Start, End = fr.End };

    internal static Memmap.FileRange Range(MMemmap.FileRange m) => new(m.Start, m.End);
}

public sealed partial class Filesystem
{
    // A restored filesystem; the image is already reopened.
    private Filesystem(string mopts, InternalFilesystemOptions iopts, ErofsImage image, Pgalloc.MemoryFile memoryFile, uint devMinor, bool useReadForIO, bool restored)
        : this(mopts, iopts, image, memoryFile, devMinor, useReadForIO)
    {
        _ = restored;
    }

    internal M.Filesystem ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Filesystem m))
        {
            return m;
        }
        m = s.Add(this, new M.Filesystem());
        Vfsfs.FillModel(s, m.vfsfs);
        m.mopts = S.S(_mopts);
        m.iopts = new M.InternalFilesystemOptions
        {
            UniqueID = new MCheckpoint.ResourceID { ContainerName = S.S(Iopts.UniqueID.ContainerName), Path = S.S(Iopts.UniqueID.Path) },
            BlockStats = Iopts.BlockStats?.ToModel(s),
        };
        m.devMinor = DevMinor;
        m.root = Root?.ToModel(s);
        m.image = ErofsModels.ImageModel(s, Image);
        m.mf = new M.ImageMemmapFile { image = m.image };
        m.touched = Touched?.ToModel(s);
        m.zeroPage = ErofsModels.Range(ZeroPage);
        m.useReadForIO = UseReadForIO;
        var buckets = new M.InodeBucket[_inodeBuckets.Length];
        for (int i = 0; i < buckets.Length; i++)
        {
            InodeBucket b = _inodeBuckets[i];
            b.Mu.RLock();
            try
            {
                var map = new Dictionary<ulong, M.Inode?>();
                foreach ((ulong nid, Inode ino) in b.InodeMap)
                {
                    map[nid] = ino.ToModel(s);
                }
                buckets[i] = new M.InodeBucket { inodeMap = map };
            }
            finally
            {
                b.Mu.RUnlock();
            }
        }
        m.inodeBuckets = new GoSlice<M.InodeBucket>(buckets, buckets.Length);
        lock (CacheMu)
        {
            m.cachedDentries = new M.DentryList { head = _lruHead?.ToModel(s), tail = _lruTail?.ToModel(s) };
            m.cachedDentriesLen = _cachedDentriesLen;
            m.maxCachedDentries = _maxCachedDentries;
        }
        m.released = S.U32((uint)Volatile.Read(ref _released));
        return m;
    }

    internal static Filesystem? Load(ModelLoader l, M.Filesystem? m) => l.Obj(m, m =>
    {
        var uid = new ResourceID(L.Str(m.iopts.UniqueID.ContainerName), L.Str(m.iopts.UniqueID.Path));
        ErofsImage image = ReopenImage(l.Ctx, uid, m.image);
        Pgalloc.MemoryFile mf = Pgalloc.MemoryFile.MemoryFileFromContext(l.Ctx)
            ?? throw new StateException("erofs: restore context has no MemoryFile");
        var iopts = new InternalFilesystemOptions { UniqueID = uid, BlockStats = Blockdev.Stats.Load(l, m.iopts.BlockStats) };
        var fs = new Filesystem(L.Str(m.mopts), iopts, image, mf, m.devMinor, m.useReadForIO, restored: true);
        l.Add(m.vfsfs, fs.Vfsfs);
        return fs;
    }, (fs, m) =>
    {
        fs.Vfsfs.FromModel(l, m.vfsfs);
        fs.Root = Dentry.Load(l, m.root);
        fs.Touched = Blockdev.FirstTouch.Load(m.touched);
        fs.ZeroPage = ErofsModels.Range(m.zeroPage);
        M.InodeBucket[] mb = m.inodeBuckets.Span.ToArray();
        var buckets = new InodeBucket[mb.Length];
        for (int i = 0; i < mb.Length; i++)
        {
            buckets[i] = new InodeBucket();
            if (mb[i].inodeMap is { } map)
            {
                foreach ((ulong nid, M.Inode? im) in map)
                {
                    buckets[i].InodeMap[nid] = Inode.Load(l, im)!;
                }
            }
        }
        fs._inodeBuckets = buckets;
        fs._lruHead = Dentry.Load(l, m.cachedDentries.head);
        fs._lruTail = Dentry.Load(l, m.cachedDentries.tail);
        fs._cachedDentriesLen = m.cachedDentriesLen;
        fs._maxCachedDentries = m.maxCachedDentries;
        fs._released = (int)m.released.value;
    });

    // Go: filesystem.afterLoad. Takes the image descriptor of the unique ID
    // out of the restore map, reopens the image, and compares superblocks.
    private static ErofsImage ReopenImage(IContext ctx, ResourceID uid, MErofs.Image? saved)
    {
        object? v = ctx.Value(VfsFns.CtxRestoreFilesystemFDMap);
        if (v is not IReadOnlyDictionary<ResourceID, int> fdmap || !fdmap.TryGetValue(uid, out int fd))
        {
            throw new StateException($"no image FD available for filesystem with unique ID {GoText.Quote(uid.ToString())}");
        }
        // The image owns the descriptor from here on: the caller must not
        // close it again, and a second filesystem with the same ID fails.
        if (v is IDictionary<ResourceID, int> mutable)
        {
            mutable.Remove(uid);
        }
        var handle = new SafeFileHandle(fd, ownsHandle: true);
        ErofsImage image;
        try
        {
            image = ErofsImage.Open(handle);
        }
        catch (Exception e) when (e is Gvx.Erofs.ErofsFormatException or IOException)
        {
            handle.Dispose();
            throw new StateException($"erofs.OpenImage failed: {e.Message}");
        }
        if (saved is not null)
        {
            MErofs.SuperBlock got = ErofsModels.SuperBlockModel(image.SuperBlock), want = saved.sb;
            if (got.Magic != want.Magic || got.Checksum != want.Checksum || got.FeatureCompat != want.FeatureCompat ||
                got.BlockSizeBits != want.BlockSizeBits || got.ExtSlots != want.ExtSlots || got.RootNid != want.RootNid ||
                got.Inodes != want.Inodes || got.BuildTime != want.BuildTime || got.BuildTimeNsec != want.BuildTimeNsec ||
                got.Blocks != want.Blocks || got.MetaBlockAddr != want.MetaBlockAddr || got.XattrBlockAddr != want.XattrBlockAddr ||
                got.FeatureIncompat != want.FeatureIncompat || got.Union1 != want.Union1 || got.ExtraDevices != want.ExtraDevices ||
                got.DevTableSlotOff != want.DevTableSlotOff || !got.UUID.AsSpan().SequenceEqual(want.UUID) ||
                !got.VolumeName.AsSpan().SequenceEqual(want.VolumeName) || !got.Reserved.AsSpan().SequenceEqual(want.Reserved))
            {
                image.Dispose();
                throw new StateException("superblock mismatch detected on restore");
            }
        }
        return image;
    }
}

internal sealed partial class Inode
{
    internal M.Inode ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Inode m))
        {
            return m;
        }
        m = s.Add(this, new M.Inode());
        m.Inode_ = ErofsModels.InodeModel(s, Fs.Image, Ino);
        m.inodeRefs = new M.InodeRefs { refCount = S.I64(Volatile.Read(ref _refs)) };
        m.fs = Fs.ToModel(s);
        lock (MapsMu)
        {
            m.mappings = Mappings.ToModel(s);
        }
        lock (InlineTailMu)
        {
            m.inlineTail = ErofsModels.Range(InlineTail);
        }
        m.locks = Locks.ToModel(s);
        m.watches = _watches?.ToModel(s) ?? default;
        return m;
    }

    internal static Inode? Load(ModelLoader l, M.Inode? m) => l.Obj(m, m =>
    {
        Filesystem fs = Filesystem.Load(l, m.fs)!;
        Errno err = fs.Image.Inode(m.Inode_.nid, out Gvx.Erofs.Inode ino);
        if (err != Errno.NOERRNO)
        {
            throw new StateException($"erofs: read inode {m.Inode_.nid} on restore: {err.Message()}");
        }
        var i = new Inode(ino, fs);
        Vfs.FileLocks.AddInline(l, m.locks, i.Locks);
        return i;
    }, (i, m) =>
    {
        Volatile.Write(ref i._refs, m.inodeRefs.refCount.value);
        i.Mappings.FromModel(l, m.mappings);
        i.InlineTail = ErofsModels.Range(m.inlineTail);
        i._watches = Vfs.Watches.Load(l, m.watches);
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
        Vfsd.FillModel(s, m.vfsd);
        m.refs = S.I64(ReadRefs());
        m.parent = Parent?.ToModel(s);
        m.name = Name;
        m.inode = Inode.ToModel(s);
        DirMu.RLock();
        try
        {
            if (ChildMap is not null)
            {
                m.childMap = [];
                foreach ((ByteString name, Dentry child) in ChildMap)
                {
                    m.childMap[name] = child.ToModel(s);
                }
            }
        }
        finally
        {
            DirMu.RUnlock();
        }
        lock (CachingMu)
        {
            m.cached = Cached;
        }
        m.dentryEntry = new M.DentryEntry { next = LruNext?.ToModel(s), prev = LruPrev?.ToModel(s) };
        return m;
    }

    internal static Dentry? Load(ModelLoader l, M.Dentry? m) => l.Obj(m, m =>
    {
        var d = new Dentry(Inode.Load(l, m.inode)!);
        l.Add(m.vfsd, d.Vfsd);
        return d;
    }, (d, m) =>
    {
        d.Vfsd.FromModel(l, m.vfsd);
        Volatile.Write(ref d._refs, m.refs.value);
        d.Parent = Load(l, m.parent);
        d.Name = m.name;
        if (m.childMap is not null)
        {
            d.ChildMap = new Dictionary<ByteString, Dentry>(Kernfs.NameComparer.Instance);
            foreach ((ByteString name, M.Dentry? child) in m.childMap)
            {
                d.ChildMap[name] = Load(l, child)!;
            }
        }
        d.Cached = m.cached;
        d.LruNext = Load(l, m.dentryEntry.next);
        d.LruPrev = Load(l, m.dentryEntry.prev);
    });
}

/// <summary>The erofs.fileDescription that the models of the descriptions hold inline.</summary>
internal static class ErofsFdModel
{
    internal static void Fill(ModelSaver s, M.FileDescription m, ErofsFD fd)
    {
        fd.Vfsfd.FillModel(s, m.vfsfd);
        m.LockFD = new MV.LockFD { locks = fd.Locks()?.ToModel(s) };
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
        ErofsFdModel.Fill(s, m.fileDescription, this);
        lock (_offMu)
        {
            m.off = _off;
        }
        return m;
    }

    internal static RegularFileFD? Load(ModelLoader l, M.RegularFileFD? m) => l.Obj(m, m =>
    {
        var fd = new RegularFileFD(null);
        l.Add(m.fileDescription.vfsfd, fd.Vfsfd);
        return fd;
    }, (fd, m) =>
    {
        fd.Vfsfd.FromModel(l, m.fileDescription.vfsfd);
        fd.BindRestored();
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
        ErofsFdModel.Fill(s, m.fileDescription, this);
        lock (_mu)
        {
            m.off = _off;
        }
        return m;
    }

    internal static DirectoryFD? Load(ModelLoader l, M.DirectoryFD? m) => l.Obj(m, m =>
    {
        var fd = new DirectoryFD(null);
        l.Add(m.fileDescription.vfsfd, fd.Vfsfd);
        return fd;
    }, (fd, m) =>
    {
        fd.Vfsfd.FromModel(l, m.fileDescription.vfsfd);
        fd.BindRestored();
        fd._off = m.off;
    });
}
