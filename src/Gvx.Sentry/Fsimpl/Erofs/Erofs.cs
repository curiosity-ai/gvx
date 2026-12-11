// Port of pkg/sentry/fsimpl/erofs/erofs.go, fstree.go, dentry_list.go,
// inode_refs.go, blockstats_xplat.go, immutable_xplat.go, and xattr_xplat.go.
//
// Lock order:
//
//	Dentry.CachingMu
//	  Dentry.DirMu
//	    Inode.DirMu
//	    InodeBucket.Mu
//	      *** "memmap.Mappable locks taken by Translate" below this point
//	      Inode.InlineTailMu
//	    Filesystem.CacheMu
//
// save_restore.go and the stateify code are not ported: no sentry
// filesystem has a checkpoint port yet.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Blockdev;
using Gvx.Sentry.Checkpoint;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Usage;
using Gvx.Sentry.Vfs;
using Gvx.Sync;
using Microsoft.Win32.SafeHandles;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using ErofsFormat = Gvx.Erofs.ErofsFormat;
using ErofsImage = Gvx.Erofs.Image;
using ErofsInode = Gvx.Erofs.Inode;
using FileMode = Gvx.Abi.FileMode;
using FsutilxPkg = Gvx.Sentry.Fsimpl.Fsutilx.Fsutilx;
using GomaxprocsPkg = Gvx.Gomaxprocs.Gomaxprocs;
using HostLock = System.Threading.Lock;
using NameComparer = Gvx.Sentry.Fsimpl.Kernfs.NameComparer;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Erofs;

/// <summary>Package-level declarations of pkg/sentry/fsimpl/erofs.</summary>
public static class Erofs
{
    /// <summary>
    /// The filesystem name. It is part of the interface used by users, e.g.
    /// via annotations, and shouldn't change.
    /// </summary>
    public const string Name = "erofs";

    // Mount option names for EROFS.
    internal const string MoptImageFD = "ifd";

    internal const ulong DefaultMaxCachedDentries = 16384;
}

/// <summary>
/// Options passed as GetFilesystemOptions.InternalData (Go
/// InternalFilesystemOptions).
/// </summary>
public sealed class InternalFilesystemOptions
{
    /// <summary>
    /// If non-empty, reassociates the filesystem with a new image FD during
    /// restoration from checkpoint.
    /// </summary>
    public ResourceID UniqueID;

    /// <summary>
    /// When non-null, counts the file data that the file system reads from
    /// the image as the read requests of a disk.
    /// </summary>
    public Stats? BlockStats;
}

/// <summary>Implements vfs.FilesystemType (Go FilesystemType).</summary>
public sealed class FilesystemType : IFilesystemType
{
    public string Name() => Erofs.Name;

    public void Release(IContext ctx)
    {
    }

    /// <summary>
    /// Mounts the image whose host descriptor the "ifd" option names. The
    /// filesystem owns the descriptor from here on. An image the reader
    /// rejects throws <see cref="Gvx.Erofs.ErofsFormatException"/> with the
    /// Go error text, as Go returns a non-errno error.
    /// </summary>
    public Errno GetFilesystem(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, string source, GetFilesystemOptions opts, out VfsFilesystem? fs, out VfsDentry? root)
    {
        fs = null;
        root = null;
        Dictionary<string, string> mopts = VfsFns.GenericParseMountOptions(opts.Data);
        Errno err = GetFDFromMountOptionsMap(mopts, out int fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        var handle = new SafeFileHandle(fd, ownsHandle: true);
        ErofsImage image;
        try
        {
            image = ErofsImage.Open(handle);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
        bool imageOwned = true;
        Filesystem? efs = null;
        try
        {
            InternalFilesystemOptions? iopts = null;
            if (opts.InternalData is not null)
            {
                iopts = opts.InternalData as InternalFilesystemOptions;
                if (iopts is null)
                {
                    Log.Warningf($"erofs.FilesystemType.GetFilesystem: GetFilesystemOptions.InternalData has type {opts.InternalData.GetType()}, wanted erofs.InternalFilesystemOptions");
                    return Errno.EINVAL;
                }
            }
            iopts ??= new InternalFilesystemOptions();

            bool useReadForIO = ShouldUseReadForIO(fd);

            MemoryFile? memoryFile = MemoryFile.MemoryFileFromContext(ctx);
            if (memoryFile is null)
            {
                Log.Warningf($"erofs.FilesystemType.GetFilesystem: CtxMemoryFile is nil");
                return Errno.EINVAL;
            }

            err = vfsObj.GetAnonBlockDevMinor(out uint devMinor);
            if (err != Errno.NOERRNO)
            {
                return err;
            }

            efs = new Filesystem(opts.Data ?? "", iopts, image, memoryFile, devMinor, useReadForIO);
            efs.NewBlockStats();
            efs.Vfsfs.Init(vfsObj, this, efs);
            imageOwned = false;

            err = memoryFile.Allocate((ulong)HostArch.PageSize, new AllocOpts { Kind = MemoryKind.PageCache, MemCgID = MemoryFile.MemoryCgroupIDFromContext(ctx) }, out efs.ZeroPage);
            if (err != Errno.NOERRNO)
            {
                return err;
            }

            efs.InitBuckets();

            err = efs.NewDentry(image.RootNid(), out Dentry? rootD);
            if (err != Errno.NOERRNO)
            {
                return err;
            }

            // Increase the root's reference count to 2. One reference is
            // returned to the caller, and the other is held by fs.
            rootD!.IncRef();
            efs.Root = rootD;

            fs = efs.Vfsfs;
            root = rootD.Vfsd;
            efs = null;
            return Errno.NOERRNO;
        }
        finally
        {
            if (imageOwned)
            {
                image.Dispose();
            }
            efs?.Vfsfs.DecRef(ctx);
        }
    }

    private static Errno GetFDFromMountOptionsMap(Dictionary<string, string> mopts, out int fd)
    {
        fd = -1;
        if (!mopts.Remove(Erofs.MoptImageFD, out string? ifdstr))
        {
            Log.Warningf($"erofs.getFDFromMountOptionsMap: image FD must be specified as '{Erofs.MoptImageFD}=<file descriptor>'");
            return Errno.EINVAL;
        }
        if (!GoText.TryAtoi(ifdstr, out long ifd, out _) || ifd < int.MinValue || ifd > int.MaxValue)
        {
            Log.Warningf($"erofs.getFDFromMountOptionsMap: invalid image FD: {Erofs.MoptImageFD}={ifdstr}");
            return Errno.EINVAL;
        }
        fd = (int)ifd;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Reports whether file I/O should use read syscalls: when the image
    /// file lives on a FUSE filesystem, which avoids faulting the mapping in
    /// page by page and turning a large read into many small, largely
    /// serialized requests to the FUSE server.
    /// </summary>
    private static bool ShouldUseReadForIO(int imageFD)
    {
        if (!OperatingSystem.IsLinux())
        {
            return false;
        }
        Span<byte> st = stackalloc byte[120];
        int r = Gvx.Interop.Posix.Fstatfs(imageFD, st);
        if (r < 0)
        {
            // Detection is best-effort; fall back to reading via the mapping.
            Log.Warningf($"erofs.shouldUseReadForIO: fstatfs failed, defaulting to using mmap for reads: {Gvx.Host.HostErrno.FromResult(r).Message()}");
            return false;
        }
        return System.Buffers.Binary.BinaryPrimitives.ReadInt64LittleEndian(st) == Linux.FUSE_SUPER_MAGIC;
    }
}

/// <summary>One shard of the inodes in use (Go inodeBucket).</summary>
internal sealed class InodeBucket
{
    // Mu protects InodeMap.
    public RWMutex Mu;

    // InodeMap contains the inodes indexed by nid.
    public readonly Dictionary<ulong, Inode> InodeMap = [];

    /// <summary>Returns the inode with a new reference, or null.</summary>
    public Inode? GetInode(ulong nid)
    {
        Mu.RLock();
        try
        {
            if (InodeMap.TryGetValue(nid, out Inode? i))
            {
                i.IncRef();
                return i;
            }
            return null;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <summary>
    /// Adds the inode for nid unless another one is already present; returns
    /// the inode in the bucket with a reference for the caller.
    /// </summary>
    public Inode AddInode(ulong nid, Inode newInode)
    {
        Mu.Lock();
        try
        {
            if (InodeMap.TryGetValue(nid, out Inode? i))
            {
                i.IncRef();
                return i;
            }
            InodeMap[nid] = newInode;
            return newInode;
        }
        finally
        {
            Mu.Unlock();
        }
    }
}

/// <summary>Implements vfs.FilesystemImpl for an EROFS image (Go filesystem).</summary>
public sealed partial class Filesystem : IFilesystemImpl, Overlay.INoPosixACLFilesystem, Overlay.IImmutableReadOnlyFilesystem
{
    internal readonly VfsFilesystem Vfsfs = new();

    // Immutable options.
    private readonly string _mopts;
    internal readonly InternalFilesystemOptions Iopts;

    // DevMinor is the filesystem's minor device number.
    internal readonly uint DevMinor;

    // Root is the root dentry.
    internal Dentry? Root;

    // Image is the EROFS image.
    internal readonly ErofsImage Image;

    // Mf implements memmap.File for this image.
    internal readonly ImageMemmapFile Mf;

    // Touched holds the pages of the image that a read or a mapping took, or
    // null when the mount has no block counters.
    internal FirstTouch? Touched;

    // MemoryFile is the application memory file.
    internal readonly MemoryFile MemoryFile;

    // ZeroPage is a page of MemoryFile that backs mappings of sparse holes.
    internal FileRange ZeroPage;

    // UseReadForIO indicates that file I/O uses read syscalls on the image
    // descriptor instead of the image mapping.
    internal readonly bool UseReadForIO;

    // InodeBuckets contains the inodes in use, sharded by nid.
    private InodeBucket[] _inodeBuckets = [];

    // AncestryMu is required by the generic fstree functions.
    internal RWMutex AncestryMu;

    // CacheMu protects the dentry cache LRU list.
    internal readonly HostLock CacheMu = new();
    private Dentry? _lruHead;
    private Dentry? _lruTail;
    private ulong _cachedDentriesLen;
    private ulong _maxCachedDentries = Erofs.DefaultMaxCachedDentries;

    // Released is nonzero once Release has been called.
    private int _released;

    internal Filesystem(string mopts, InternalFilesystemOptions iopts, ErofsImage image, MemoryFile memoryFile, uint devMinor, bool useReadForIO)
    {
        _mopts = mopts;
        Iopts = iopts;
        Image = image;
        MemoryFile = memoryFile;
        DevMinor = devMinor;
        UseReadForIO = useReadForIO;
        Mf = new ImageMemmapFile(image);
    }

    /// <summary>The length of the dentry LRU cache (Go cachedDentriesLen), for tests.</summary>
    public ulong CachedDentriesLen
    {
        get
        {
            lock (CacheMu)
            {
                return _cachedDentriesLen;
            }
        }
    }

    /// <summary>The dentry LRU cache limit (Go maxCachedDentries), settable for tests.</summary>
    public ulong MaxCachedDentries
    {
        get => Volatile.Read(ref _maxCachedDentries);
        set => Volatile.Write(ref _maxCachedDentries, value);
    }

    internal void InitBuckets()
    {
        var buckets = new InodeBucket[GomaxprocsPkg.Base()];
        for (int i = 0; i < buckets.Length; i++)
        {
            buckets[i] = new InodeBucket();
        }
        _inodeBuckets = buckets;
    }

    /// <inheritdoc/>
    public void Release(IContext ctx)
    {
        Volatile.Write(ref _released, 1);
        EvictAllCachedDentries(ctx);
        // An extra reference was held by the filesystem on the root.
        Root?.DecRef(ctx);
        if (ZeroPage.Length() != 0)
        {
            MemoryFile.DecRef(ZeroPage);
        }
        Image.Dispose();
        Vfsfs.VirtualFilesystem().PutAnonBlockDevMinor(DevMinor);
    }

    internal bool Released => Volatile.Read(ref _released) != 0;

    internal Statfs StatFS()
    {
        long blockSize = Image.BlockSize();
        return new Statfs
        {
            Type = ErofsFormat.SuperBlockMagicV1,
            NameLength = ErofsFormat.MaxNameLen,
            BlockSize = blockSize,
            FragmentSize = blockSize,
            Blocks = Image.Blocks(),
        };
    }

    private InodeBucket BucketOf(ulong nid) => _inodeBuckets[(int)(nid % (ulong)_inodeBuckets.Length)];

    /// <summary>Returns the inode with the given nid and a reference on it (Go getInode).</summary>
    internal Errno GetInode(ulong nid, out Inode? inode)
    {
        InodeBucket bucket = BucketOf(nid);

        // Fast path, inode already exists.
        inode = bucket.GetInode(nid);
        if (inode is not null)
        {
            return Errno.NOERRNO;
        }

        // Slow path, create a new inode. Decode it from the image without
        // the bucket lock to reduce contention.
        Errno err = Image.Inode(nid, out ErofsInode ino);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        inode = bucket.AddInode(nid, new Inode(ino, this));
        return Errno.NOERRNO;
    }

    /// <summary>Drops a reference on i, removing it from its bucket on the last (Go inode.DecRef).</summary>
    internal void DecRefInode(Inode i)
    {
        ulong nid = i.Nid;
        InodeBucket ib = BucketOf(nid);
        ib.Mu.Lock();
        try
        {
            if (i.DecRefLocked())
            {
                ib.InodeMap.Remove(nid);
                i.ReleaseInlineTail();
            }
        }
        finally
        {
            ib.Mu.Unlock();
        }
    }

    /// <summary>Returns a dentry with refs == 1, not yet in the tree (Go newDentry).</summary>
    internal Errno NewDentry(ulong nid, out Dentry? d)
    {
        d = null;
        Errno err = GetInode(nid, out Inode? i);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        d = new Dentry(i!);
        Refs.Refs.Register(d);
        return Errno.NOERRNO;
    }

    // dentryList operations; CacheMu must be held.

    private void LruPushFront(Dentry d)
    {
        d.LruPrev = null;
        d.LruNext = _lruHead;
        if (_lruHead is null)
        {
            _lruTail = d;
        }
        else
        {
            _lruHead.LruPrev = d;
        }
        _lruHead = d;
    }

    private void LruRemove(Dentry d)
    {
        Dentry? prev = d.LruPrev;
        Dentry? next = d.LruNext;
        if (prev is null)
        {
            _lruHead = next;
        }
        else
        {
            prev.LruNext = next;
        }
        if (next is null)
        {
            _lruTail = prev;
        }
        else
        {
            next.LruPrev = prev;
        }
        d.LruNext = null;
        d.LruPrev = null;
    }

    /// <summary>Moves a cached dentry to the MRU end.</summary>
    internal void CacheTouch(Dentry d)
    {
        lock (CacheMu)
        {
            LruRemove(d);
            LruPushFront(d);
        }
    }

    /// <summary>Adds d to the cache and reports whether the cache is over-full.</summary>
    internal bool CacheAdd(Dentry d)
    {
        lock (CacheMu)
        {
            LruPushFront(d);
            _cachedDentriesLen++;
            return _cachedDentriesLen > Volatile.Read(ref _maxCachedDentries);
        }
    }

    internal void CacheRemove(Dentry d)
    {
        lock (CacheMu)
        {
            LruRemove(d);
            _cachedDentriesLen--;
        }
    }

    /// <summary>
    /// Evicts the least recently used cached dentry. Returns true if one was
    /// evicted (Go evictCachedDentry).
    /// </summary>
    internal bool EvictCachedDentry(IContext ctx)
    {
        while (true)
        {
            Dentry? victim;
            lock (CacheMu)
            {
                victim = _lruTail;
            }
            if (victim is null)
            {
                return false;
            }
            victim.CachingMu.Enter();
            // A racing checkCaching or eviction may have removed victim from
            // the cache, so recheck under CachingMu.
            if (!victim.Cached)
            {
                victim.CachingMu.Exit();
                continue;
            }
            victim.EvictAndUnlockCachingMu(ctx);
            return true;
        }
    }

    /// <summary>
    /// Drains the LRU during release; the released flag keeps the cascade
    /// from repopulating it (Go evictAllCachedDentries).
    /// </summary>
    private void EvictAllCachedDentries(IContext ctx)
    {
        while (EvictCachedDentry(ctx))
        {
        }
    }

    /// <inheritdoc/>
    public string MountOptions() => _mopts;

    /// <summary>EROFS images never carry POSIX ACL extended attributes (Go NoPosixACL).</summary>
    public bool NoPosixACL() => true;

    /// <summary>EROFS inodes never change metadata after mount (Go ImmutableReadOnly).</summary>
    public bool ImmutableReadOnly() => true;

    // Block statistics (Go blockstats_xplat.go). The image file of an EROFS
    // file system is a disk of the sandbox when the mount passes
    // InternalFilesystemOptions.BlockStats. The counters then show the file
    // data that the file system takes from the image. The image sits behind
    // the page cache of the host, so a page counts once, in full, at its
    // first read or at the first mapping that needs it, as a cache fill does
    // on Linux. A hole has no data in the image, so it counts nothing. The
    // metadata of the image comes through its memory mapping and is not
    // counted.

    /// <summary>Prepares the set of touched pages of the image.</summary>
    internal void NewBlockStats()
    {
        if (Iopts.BlockStats is not null)
        {
            Touched = FirstTouch.NewFirstTouch((ulong)Image.Blocks() * Image.BlockSize());
        }
    }

    /// <summary>
    /// Starts a read request for the n bytes at image offset off. Returns the
    /// bytes of the range that no earlier read touched, or 0 without a
    /// request when the mount has no counters or the range is cached.
    /// </summary>
    internal ulong BeginRead(ulong off, ulong n, out Request req)
    {
        req = default;
        if (Touched is null)
        {
            return 0;
        }
        ulong fresh = Touched.Claim(off, n);
        if (fresh == 0)
        {
            return 0;
        }
        req = Iopts.BlockStats!.Begin();
        return fresh;
    }

    /// <summary>Completes the request that BeginRead returned with the fresh bytes.</summary>
    internal void EndRead(IContext ctx, Request r, ulong fresh)
    {
        Iopts.BlockStats!.End(Op.Read, r, (long)fresh);
        Iopts.BlockStats.AccountIO(ctx, Op.Read, fresh, 1);
    }

    /// <summary>
    /// Counts the pages that a guest mapping of the n bytes at image offset
    /// off takes from the image for the first time.
    /// </summary>
    internal void CountMappedRead(IContext ctx, ulong off, ulong n)
    {
        if (Touched is null)
        {
            return;
        }
        ulong fresh = Touched.Claim(off, n);
        if (fresh > 0)
        {
            Iopts.BlockStats!.Add(Op.Read, (long)fresh);
            Iopts.BlockStats.AccountIO(ctx, Op.Read, fresh, 1);
        }
    }
}

/// <summary>
/// A filesystem object (Go inode). Each dentry holds a reference on its
/// inode; inodes are not cached on their own.
/// </summary>
internal sealed partial class Inode : IMappable, ILandlockSlot
{
    // The Landlock object of the file (Go: landlock).
    private LandlockFileSlot _landlock;

    public LandlockObject? LandlockLookup() => _landlock.Lookup();

    public void LandlockStoreLocked(LandlockObject obj) => _landlock.Store(obj);

    public void LandlockRemoveLocked(LandlockObject obj) => _landlock.Remove(obj);

    // Ino is the decoded inode from the image.
    public readonly ErofsInode Ino;

    // Fs is the owning filesystem.
    public readonly Filesystem Fs;

    // The reference count (Go inodeRefs). Modified under the bucket lock
    // when it may drop to zero.
    private long _refs = 1;

    // DirMu protects Dirents, which is immutable once set.
    public RWMutex DirMu;
    public Dirent[]? Dirents;

    // MapsMu protects Mappings.
    public readonly HostLock MapsMu = new();
    public readonly MappingSet Mappings = new();

    // InlineTailMu protects InlineTail: the range of Fs.MemoryFile that
    // holds a copy of the tail-packed inline data, or empty until the tail
    // is first mapped.
    public readonly HostLock InlineTailMu = new();
    public FileRange InlineTail;

    // Locks supports POSIX and BSD style locks.
    public readonly FileLocks Locks = new();

    // Inotify watches for this inode, created on first use.
    private Watches? _watches;

    public Inode(ErofsInode ino, Filesystem fs)
    {
        Ino = ino;
        Fs = fs;
    }

    public ulong Nid => Ino.Nid();

    public void IncRef()
    {
        if (Interlocked.Increment(ref _refs) <= 1)
        {
            throw new InvalidOperationException("Incrementing non-positive count on erofs.inodeRefs");
        }
    }

    /// <summary>Drops a reference; returns true on the last one. The bucket lock is held.</summary>
    public bool DecRefLocked()
    {
        long v = Interlocked.Decrement(ref _refs);
        if (v < 0)
        {
            throw new InvalidOperationException("Decrementing non-positive ref count on erofs.inodeRefs");
        }
        return v == 0;
    }

    public void DecRef(IContext ctx) => Fs.DecRefInode(this);

    internal void ReleaseInlineTail()
    {
        lock (InlineTailMu)
        {
            if (InlineTail.Length() != 0)
            {
                Fs.MemoryFile.DecRef(InlineTail);
            }
        }
    }

    public Watches? WatchesOrNull => Volatile.Read(ref _watches);

    public Watches Watches()
    {
        Watches? w = Volatile.Read(ref _watches);
        if (w is not null)
        {
            return w;
        }
        var n = new Watches();
        return Interlocked.CompareExchange(ref _watches, n, null) ?? n;
    }

    public int WatchesSize() => WatchesOrNull?.Size() ?? 0;

    public Errno CheckPermissions(Credentials creds, AccessTypes ats) =>
        VfsFns.GenericCheckPermissions(creds, ats, new FileMode(Ino.Mode()), null, new KUID(Ino.UID()), new KGID(Ino.GID()));

    public void StatTo(ref Statx stat)
    {
        stat.Mask = Linux.STATX_TYPE | Linux.STATX_MODE | Linux.STATX_NLINK |
            Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_INO | Linux.STATX_SIZE |
            Linux.STATX_BLOCKS | Linux.STATX_ATIME | Linux.STATX_CTIME |
            Linux.STATX_MTIME;
        stat.Blksize = Fs.Image.BlockSize();
        stat.Nlink = Ino.Nlink();
        stat.UID = Ino.UID();
        stat.GID = Ino.GID();
        stat.Mode = Ino.Mode();
        stat.Ino = Ino.Nid();
        stat.Size = Ino.Size();
        stat.Blocks = (stat.Size + 511) / 512;
        stat.Mtime = new StatxTimestamp { Sec = (long)Ino.Mtime(), Nsec = Ino.MtimeNsec() };
        stat.Atime = stat.Mtime;
        stat.Ctime = stat.Mtime;
        stat.DevMajor = Linux.UNNAMED_MAJOR;
        stat.DevMinor = Fs.DevMinor;
        (stat.RdevMajor, stat.RdevMinor) = Ino.Rdev();
    }

    public ushort FileType() => (ushort)(Ino.Mode() & Linux.S_IFMT);

    // Extended attributes (Go xattr_xplat.go).

    /// <summary>Returns the extended attribute names visible to creds.</summary>
    public Errno ListXattr(Credentials creds, ulong size, out List<string>? names)
    {
        names = null;
        Errno err = Ino.ListXattrs(out List<ByteString> all);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // Linux fs/xattr.c:simple_xattr_list() hides the trusted namespace
        // from unprivileged callers.
        bool haveCap = creds.HasRootCapability(Linux.CAP_SYS_ADMIN);
        var result = new List<string>(all.Count);
        ulong listSize = 0;
        ReadOnlySpan<byte> trusted = "trusted."u8;
        foreach (ByteString n in all)
        {
            if (!haveCap && n.Span.StartsWith(trusted))
            {
                continue;
            }
            result.Add(n.ToString());
            listSize += (ulong)n.Length + 1;
        }
        if (size != 0 && listSize > size)
        {
            return Errno.ERANGE;
        }
        names = result;
        return Errno.NOERRNO;
    }

    public Errno GetXattr(Credentials creds, in GetXattrOptions opts, out ByteString value)
    {
        value = default;
        // Linux fs/xattr.c:xattr_permission() verifies read permission on
        // the file before namespace permissions.
        Errno err;
        if (VfsFns.XattrReadNeedsFilePermission(opts.Name))
        {
            err = CheckPermissions(creds, AccessTypes.MayRead);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        err = VfsFns.CheckXattrPermissions(creds, AccessTypes.MayRead, new FileMode(Ino.Mode()), new KUID(Ino.UID()), opts.Name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        int max = System.Text.Encoding.UTF8.GetMaxByteCount(opts.Name.Length);
        Span<byte> name = max <= 512 ? stackalloc byte[max] : new byte[max];
        name = name[..System.Text.Encoding.UTF8.GetBytes(opts.Name, name)];
        err = Ino.GetXattr(name, out ReadOnlySpan<byte> raw);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return FsutilxPkg.FinishGetXattr(creds, opts, raw, out value);
    }
}

/// <summary>
/// Implements vfs.DentryImpl (Go dentry).
/// </summary>
/// <remarks>
/// Reference model: each dentry holds one reference on its parent, taken
/// when the child enters the parent's ChildMap and dropped when the child is
/// destroyed, and one on its inode. Refs == 0 means the dentry may enter the
/// filesystem's LRU cache; a cached child still holds its parent's
/// reference, so a parent can be cached only once all its children are
/// destroyed. Refs == -1 means destroyed.
/// </remarks>
internal sealed partial class Dentry : IDentryImpl, ICheckedObject
{
    public readonly VfsDentry Vfsd = new();

    // The reference count.
    private long _refs = 1;

    // The parent directory, or null for a filesystem root. Read atomically.
    private Dentry? _parent;

    // Name is this dentry's name in its parent; empty for a root.
    public ByteString Name;

    // Inode is the inode represented by this dentry.
    public readonly Inode Inode;

    // DirMu serializes changes to the dentry tree.
    public RWMutex DirMu;

    // ChildMap maps child names to dentries. Protected by DirMu.
    public Dictionary<ByteString, Dentry>? ChildMap;

    // CachingMu serializes this dentry's caching and eviction decisions.
    public readonly HostLock CachingMu = new();

    // Cached reports whether this dentry is on the LRU. Protected by CachingMu.
    public bool Cached;

    // LRU links (Go dentryEntry). Protected by Filesystem.CacheMu.
    public Dentry? LruNext;
    public Dentry? LruPrev;

    public Dentry(Inode inode)
    {
        Inode = inode;
        Vfsd.Init(this);
    }

    public Dentry? Parent
    {
        get => Volatile.Read(ref _parent);
        set => Volatile.Write(ref _parent, value);
    }

    public long ReadRefs() => Volatile.Read(ref _refs);

    /// <summary>
    /// Takes a reference. The caller holds a reference on d or holds
    /// Parent.DirMu; the latter revives a cached dentry, which eviction
    /// cannot destroy without that lock.
    /// </summary>
    public void IncRef()
    {
        if (Interlocked.Increment(ref _refs) <= 0)
        {
            throw new InvalidOperationException("erofs.dentry.IncRef() on destroyed dentry");
        }
    }

    public bool TryIncRef()
    {
        while (true)
        {
            long r = Volatile.Read(ref _refs);
            if (r <= 0)
            {
                return false;
            }
            if (Interlocked.CompareExchange(ref _refs, r + 1, r) == r)
            {
                return true;
            }
        }
    }

    public void DecRef(IContext ctx)
    {
        long r = Interlocked.Decrement(ref _refs);
        if (r < 0)
        {
            throw new InvalidOperationException("erofs.dentry.DecRef() called without holding a reference");
        }
        if (r == 0)
        {
            CheckCaching(ctx);
        }
    }

    public string RefType() => "erofs.dentry";

    public string LeakMessage() => $"[erofs.dentry {Refs.Refs.Ptr(this)}] reference count of {ReadRefs()} instead of -1";

    public bool LogRefs() => false;

    /// <summary>
    /// Reconciles the caching state with the reference count: caches d (or
    /// moves it to the MRU end) at refs == 0, and removes it from the LRU at
    /// refs &gt; 0. The caller holds neither CachingMu nor CacheMu.
    /// </summary>
    public void CheckCaching(IContext ctx)
    {
        CachingMu.Enter();

        long r = Volatile.Read(ref _refs);
        if (r < 0)
        {
            CachingMu.Exit();
            return;
        }
        // A dentry with inotify watches cannot be evicted, or its watches
        // would be lost. The watch count cannot go from zero to nonzero
        // concurrently, since adding a watch needs a reference on d.
        if (r > 0 || Inode.WatchesSize() > 0)
        {
            RemoveFromCache();
            CachingMu.Exit();
            return;
        }
        if (Vfsd.IsEvictable())
        {
            EvictAndUnlockCachingMu(ctx);
            return;
        }

        Filesystem fs = Inode.Fs;

        // Filesystem teardown: destroy instead of caching. Reached by the
        // cascade up the tree when leaf eviction drops parent refs to zero,
        // and by the final root DecRef in Release.
        if (fs.Released)
        {
            // The root is never cached and has no parent to unlink.
            if (Parent is null)
            {
                Volatile.Write(ref _refs, -1);
                CachingMu.Exit();
                Destroy(ctx);
            }
            else
            {
                EvictAndUnlockCachingMu(ctx);
            }
            return;
        }

        if (Cached)
        {
            // Already cached: move it to the front of the LRU.
            fs.CacheTouch(this);
            CachingMu.Exit();
            return;
        }
        // Cache the dentry, then evict the least recently used one if the
        // cache is over-full.
        bool shouldEvict = fs.CacheAdd(this);
        Cached = true;
        CachingMu.Exit();

        if (shouldEvict)
        {
            fs.EvictCachedDentry(ctx);
        }
    }

    /// <summary>Ensures d is not on the LRU. CachingMu is held.</summary>
    private void RemoveFromCache()
    {
        if (!Cached)
        {
            return;
        }
        Inode.Fs.CacheRemove(this);
        Cached = false;
    }

    /// <summary>
    /// Takes d off the LRU and destroys it, unless a racing lookup revived
    /// it or a racing evictor claimed it. CachingMu is held on entry and
    /// released on return.
    /// </summary>
    public void EvictAndUnlockCachingMu(IContext ctx)
    {
        RemoveFromCache();

        Dentry? parent = Parent;
        if (parent is null)
        {
            // The root never enters the LRU.
            CachingMu.Exit();
            throw new InvalidOperationException("erofs.dentry.evictAndUnlockCachingMu() called on the root");
        }

        parent.DirMu.Lock();

        // Recheck under parent.DirMu, which serializes against lookup.
        if (Volatile.Read(ref _refs) != 0 || Inode.WatchesSize() != 0)
        {
            parent.DirMu.Unlock();
            CachingMu.Exit();
            return;
        }

        parent.ChildMap!.Remove(Name);

        // Claim d so a racing evictor bails at the recheck above.
        Volatile.Write(ref _refs, -1);

        parent.DirMu.Unlock();

        // Destroy may cascade into evicting another dentry; release
        // CachingMu first so no thread holds two dentries' CachingMu.
        CachingMu.Exit();

        Destroy(ctx);
    }

    /// <summary>
    /// Tears down a dentry claimed with refs == -1 and unreachable from its
    /// parent; drops the inode and parent references. No locks are held.
    /// </summary>
    private void Destroy(IContext ctx)
    {
        if (Volatile.Read(ref _refs) != -1)
        {
            throw new InvalidOperationException("erofs.dentry.destroy() on an unclaimed dentry");
        }

        Refs.Refs.Unregister(this);

        Inode.DecRef(ctx);

        // Drop the parent ref, which may cascade into parent.CheckCaching.
        Parent?.DecRef(ctx);
    }

    public void InotifyWithParent(IContext ctx, uint events, uint cookie, EventType et)
    {
        if (Inode.Ino.IsDir())
        {
            events |= Linux.IN_ISDIR;
        }
        // Linux always notifies the parent first.
        Parent?.Inode.WatchesOrNull?.Notify(ctx, Name.Span, events, cookie, et, false);
        Inode.WatchesOrNull?.Notify(ctx, default, events, cookie, et, false);
    }

    public Watches? Watches() => Inode.Watches();

    public ILandlockSlot? LandlockSlot() => Inode;

    public void OnZeroWatches(IContext ctx) => CheckCaching(ctx);

    public Errno Open(IContext ctx, ResolvingPath rp, in OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        AccessTypes ats = VfsFns.AccessTypesForOpenFlags(opts);
        Errno err = Inode.CheckPermissions(rp.Credentials(), ats);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ushort ft = Inode.FileType();
        if (opts.FileExec && ft != Linux.S_IFREG && ft != Linux.S_IFLNK)
        {
            // Only regular files may be executed, and exec opens of special
            // files fail with EACCES rather than ENXIO, as in Linux's
            // fs/namei.c:may_open(). Symlinks are exempt so they give ELOOP.
            return Errno.EACCES;
        }

        switch (ft)
        {
            case Linux.S_IFREG:
                {
                    if (ats.MayWrite())
                    {
                        return Errno.EROFS;
                    }
                    var rfd = new RegularFileFD(this);
                    err = rfd.Vfsfd.Init(rfd, opts.Flags, rp.Credentials(), rp.Mount(), Vfsd, new FileDescriptionOptions { AllowDirectIO = true });
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    fd = rfd.Vfsfd;
                    return Errno.NOERRNO;
                }
            case Linux.S_IFDIR:
                {
                    // Can't open directories with O_CREAT.
                    if ((opts.Flags & Linux.O_CREAT) != 0)
                    {
                        return Errno.EISDIR;
                    }
                    // Can't open directories writably.
                    if (ats.MayWrite())
                    {
                        return Errno.EISDIR;
                    }
                    if ((opts.Flags & Linux.O_DIRECT) != 0)
                    {
                        return Errno.EINVAL;
                    }
                    var dfd = new DirectoryFD(this);
                    err = dfd.Vfsfd.Init(dfd, opts.Flags, rp.Credentials(), rp.Mount(), Vfsd, new FileDescriptionOptions { AllowDirectIO = true });
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    fd = dfd.Vfsfd;
                    return Errno.NOERRNO;
                }
            case Linux.S_IFLNK:
                // Can't open symlinks without O_PATH, which the VFS handles.
                return Errno.ELOOP;
            default:
                return Errno.ENXIO;
        }
    }
}

/// <summary>The base of EROFS file descriptions (Go fileDescription).</summary>
internal abstract class ErofsFD : FileDescriptionImpl
{
    public readonly FileDescription Vfsfd = new();

    // A restored description passes null and binds its dentry in
    // BindRestored once its vfsfd is loaded.
    protected ErofsFD(Dentry? d)
    {
        if (d is not null)
        {
            D = d;
            InitLocks(d.Inode.Locks);
        }
    }

    public Dentry D { get; private set; } = null!;

    // Go finds the dentry through the description's.
    internal void BindRestored()
    {
        D = (Dentry)Vfsfd.Dentry().Impl();
        InitLocks(D.Inode.Locks);
    }

    public Inode Inode => D.Inode;

    public Filesystem Filesystem() => (Filesystem)Vfsfd.Mount().Filesystem().Impl();

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        Inode.StatTo(ref stat);
        return Errno.NOERRNO;
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => Errno.EROFS;

    public override Errno StatFS(IContext ctx, out Statfs statfs)
    {
        statfs = Filesystem().StatFS();
        return Errno.NOERRNO;
    }

    public override Errno ListXattr(IContext ctx, ulong size, out List<string>? names) =>
        Inode.ListXattr(AuthPkg.CredentialsFromContext(ctx), size, out names);

    public override Errno GetXattr(IContext ctx, GetXattrOptions opts, out ByteString value) =>
        Inode.GetXattr(AuthPkg.CredentialsFromContext(ctx), opts, out value);

    public override Errno SetXattr(IContext ctx, SetXattrOptions opts) => Errno.EROFS;

    public override Errno RemoveXattr(IContext ctx, string name) => Errno.EROFS;

    public override Errno Sync(IContext ctx, SyncOptions opts) => Errno.NOERRNO;

    public override void Release(IContext ctx)
    {
    }
}

/// <summary>Generic dentry tree helpers over EROFS dentries (Go fstree.go).</summary>
internal static class Fstree
{
    public static bool IsDescendant(Filesystem fs, VfsDentry? vfsroot, Dentry? d)
    {
        fs.AncestryMu.RLock();
        try
        {
            while (d is not null && !ReferenceEquals(d.Vfsd, vfsroot))
            {
                d = d.Parent;
            }
            return d is not null;
        }
        finally
        {
            fs.AncestryMu.RUnlock();
        }
    }

    public static void WalkAncestors(Filesystem fs, Dentry? d, Func<VfsDentry, bool> visit)
    {
        fs.AncestryMu.RLock();
        try
        {
            for (; d is not null; d = d.Parent)
            {
                if (!visit(d.Vfsd))
                {
                    return;
                }
            }
        }
        finally
        {
            fs.AncestryMu.RUnlock();
        }
    }

    public static Errno PrependPath(Filesystem fs, VirtualDentry vfsroot, Mount? mnt, Dentry d, ref Fspath.Builder b)
    {
        Mount? rootMnt = vfsroot.MountOrNull;
        VfsDentry? rootD = rootMnt is null ? null : vfsroot.Dentry;
        fs.AncestryMu.RLock();
        try
        {
            while (true)
            {
                if (ReferenceEquals(mnt, rootMnt) && ReferenceEquals(d.Vfsd, rootD))
                {
                    return VfsFns.PrependPathAtVFSRootError;
                }
                if (mnt is not null && ReferenceEquals(d.Vfsd, mnt.Root()))
                {
                    return Errno.NOERRNO;
                }
                Dentry? parent = d.Parent;
                if (parent is null)
                {
                    return VfsFns.PrependPathAtNonMountRootError;
                }
                b.PrependComponent(d.Name.Span);
                d = parent;
            }
        }
        finally
        {
            fs.AncestryMu.RUnlock();
        }
    }
}
