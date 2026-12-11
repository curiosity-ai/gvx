// Port of the dentry type of pkg/sentry/fsimpl/gofer/gofer.go with
// fstree.go, time.go, symlink.go, and the dentry helpers of directory.go.

using System.Runtime.CompilerServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using Gvx.Sync;
using DirtySet = Gvx.Sentry.Fsutil.DirtySet;
using FileMode = Gvx.Abi.FileMode;
using FsutilPkg = Gvx.Sentry.Fsutil.Fsutil;
using SyncLock = System.Threading.Lock;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Gofer;

/// <summary>Dentries to check for caching after an operation (Go *[]*dentry).</summary>
internal sealed class DropList : List<Dentry>
{
    [ThreadStatic]
    private static DropList? t_cached;

    public static DropList Get()
    {
        DropList? ds = t_cached;
        if (ds is not null)
        {
            t_cached = null;
            return ds;
        }
        return new DropList();
    }

    public static void Put(DropList ds)
    {
        ds.Clear();
        t_cached = ds;
    }

    /// <summary>Go appendDentry.</summary>
    public static void Append(ref DropList? ds, Dentry d) => (ds ??= Get()).Add(d);

    /// <summary>
    /// Go appendNewChildDentry: the parent first, since checking it may make
    /// room in the cache for the child.
    /// </summary>
    public static void AppendNewChild(ref DropList? ds, Dentry parent, Dentry child)
    {
        Append(ref ds, parent);
        Append(ref ds, child);
    }
}

/// <summary>A gofer dentry (Go gofer.dentry).</summary>
internal sealed partial class Dentry : IDentryImpl, IWriteCounter, IMappable
{
    public readonly VfsDentry Vfsd = new();

    // Refs is the reference count. Each dentry holds a reference on its
    // parent. Synthetic dentries and dentries with an endpoint hold an extra
    // reference until unlinked or invalidated. -1 means destroyed.
    public long Refs;

    // The parent directory, or null at a filesystem root. Protected by
    // Filesystem.RenameMu.
    private Dentry? _parent;

    // The name in the parent. Protected by RenameMu and AncestryMu.
    public ByteString Name;

    // The inode this dentry represents. Immutable.
    public readonly Inode Inode;

    // Nonzero once the file has been deleted.
    private int _deleted;

    // CachingMu synchronizes concurrent caching attempts on this dentry.
    public readonly SyncLock CachingMu = new();

    // Cached is true if the dentry is in the dentry cache. Protected by CachingMu.
    public bool Cached;

    // CacheEntry links the dentry into the dentry cache. Protected by the cache's Mu.
    public readonly LinkedListNode<Dentry> CacheEntry;

    // SyncableListEntry links the dentry into Filesystem.SyncableDentries.
    public readonly LinkedListNode<Dentry> SyncableListEntry;

    // OpMu synchronizes operations on this dentry: writers mutate the tree.
    public RWMutex OpMu;

    // ChildrenMu protects the cached children data.
    public readonly SyncLock ChildrenMu = new();

    // Children maps child names to dentries; null values are names known
    // not to exist (negative children). Protected by ChildrenMu.
    public Dictionary<ByteString, Dentry?>? Children;

    public StringFixedCache NegativeChildrenCache = new();
    public int NegativeChildren;
    public int SyntheticChildren;

    // Dirents caches the directory listing, and ChildrenSet its names, when
    // CachedMetadataAuthoritative(). Protected by ChildrenMu.
    public List<Dirent>? Dirents;
    public HashSet<ByteString>? ChildrenSet;

    // ForMountpoint marks directories created for mount points at startup.
    public bool ForMountpoint;

    public Dentry(Inode inode)
    {
        Inode = inode;
        CacheEntry = new LinkedListNode<Dentry>(this);
        SyncableListEntry = new LinkedListNode<Dentry>(this);
        Vfsd.Init(this);
    }

    public Filesystem Fs => Inode.Fs;

    public Dentry? Parent
    {
        get => Volatile.Read(ref _parent);
        set => Volatile.Write(ref _parent, value);
    }

    public bool IsDir() => Inode.FileType() == Linux.S_IFDIR;

    public bool IsDeleted() => Volatile.Read(ref _deleted) != 0;

    public void SetDeleted() => Volatile.Write(ref _deleted, 1);

    /// <inheritdoc/>
    public WriteCount WriteCount() => Inode.WriteCount;

    /// <summary>Returns Name under AncestryMu (Go loadName).</summary>
    public ByteString LoadName()
    {
        Fs.AncestryMu.RLock();
        try
        {
            return Name;
        }
        finally
        {
            Fs.AncestryMu.RUnlock();
        }
    }

    /// <summary>Go dentry.statTo.</summary>
    public void StatTo(ref Statx stat)
    {
        Inode i = Inode;
        stat.Mask = Linux.STATX_TYPE | Linux.STATX_MODE | Linux.STATX_NLINK | Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_ATIME | Linux.STATX_MTIME | Linux.STATX_CTIME | Linux.STATX_INO | Linux.STATX_SIZE | Linux.STATX_BLOCKS;
        stat.Blksize = i.BlockSize;
        stat.Nlink = i.Nlink;
        if (stat.Nlink == 0)
        {
            // The remote filesystem doesn't support link count; make
            // something up, as Linux's fs/inode.c:inode_init_always() does.
            stat.Nlink = 1;
        }
        stat.UID = i.Uid;
        stat.GID = i.Gid;
        stat.Mode = (ushort)i.Mode;
        stat.Ino = i.Ino;
        stat.Size = i.Size;
        // This is consistent with regularFileFD.Seek(), which treats regular
        // files as having no holes.
        stat.Blocks = (stat.Size + 511) / 512;
        stat.Atime = Linux.NsecToStatxTimestamp(i.Atime);
        if (i.BtimeValid)
        {
            stat.Mask |= Linux.STATX_BTIME;
            stat.Btime = Linux.NsecToStatxTimestamp(i.Btime);
        }
        stat.Ctime = Linux.NsecToStatxTimestamp(i.Ctime);
        stat.Mtime = Linux.NsecToStatxTimestamp(i.Mtime);
        stat.DevMajor = Linux.UNNAMED_MAJOR;
        stat.DevMinor = i.DevMinor;
        stat.RdevMajor = i.RdevMajor;
        stat.RdevMinor = i.RdevMinor;
    }

    /// <summary>Go dentry.setStat. Preconditions: Fs.RenameMu is locked.</summary>
    public Errno SetStat(IContext ctx, Credentials creds, ref SetStatOptions opts, Mount mnt)
    {
        ref Statx stat = ref opts.Stat;
        if (stat.Mask == 0)
        {
            return Errno.NOERRNO;
        }
        if ((stat.Mask & ~(uint)(Linux.STATX_MODE | Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_ATIME | Linux.STATX_MTIME | Linux.STATX_SIZE)) != 0)
        {
            return Errno.EPERM;
        }
        Inode i = Inode;
        var mode = new FileMode((ushort)i.Mode);
        Errno err = VfsFns.CheckSetStat(ctx, creds, ref opts, mode, null, new KUID(i.Uid), new KGID(i.Gid));
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (opts.NeedWritePerm)
        {
            // truncate(2), unlike ftruncate(2), acquires write access to the
            // file and so fails with ETXTBSY if it is being executed.
            err = i.WriteCount.CheckWrite();
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        err = mnt.CheckBeginWrite();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if ((stat.Mask & Linux.STATX_SIZE) != 0)
            {
                // Reject attempts to truncate files other than regular files,
                // since filesystem implementations may return the wrong errno.
                switch (mode.FileType().Value)
                {
                    case Linux.S_IFREG:
                        break;
                    case Linux.S_IFDIR:
                        return Errno.EISDIR;
                    default:
                        return Errno.EINVAL;
                }
            }

            long now = 0;
            if (i.CachedMetadataAuthoritative())
            {
                // Truncate updates mtime.
                if ((stat.Mask & (Linux.STATX_SIZE | Linux.STATX_MTIME)) == Linux.STATX_SIZE)
                {
                    stat.Mask |= Linux.STATX_MTIME;
                    stat.Mtime = new StatxTimestamp { Nsec = Linux.UTIME_NOW };
                }

                // Use client clocks for timestamps.
                now = Fs.NowNanos();
                if ((stat.Mask & Linux.STATX_ATIME) != 0 && stat.Atime.Nsec == Linux.UTIME_NOW)
                {
                    stat.Atime = Linux.NsecToStatxTimestamp(now);
                }
                if ((stat.Mask & Linux.STATX_MTIME) != 0 && stat.Mtime.Nsec == Linux.UTIME_NOW)
                {
                    stat.Mtime = Linux.NsecToStatxTimestamp(now);
                }
            }

            lock (i.MetadataMu)
            {
                // Avoid the SetStat RPC if UID/GID is not actually changing.
                if ((stat.Mask & Linux.STATX_UID) != 0 && stat.UID == i.Uid)
                {
                    stat.Mask &= ~(uint)Linux.STATX_UID;
                }
                if ((stat.Mask & Linux.STATX_GID) != 0 && stat.GID == i.Gid)
                {
                    stat.Mask &= ~(uint)Linux.STATX_GID;
                }

                if (opts.ClearPrivs)
                {
                    if ((stat.Mask & Linux.STATX_MODE) != 0)
                    {
                        stat.Mode = (ushort)VfsFns.ClearSUIDAndSGID(stat.Mode);
                    }
                    else
                    {
                        uint oldMode = i.Mode;
                        uint updatedMode = VfsFns.ClearSUIDAndSGID(oldMode);
                        if (updatedMode != oldMode)
                        {
                            stat.Mode = (ushort)updatedMode;
                            stat.Mask |= Linux.STATX_MODE;
                        }
                    }
                }

                // failureMask indicates attributes the remote filesystem could
                // not set; the others are still updated in the cache.
                uint failureMask = 0;
                Errno failureErr = Errno.NOERRNO;
                if (!i.IsSynthetic())
                {
                    if (stat.Mask != 0)
                    {
                        err = i.PrepareSetStat(ctx, ref stat, this);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        i.HandleMu.RLock();
                        if ((stat.Mask & Linux.STATX_SIZE) != 0)
                        {
                            // DataMu serializes the size update with writeback.
                            i.DataMu.Lock();
                        }
                        err = i.SetStatLocked(ctx, ref stat, out failureMask, out failureErr);
                        i.HandleMu.RUnlock();
                        if (err != Errno.NOERRNO)
                        {
                            if ((stat.Mask & Linux.STATX_SIZE) != 0)
                            {
                                i.DataMu.Unlock();
                            }
                            return err;
                        }
                        if ((stat.Mask & Linux.STATX_SIZE) != 0)
                        {
                            if ((failureMask & Linux.STATX_SIZE) == 0)
                            {
                                // The size should be kept up to date, and
                                // privatized copy-on-write mappings of
                                // truncated pages need to be invalidated, even
                                // if InteropModeShared is in effect.
                                i.UpdateSizeAndUnlockDataMuLocked(stat.Size);
                            }
                            else
                            {
                                i.DataMu.Unlock();
                            }
                        }
                    }
                    if (Fs.Opts.Interop == InteropMode.InteropModeShared)
                    {
                        // Revalidation overwrites the metadata before the next use.
                        return Errno.NOERRNO;
                    }
                }
                if ((stat.Mask & Linux.STATX_MODE) != 0 && (failureMask & Linux.STATX_MODE) == 0)
                {
                    i.Mode = i.FileType() | stat.Mode;
                }
                if ((stat.Mask & Linux.STATX_UID) != 0 && (failureMask & Linux.STATX_UID) == 0)
                {
                    i.Uid = stat.UID;
                }
                if ((stat.Mask & Linux.STATX_GID) != 0 && (failureMask & Linux.STATX_GID) == 0)
                {
                    i.Gid = stat.GID;
                }
                // Atime and Mtime cannot be UTIME_NOW here; see Go.
                if ((stat.Mask & Linux.STATX_ATIME) != 0 && (failureMask & Linux.STATX_ATIME) == 0)
                {
                    i.Atime = stat.Atime.ToNsec();
                    i.AtimeDirty = 0;
                }
                if ((stat.Mask & Linux.STATX_MTIME) != 0 && (failureMask & Linux.STATX_MTIME) == 0)
                {
                    i.Mtime = stat.Mtime.ToNsec();
                    i.MtimeDirty = 0;
                }
                i.Ctime = now;
                if (failureMask != 0)
                {
                    // Setting some attribute failed on the remote filesystem.
                    return failureErr;
                }
                return Errno.NOERRNO;
            }
        }
        finally
        {
            mnt.EndWrite();
        }
    }

    /// <summary>Go dentry.doAllocate.</summary>
    public Errno DoAllocate(IContext ctx, ulong offset, ulong length, Func<Errno> allocate)
    {
        Inode i = Inode;
        lock (i.MetadataMu)
        {
            // Allocating a smaller size is a noop.
            ulong size = offset + length;
            if (i.CachedMetadataAuthoritative() && size <= i.Size)
            {
                return Errno.NOERRNO;
            }
            Errno err = allocate();
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            i.UpdateSizeLocked(size);
            if (i.CachedMetadataAuthoritative())
            {
                TouchCMtimeLocked();
            }
            return Errno.NOERRNO;
        }
    }

    public Errno CheckPermissions(Credentials creds, AccessTypes ats) =>
        VfsFns.GenericCheckPermissions(creds, ats, new FileMode((ushort)Inode.Mode), null, new KUID(Inode.Uid), new KGID(Inode.Gid));

    /// <summary>Go dentry.checkXattrPermissions. Preconditions: MetadataMu is locked.</summary>
    public Errno CheckXattrPermissions(Credentials creds, string name, AccessTypes ats)
    {
        // Deny access to the "system" namespaces since applications may
        // expect these to affect kernel behavior in unimplemented ways.
        if (name.StartsWith(Linux.XATTR_SYSTEM_PREFIX, StringComparison.Ordinal))
        {
            return Errno.EOPNOTSUPP;
        }
        // Disallow the "trusted" namespace because neither the gofer nor the
        // sentry can set these.
        if (name.StartsWith(Linux.XATTR_TRUSTED_PREFIX, StringComparison.Ordinal))
        {
            return Errno.EOPNOTSUPP;
        }
        // Do not allow writes to the "security" namespace on the host.
        if (ats.MayWrite() && name.StartsWith(Linux.XATTR_SECURITY_PREFIX, StringComparison.Ordinal))
        {
            return Errno.EOPNOTSUPP;
        }
        var mode = new FileMode((ushort)Inode.Mode);
        var kuid = new KUID(Inode.Uid);
        var kgid = new KGID(Inode.Gid);
        // Linux only skips the read permission check for reads of security.*,
        // system.*, and trusted.* xattrs; see fs/xattr.c:xattr_permission().
        if (ats.MayWrite() || VfsFns.XattrReadNeedsFilePermission(name))
        {
            Errno err = VfsFns.GenericCheckPermissions(creds, ats, mode, null, kuid, kgid);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        return VfsFns.CheckXattrPermissions(creds, ats, mode, kuid, name);
    }

    public Errno MayDelete(Credentials creds, Dentry child) =>
        VfsFns.CheckDeleteSticky(creds, new FileMode((ushort)Inode.Mode), new KUID(Inode.Uid), new KUID(child.Inode.Uid), new KGID(child.Inode.Gid));

    public static uint DentryUID(uint uid) => uid == Gvx.Lisafs.Lisafs.NoUID ? Auth.OverflowUID.Value : uid;

    public static uint DentryGID(uint gid) => gid == Gvx.Lisafs.Lisafs.NoGID ? Auth.OverflowGID.Value : gid;

    /// <inheritdoc/>
    public void IncRef()
    {
        // Refs may be 0 if RenameMu is locked, which serializes against
        // CheckCachingLocked.
        Interlocked.Increment(ref Refs);
    }

    /// <inheritdoc/>
    public bool TryIncRef()
    {
        while (true)
        {
            long r = Volatile.Read(ref Refs);
            if (r <= 0)
            {
                return false;
            }
            if (Interlocked.CompareExchange(ref Refs, r + 1, r) == r)
            {
                return true;
            }
        }
    }

    /// <inheritdoc/>
    public void DecRef(IContext ctx)
    {
        if (DecRefNoCaching() == 0)
        {
            CheckCachingLocked(ctx, false, false);
        }
    }

    /// <summary>
    /// Decrements Refs without checking caching, even at zero (Go
    /// decRefNoCaching); the caller ensures CheckCachingLocked runs later.
    /// </summary>
    public long DecRefNoCaching()
    {
        long r = Interlocked.Decrement(ref Refs);
        if (r < 0)
        {
            ThrowNoRef();
        }
        return r;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowNoRef() => throw new InvalidOperationException("gofer.dentry.decRefNoCaching() called without holding a reference");

    /// <inheritdoc/>
    public void InotifyWithParent(IContext ctx, uint events, uint cookie, EventType et)
    {
        if (IsDir())
        {
            events |= Linux.IN_ISDIR;
        }
        Fs.AncestryMu.RLock();
        try
        {
            // Linux always notifies the parent first.
            Dentry? parent = Parent;
            parent?.Inode.Watches.Notify(ctx, Name, events, cookie, et, IsDeleted());
            Inode.Watches.Notify(ctx, default, events, cookie, et, IsDeleted());
        }
        finally
        {
            Fs.AncestryMu.RUnlock();
        }
    }

    /// <inheritdoc/>
    public Watches? Watches() => Inode.Watches;

    /// <summary>
    /// The inode's Landlock slot. If the host replaces a directory and
    /// revalidation replaces its dentry, the new inode has no object.
    /// </summary>
    public ILandlockSlot? LandlockSlot() => Inode;

    /// <summary>
    /// Returns ctx with a list that OnZeroWatches appends to instead of
    /// checking caching under the caller's lock (Go withCheckCachingList).
    /// </summary>
    public static IContext WithCheckCachingList(IContext ctx, ref DropList? ds) =>
        Context.WithValue(ctx, Gofer.CtxCheckCachingList, ds ??= DropList.Get());

    /// <inheritdoc/>
    public void OnZeroWatches(IContext ctx)
    {
        if (ctx.Value(Gofer.CtxCheckCachingList) is DropList ds)
        {
            ds.Add(this);
            return;
        }
        CheckCachingLocked(ctx, false, false);
    }

    /// <summary>
    /// Caches, evicts, or destroys the dentry after its reference count
    /// reaches zero or it is disowned (Go checkCachingLocked). It may be
    /// called on a destroyed dentry.
    /// </summary>
    /// <remarks>
    /// Preconditions: Fs.RenameMu is locked for writing if
    /// renameMuWriteLocked; it may be temporarily unlocked unless keepRenameMu.
    /// </remarks>
    public void CheckCachingLocked(IContext ctx, bool renameMuWriteLocked, bool keepRenameMu)
    {
        Filesystem fs = Fs;
        CachingMu.Enter();
        long refs = Volatile.Read(ref Refs);
        if (refs == -1)
        {
            // Dentry has already been destroyed.
            CachingMu.Exit();
            return;
        }
        if (refs > 0)
        {
            // The cache may hold dentries with references, but removing this
            // one now keeps the cache small.
            RemoveFromCacheLocked();
            CachingMu.Exit();
            return;
        }
        // Deleted and invalidated dentries with zero references are no
        // longer reachable by path resolution and should be dropped now.
        if (Vfsd.IsDead())
        {
            RemoveFromCacheLocked();
            CachingMu.Exit();
            if (!renameMuWriteLocked)
            {
                // DestroyLocked needs RenameMu locked for writing.
                fs.RenameMu.Lock();
            }
            try
            {
                if (!renameMuWriteLocked && Volatile.Read(ref Refs) != 0)
                {
                    // Someone took a reference, or the dentry was destroyed
                    // before RenameMu could be acquired.
                    return;
                }
                DropList? ds = null;
                if (IsDeleted())
                {
                    // HandleDeletion sends IN_DELETE_SELF, which may call
                    // OnZeroWatches on watch targets with RenameMu locked.
                    // Hand it a list so it does not re-enter this method.
                    Inode.Watches.HandleDeletion(WithCheckCachingList(ctx, ref ds));
                }
                DestroyLocked(ctx, keepRenameMu);
                if (ds is not null)
                {
                    // This dentry is destroyed now, so checking it is a no-op.
                    foreach (Dentry td in ds)
                    {
                        td.CheckCachingLocked(ctx, true, keepRenameMu);
                    }
                    DropList.Put(ds);
                }
            }
            finally
            {
                if (!renameMuWriteLocked)
                {
                    fs.RenameMu.Unlock();
                }
            }
            return;
        }
        if (Vfsd.IsEvictable())
        {
            CachingMu.Exit();
            // Attempt to evict.
            if (renameMuWriteLocked)
            {
                EvictLocked(ctx, keepRenameMu);
                return;
            }
            Evict(ctx);
            return;
        }
        // A dentry with inotify watches that is neither deleted nor
        // invalidated can't be evicted, or its watches would be lost.
        if (Inode.Watches.Size() > 0)
        {
            RemoveFromCacheLocked();
            CachingMu.Exit();
            return;
        }

        if (Volatile.Read(ref fs.Released) != 0)
        {
            CachingMu.Exit();
            if (!renameMuWriteLocked)
            {
                fs.RenameMu.Lock();
            }
            try
            {
                Dentry? parent = Parent;
                if (parent is not null)
                {
                    lock (parent.ChildrenMu)
                    {
                        parent.Children?.Remove(Name);
                    }
                }
                DestroyLocked(ctx, keepRenameMu);
            }
            finally
            {
                if (!renameMuWriteLocked)
                {
                    fs.RenameMu.Unlock();
                }
            }
            return;
        }

        DentryCache cache = fs.DentryCache;
        cache.Mu.Enter();
        // If the dentry is already cached, just move it to the front of the LRU.
        if (Cached)
        {
            cache.Dentries.Remove(CacheEntry);
            cache.Dentries.AddFirst(CacheEntry);
            cache.Mu.Exit();
            CachingMu.Exit();
            return;
        }
        // Cache the dentry, then evict the least recently used one if the
        // cache becomes over-full.
        cache.Dentries.AddFirst(CacheEntry);
        cache.DentriesLen++;
        Cached = true;
        bool shouldEvict = cache.DentriesLen > cache.MaxCachedDentries;
        cache.Mu.Exit();
        CachingMu.Exit();

        if (shouldEvict)
        {
            if (!renameMuWriteLocked)
            {
                fs.RenameMu.Lock();
            }
            try
            {
                fs.EvictCachedDentryLocked(ctx, keepRenameMu);
            }
            finally
            {
                if (!renameMuWriteLocked)
                {
                    fs.RenameMu.Unlock();
                }
            }
        }
    }

    /// <summary>Preconditions: CachingMu is locked.</summary>
    public void RemoveFromCacheLocked()
    {
        if (Cached)
        {
            DentryCache cache = Fs.DentryCache;
            lock (cache.Mu)
            {
                cache.Dentries.Remove(CacheEntry);
                cache.DentriesLen--;
            }
            Cached = false;
        }
    }

    /// <summary>Preconditions: Fs.RenameMu is not locked for writing.</summary>
    public void Evict(IContext ctx)
    {
        Fs.RenameMu.Lock();
        try
        {
            EvictLocked(ctx, false);
        }
        finally
        {
            Fs.RenameMu.Unlock();
        }
    }

    /// <summary>Preconditions: Fs.RenameMu is locked for writing.</summary>
    public void EvictLocked(IContext ctx, bool keepRenameMu)
    {
        CachingMu.Enter();
        RemoveFromCacheLocked();
        // Refs or watches may have become non-zero since the dentry was cached.
        if (Volatile.Read(ref Refs) != 0 || Inode.Watches.Size() != 0)
        {
            CachingMu.Exit();
            return;
        }
        Dentry? parent = Parent;
        if (parent is not null)
        {
            parent.OpMu.Lock();
            try
            {
                if (!Vfsd.IsDead())
                {
                    // The dentry can't be a mount point, since VFS holds
                    // references on mount points.
                    List<IRefCounter>? rcs = Fs.Vfsfs.VirtualFilesystem().InvalidateDentry(ctx, Vfsd);
                    if (rcs is not null)
                    {
                        foreach (IRefCounter rc in rcs)
                        {
                            rc.DecRef(ctx);
                        }
                    }
                    lock (parent.ChildrenMu)
                    {
                        parent.Children?.Remove(Name);
                    }
                }
            }
            finally
            {
                parent.OpMu.Unlock();
            }
        }
        // Now that the dentry is dead, concurrent caching attempts try to
        // destroy it, which needs RenameMu, which we hold.
        CachingMu.Exit();
        DestroyLocked(ctx, keepRenameMu);
    }

    /// <summary>Destroys an uncached, unparented dentry (Go destroyDisconnected).</summary>
    public void DestroyDisconnected(IContext ctx, bool destroyInode)
    {
        if (destroyInode)
        {
            Inode.Destroy(ctx, this);
        }
        if (!Inode.IsSynthetic())
        {
            // Client timestamps that differ from the server's are not written
            // back; Go deems that too expensive.
            lock (Fs.SyncMu)
            {
                if (SyncableListEntry.List is not null)
                {
                    Fs.SyncableDentries.Remove(SyncableListEntry);
                }
            }
        }
        // Drop references and stop tracking this child.
        Volatile.Write(ref Refs, -1);
    }

    /// <summary>
    /// Destroys the dentry (Go destroyLocked).
    /// Preconditions: Fs.RenameMu is locked for writing; Refs == 0; the
    /// dentry is not reachable from its former parent.
    /// </summary>
    public void DestroyLocked(IContext ctx, bool keepRenameMu)
    {
        switch (Volatile.Read(ref Refs))
        {
            case 0:
                // Mark the dentry destroyed.
                Volatile.Write(ref Refs, -1);
                break;
            case -1:
                throw new InvalidOperationException("dentry.destroyLocked() called on already destroyed dentry");
            default:
                throw new InvalidOperationException("dentry.destroyLocked() called with references on the dentry");
        }

        Filesystem fs = Fs;
        bool destroyInode = false;
        // Remove the inode from the inode map.
        lock (fs.InodeMu)
        {
            if (Inode.DecRefReachedZero())
            {
                destroyInode = true;
                // Only non-directory inodes are cached in InodeByKey. Check
                // identity so that a stale inode whose key was superseded
                // doesn't evict the newer inode.
                if (!IsDir() && fs.InodeByKey.TryGetValue(Inode.InoKey, out Inode? cur) && ReferenceEquals(cur, Inode))
                {
                    fs.InodeByKey.Remove(Inode.InoKey);
                }
            }
        }

        if (keepRenameMu)
        {
            DestroyDisconnected(ctx, destroyInode);
        }
        else
        {
            // Release RenameMu during resource cleanup to improve scalability.
            fs.RenameMu.Unlock();
            try
            {
                DestroyDisconnected(ctx, destroyInode);
            }
            finally
            {
                fs.RenameMu.Lock();
            }
        }

        // Drop the reference held on the parent without recursively locking
        // RenameMu.
        Dentry? parent = Parent;
        if (parent is not null && parent.DecRefNoCaching() == 0)
        {
            parent.CheckCachingLocked(ctx, true, keepRenameMu);
        }
    }

    /// <summary>Go dentry.ensureSharedHandle. Preconditions: !synthetic; a regular file or directory.</summary>
    public Errno EnsureSharedHandle(IContext ctx, bool read, bool write, bool trunc)
    {
        Inode i = Inode;
        // O_TRUNC unconditionally requires a new handle opened with O_TRUNC.
        if (!trunc)
        {
            // Handles are only upgraded while the inode is alive, so a check
            // under the read lock suffices in the common case.
            i.HandleMu.RLock();
            bool canReuseCurHandle = (!read || i.IsReadHandleOk()) && (!write || i.IsWriteHandleOk());
            i.HandleMu.RUnlock();
            if (canReuseCurHandle)
            {
                return Errno.NOERRNO;
            }
        }

        i.HandleMu.Lock();
        bool needNewHandle = (read && !i.IsReadHandleOk()) || (write && !i.IsWriteHandleOk()) || trunc;
        if (!needNewHandle)
        {
            i.HandleMu.Unlock();
            // Current handles are sufficient.
            return Errno.NOERRNO;
        }

        Span<int> fdsToCloseArr = stackalloc int[2];
        int nFdsToClose = 0;
        bool invalidateTranslations = false;
        // Get a new handle. If this file has been opened for both reading and
        // writing, try to get a single handle usable for both.
        bool openReadable = i.IsReadHandleOk() || read;
        bool openWritable = i.IsWriteHandleOk() || write;
        Errno err = OpenHandle(ctx, openReadable, openWritable, trunc, out Handle h);
        if (err == Errno.EACCES && (openReadable != read || openWritable != write))
        {
            // Permissions may have changed since the file was first opened,
            // so use separate handles for reading and writing.
            Log.Debugf($"gofer.dentry.ensureSharedHandle: bifurcating read/write handles for dentry {RuntimeHelpers.GetHashCode(this):x}");
            openReadable = read;
            openWritable = write;
            err = OpenHandle(ctx, openReadable, openWritable, trunc, out h);
        }
        if (err != Errno.NOERRNO)
        {
            i.HandleMu.Unlock();
            return err;
        }

        // Update ReadFD and WriteFD.
        if (h.Fd >= 0)
        {
            if (openReadable && openWritable && (i.ReadFD < 0 || i.WriteFD < 0 || i.ReadFD != i.WriteFD))
            {
                // Replace existing FDs with this one.
                if (i.ReadFD >= 0)
                {
                    int oldFD = i.ReadFD;
                    if (Fs.Opts.OverlayfsStaleRead)
                    {
                        // The new FD may not be coherent with the existing
                        // one, so switch to mappings of the new FD in both
                        // the application and the sentry.
                        int newFD = h.Fd;
                        err = i.MmapFile.RegenerateMappings(newFD, () => GoferHost.Dup3(newFD, oldFD, Linux.O_CLOEXEC));
                        if (err != Errno.NOERRNO)
                        {
                            i.HandleMu.Unlock();
                            Log.Warningf($"gofer.dentry.ensureSharedHandle: failed to replace sentry mappings of old FD {oldFD} with new FD {h.Fd}: {err.Message()}");
                            h.Close(ctx);
                            return err;
                        }
                        invalidateTranslations = true;
                    }
                    else
                    {
                        // Make the old FD refer to the new file description;
                        // racing users of MmapFile.FD() may see either, which
                        // refer to the same file.
                        err = GoferHost.Dup3(h.Fd, oldFD, Linux.O_CLOEXEC);
                        if (err != Errno.NOERRNO)
                        {
                            i.HandleMu.Unlock();
                            Log.Warningf($"gofer.dentry.ensureSharedHandle: failed to dup fd {h.Fd} to fd {oldFD}: {err.Message()}");
                            h.Close(ctx);
                            return err;
                        }
                    }
                    fdsToCloseArr[nFdsToClose++] = h.Fd;
                    h.Fd = oldFD;
                }
                else
                {
                    i.ReadFD = h.Fd;
                }
                int oldWriteFD = i.WriteFD;
                if (oldWriteFD != h.Fd)
                {
                    if (oldWriteFD >= 0)
                    {
                        fdsToCloseArr[nFdsToClose++] = oldWriteFD;
                    }
                    i.WriteFD = h.Fd;
                }
                // MmapFD may be negative, or equal to the old ReadFD, which
                // was dup3'd over above.
                if (i.MmapFD < 0)
                {
                    i.MmapFD = h.Fd;
                    i.MmapFile.SetFD(h.Fd);
                }
            }
            else if (openReadable && i.ReadFD < 0)
            {
                bool readHandleWasOk = i.IsReadHandleOk();
                i.ReadFD = h.Fd;
                // If the file has not been opened for writing, the new FD may
                // be used for read-only memory mappings. Translations made
                // before used the internal page cache; invalidate them.
                if (!i.IsWriteHandleOk())
                {
                    invalidateTranslations = readHandleWasOk;
                    i.MmapFD = h.Fd;
                    i.MmapFile.SetFD(h.Fd);
                }
            }
            else if (openWritable && i.WriteFD < 0)
            {
                i.WriteFD = h.Fd;
                if (i.ReadFD >= 0)
                {
                    // The existing FD is read-only and the new one is not
                    // readable, so writable mappings need the page cache.
                    invalidateTranslations = true;
                    i.MmapFD = -1;
                }
            }
            else
            {
                // The new FD is not useful.
                fdsToCloseArr[nFdsToClose++] = h.Fd;
            }
        }
        else if (openWritable && i.WriteFD < 0 && i.MmapFD >= 0)
        {
            // The file has just been opened for writing with no writable host
            // FD; switch writable mappings to the internal page cache.
            invalidateTranslations = true;
            i.MmapFD = -1;
        }

        i.UpdateHandles(ctx, h, openReadable, openWritable);
        i.HandleMu.Unlock();

        if (invalidateTranslations)
        {
            // Invalidate application mappings that may use an old FD. MapsMu
            // precedes HandleMu in the lock order.
            lock (i.MapsMu)
            {
                i.Mappings.InvalidateAll(new InvalidateOpts());
            }
        }
        for (int k = 0; k < nFdsToClose; k++)
        {
            Gvx.Interop.Posix.Close(fdsToCloseArr[k]);
        }
        return Errno.NOERRNO;
    }

    /// <summary>Go dentry.openHandle. Preconditions: !synthetic.</summary>
    public Errno OpenHandle(IContext ctx, bool read, bool write, bool trunc, out Handle h)
    {
        uint flags = Linux.O_RDONLY;
        if (read && write)
        {
            flags = Linux.O_RDWR;
        }
        else if (read)
        {
            flags = Linux.O_RDONLY;
        }
        else if (write)
        {
            flags = Linux.O_WRONLY;
        }
        else
        {
            Log.Debugf($"openHandle called with read = write = false. Falling back to read only FD.");
        }
        if (trunc)
        {
            flags |= Linux.O_TRUNC;
        }
        return Inode.OpenHandle(ctx, flags, out h);
    }

    public Errno SyncRemoteFile(IContext ctx, bool dataOnly)
    {
        Inode.HandleMu.RLock();
        try
        {
            return SyncRemoteFileLocked(ctx, dataOnly);
        }
        finally
        {
            Inode.HandleMu.RUnlock();
        }
    }

    /// <summary>Preconditions: Inode.HandleMu is locked.</summary>
    public Errno SyncRemoteFileLocked(IContext ctx, bool dataOnly)
    {
        // Prefer syncing write handles over read handles, since some remote
        // filesystems may not sync changes made through write handles
        // otherwise.
        if (Inode.IsWriteHandleOk())
        {
            Handle wh = Inode.WriteHandle();
            return dataOnly ? wh.SyncData(ctx) : wh.Sync(ctx);
        }
        Handle rh = Inode.ReadHandle();
        return dataOnly ? rh.SyncData(ctx) : rh.Sync(ctx);
    }

    public Errno SyncCachedFile(IContext ctx, bool forFilesystemSync, bool dataOnly)
    {
        Inode i = Inode;
        i.HandleMu.RLock();
        try
        {
            if (i.IsWriteHandleOk())
            {
                // Write back dirty pages to the remote file.
                i.DataMu.Lock();
                Handle h = i.WriteHandle();
                Errno werr = FsutilPkg.SyncDirtyAll(ctx, i.Cache, i.Dirty, i.Size, Fs.Mf, h.WriteFromBlocksAt);
                i.DataMu.Unlock();
                if (werr != Errno.NOERRNO)
                {
                    return werr;
                }
            }
            Errno err = SyncRemoteFileLocked(ctx, dataOnly);
            if (err != Errno.NOERRNO)
            {
                if (!forFilesystemSync)
                {
                    return err;
                }
                // Only return err if sync was reasonably expected to succeed
                // (a regular file opened for writing).
                if (i.IsRegularFile() && i.IsWriteHandleOk())
                {
                    return err;
                }
                Log.Debugf($"gofer.dentry.syncCachedFile: syncing non-writable or non-regular-file dentry failed: {err.Message()}");
            }
            return Errno.NOERRNO;
        }
        finally
        {
            i.HandleMu.RUnlock();
        }
    }

    /// <summary>Go dentry.incLinks.</summary>
    public void IncLinks()
    {
        if (Inode.Nlink == 0)
        {
            // The remote filesystem doesn't support link count.
            return;
        }
        Inode.IncNlink();
    }

    /// <summary>Go dentry.decLinks.</summary>
    public void DecLinks()
    {
        if (Inode.Nlink == 0)
        {
            return;
        }
        Inode.DecNlink();
    }

    /// <summary>Go dentry.refreshSizeLocked. Preconditions: !synthetic; MetadataMu is locked.</summary>
    public Errno RefreshSizeLocked(IContext ctx)
    {
        Inode i = Inode;
        i.HandleMu.RLock();
        if (i.WriteFD < 0)
        {
            i.HandleMu.RUnlock();
            // Use a suitable FD if we don't have a writable host FD.
            return i.UpdateMetadataLocked(ctx, Handle.NoHandle);
        }
        // statx(2) with a minimal mask is faster than fstat(2).
        Errno err = GoferHost.StatxSize(i.WriteFD, out ulong size);
        i.HandleMu.RUnlock();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        i.UpdateSizeLocked(size);
        return Errno.NOERRNO;
    }

    // time.go.

    /// <summary>Go dentry.touchAtime. Preconditions: CachedMetadataAuthoritative().</summary>
    public void TouchAtime(Mount mnt)
    {
        MountOptions opts = mnt.Options();
        if (opts.Flags.NoATime || opts.ReadOnly)
        {
            return;
        }
        if (mnt.CheckBeginWrite() != Errno.NOERRNO)
        {
            return;
        }
        long now = Fs.NowNanos();
        lock (Inode.MetadataMu)
        {
            Inode.Atime = now;
            Inode.AtimeDirty = 1;
        }
        mnt.EndWrite();
    }

    /// <summary>Go dentry.touchAtimeLocked. Preconditions: MetadataMu is locked.</summary>
    public void TouchAtimeLocked(Mount mnt)
    {
        MountOptions opts = mnt.Options();
        if (opts.Flags.NoATime || opts.ReadOnly)
        {
            return;
        }
        if (mnt.CheckBeginWrite() != Errno.NOERRNO)
        {
            return;
        }
        long now = Fs.NowNanos();
        Inode.Atime = now;
        Inode.AtimeDirty = 1;
        mnt.EndWrite();
    }

    /// <summary>Go dentry.touchCtime.</summary>
    public void TouchCtime()
    {
        long now = Fs.NowNanos();
        lock (Inode.MetadataMu)
        {
            Inode.Ctime = now;
        }
    }

    /// <summary>Go dentry.touchCMtime.</summary>
    public void TouchCMtime()
    {
        long now = Fs.NowNanos();
        lock (Inode.MetadataMu)
        {
            Inode.Mtime = now;
            Inode.Ctime = now;
            Inode.MtimeDirty = 1;
        }
    }

    /// <summary>Go dentry.touchCMtimeLocked. Preconditions: MetadataMu is locked.</summary>
    public void TouchCMtimeLocked()
    {
        long now = Fs.NowNanos();
        Inode.Mtime = now;
        Inode.Ctime = now;
        Inode.MtimeDirty = 1;
    }

    // symlink.go.

    /// <summary>Go dentry.readlink. Preconditions: the dentry is a symlink.</summary>
    public Errno Readlink(IContext ctx, Mount mnt, out ByteString target)
    {
        if (Fs.Opts.Interop == InteropMode.InteropModeShared)
        {
            return Inode.ReadlinkImpl(ctx, out target);
        }
        TouchAtime(mnt);
        Inode.DataMu.Lock();
        try
        {
            if (Inode.HaveTarget)
            {
                target = Inode.Target;
                return Errno.NOERRNO;
            }
            Errno err = Inode.ReadlinkImpl(ctx, out target);
            if (err == Errno.NOERRNO)
            {
                Inode.HaveTarget = true;
                Inode.Target = target;
            }
            return err;
        }
        finally
        {
            Inode.DataMu.Unlock();
        }
    }

    // directory.go.

    /// <summary>
    /// Caches a new child (Go cacheNewChildLocked). Throws if a non-negative
    /// child is already cached under name.
    /// Preconditions: RenameMu is locked; OpMu is held; ChildrenMu is locked.
    /// </summary>
    public void CacheNewChildLocked(Dentry child, ByteString name)
    {
        IncRef(); // reference held by child on its parent
        Fstree.SetParentAndName(Fs, child, this, name);
        if (Children is null)
        {
            Children = new Dictionary<ByteString, Dentry?>(Kernfs.NameComparer.Instance);
        }
        else if (Children.TryGetValue(name, out Dentry? c))
        {
            if (c is not null)
            {
                throw new InvalidOperationException($"cacheNewChildLocked collision; child with name={GoText.Quote(name.Span)} already cached");
            }
            // The cached child is negative. OK to cache over it.
            NegativeChildren--;
        }
        Children[name] = child;
    }

    /// <summary>Go cacheNegativeLookupLocked. Preconditions: ChildrenMu is locked.</summary>
    public void CacheNegativeLookupLocked(ByteString name)
    {
        // Don't cache negative lookups under InteropModeShared or in
        // synthetic directories; just delete any cached dentry.
        if (Fs.Opts.Interop == InteropMode.InteropModeShared || Inode.IsSynthetic())
        {
            Children?.Remove(name);
            return;
        }
        Children ??= new Dictionary<ByteString, Dentry?>(Kernfs.NameComparer.Instance);
        Children[name] = null;
        NegativeChildren++;

        if (!NegativeChildrenCache.IsInited())
        {
            // Initialize the cache with all negative names the first time
            // the count reaches the maximum.
            if (NegativeChildren >= Gofer.MaxCachedNegativeChildren)
            {
                NegativeChildrenCache.Init(Gofer.MaxCachedNegativeChildren);
                foreach (KeyValuePair<ByteString, Dentry?> kv in Children)
                {
                    if (kv.Value is null)
                    {
                        NegativeChildrenCache.Add(kv.Key);
                    }
                }
            }
        }
        else
        {
            ByteString victim = NegativeChildrenCache.Add(name);
            if (!victim.IsEmpty)
            {
                // If victim is a negative entry, delete it.
                if (Children.TryGetValue(victim, out Dentry? child) && child is null)
                {
                    Children.Remove(victim);
                    NegativeChildren--;
                }
            }
        }
    }

    /// <summary>Preconditions: ChildrenMu is locked.</summary>
    public void ClearDirentsLocked()
    {
        Dirents = null;
        ChildrenSet = null;
    }

    /// <summary>Returns the cached child, or a negative-lookup error; (null, NOERRNO) on a miss (Go getCachedChildLocked).</summary>
    public Errno GetCachedChildLocked(ReadOnlySpan<byte> name, out Dentry? child)
    {
        child = null;
        if (name.Length > Gofer.MaxFilenameLen)
        {
            return Errno.ENAMETOOLONG;
        }
        lock (ChildrenMu)
        {
            bool ok = false;
            if (Children is not null)
            {
                ok = Children.GetAlternateLookup<ReadOnlySpan<byte>>().TryGetValue(name, out child);
            }
            if (ok || Inode.IsSynthetic())
            {
                return child is null ? Errno.ENOENT : Errno.NOERRNO;
            }
            if (ChildrenSet is not null && !ChildrenSet.GetAlternateLookup<ReadOnlySpan<byte>>().Contains(name))
            {
                // The child does not exist; don't make an RPC.
                return Errno.ENOENT;
            }
            return Errno.NOERRNO;
        }
    }

    /// <summary>Go dentry.isSymlink.</summary>
    public bool IsSymlink() => Inode.IsSymlink();
}

/// <summary>Generic dentry tree helpers (Go fstree.go, genericfstree).</summary>
internal static class Fstree
{
    /// <summary>Returns the parent, or d at a root.</summary>
    public static Dentry ParentOrSelf(Dentry d) => d.Parent ?? d;

    /// <summary>Atomically replaces d's parent and name.</summary>
    public static void SetParentAndName(Filesystem fs, Dentry d, Dentry newParent, ByteString newName)
    {
        fs.AncestryMu.Lock();
        try
        {
            d.Parent = newParent;
            d.Name = newName;
        }
        finally
        {
            fs.AncestryMu.Unlock();
        }
    }

    /// <summary>Reports whether d is an ancestor of d2.</summary>
    public static bool IsAncestorDentry(Filesystem fs, Dentry d, Dentry d2)
    {
        if (d == d2)
        {
            return false;
        }
        return IsDescendant(fs, d.Vfsd, d2);
    }

    /// <summary>Reports whether d is vfsroot or one of its descendants.</summary>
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

    /// <summary>Calls visit on d and its ancestors until visit returns false.</summary>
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

    /// <summary>Go genericPrependPath.</summary>
    public static Errno PrependPath(Filesystem fs, VirtualDentry vfsroot, Mount? mnt, Dentry d, ref Fspath.Builder b)
    {
        fs.AncestryMu.RLock();
        try
        {
            while (true)
            {
                if (ReferenceEquals(mnt, vfsroot.MountOrNull) && ReferenceEquals(d.Vfsd, vfsroot.DentryOrNull))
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
                b.PrependComponent(d.Name);
                d = parent;
            }
        }
        finally
        {
            fs.AncestryMu.RUnlock();
        }
    }

    /// <summary>A pathname to d relative to its filesystem root, for debugging (Go genericDebugPathname).</summary>
    public static string DebugPathname(Filesystem fs, Dentry d)
    {
        var b = new Fspath.Builder();
        PrependPath(fs, default, null, d, ref b);
        return b.ToString();
    }
}
