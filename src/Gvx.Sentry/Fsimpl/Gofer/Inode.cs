// Port of the inode type of pkg/sentry/fsimpl/gofer/gofer.go and the
// implementation dispatch of inode_impl.go.
//
// Go stores the implementation in inode.impl and switches on its type. The
// port uses subclasses: a plain Inode is synthetic (Go impl == nil), and
// LisafsInode and DirectfsInode override the virtual methods. Base methods
// that Go reaches only through a panicking default case throw.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Kernel.Pipe;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.Vfs;
using Gvx.Sync;
using DirtySet = Gvx.Sentry.Fsutil.DirtySet;
using FileRangeSet = Gvx.Sentry.Fsutil.FileRangeSet;
using FileMode = Gvx.Abi.FileMode;
using MmapCachedFile = Gvx.Sentry.Fsutil.MmapCachedFile;
using FsutilPkg = Gvx.Sentry.Fsutil.Fsutil;
using SyncLock = System.Threading.Lock;

namespace Gvx.Sentry.Fsimpl.Gofer;

/// <summary>A filesystem object (Go gofer.inode). A plain Inode is synthetic.</summary>
internal partial class Inode : IEvictableMemoryUser, ILandlockSlot
{
    // The Landlock object of the file (Go: landlock).
    private LandlockFileSlot _landlock;

    public LandlockObject? LandlockLookup() => _landlock.Lookup();

    public void LandlockStoreLocked(LandlockObject obj) => _landlock.Store(obj);

    public void LandlockRemoveLocked(LandlockObject obj) => _landlock.Remove(obj);

    // Fs is the owning filesystem. Immutable.
    public readonly Filesystem Fs;

    // InoKey identifies this inode. Immutable, except during restore.
    public InoKey InoKey;

    // The device numbers of device special files. Immutable.
    public uint RdevMajor;
    public uint RdevMinor;

    // Cached metadata; protected by MetadataMu. Readers that do not need
    // consistency may read without the lock.
    public readonly SyncLock MetadataMu = new();
    public ulong Ino;
    public uint DevMinor;
    private uint _mode;
    private uint _uid;
    private uint _gid;
    private uint _blockSize;
    private long _atime;
    private long _mtime;
    private long _ctime;
    private long _btime;
    private int _btimeValid;

    // The file size, protected by both MetadataMu and DataMu.
    private ulong _size;

    // Nonzero if atime/mtime may differ from the remote file's timestamps.
    private uint _atimeDirty;
    private uint _mtimeDirty;

    // XattrCache caches xattrs when CachedMetadataAuthoritative(). Protected
    // by MetadataMu.
    public readonly XattrCache XattrCache = new();

    // The number of hard links; 0 if the remote filesystem does not report it.
    private uint _nlink;

    public readonly SyncLock MapsMu = new();

    // Mappings of a regular file. Protected by MapsMu.
    public readonly MappingSet Mappings = new();

    // Host FDs for reads, writes, and memory mappings; -1 if unavailable.
    // Protected by HandleMu and written with volatile writes.
    public RWMutex HandleMu;
    private int _readFD = -1;
    private int _writeFD = -1;
    private int _mmapFD = -1;

    public RWMutex DataMu;

    // Cache maps offsets of a client-cached regular file to MemoryFile
    // offsets. Protected by DataMu.
    public readonly FileRangeSet Cache = new();

    // Dirty tracks dirty segments of Cache. Protected by DataMu.
    public readonly DirtySet Dirty = new();

    // MmapFile implements memmap.File for MmapFD.
    public readonly MmapCachedFile MmapFile = new();

    // A symlink's target, if HaveTarget. Protected by DataMu.
    public bool HaveTarget;
    public ByteString Target;

    // Endpoint is the transport endpoint bound to a socket file.
    public IBoundEndpoint? Endpoint;

    // Pipe is the pipe of a synthetic named pipe.
    public VFSPipe? Pipe;

    public readonly FileLocks Locks = new();

    public readonly WriteCount WriteCount = new();

    public readonly Watches Watches = new();

    // The reference count, protected by Fs.InodeMu. A dentry holds a
    // reference on its inode.
    private long _refs;

    public Inode(Filesystem fs)
    {
        Fs = fs;
        _refs = 1;
        MmapFile.SetFD(-1);
    }

    public uint Mode
    {
        get => Volatile.Read(ref _mode);
        set => Volatile.Write(ref _mode, value);
    }

    public uint Uid
    {
        get => Volatile.Read(ref _uid);
        set => Volatile.Write(ref _uid, value);
    }

    public uint Gid
    {
        get => Volatile.Read(ref _gid);
        set => Volatile.Write(ref _gid, value);
    }

    public uint BlockSize
    {
        get => Volatile.Read(ref _blockSize);
        set => Volatile.Write(ref _blockSize, value);
    }

    public long Atime
    {
        get => Volatile.Read(ref _atime);
        set => Volatile.Write(ref _atime, value);
    }

    public long Mtime
    {
        get => Volatile.Read(ref _mtime);
        set => Volatile.Write(ref _mtime, value);
    }

    public long Ctime
    {
        get => Volatile.Read(ref _ctime);
        set => Volatile.Write(ref _ctime, value);
    }

    public long Btime
    {
        get => Volatile.Read(ref _btime);
        set => Volatile.Write(ref _btime, value);
    }

    public bool BtimeValid
    {
        get => Volatile.Read(ref _btimeValid) != 0;
        set => Volatile.Write(ref _btimeValid, value ? 1 : 0);
    }

    public ulong Size
    {
        get => Volatile.Read(ref _size);
        set => Volatile.Write(ref _size, value);
    }

    public uint AtimeDirty
    {
        get => Volatile.Read(ref _atimeDirty);
        set => Volatile.Write(ref _atimeDirty, value);
    }

    public uint MtimeDirty
    {
        get => Volatile.Read(ref _mtimeDirty);
        set => Volatile.Write(ref _mtimeDirty, value);
    }

    public uint Nlink
    {
        get => Volatile.Read(ref _nlink);
        set => Volatile.Write(ref _nlink, value);
    }

    public void IncNlink() => Interlocked.Increment(ref _nlink);

    public void DecNlink() => Interlocked.Decrement(ref _nlink);

    public int ReadFD
    {
        get => Volatile.Read(ref _readFD);
        set => Volatile.Write(ref _readFD, value);
    }

    public int WriteFD
    {
        get => Volatile.Read(ref _writeFD);
        set => Volatile.Write(ref _writeFD, value);
    }

    public int MmapFD
    {
        get => Volatile.Read(ref _mmapFD);
        set => Volatile.Write(ref _mmapFD, value);
    }

    /// <summary>Increments the reference count (Go inode.incRef). Fs.InodeMu must be held.</summary>
    public void IncRef() => Interlocked.Increment(ref _refs);

    /// <summary>Decrements the reference count and calls destroy at zero. Fs.InodeMu must be held.</summary>
    public void DecRef(Action destroy)
    {
        long r = Interlocked.Decrement(ref _refs);
        if (r < 0)
        {
            throw new InvalidOperationException("gofer.inode: DecRef called without holding a reference");
        }
        if (r == 0)
        {
            destroy();
        }
    }

    /// <summary>Decrements the reference count; reports whether it reached zero. Fs.InodeMu must be held.</summary>
    public bool DecRefReachedZero()
    {
        long r = Interlocked.Decrement(ref _refs);
        if (r < 0)
        {
            throw new InvalidOperationException("gofer.inode: DecRef called without holding a reference");
        }
        return r == 0;
    }

    public long ReadRefs() => Volatile.Read(ref _refs);

    /// <summary>Reports whether the inode is synthetic (Go impl == nil).</summary>
    public virtual bool IsSynthetic() => true;

    public bool CachedMetadataAuthoritative() => Fs.Opts.Interop != InteropMode.InteropModeShared || IsSynthetic();

    public uint FileType() => Mode & Linux.S_IFMT;

    public bool IsRegularFile() => FileType() == Linux.S_IFREG;

    public bool IsSymlink() => FileType() == Linux.S_IFLNK;

    public bool IsSocket() => FileType() == Linux.S_IFSOCK;

    /// <summary>Releases cached data and host resources (Go inode.destroy).</summary>
    public void Destroy(IContext ctx, Dentry d)
    {
        HandleMu.Lock();
        try
        {
            DataMu.Lock();
            MemoryFile mf = Fs.Mf;
            if (IsWriteHandleOk())
            {
                // Write dirty pages back to the remote filesystem.
                Handle h = WriteHandle();
                Errno err = FsutilPkg.SyncDirtyAll(ctx, Cache, Dirty, Size, mf, h.WriteFromBlocksAt);
                if (err != Errno.NOERRNO)
                {
                    Log.Warningf($"gofer.dentry.destroyLocked: failed to write dirty data back: {err.Message()}");
                }
            }
            // Discard cached data.
            if (!Cache.IsEmpty())
            {
                mf.MarkAllUnevictable(this);
                Cache.DropAll(mf);
                Dirty.RemoveAllAndAccount();
            }
            DataMu.Unlock();

            // Close any resources held by the implementation.
            DestroyImpl(ctx, d);

            // Close FDs, other than what is owned by MmapFile.
            int realMmapFD = (int)MmapFile.FD();
            int readFD = ReadFD;
            if (readFD >= 0 && readFD != realMmapFD)
            {
                Gvx.Interop.Posix.Close(readFD);
            }
            int writeFD = WriteFD;
            if (writeFD >= 0 && readFD != writeFD && writeFD != realMmapFD)
            {
                Gvx.Interop.Posix.Close(writeFD);
            }
            ReadFD = -1;
            WriteFD = -1;
            MmapFD = -1;

            MmapFile.MappableRelease(); // eventually closes realMmapFD
        }
        finally
        {
            HandleMu.Unlock();
        }
    }

    // Implementation dispatch (Go inode_impl.go). The synthetic defaults
    // follow Go's "case nil" arms; methods without one throw.

    private static Exception Unknown() => new InvalidOperationException("unknown inode implementation");

    /// <summary>Preconditions: HandleMu is locked.</summary>
    public virtual bool IsReadHandleOk() => false;

    /// <summary>Preconditions: HandleMu is locked.</summary>
    public virtual bool IsWriteHandleOk() => false;

    /// <summary>Preconditions: HandleMu is locked.</summary>
    public virtual Handle ReadHandle() => Handle.NoHandle;

    /// <summary>Preconditions: HandleMu is locked.</summary>
    public virtual Handle WriteHandle() => Handle.NoHandle;

    /// <summary>Preconditions: !IsSynthetic().</summary>
    public virtual Errno OpenHandle(IContext ctx, uint flags, out Handle h) => throw Unknown();

    /// <summary>Preconditions: HandleMu is locked; !IsSynthetic().</summary>
    public virtual void UpdateHandles(IContext ctx, Handle h, bool readable, bool writable) => throw Unknown();

    /// <summary>Preconditions: MetadataMu is locked; !IsSynthetic().</summary>
    public virtual Errno UpdateMetadataLocked(IContext ctx, Handle h) => throw Unknown();

    public virtual Errno PrepareSetStat(IContext ctx, ref Statx stat, Dentry d) => throw Unknown();

    public virtual Errno Chmod(IContext ctx, ushort mode) => throw Unknown();

    /// <summary>Returns the RPC error; failureMask and failureErr report attributes that could not be set.</summary>
    public virtual Errno SetStatLocked(IContext ctx, ref Statx stat, out uint failureMask, out Errno failureErr) => throw Unknown();

    /// <summary>Preconditions: HandleMu is locked.</summary>
    public virtual void DestroyImpl(IContext ctx, Dentry d)
    {
    }

    public virtual Errno GetRemoteChild(IContext ctx, ByteString name, out Dentry? child) => throw Unknown();

    public virtual Errno GetRemoteChildAndWalkPathLocked(IContext ctx, ResolvingPathGofer rp, ref DropList? ds, Dentry d, out Dentry? child) => throw Unknown();

    public virtual Errno ListXattrImpl(IContext ctx, ulong size, Dentry d, out List<string>? names) => throw Unknown();

    public virtual Errno GetXattrImpl(IContext ctx, GetXattrOptions opts, Dentry d, out ByteString value) => throw Unknown();

    public virtual Errno SetXattrImpl(IContext ctx, SetXattrOptions opts, Dentry d) => throw Unknown();

    public virtual Errno RemoveXattrImpl(IContext ctx, string name, Dentry d) => throw Unknown();

    public virtual Errno Mknod(IContext ctx, ByteString name, Credentials creds, in MknodOptions opts, Dentry d, out Dentry? child) => throw Unknown();

    public virtual Errno Link(IContext ctx, Dentry target, ByteString name, Dentry d, out Dentry? child) => throw Unknown();

    public virtual Errno Mkdir(IContext ctx, ByteString name, FileMode mode, KUID uid, KGID gid, bool createDentry, Dentry d, out Dentry? child) => throw Unknown();

    public virtual Errno Symlink(IContext ctx, ByteString name, ByteString target, Credentials creds, Dentry d, out Dentry? child) => throw Unknown();

    public virtual Errno OpenCreate(IContext ctx, ByteString name, uint accessFlags, FileMode mode, KUID uid, KGID gid, bool createDentry, Dentry d, out Dentry? child, out Handle h) => throw Unknown();

    /// <summary>Preconditions: the dentry is a directory; HandleMu is locked.</summary>
    public virtual Errno GetDirentsLocked(IContext ctx, Dentry d, Action<ByteString, InoKey, byte> recordDirent) => throw Unknown();

    /// <summary>Go inode.flush.</summary>
    public virtual Errno Flush(IContext ctx) => throw Unknown();

    /// <summary>Go inode.allocate.</summary>
    public virtual Errno AllocateImpl(IContext ctx, ulong mode, ulong offset, ulong length) => throw Unknown();

    public virtual Errno ConnectImpl(IContext ctx, uint sockType, uint euid, uint egid, uint[] groups, Dentry d, out int sockFD) => throw Unknown();

    public virtual Errno ReadlinkImpl(IContext ctx, out ByteString target) => throw Unknown();

    public virtual Errno Unlink(IContext ctx, ByteString name, uint flags) => throw Unknown();

    public virtual Errno Rename(IContext ctx, ByteString oldName, Dentry newParent, ByteString newName, uint flags) => throw Unknown();

    public virtual Errno Statfs(IContext ctx, out Statfs statfs) => throw Unknown();

    /// <summary>Revalidates the dentries of state (Go revalidateState.doRevalidation's switch).</summary>
    public virtual Errno DoRevalidation(IContext ctx, VirtualFilesystem vfsObj, RevalidateState state, ref DropList? ds) => throw Unknown();

    /// <summary>Closes host FDs other than the mapped one (Go inode.closeHostFDs). HandleMu is locked.</summary>
    public virtual void CloseHostFDs()
    {
        int realMmapFD = (int)MmapFile.FD();
        int readFD = ReadFD;
        if (readFD >= 0 && readFD != realMmapFD)
        {
            Gvx.Interop.Posix.Close(readFD);
        }
        int writeFD = WriteFD;
        if (writeFD >= 0 && readFD != writeFD && writeFD != realMmapFD)
        {
            Gvx.Interop.Posix.Close(writeFD);
        }
        ReadFD = -1;
        WriteFD = -1;
        MmapFD = -1;

        MmapFile.MappableRelease(); // eventually closes realMmapFD
    }

    /// <summary>Go inode.updateMetadata. Preconditions: !IsSynthetic().</summary>
    public Errno UpdateMetadata(IContext ctx)
    {
        // MetadataMu must be locked *before* we stat so that we do not end up
        // updating stale attributes.
        lock (MetadataMu)
        {
            return UpdateMetadataLocked(ctx, Handle.NoHandle);
        }
    }

    /// <summary>Go inode.updateSizeLocked. Preconditions: MetadataMu is locked.</summary>
    public void UpdateSizeLocked(ulong newSize)
    {
        DataMu.Lock();
        UpdateSizeAndUnlockDataMuLocked(newSize);
    }

    /// <summary>
    /// Go inode.updateSizeAndUnlockDataMuLocked. Preconditions: MetadataMu
    /// and DataMu are locked. Postconditions: DataMu is unlocked.
    /// </summary>
    public void UpdateSizeAndUnlockDataMuLocked(ulong newSize)
    {
        ulong oldSize = _size;
        Size = newSize;
        // DataMu must be unlocked to lock MapsMu and invalidate mappings
        // below. Concurrent readers refuse cache contents beyond the new size.
        DataMu.Unlock();
        if (newSize < oldSize)
        {
            ulong oldpgend = HostArch.PageRoundUp(oldSize, out _);
            ulong newpgend = HostArch.PageRoundUp(newSize, out _);
            if (oldpgend != newpgend)
            {
                lock (MapsMu)
                {
                    // Compare Linux's mm/truncate.c:truncate_setsize() =>
                    // truncate_pagecache() => unmap_mapping_range(evencows=1).
                    Mappings.Invalidate(new MappableRange(newpgend, oldpgend), new InvalidateOpts(InvalidatePrivate: true));
                }
            }
            // There are no translations of truncated pages now; drop them
            // from the cache without writing them back.
            DataMu.Lock();
            Cache.Truncate(newSize, Fs.Mf);
            Dirty.KeepClean(new MappableRange(newSize, oldpgend));
            DataMu.Unlock();
        }
    }

    /// <summary>Evicts cached pages that are not memory-mapped (Go inode.Evict).</summary>
    public void Evict(IContext ctx, EvictableRange er)
    {
        var mr = new MappableRange(er.Start, er.End);
        MemoryFile mf = Fs.Mf;
        lock (MapsMu)
        {
            HandleMu.RLock();
            try
            {
                Handle h = WriteHandle();
                DataMu.Lock();
                try
                {
                    // Only allow pages that are no longer memory-mapped to be evicted.
                    for (var mgap = Mappings.LowerBoundGap(mr.Start); mgap.Ok && mgap.Start < mr.End; mgap = mgap.NextGap())
                    {
                        MappableRange mgapMR = ((MappableRange)mgap.Range).Intersect(mr);
                        if (mgapMR.Length() == 0)
                        {
                            continue;
                        }
                        Errno err = FsutilPkg.SyncDirty(ctx, mgapMR, Cache, Dirty, Size, mf, h.WriteFromBlocksAt);
                        if (err != Errno.NOERRNO)
                        {
                            Log.Warningf($"Failed to writeback cached data {mgapMR}: {err.Message()}");
                        }
                        Cache.Drop(mgapMR, mf);
                        Dirty.KeepClean(mgapMR);
                    }
                }
                finally
                {
                    DataMu.Unlock();
                }
            }
            finally
            {
                HandleMu.RUnlock();
            }
        }
    }
}
