// Port of pkg/sentry/fsimpl/hostfs host_handle.go, regular_file.go,
// directory.go, allocate.go, and durability.go: host file handles, the
// mapped-page cache of a file, and the regular and directory file
// descriptions.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Fsimpl.Chunkcache;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using static Gvx.Sentry.Fsimpl.Hostfs.HostfsErrors;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using ChunkcachePkg = Gvx.Sentry.Fsimpl.Chunkcache.Chunkcache;
using FsutilxPkg = Gvx.Sentry.Fsimpl.Fsutilx.Fsutilx;
using HostLock = System.Threading.Lock;
using VfsPkg = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>
/// A reference-counted host file descriptor (Go: hostHandle). On a host that
/// locks an open directory against a move, a directory rename closes and
/// reopens the handles below the directory (HandleRegistry); it holds Mu for
/// writing from the close to the reopen, so no caller uses a closed file.
/// Lock order: Workspace.Mu, FileData.DataMu, then HostHandle.Mu.
/// </summary>
internal sealed class HostHandle
{
    private int _refs = 1;

    // Mu protects _fd and Err. A mutable struct: never readonly.
    internal Gvx.Sync.RWMutex Mu;
    private int _fd;

    /// <summary>The cause when the handle did not reopen after a directory rename; the descriptor is closed then.</summary>
    internal Errno Err;

    /// <summary>The last reference dropped and the descriptor closed.</summary>
    internal bool Dead;

    /// <summary>The mapped-page cache that writes back through the handle (Go: owner).</summary>
    internal FileData? Owner;

    // reg never changes after the registry adds the handle; Reg.Mu protects Path and Seq.
    internal HandleRegistry? Reg;
    internal string Path = "";
    internal ulong Seq;

    /// <summary>Replaces the host sync when set; tests inject failures through it (Go: syncFn).</summary>
    internal Func<Errno>? SyncFn;

    public HostHandle(int fd, int flags)
    {
        _fd = fd;
        Flags = flags & HostRoot.O_ACCMODE;
    }

    /// <summary>The descriptor. Callers outside a quiesce use Acquire instead.</summary>
    public int FD => _fd;

    /// <summary>The access mode of the host open; a reopen uses it again.</summary>
    public int Flags { get; }

    /// <summary>Replaces the descriptor after a reopen; the caller holds Mu for writing.</summary>
    internal void SetFD(int fd) => _fd = fd;

    public void IncRef() => Interlocked.Increment(ref _refs);

    /// <summary>
    /// Drops a reference; the last one closes the host file. It waits for a
    /// directory rename that holds the handle.
    /// </summary>
    public Errno DecRef()
    {
        if (Interlocked.Decrement(ref _refs) != 0)
        {
            return Errno.NOERRNO;
        }
        Reg?.Remove(this);
        Mu.Lock();
        try
        {
            Dead = true;
            return Err != Errno.NOERRNO ? Errno.NOERRNO : HostRoot.CloseFd(_fd);
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>
    /// acquire: the descriptor with Mu held for reading. On success the caller
    /// calls Release after the host call. It fails when a directory rename
    /// could not reopen the file. A handle without a registry is never closed
    /// under a user, so it skips the lock.
    /// </summary>
    public Errno Acquire(out int fd)
    {
        if (Reg is null)
        {
            fd = _fd;
            return Errno.NOERRNO;
        }
        Mu.RLock();
        if (Err != Errno.NOERRNO)
        {
            Errno err = Err;
            Mu.RUnlock();
            fd = -1;
            return err;
        }
        fd = _fd;
        return Errno.NOERRNO;
    }

    /// <summary>release: ends a use that a successful Acquire began.</summary>
    public void Release()
    {
        if (Reg is not null)
        {
            Mu.RUnlock();
        }
    }

    public Errno ReadAt(Span<byte> p, long off, out int n)
    {
        Errno err = Acquire(out int fd);
        if (err != Errno.NOERRNO)
        {
            n = 0;
            return err;
        }
        err = HostRoot.ReadAt(fd, p, off, out n);
        Release();
        return err;
    }

    public Errno WriteAt(ReadOnlySpan<byte> p, long off, out int n)
    {
        Errno err = Acquire(out int fd);
        if (err != Errno.NOERRNO)
        {
            n = 0;
            return err;
        }
        err = HostRoot.WriteAt(fd, p, off, out n);
        Release();
        return err;
    }

    public Errno Fstat(out HostInfo info)
    {
        Errno err = Acquire(out int fd);
        if (err != Errno.NOERRNO)
        {
            info = default;
            return err;
        }
        err = HostRoot.FstatInfo(fd, out info);
        Release();
        return err;
    }

    /// <summary>
    /// sync: flushes the host file. A host that needs write access to flush
    /// (Windows) skips a read-only handle, which never wrote the file.
    /// </summary>
    public Errno Sync()
    {
        Errno err = Acquire(out int fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if (SyncFn is { } f)
            {
                return f();
            }
            if (HostRoot.FlushNeedsWrite && Flags == HostRoot.O_RDONLY)
            {
                return Errno.NOERRNO;
            }
            return HostRoot.Fsync(fd);
        }
        finally
        {
            Release();
        }
    }

    public Errno Ftruncate(long size)
    {
        Errno err = Acquire(out int fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = HostRoot.SetFileSize(fd, size);
        Release();
        return err;
    }

    public Errno Fallocate(uint mode, long off, long length)
    {
        Errno err = Acquire(out int fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = HostRoot.Fallocate(fd, mode, off, length);
        Release();
        return err;
    }

    /// <summary>Runs fn on the live descriptor.</summary>
    public Errno With(Func<int, Errno> fn)
    {
        Errno err = Acquire(out int fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return fn(fd);
        }
        finally
        {
            Release();
        }
    }

    /// <summary>guestEnd: ends a guest mutation of ino that went through this handle.</summary>
    public void GuestEnd(Inode ino)
    {
        if (Acquire(out int fd) != Errno.NOERRNO)
        {
            ino.GuestEnd(default, false);
            return;
        }
        ino.GuestEndFd(fd);
        Release();
    }
}

/// <summary>The mapped-page cache of a regular file (Go: fileData).</summary>
internal sealed partial class FileData : Cache, ICacheBackend
{
    private readonly Inode _ino;
    private long _size;
    private HostHandle? _mh;
    private bool _mhWritable;
    private HostHandle? _pending;
    private bool _pendingWritable;

    public FileData(Inode ino)
    {
        _ino = ino;
        Init(this);
    }

    public IChunkMemory? ChunkMemory() => _ino.Fs.Ws.ChunkMemory();

    public ulong FileSizeLocked() => (ulong)_size;

    public Errno TranslateError(Errno err) => TranslateHostError(err);

    public Errno CanTranslateLocked(bool write)
    {
        if (_mh is null)
        {
            return Errno.ENODEV;
        }
        return write && !_mhWritable ? Errno.EACCES : Errno.NOERRNO;
    }

    public Errno PrepareAddMappingLocked() => RestoreHandleLocked();

    public Errno ReadChunkAtLocked(Span<byte> dst, long off) => _mh!.ReadAt(dst, off, out _);

    public void DropBackendLocked()
    {
        if (_mh is not null)
        {
            _mh.DecRef();
            _mh = null;
        }
        _mhWritable = false;
    }

    public Errno AttachHandle(HostHandle h, bool writable)
    {
        lock (DataMu)
        {
            return AttachLocked(h, writable);
        }
    }

    private Errno AttachLocked(HostHandle h, bool writable)
    {
        if (_mh is not null && (_mhWritable || !writable))
        {
            return Errno.NOERRNO;
        }
        if (_mh is null)
        {
            Errno err = h.Fstat(out HostInfo info);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            _size = info.Size;
            Chunks = [];
        }
        Volatile.Write(ref h.Owner, this);
        h.IncRef();
        HostHandle? old = _mh;
        _mh = h;
        _mhWritable = writable;
        Active.Store(true);
        old?.DecRef();
        return Errno.NOERRNO;
    }

    public void ReserveHandle(HostHandle h, bool writable)
    {
        lock (DataMu)
        {
            if (_pending is not null)
            {
                if (_pendingWritable || !writable)
                {
                    return;
                }
                _pending.DecRef();
            }
            h.IncRef();
            _pending = h;
            _pendingWritable = writable;
        }
    }

    private Errno RestoreHandleLocked()
    {
        HostHandle? p = _pending;
        if (p is null)
        {
            return Errno.NOERRNO;
        }
        bool writable = _pendingWritable;
        _pending = null;
        _pendingWritable = false;
        Errno err = AttachLocked(p, writable);
        p.DecRef();
        return err;
    }

    public void Release()
    {
        _ = SyncData();
        lock (MapsMu)
        {
            lock (DataMu)
            {
                DropLocked();
                if (_pending is not null)
                {
                    _pending.DecRef();
                    _pending = null;
                    _pendingWritable = false;
                }
            }
        }
    }

    public Errno FlushLocked(ulong start, ulong end)
    {
        if (Chunks is null || Chunks.Count == 0 || _mh is null)
        {
            return Errno.NOERRNO;
        }
        Errno first = Errno.NOERRNO;
        bool began = false;
        try
        {
            first = FlushChunksLocked(start, end, ref began);
        }
        finally
        {
            if (began)
            {
                _mh.GuestEnd(_ino);
            }
        }
        return first;
    }

    private Errno FlushChunksLocked(ulong start, ulong end, ref bool began)
    {
        Errno first = Errno.NOERRNO;
        foreach ((ulong idx, Chunk ch) in Chunks!)
        {
            ulong b = idx << ChunkcachePkg.ChunkShift;
            if (!ch.Dirty || b >= end || b + ChunkcachePkg.ChunkSize <= start)
            {
                continue;
            }
            if (b >= (ulong)_size)
            {
                ch.Dirty = WritableMaps > 0;
                continue;
            }
            ulong n = Math.Min((ulong)_size - b, ChunkcachePkg.ChunkSize);
            if (!began)
            {
                began = true;
                _ino.GuestBegin();
            }
            Errno err = _mh!.WriteAt(ch.Span[..(int)n], (long)b, out _);
            if (err != Errno.NOERRNO)
            {
                if (first == Errno.NOERRNO)
                {
                    first = err;
                }
                continue;
            }
            _ino.InvalidateMeta();
            ch.Dirty = WritableMaps > 0;
        }
        return first;
    }

    /// <summary>
    /// invalidateCleanChunks: drops the cached state that a change by a host
    /// process made stale; a dirty chunk that straddles the new size is cut.
    /// </summary>
    public void InvalidateCleanChunks()
    {
        if (!Active.Load())
        {
            return;
        }
        lock (MapsMu)
        {
            var dropped = new List<Chunk>();
            lock (DataMu)
            {
                if (_mh is null)
                {
                    return;
                }
                if (_mh.Fstat(out HostInfo info) == Errno.NOERRNO)
                {
                    _size = info.Size;
                }
                if (Chunks is not null)
                {
                    foreach ((ulong idx, Chunk ch) in Chunks.ToList())
                    {
                        long b = (long)idx << ChunkcachePkg.ChunkShift;
                        if (!ch.Dirty)
                        {
                            dropped.Add(ch);
                            Chunks.Remove(idx);
                        }
                        else if (b < _size && b + ChunkcachePkg.ChunkSize > _size)
                        {
                            ch.Span[(int)(_size - b)..].Clear();
                            ch.NoteWrite((int)(_size - b), ChunkcachePkg.ChunkSize);
                        }
                    }
                }
            }
            Mappings.InvalidateAll(default);
            foreach (Chunk ch in dropped)
            {
                ch.Release();
            }
        }
    }

    /// <summary>writeThrough: copies a guest write into loaded chunks.</summary>
    public void WriteThrough(long off, ReadOnlySpan<byte> p)
    {
        if (!Active.Load())
        {
            return;
        }
        lock (DataMu)
        {
            long end = off + p.Length;
            if (end > _size)
            {
                _size = end;
            }
            CopyThroughLocked(off, p);
        }
    }

    public void Truncated(long size)
    {
        if (!Active.Load())
        {
            return;
        }
        List<Chunk> dropped;
        lock (MapsMu)
        {
            lock (DataMu)
            {
                _size = size;
                dropped = ShrinkLocked((ulong)size);
            }
            InvalidateShrink((ulong)size, dropped);
        }
    }

    /// <summary>extended: the host file grew.</summary>
    public void Extended(long size)
    {
        if (!Active.Load())
        {
            return;
        }
        lock (DataMu)
        {
            if (size > _size)
            {
                _size = size;
            }
        }
    }

    public Errno SyncHost()
    {
        HostHandle? h;
        lock (DataMu)
        {
            h = _mh;
            h?.IncRef();
        }
        if (h is null)
        {
            return Errno.NOERRNO;
        }
        Errno err = h.Sync();
        h.DecRef();
        return err;
    }

    /// <summary>syncFile.</summary>
    public Errno SyncFile()
    {
        Errno a = SyncData();
        Errno b = SyncHost();
        return a != Errno.NOERRNO ? a : b;
    }
}

/// <summary>A regular file description (Go: regularFD).</summary>
internal sealed partial class RegularFD : FileDescriptionImpl, IFallocateModeServer
{
    public readonly FileDescription Vfsfd = new();
    private readonly HostfsDentry _d;
    // Set again by CompleteRestore (Go: h).
    private HostHandle? _h;
    private readonly int _hostFlags;
    private readonly HostLock _mu = new();
    private long _off;
    private int _dirSynced;
    private HostHandle? _lazyH;
    private readonly HostLock _lazyHMu = new();

    // roData and roInfo hold the immutable content and metadata of a small
    // file of a read-only workspace (Go: roData, roInfo). While roData is set
    // and no handle is open, reads, stat, and seek need no host call.
    private readonly byte[]? _roData;
    private readonly HostInfo _roInfo;

    private RegularFD(HostfsDentry d, HostHandle? h, int hostFlags, byte[]? roData = null, HostInfo roInfo = default)
    {
        _d = d;
        _h = h;
        _hostFlags = hostFlags;
        _roData = roData;
        _roInfo = roInfo;
        InitLocks(d.Inode.Locks);
    }

    private bool UseROData => _roData is not null && Handle() is null;

    private HostHandle? Handle() => _h ?? Volatile.Read(ref _lazyH);

    private Errno EnsureHandle(out HostHandle? h)
    {
        h = Handle();
        if (h is not null)
        {
            return Errno.NOERRNO;
        }
        lock (_lazyHMu)
        {
            h = _lazyH;
            if (h is not null)
            {
                return Errno.NOERRNO;
            }
            Errno err = _d.OpenHost(_hostFlags, out h);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            Volatile.Write(ref _lazyH, h);
            return Errno.NOERRNO;
        }
    }

    private static int LinuxAccessToHostFlags(uint flags) => (flags & Linux.O_ACCMODE) switch
    {
        Linux.O_WRONLY => HostRoot.O_WRONLY,
        Linux.O_RDWR => HostRoot.O_RDWR,
        _ => HostRoot.O_RDONLY,
    };

    /// <summary>openRegular and initRegularFD.</summary>
    public static Errno Open(IContext ctx, HostfsDentry d, ResolvingPath rp, in OpenOptions opts, HostHandle? created, out FileDescription? result)
    {
        result = null;
        bool writable = VfsPkg.MayWriteFileWithOpenFlags(opts.Flags);
        int hostFlags = LinuxAccessToHostFlags(opts.Flags);
        HostHandle? h = created;
        byte[]? roData = null;
        HostInfo roInfo = default;
        if (h is null && !writable && !d.Inode.Unlinked && d.Fs.Ws.RoCache is not null && (opts.Flags & Linux.O_TRUNC) == 0)
        {
            Errno cerr = OpenCached(d, hostFlags, out h, out roData, out roInfo);
            if (cerr != Errno.NOERRNO)
            {
                return cerr;
            }
        }
        if (h is null && roData is null)
        {
            Errno oerr = d.OpenHost(hostFlags, out h);
            if (oerr != Errno.NOERRNO)
            {
                return TranslateHostError(oerr);
            }
        }
        var fd = new RegularFD(d, h, hostFlags, roData, roInfo);
        Mount mnt = rp.Mount();
        Errno err = fd.Vfsfd.Init(fd, opts.Flags, rp.Credentials(), mnt, d.Vfsd, new FileDescriptionOptions { AllowDirectIO = true });
        if (err != Errno.NOERRNO)
        {
            h?.DecRef();
            return err;
        }
        d.Fs.TrackRegularFD(fd);
        if (created is null && (opts.Flags & Linux.O_TRUNC) != 0)
        {
            err = mnt.CheckBeginWrite();
            if (err != Errno.NOERRNO)
            {
                fd.Vfsfd.DecRef(ctx);
                return err;
            }
            err = d.Inode.Truncate(d, writable ? h : null, 0);
            mnt.EndWrite();
            if (err != Errno.NOERRNO)
            {
                fd.Vfsfd.DecRef(ctx);
                return err;
            }
        }
        result = fd.Vfsfd;
        return Errno.NOERRNO;
    }

    // openRegularReadOnlyCached: a small file of a read-only workspace comes
    // from the content cache, or is read once and stored there.
    private static Errno OpenCached(HostfsDentry d, int hostFlags, out HostHandle? h, out byte[]? data, out HostInfo info)
    {
        h = null;
        data = null;
        info = default;
        ROContentCache cache = d.Fs.Ws.RoCache!;
        Entry e = d.Inode.Snapshot();
        if (e.Info.Size < 0 || e.Info.Size > ROContentCache.MaxFileBytes)
        {
            return Errno.NOERRNO;
        }
        if (cache.Get(e.Info, out byte[] hit, out HostInfo hitInfo))
        {
            data = hit;
            info = hitInfo;
            return Errno.NOERRNO;
        }
        Errno err = d.OpenHost(hostFlags, out h);
        if (err != Errno.NOERRNO)
        {
            return TranslateHostError(err);
        }
        if (h!.Fstat(out HostInfo st) == Errno.NOERRNO && st.Kind == HostKind.Regular && st.Size >= 0 && st.Size <= ROContentCache.MaxFileBytes)
        {
            byte[] buf = new byte[st.Size + 1];
            int total = 0;
            Errno rerr = Errno.NOERRNO;
            while (total < buf.Length)
            {
                rerr = h.ReadAt(buf.AsSpan(total), total, out int n);
                total += n;
                if (rerr != Errno.NOERRNO || n == 0)
                {
                    break;
                }
            }
            if ((rerr == Errno.NOERRNO || rerr == GoErr.EOF) && total == st.Size)
            {
                data = buf.AsSpan(0, total).ToArray();
                info = st;
                h.DecRef();
                h = null;
                cache.Put(st, data);
            }
        }
        return Errno.NOERRNO;
    }

    public override void Release(IContext ctx)
    {
        _d.Fs.UntrackRegularFD(fd: this);
        _h?.DecRef();
        Interlocked.Exchange(ref _lazyH, null)?.DecRef();
    }

    public override Errno OnClose(IContext ctx) => TranslateHostError(_d.Inode.Data.TakeWritebackErr());

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        Errno err = _d.Refresh(identityOnly: true);
        if (err != Errno.NOERRNO && err != Errno.ENOENT)
        {
            return err;
        }
        Entry e = _d.Inode.Snapshot();
        HostInfo info;
        if (UseROData)
        {
            info = _roInfo;
        }
        else
        {
            err = EnsureHandle(out HostHandle? h);
            if (err != Errno.NOERRNO)
            {
                return TranslateHostError(err);
            }
            err = h!.Fstat(out info);
            if (err != Errno.NOERRNO)
            {
                return TranslateHostError(err);
            }
        }
        e.Info = info;
        if (_d.Fs.Ws.PermModeValue == Workspace.PermHost)
        {
            e.Attr.Mode = (e.Attr.Mode & Linux.S_IFMT) | Workspace.DefaultPerm(info);
            e.Attr.UID = info.Uid;
            e.Attr.GID = info.Gid;
        }
        stat = _d.Inode.StatxFor(e, _d.Fs.DevMinor);
        return Errno.NOERRNO;
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts)
    {
        Errno err = _d.SetStat(ctx, AuthPkg.CredentialsFromContext(ctx), Vfsfd.Mount(), opts, _h);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        uint ev = VfsPkg.InotifyEventFromStatMask(opts.Stat.Mask);
        if (ev != 0)
        {
            _d.InotifyWithParent(ctx, ev, 0, EventType.InodeEvent);
        }
        return Errno.NOERRNO;
    }

    public override Errno StatFS(IContext ctx, out Statfs statfs) => _d.Fs.Ws.StatFS(out statfs);

    private struct HostReadAt(HostHandle h) : IReadAt
    {
        public readonly Errno ReadAt(Span<byte> p, long off, out int n) => h.ReadAt(p, off, out n);
    }

    // hostFileReader. One instance per thread serves every read, so a read
    // allocates nothing.
    private sealed class HostFileReader : IReader
    {
        private HostHandle? _h;
        private long _off;

        public void Set(HostHandle? h, long off)
        {
            _h = h;
            _off = off;
        }

        public Errno ReadToBlocks(BlockSeq dsts, out ulong n)
        {
            var r = new HostReadAt(_h!);
            Errno err = ChunkcachePkg.ReadAtToBlocks(dsts, _off, ref r, out n, out long newOff);
            _off = newOff;
            return err;
        }
    }

    [ThreadStatic]
    private static HostFileReader? t_reader;

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        if (offset < 0)
        {
            return Errno.EINVAL;
        }
        if ((opts.Flags & ~(uint)Linux.RWF_HIPRI) != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        long want = dst.NumBytes;
        if (want == 0)
        {
            return Errno.NOERRNO;
        }
        if (UseROData)
        {
            return ReadROData(ctx, dst, offset, out n);
        }
        ulong end = (ulong)offset + (ulong)want;
        if (end < (ulong)offset)
        {
            end = ulong.MaxValue;
        }
        Errno err = _d.Inode.Data.FlushRange((ulong)offset, end);
        if (err != Errno.NOERRNO)
        {
            return TranslateHostError(err);
        }
        err = EnsureHandle(out HostHandle? h);
        if (err != Errno.NOERRNO)
        {
            return TranslateHostError(err);
        }
        HostFileReader r = t_reader ??= new HostFileReader();
        r.Set(h!, offset);
        err = dst.CopyOutFrom(ctx, r, out long read);
        r.Set(null, 0);
        n = read;
        if (err == Errno.NOERRNO)
        {
            return Errno.NOERRNO;
        }
        if (err == GoErr.EOF)
        {
            return read > 0 ? Errno.NOERRNO : GoErr.EOF;
        }
        return TranslateHostError(err);
    }

    // The read of cached content (Go: the roData branch of PRead).
    private Errno ReadROData(IContext ctx, IOSequence dst, long offset, out long n)
    {
        n = 0;
        if (offset >= _roData!.Length)
        {
            return GoErr.EOF;
        }
        Errno err = dst.CopyOut(ctx, _roData.AsSpan((int)offset), out int copied);
        n = copied;
        return err;
    }

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        lock (_mu)
        {
            Errno err = PRead(ctx, dst, _off, opts, out n);
            _off += n;
            return err;
        }
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n) =>
        DoPWrite(ctx, src, offset, opts, out n, out _);

    private sealed class HandleWriter(RegularFD fd, long off) : IWriter
    {
        public long Off = off;

        public Errno WriteFromBlocks(BlockSeq srcs, out ulong done)
        {
            done = 0;
            foreach (Block b in srcs)
            {
                ReadOnlySpan<byte> p = b.ToSpan();
                Errno err = fd._h!.WriteAt(p, Off, out int n);
                if (n > 0)
                {
                    fd._d.Inode.MarkDataChanged();
                    fd._d.Inode.Data.WriteThrough(Off, p[..n]);
                    Off += n;
                    done += (ulong)n;
                }
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            return Errno.NOERRNO;
        }
    }

    private Errno DoPWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long written, out long finalOff)
    {
        written = 0;
        finalOff = offset;
        if (offset < 0)
        {
            return Errno.EINVAL;
        }
        if ((opts.Flags & ~(uint)Linux.RWF_HIPRI) != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        Inode ino = _d.Inode;
        lock (ino.Wmu)
        {
            // The host watcher must not mistake this write for a host write.
            ino.GuestBegin();
            try
            {
                return DoPWriteLocked(ctx, src, offset, opts, ino, out written, out finalOff);
            }
            finally
            {
                _h!.GuestEnd(ino);
            }
        }
    }

    private Errno DoPWriteLocked(IContext ctx, IOSequence src, long offset, WriteOptions opts, Inode ino, out long written, out long finalOff)
    {
        written = 0;
        finalOff = offset;
        {
            if ((Vfsfd.StatusFlags() & Linux.O_APPEND) != 0)
            {
                Errno serr = _h!.Fstat(out HostInfo info);
                if (serr != Errno.NOERRNO)
                {
                    return TranslateHostError(serr);
                }
                offset = info.Size;
                finalOff = offset;
            }
            Errno err = VfsPkg.CheckLimit(ctx, offset, src.NumBytes, out long limit);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            src = src.TakeFirst(limit);
            if (src.NumBytes == 0)
            {
                return Errno.NOERRNO;
            }
            var w = new HandleWriter(this, offset);
            err = src.CopyInTo(ctx, w, out long n);
            if (err != Errno.NOERRNO)
            {
                written = n;
                finalOff = offset + n;
                return TranslateHostError(err);
            }
            if (n > 0)
            {
                uint mode = ino.Mode().Value;
                if (FsutilxPkg.ClearSUIDAndSGID(mode) != mode)
                {
                    uint m = FsutilxPkg.ClearSUIDAndSGID(mode) & 0xFFF;
                    err = _d.SetAttr(m, null, null);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    _ = _d.Refresh();
                }
            }
            if (n > 0 && (Vfsfd.StatusFlags() & (Linux.O_DSYNC | Linux.O_SYNC)) != 0)
            {
                err = SyncWrite(offset, offset + n);
                if (err != Errno.NOERRNO)
                {
                    return TranslateHostError(err);
                }
            }
            written = n;
            finalOff = offset + n;
            return Errno.NOERRNO;
        }
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        lock (_mu)
        {
            Errno err = DoPWrite(ctx, src, _off, opts, out n, out long off);
            _off = off;
            return err;
        }
    }

    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        lock (_mu)
        {
            Errno err = FsutilxPkg.SeekRegular(_off, offset, whence, (out long size) =>
            {
                size = 0;
                if (UseROData)
                {
                    size = _roData!.Length;
                    return Errno.NOERRNO;
                }
                Errno herr = EnsureHandle(out HostHandle? h);
                if (herr != Errno.NOERRNO)
                {
                    return TranslateHostError(herr);
                }
                herr = h!.Fstat(out HostInfo info);
                if (herr != Errno.NOERRNO)
                {
                    return TranslateHostError(herr);
                }
                size = info.Size;
                return Errno.NOERRNO;
            }, out result);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            _off = result;
            return Errno.NOERRNO;
        }
    }

    public override Errno Sync(IContext ctx, SyncOptions opts) => TranslateHostError(Persist(true));

    // persist (durability.go).
    private Errno Persist(bool withDir)
    {
        Errno first = _d.Inode.Data.SyncData();
        Errno herr = EnsureHandle(out HostHandle? h);
        if (herr != Errno.NOERRNO)
        {
            first = first != Errno.NOERRNO ? first : herr;
        }
        else
        {
            Errno serr = h!.Sync();
            first = first != Errno.NOERRNO ? first : serr;
        }
        if (withDir)
        {
            Errno derr = SyncParentDir(_d);
            first = first != Errno.NOERRNO ? first : derr;
        }
        Errno werr = _d.Fs.Ws.Sync();
        return first != Errno.NOERRNO ? first : werr;
    }

    private Errno SyncWrite(long start, long end)
    {
        Errno err = _d.Inode.Data.FlushRange((ulong)start, (ulong)end);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        bool withDir = Interlocked.CompareExchange(ref _dirSynced, 1, 0) == 0;
        return Persist(withDir);
    }

    internal static Errno SyncParentDir(HostfsDentry d)
    {
        string rel = d.Path();
        if (rel == "." || d.IsDead())
        {
            return Errno.NOERRNO;
        }
        Errno err = d.Fs.Ws.SyncDir(Workspace.SplitParent(rel).Parent);
        return err != Errno.NOERRNO && !IsNotExist(err) ? err : Errno.NOERRNO;
    }

    public override Errno ConfigureMMap(IContext ctx, MMapOpts opts)
    {
        if (!opts.Private && opts.Perms.Write)
        {
            Errno werr = _d.Inode.CheckWritable();
            if (werr != Errno.NOERRNO)
            {
                return werr;
            }
        }
        Errno err = EnsureHandle(out HostHandle? h);
        if (err != Errno.NOERRNO)
        {
            return TranslateHostError(err);
        }
        bool writable = Vfsfd.IsWritable() && Vfsfd.IsReadable();
        _d.Inode.Data.SetSource(_d);
        err = _d.Inode.Data.AttachHandle(h!, writable);
        if (err != Errno.NOERRNO)
        {
            return TranslateHostError(err);
        }
        err = VfsPkg.GenericConfigureMMap(Vfsfd, _d.Inode.Data, opts);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        _d.Inode.Data.ReserveHandle(h!, writable);
        opts.SentryOwnedContent = true;
        return Errno.NOERRNO;
    }

    /// <summary>Allocate (allocate.go): modes 0, KEEP_SIZE, and PUNCH_HOLE with KEEP_SIZE.</summary>
    public override Errno Allocate(IContext ctx, ulong mode, ulong offset, ulong length)
    {
        Errno err = FsutilxPkg.ParseFallocateMode(mode, FsutilxPkg.HostfsFallocateModes, out Fsutilx.FallocateOp op, out bool keepSize);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = FsutilxPkg.CheckFallocateRange(offset, length, long.MaxValue, out ulong end);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = FsutilxPkg.CheckFallocateLimit(ctx, offset, length, !keepSize);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        bool punch = op == Fsutilx.FallocateOp.FallocatePunchHole;
        Inode ino = _d.Inode;
        Mount mnt = Vfsfd.Mount();
        err = mnt.CheckBeginWrite();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if (_d.Fs.Ws.ReadOnly())
            {
                return Errno.EROFS;
            }
            lock (ino.Wmu)
            {
                if (punch)
                {
                    err = ino.Data.FlushRange(offset, end);
                    if (err != Errno.NOERRNO)
                    {
                        return TranslateHostError(err);
                    }
                }
                ino.GuestBegin();
                err = AllocateFile(_h!, _d.Fs.Ws.Caps.NativeFallocate, mode, (long)offset, (long)length);
                _h!.GuestEnd(ino);
                if (err != Errno.NOERRNO)
                {
                    return TranslateHostError(err);
                }
                ino.InvalidateMeta();
                if (punch)
                {
                    ino.Data.Punched(offset, length);
                }
                else if (!keepSize && _h!.Fstat(out HostInfo info) == Errno.NOERRNO)
                {
                    ino.Data.Extended(info.Size);
                }
                return Errno.NOERRNO;
            }
        }
        finally
        {
            mnt.EndWrite();
        }
    }

    private static Errno AllocateFile(HostHandle h, bool native, ulong mode, long off, long length)
    {
        if (native)
        {
            Errno err = h.Fallocate((uint)mode, off, length);
            bool unsupported = err != Errno.NOERRNO && (err == ErrHostUnsupported || (HostErrors(err, out Errno m) && m == Errno.EOPNOTSUPP));
            if (!unsupported)
            {
                return err;
            }
        }
        Errno serr = h.Fstat(out HostInfo info);
        if (serr != Errno.NOERRNO)
        {
            return serr;
        }
        long size = info.Size;
        if ((mode & Linux.FALLOC_FL_PUNCH_HOLE) != 0)
        {
            long n = Math.Min(length, size - off);
            if (n <= 0)
            {
                return Errno.NOERRNO;
            }
            byte[] zeros = new byte[Math.Min(n, 64 << 10)];
            while (n > 0)
            {
                int c = (int)Math.Min(n, zeros.Length);
                Errno werr = h.WriteAt(zeros.AsSpan(0, c), off, out _);
                if (werr != Errno.NOERRNO)
                {
                    return werr;
                }
                off += c;
                n -= c;
            }
            return Errno.NOERRNO;
        }
        if ((mode & Linux.FALLOC_FL_KEEP_SIZE) != 0)
        {
            return Errno.NOERRNO;
        }
        return off + length > size ? h.Ftruncate(off + length) : Errno.NOERRNO;
    }

    private static bool HostErrors(Errno e, out Errno mapped) => HostfsErrors.HostErrno(e, out mapped);

    public override Errno ListXattr(IContext ctx, ulong size, out List<string>? names) =>
        _d.ListXattr(AuthPkg.CredentialsFromContext(ctx), size, Handle(), out names);

    public override Errno GetXattr(IContext ctx, GetXattrOptions opts, out ByteString value) =>
        _d.GetXattr(AuthPkg.CredentialsFromContext(ctx), opts, Handle(), out value);

    public override Errno SetXattr(IContext ctx, SetXattrOptions opts)
    {
        Errno err = _d.SetXattr(AuthPkg.CredentialsFromContext(ctx), Vfsfd.Mount(), opts, _h);
        if (err == Errno.NOERRNO)
        {
            _d.InotifyWithParent(ctx, Linux.IN_ATTRIB, 0, EventType.InodeEvent);
        }
        return err;
    }

    public override Errno RemoveXattr(IContext ctx, string name)
    {
        Errno err = _d.RemoveXattr(AuthPkg.CredentialsFromContext(ctx), Vfsfd.Mount(), name, _h);
        if (err == Errno.NOERRNO)
        {
            _d.InotifyWithParent(ctx, Linux.IN_ATTRIB, 0, EventType.InodeEvent);
        }
        return err;
    }
}

/// <summary>A directory file description (Go: dirFD).</summary>
internal sealed partial class DirFD : DirectoryFileDescriptionImpl
{
    public readonly FileDescription Vfsfd = new();
    private readonly HostfsDentry _d;
    private readonly DirCursor _cursor = new();

    public DirFD(HostfsDentry d)
    {
        _d = d;
        InitLocks(d.Inode.Locks);
    }

    public override void Release(IContext ctx)
    {
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        Errno err = _d.Refresh();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Entry e = _d.Inode.Snapshot();
        stat = _d.Inode.StatxFor(e, _d.Fs.DevMinor);
        if (_d.Fs.Ws.CountsDirLinks)
        {
            _d.ApplyDirLinks(e, opts.Mask, ref stat);
        }
        return Errno.NOERRNO;
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts)
    {
        Errno err = _d.SetStat(ctx, AuthPkg.CredentialsFromContext(ctx), Vfsfd.Mount(), opts, null);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        uint ev = VfsPkg.InotifyEventFromStatMask(opts.Stat.Mask);
        if (ev != 0)
        {
            _d.InotifyWithParent(ctx, ev, 0, EventType.InodeEvent);
        }
        return Errno.NOERRNO;
    }

    public override Errno StatFS(IContext ctx, out Statfs statfs) => _d.Fs.Ws.StatFS(out statfs);

    private static byte DirentType(in DirListing l)
    {
        switch (l.Special)
        {
            case Linux.S_IFSOCK:
                return Linux.DT_SOCK;
            case Linux.S_IFIFO:
                return Linux.DT_FIFO;
            case Linux.S_IFCHR:
                return Linux.DT_CHR;
            case Linux.S_IFBLK:
                return Linux.DT_BLK;
        }
        return l.Kind switch
        {
            HostKind.Dir => Linux.DT_DIR,
            HostKind.Symlink => Linux.DT_LNK,
            _ => Linux.DT_REG,
        };
    }

    private static bool MatchesListing(Inode i, in DirListing l)
    {
        (bool virt, HostID id) = i.Identity();
        if (virt || l.Virtual)
        {
            return virt == l.Virtual;
        }
        HostKind kind = l.Special != 0 ? HostKind.Special : l.Kind;
        return i.Kind == kind && (l.Ino == 0 || l.Ino == id.Ino);
    }

    private Errno Load(out Dirent[]? snapshot)
    {
        snapshot = null;
        HostfsFilesystem fs = _d.Fs;
        fs.Mu.Lock();
        _d.Inode.NegClear();
        fs.Mu.Unlock();
        string rel = _d.Path();
        Errno err = fs.Ws.ListDir(rel, out List<DirListing> children);
        if (err != Errno.NOERRNO)
        {
            return TranslateHostError(err);
        }
        fs.Mu.Lock();
        ulong parentIno = _d.Inode.InoNum();
        if (_d.Parent is not null)
        {
            parentIno = _d.Parent.Inode.InoNum();
        }
        if (_d.Children is not null)
        {
            foreach ((string name, HostfsDentry c) in _d.Children)
            {
                int i = children.BinarySearch(new DirListing { Name = name }, Comparer<DirListing>.Create(static (a, b) => string.CompareOrdinal(a.Name, b.Name)));
                if (i < 0 || !MatchesListing(c.Inode, children[i]))
                {
                    c.Inode.InvalidateMeta();
                }
            }
        }
        fs.Mu.Unlock();
        var snap = new List<Dirent>(children.Count + 2)
        {
            new() { Name = new ByteString("."u8), Type = Linux.DT_DIR, Ino = _d.Inode.InoNum() },
            new() { Name = new ByteString(".."u8), Type = Linux.DT_DIR, Ino = parentIno },
        };
        foreach (DirListing c in children)
        {
            ulong ino = c.Ino;
            if (c.Virtual)
            {
                ino = HostfsFilesystem.VirtualInoFor(Workspace.JoinRelPath(rel, c.Name));
            }
            else if (ino == 0)
            {
                if (fs.Ws.LookupIn(rel, c.Name, out Entry e) != Errno.NOERRNO)
                {
                    continue;
                }
                ino = e.Info.Id.Ino;
            }
            snap.Add(new Dirent { Name = new ByteString(HostRoot.CName(c.Name).AsSpan(0, c.Name.Length)), Type = DirentType(c), Ino = ino });
        }
        Dirent[] arr = [.. snap];
        for (int i = 0; i < arr.Length; i++)
        {
            arr[i].NextOff = i + 1;
        }
        snapshot = arr;
        return Errno.NOERRNO;
    }

    public override Errno IterDirents(IContext ctx, IIterDirentsCallback cb) => _cursor.IterDirents(cb, Load);

    public override Errno Seek(IContext ctx, long offset, int whence, out long result) => _cursor.SeekDir(offset, whence, out result);

    public override Errno Sync(IContext ctx, SyncOptions opts)
    {
        Errno first = _d.Fs.Ws.SyncDir(_d.Path());
        Errno p = RegularFD.SyncParentDir(_d);
        first = first != Errno.NOERRNO ? first : p;
        Errno s = _d.Fs.Sync(ctx);
        first = first != Errno.NOERRNO ? first : s;
        return TranslateHostError(first);
    }

    public override Errno ListXattr(IContext ctx, ulong size, out List<string>? names) =>
        _d.ListXattr(AuthPkg.CredentialsFromContext(ctx), size, null, out names);

    public override Errno GetXattr(IContext ctx, GetXattrOptions opts, out ByteString value) =>
        _d.GetXattr(AuthPkg.CredentialsFromContext(ctx), opts, null, out value);

    public override Errno SetXattr(IContext ctx, SetXattrOptions opts)
    {
        Errno err = _d.SetXattr(AuthPkg.CredentialsFromContext(ctx), Vfsfd.Mount(), opts, null);
        if (err == Errno.NOERRNO)
        {
            _d.InotifyWithParent(ctx, Linux.IN_ATTRIB, 0, EventType.InodeEvent);
        }
        return err;
    }

    public override Errno RemoveXattr(IContext ctx, string name)
    {
        Errno err = _d.RemoveXattr(AuthPkg.CredentialsFromContext(ctx), Vfsfd.Mount(), name, null);
        if (err == Errno.NOERRNO)
        {
            _d.InotifyWithParent(ctx, Linux.IN_ATTRIB, 0, EventType.InodeEvent);
        }
        return err;
    }
}
