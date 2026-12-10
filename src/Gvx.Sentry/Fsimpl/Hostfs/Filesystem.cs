// Port of pkg/sentry/fsimpl/hostfs vfs.go, vfs_lookup.go, vfs_open.go,
// vfs_mutate.go, vfs_stat.go, special_node.go (the VFS half), unlinked.go,
// exec_busy.go, and xattr.go (the dentry half): the VFS filesystem over a
// Workspace.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Fsimpl.Fsutilx;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Kernel.Pipe;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.Vfs;
using static Gvx.Sentry.Fsimpl.Hostfs.HostfsErrors;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using ChunkcachePkg = Gvx.Sentry.Fsimpl.Chunkcache.Chunkcache;
using FileMode = Gvx.Abi.FileMode;
using FsutilxPkg = Gvx.Sentry.Fsimpl.Fsutilx.Fsutilx;
using HostLock = System.Threading.Lock;
using PipeT = Gvx.Sentry.Kernel.Pipe.Pipe;
using RWMutex = Gvx.Sync.RWMutex;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsPkg = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>Mount options that carry the Workspace (Go: InternalFilesystemOptions).</summary>
public sealed class InternalFilesystemOptions
{
    /// <summary>The workspace of the mount; GetFilesystem fails without it.</summary>
    public Workspace? Workspace;

    /// <summary>The key of the workspace in the restore workspace map (Go: UniqueID).</summary>
    public Gvx.Sentry.Checkpoint.ResourceID UniqueID;

    /// <summary>Has no effect; Go keeps it so the saved form stays stable (Go: RestoreMode).</summary>
    public bool RestoreMode;
}

/// <summary>The hostfs filesystem type (Go: FilesystemType).</summary>
public sealed class FilesystemType : IFilesystemType
{
    public string Name() => Workspace.Name;

    public void Release(IContext ctx)
    {
    }

    public Errno GetFilesystem(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, string source, GetFilesystemOptions opts, out VfsFilesystem? fs, out VfsDentry? root)
    {
        fs = null;
        root = null;
        if (opts.InternalData is not InternalFilesystemOptions { Workspace: { } ws } iopts)
        {
            return Errno.EINVAL;
        }
        Errno err = ws.Lookup(".", out Entry rootEntry);
        if (err != Errno.NOERRNO)
        {
            return TranslateHostError(err);
        }
        err = vfsObj.GetAnonBlockDevMinor(out uint devMinor);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var hfs = new HostfsFilesystem(ws, devMinor) { UniqueID = iopts.UniqueID, SingleFileMount = ws.SingleFile() };
        hfs.Vfsfs.Init(vfsObj, this, hfs);
        hfs.Mu.Lock();
        hfs.Root = hfs.NewDentryLocked(null, "", ".", hfs.InodeForLocked(rootEntry, ".", true));
        // One reference for the filesystem and one for the mount.
        hfs.Root.AddRef();
        hfs.Mu.Unlock();
        fs = hfs.Vfsfs;
        root = hfs.Root.Vfsd;
        return Errno.NOERRNO;
    }
}

/// <summary>The identity of a host file (Go: inode).</summary>
internal sealed partial class Inode : ILandlockSlot
{
    // The Landlock object of the file (Go: landlock).
    private LandlockFileSlot _landlock;

    public LandlockObject? LandlockLookup() => _landlock.Lookup();

    public void LandlockStoreLocked(LandlockObject obj) => _landlock.Store(obj);

    public void LandlockRemoveLocked(LandlockObject obj) => _landlock.Remove(obj);

    public readonly HostfsFilesystem Fs;
    private HostID _id;
    private bool _virtual;
    public readonly HostKind Kind;
    private ulong _ino;

    /// <summary>The dentries that name this inode. Protected by Fs.Mu.</summary>
    public int Refs;

    public readonly FileLocks Locks = new();
    public readonly Watches Watches = new();

    private readonly HostLock _attrMu = new();
    private Entry _cur;
    private bool _metaValid;
    private bool _timesStale;
    private long _metaUntil;
    private ulong _metaSeq;
    private long _metaEpoch;

    // Protected by Fs.Mu.
    private HashSet<string>? _negChildren;
    private long _negUntil;
    private long _negEpoch;
    public bool CreateFirst;

    /// <summary>Serialises writes so that O_APPEND is atomic.</summary>
    public readonly HostLock Wmu = new();

    public readonly FileData Data;
    public readonly WriteCount WriteCount = new();
    private volatile bool _unlinked;

    /// <summary>The counted link count of a directory (dirlinks.go).</summary>
    public readonly DirLinkCache DirLinks = new();

    // special_node.go.
    public VFSPipe? Pipe;
    public IBoundEndpoint? Ep;

    private const int MaxNegChildren = 1024;

    public Inode(HostfsFilesystem fs, in Entry e)
    {
        Fs = fs;
        _id = e.Info.Id;
        _virtual = e.Virtual;
        Kind = e.Info.Kind;
        _ino = e.Info.Id.Ino;
        _cur = e;
        Data = new FileData(this);
        if ((e.Attr.Mode & Linux.S_IFMT) == Linux.S_IFIFO)
        {
            Pipe = new VFSPipe(true, PipeT.DefaultPipeSize);
        }
    }

    public bool Unlinked => _unlinked;

    /// <summary>The host state of an O_TMPFILE file, or null (Go: tmp). Fs.Mu protects it.</summary>
    public TmpFile? Tmp;

    /// <summary>tmpNamed: the file still has its hidden host name.</summary>
    public volatile bool TmpNamed;

    /// <summary>The host state of the last guest mutation, for the host watcher (Go: guest).</summary>
    public readonly GuestState Guest = new();

    /// <summary>guestBegin: a guest mutation of the host file starts.</summary>
    public void GuestBegin()
    {
        Interlocked.Increment(ref Guest.Inflight);
        Interlocked.Increment(ref Guest.Gen);
    }

    /// <summary>guestEnd: a guest mutation ends; ok records info as its result.</summary>
    public void GuestEnd(in HostInfo info, bool ok)
    {
        if (ok)
        {
            Guest.Record(info);
        }
        Interlocked.Increment(ref Guest.Gen);
        Interlocked.Decrement(ref Guest.Inflight);
    }

    /// <summary>guestEndFile: ends a mutation through the host descriptor fd; reads the state only while a watch exists.</summary>
    public void GuestEndFd(int fd)
    {
        if (Volatile.Read(ref Fs.Ws.Watch.Active) == 0)
        {
            GuestEnd(default, false);
            return;
        }
        Errno err = HostRoot.FstatInfo(fd, out HostInfo info);
        GuestEnd(info, err == Errno.NOERRNO);
    }

    /// <summary>guestEndPath: ends a mutation of the file that the guest path rel names.</summary>
    public void GuestEndPath(string rel)
    {
        if (Volatile.Read(ref Fs.Ws.Watch.Active) == 0)
        {
            GuestEnd(default, false);
            return;
        }
        Errno err = Fs.Ws.LookupPath(rel, out Entry e);
        GuestEnd(e.Info, err == Errno.NOERRNO);
    }

    /// <summary>Marks the inode as one that has no name in the namespace.</summary>
    public void SetUnlinked(bool unlinked) => _unlinked = unlinked;

    /// <summary>releaseTmp: removes the host name of a temporary file when the inode dies. Callers hold Fs.Mu.</summary>
    private void ReleaseTmp()
    {
        TmpFile? t = Tmp;
        if (t is null)
        {
            return;
        }
        Tmp = null;
        TmpNamed = false;
        if (t.Named)
        {
            if (!Fs.PreserveSavedTmp)
            {
                Fs.Ws.RemoveTmp(t);
            }
            t.Parent!.DecRefLocked();
        }
    }

    public Entry Snapshot()
    {
        lock (_attrMu)
        {
            return _cur;
        }
    }

    public void Update(in Entry e)
    {
        lock (_attrMu)
        {
            _cur = e;
        }
    }

    public bool MetaFresh(long now)
    {
        long epoch = Fs.Ws.MetaEpoch;
        lock (_attrMu)
        {
            return _metaValid && !_timesStale && now < _metaUntil && _metaEpoch == epoch;
        }
    }

    public bool IdentityFresh(long now)
    {
        long epoch = Fs.Ws.MetaEpoch;
        lock (_attrMu)
        {
            return _metaValid && now < _metaUntil && _metaEpoch == epoch;
        }
    }

    /// <summary>markDataChanged: a write changed the size and times of the host file.</summary>
    public void MarkDataChanged()
    {
        lock (_attrMu)
        {
            _timesStale = true;
            _metaSeq++;
        }
    }

    public void NoteChildrenChanged() => MarkDataChanged();

    public void InvalidateMeta()
    {
        lock (_attrMu)
        {
            _metaValid = false;
            _metaSeq++;
        }
    }

    public ulong BeginMeta()
    {
        lock (_attrMu)
        {
            return _metaSeq;
        }
    }

    public void CommitMeta(in Entry e, ulong seq, long until)
    {
        if (until == 0)
        {
            return;
        }
        long epoch = Fs.Ws.MetaEpoch;
        lock (_attrMu)
        {
            _cur = e;
            if (_metaSeq == seq)
            {
                _metaValid = true;
                _timesStale = false;
                _metaUntil = until;
                _metaEpoch = epoch;
            }
        }
    }

    public void MarkValid(long until)
    {
        long epoch = Fs.Ws.MetaEpoch;
        lock (_attrMu)
        {
            _metaValid = true;
            _metaUntil = until;
            _metaEpoch = epoch;
        }
    }

    public bool NegHit(string name, long now) => NegHit(name.AsSpan(), now);

    /// <summary>negHit for a name in a span, so a cached miss needs no string.</summary>
    public bool NegHit(ReadOnlySpan<char> name, long now)
    {
        if (_negChildren is null || _negChildren.Count == 0)
        {
            return false;
        }
        if (now >= _negUntil || _negEpoch != Fs.Ws.MetaEpoch)
        {
            _negChildren = null;
            return false;
        }
        return _negChildren.GetAlternateLookup<ReadOnlySpan<char>>().Contains(name);
    }

    public bool NegHitReadOnly(string name, long now) =>
        _negChildren is { Count: > 0 } && now < _negUntil && _negEpoch == Fs.Ws.MetaEpoch && _negChildren.Contains(name);

    public void NegAdd(string name, long now)
    {
        long epoch = Fs.Ws.MetaEpoch;
        if (_negChildren is null || _negChildren.Count == 0 || now >= _negUntil || _negEpoch != epoch)
        {
            _negChildren = new HashSet<string>(StringComparer.Ordinal);
            _negUntil = now + Workspace.CacheTTL;
            _negEpoch = epoch;
        }
        else if (_negChildren.Count >= MaxNegChildren)
        {
            _negChildren.Clear();
        }
        _negChildren.Add(name);
    }

    public void NegDel(string name) => _negChildren?.Remove(name);

    public void NegClear() => _negChildren = null;

    public FileMode Mode()
    {
        lock (_attrMu)
        {
            return new FileMode((ushort)_cur.Attr.Mode);
        }
    }

    public bool IsDir() => Kind == HostKind.Dir;

    public bool IsSymlink() => Kind == HostKind.Symlink;

    public bool IsRegular() => Kind == HostKind.Regular;

    public bool IsSpecial() => Kind == HostKind.Special;

    public Errno CheckPermissions(Credentials creds, AccessTypes ats)
    {
        Entry e = Snapshot();
        return VfsPkg.GenericCheckPermissions(creds, ats, new FileMode((ushort)e.Attr.Mode), null, new KUID(e.Attr.UID), new KGID(e.Attr.GID));
    }

    public bool IsVirtual()
    {
        lock (_attrMu)
        {
            return _virtual;
        }
    }

    public (bool Virtual, HostID Id) Identity()
    {
        lock (_attrMu)
        {
            return (_virtual, _id);
        }
    }

    public ulong InoNum()
    {
        lock (_attrMu)
        {
            return _ino;
        }
    }

    public bool Matches(in Entry e)
    {
        if (Fs.Ws.SingleFile())
        {
            return !e.Virtual && e.Info.Kind == Kind;
        }
        (bool virt, HostID id) = Identity();
        if (virt != e.Virtual)
        {
            return false;
        }
        return virt || (id == e.Info.Id && Kind == e.Info.Kind);
    }

    /// <summary>demoteToVirtualLocked: a host symlink became a virtual record.</summary>
    public void DemoteToVirtual(string rel, in Entry e)
    {
        lock (_attrMu)
        {
            _virtual = true;
            _id = default;
            _ino = HostfsFilesystem.VirtualInoFor(rel);
            _cur = e;
            _metaValid = false;
            _metaSeq++;
        }
    }

    public void SetXattrs(Dictionary<string, byte[]>? next, long now)
    {
        lock (_attrMu)
        {
            _cur.Attr.Xattrs = next;
            _cur.Attr.Ctime = now;
        }
    }

    /// <summary>Changes the attributes of an unlinked inode in memory.</summary>
    public void SetAttrInMemory(uint? mode, uint? uid, uint? gid, long now)
    {
        lock (_attrMu)
        {
            if (mode is { } m)
            {
                _cur.Attr.Mode = (_cur.Attr.Mode & Linux.S_IFMT) | (m & 0xFFF);
            }
            _cur.Attr.UID = uid ?? _cur.Attr.UID;
            _cur.Attr.GID = gid ?? _cur.Attr.GID;
            _cur.Attr.Ctime = now;
        }
    }

    public Errno CheckWritable() => WriteCount.CheckWrite();

    public void NoteUnlinked()
    {
        if (IsRegular())
        {
            _unlinked = true;
        }
    }

    public void NoteReplaced()
    {
        if (IsRegular() && Snapshot().Info.Nlink <= 1)
        {
            _unlinked = true;
        }
    }

    public bool PinnedLocked() => Ep is not null;

    /// <summary>statxFor: the statx of entry e.</summary>
    public Statx StatxFor(in Entry e, uint devMinor)
    {
        HostInfo info = e.Info;
        uint nlink = info.Nlink;
        if (_unlinked)
        {
            nlink = 0;
        }
        else if (e.IsDir() && nlink < 2)
        {
            nlink = 2;
        }
        long btime = info.Btime;
        long mtime = info.Mtime;
        if (e.Attr.Mtime > mtime)
        {
            mtime = e.Attr.Mtime;
        }
        long ctime = info.Ctime;
        if (e.Attr.Ctime > ctime)
        {
            ctime = e.Attr.Ctime;
        }
        ulong blocks = (ulong)info.Blocks;
        if (blocks == 0 && info.Size > 0)
        {
            blocks = ((ulong)info.Size + 511) / 512;
        }
        (uint rmaj, uint rmin) = Workspace.UnpackRdev(e.Attr.Rdev);
        return FsutilxPkg.NewStatx(new StatxAttr
        {
            Blksize = 4096,
            Nlink = nlink,
            UID = e.Attr.UID,
            GID = e.Attr.GID,
            Mode = (ushort)e.Attr.Mode,
            Ino = InoNum(),
            Size = (ulong)info.Size,
            Blocks = blocks,
            Atime = Ts(info.Atime),
            Mtime = Ts(mtime),
            Ctime = Ts(ctime),
            Btime = Ts(btime),
            DevMajor = 0,
            DevMinor = devMinor,
            RdevMajor = rmaj,
            RdevMinor = rmin,
        });
    }

    /// <summary>StatxTimestampFromTime of time.Unix(0, ns).</summary>
    internal static StatxTimestamp Ts(long ns)
    {
        long sec = ns >= 0 ? ns / 1_000_000_000L : -((-ns + 999_999_999L) / 1_000_000_000L);
        return new StatxTimestamp { Sec = sec, Nsec = (uint)(ns - (sec * 1_000_000_000L)) };
    }

    /// <summary>truncate: sets the host size and drops cached chunks past it.</summary>
    public Errno Truncate(HostfsDentry d, HostHandle? h, long size)
    {
        if (size < 0)
        {
            return Errno.EINVAL;
        }
        HostHandle? opened = null;
        if (h is null)
        {
            Errno err = d.OpenHost(HostRoot.O_WRONLY, out opened);
            if (err != Errno.NOERRNO)
            {
                return TranslateHostError(err);
            }
            h = opened;
        }
        try
        {
            Errno truncErr;
            lock (Wmu)
            {
                GuestBegin();
                truncErr = h!.Ftruncate(size);
                h.GuestEnd(this);
            }
            if (truncErr != Errno.NOERRNO)
            {
                return TranslateHostError(truncErr);
            }
            InvalidateMeta();
            Data.Truncated(size);
            return Errno.NOERRNO;
        }
        finally
        {
            opened?.DecRef();
        }
    }

    public void Destroy()
    {
        Fs.Ws.WatchForget(this);
        if (!Fs.PreserveSavedTmp && SavedTmpRel.Length != 0 && (Tmp is null || !Tmp.Named))
        {
            Fs.Ws.RemoveEphemeral(SavedTmpRel);
        }
        ReleaseTmp();
        Data.Release();
    }
}

/// <summary>A name in the dentry tree (Go: dentry).</summary>
internal sealed partial class HostfsDentry : IDentryImpl
{
    public readonly VfsDentry Vfsd = new();
    private long _refs = 1;
    public readonly HostfsFilesystem Fs;
    public HostfsDentry? Parent;
    public string Name;
    public string RelPath;
    public readonly Inode Inode;
    public Dictionary<string, HostfsDentry>? Children;
    public bool Dead;

    public HostfsDentry(HostfsFilesystem fs, HostfsDentry? parent, string name, string rel, Inode ino)
    {
        Fs = fs;
        Parent = parent;
        Name = name;
        RelPath = rel;
        Inode = ino;
        Vfsd.Init(this);
    }

    public long ReadRefs() => Volatile.Read(ref _refs);

    public void AddRef() => Interlocked.Increment(ref _refs);

    public string Path()
    {
        Fs.AncestryMu.RLock();
        try
        {
            return RelPath;
        }
        finally
        {
            Fs.AncestryMu.RUnlock();
        }
    }

    public void IncRef() => Interlocked.Increment(ref _refs);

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
        if (Interlocked.Decrement(ref _refs) == 0)
        {
            Fs.Lock();
            Fs.DestroyLocked(this);
            Fs.Unlock(ctx);
        }
    }

    public void DecRefLocked()
    {
        if (Interlocked.Decrement(ref _refs) == 0)
        {
            Fs.DestroyLocked(this);
        }
    }

    public bool IsDead()
    {
        Fs.Mu.RLock();
        try
        {
            return Dead;
        }
        finally
        {
            Fs.Mu.RUnlock();
        }
    }

    public void InotifyWithParent(IContext ctx, uint events, uint cookie, EventType et)
    {
        HostfsDentry? parent;
        string name;
        Fs.AncestryMu.RLock();
        try
        {
            parent = Parent;
            name = Name;
        }
        finally
        {
            Fs.AncestryMu.RUnlock();
        }
        if (parent is not null)
        {
            // Names are Latin-1 strings holding guest bytes; encode them on
            // the stack so a read with no watches allocates nothing.
            Span<byte> nb = name.Length <= 256 ? stackalloc byte[name.Length] : new byte[name.Length];
            System.Text.Encoding.Latin1.GetBytes(name, nb);
            parent.Inode.Watches.Notify(ctx, nb, events, cookie, et, false);
        }
        Inode.Watches.Notify(ctx, default, events, cookie, et, false);
    }

    public Watches? Watches()
    {
        Errno err = Fs.Ws.WatchDentry(this);
        if (err != Errno.NOERRNO)
        {
            Fs.Ws.LogWatchRefusal(this, err);
        }
        return Inode.Watches;
    }

    public void OnZeroWatches(IContext ctx) => Fs.Ws.UnwatchDentry(this);

    public ILandlockSlot? LandlockSlot() => Inode;

    /// <summary>openHost: opens the host file for this name.</summary>
    public Errno OpenHost(int flags, out HostHandle? h)
    {
        if (Inode.Unlinked)
        {
            if (TmpOf() is { } t)
            {
                return Fs.Ws.OpenTmp(t, flags, out h);
            }
            if (Inode.SavedTmpRel.Length != 0)
            {
                return Fs.Ws.OpenEphemeralHandle(Inode.SavedTmpRel, flags, out h);
            }
        }
        if (Fs.Ws.SingleFile())
        {
            // The root is the bound file. Its name resolves again, so a file
            // that a host editor replaced is the file that the guest opens.
            return Fs.Ws.OpenSingle(flags, out h);
        }
        string rel = Path();
        Errno err = Fs.Ws.OpenHandleWithAttr(rel, Inode.Snapshot(), flags, out h);
        if (err == Errno.NOERRNO)
        {
            return Errno.NOERRNO;
        }
        Inode.InvalidateMeta();
        return Fs.Ws.OpenHandle(rel, flags, out h);
    }

    /// <summary>tmpOf: the temporary file state of the inode, or null.</summary>
    public TmpFile? TmpOf()
    {
        Fs.Lock();
        try
        {
            return Inode.Tmp;
        }
        finally
        {
            Fs.Mu.Unlock();
        }
    }

    /// <summary>refreshAs: revalidates the attributes from the host.</summary>
    public Errno Refresh(bool identityOnly = false)
    {
        Fs.Ws.MaybeRefreshMeta(false);
        if (IsDead())
        {
            return Errno.NOERRNO;
        }
        long now = Fs.Ws.NowNano();
        if ((identityOnly && Inode.IdentityFresh(now)) || (!identityOnly && Inode.MetaFresh(now)))
        {
            return Errno.NOERRNO;
        }
        ulong seq = Inode.BeginMeta();
        Errno err = Fs.Ws.LookupPath(Path(), out Entry e);
        if (err != Errno.NOERRNO)
        {
            return TranslateHostError(err);
        }
        if (Inode.Matches(e))
        {
            Inode.CommitMeta(e, seq, now + Workspace.CacheTTL);
        }
        return Errno.NOERRNO;
    }

    /// <summary>setStat.</summary>
    public Errno SetStat(IContext ctx, Credentials creds, Mount mnt, SetStatOptions opts, HostHandle? h)
    {
        Entry e = Inode.Snapshot();
        Errno err = VfsPkg.CheckSetStat(ctx, creds, ref opts, new FileMode((ushort)e.Attr.Mode), null, new KUID(e.Attr.UID), new KGID(e.Attr.GID));
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = mnt.CheckBeginWrite();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if (Fs.Ws.ReadOnly())
            {
                return Errno.EROFS;
            }
            if ((opts.Stat.Mask & Linux.STATX_SIZE) != 0)
            {
                err = FsutilxPkg.CheckTruncateFileType(e.Attr.Mode);
                if (err == Errno.NOERRNO && opts.NeedWritePerm)
                {
                    err = Inode.CheckWritable();
                }
                if (err == Errno.NOERRNO)
                {
                    err = Inode.Truncate(this, h, (long)opts.Stat.Size);
                }
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            err = ApplyModeAndOwnerStat(opts, e);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = ApplyTimestampStat(opts.Stat);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            Inode.InvalidateMeta();
            return Refresh();
        }
        finally
        {
            mnt.EndWrite();
        }
    }

    private Errno ApplyModeAndOwnerStat(in SetStatOptions opts, in Entry e)
    {
        uint? mode = null, uid = null, gid = null;
        if ((opts.Stat.Mask & Linux.STATX_MODE) != 0)
        {
            mode = (uint)opts.Stat.Mode & 0xFFF;
        }
        if ((opts.Stat.Mask & Linux.STATX_UID) != 0)
        {
            uid = opts.Stat.UID;
        }
        if ((opts.Stat.Mask & Linux.STATX_GID) != 0)
        {
            gid = opts.Stat.GID;
        }
        if (opts.ClearPrivs && !Inode.IsDir())
        {
            uint curMode = e.Attr.Mode;
            if (mode is { } m)
            {
                mode = FsutilxPkg.ClearSUIDAndSGID(m | (curMode & Linux.S_IFMT)) & 0xFFF;
            }
            else
            {
                uint cleared = FsutilxPkg.ClearSUIDAndSGID(curMode);
                if (cleared != curMode)
                {
                    mode = cleared & 0xFFF;
                }
            }
        }
        if (mode is null && uid is null && gid is null)
        {
            return Errno.NOERRNO;
        }
        return SetAttr(mode, uid, gid);
    }

    /// <summary>setAttr: records the mode and owner, in the table or, for an unlinked file, in memory.</summary>
    public Errno SetAttr(uint? mode, uint? uid, uint? gid)
    {
        if (!IsDead())
        {
            string rel = Path();
            bool hostMut = Fs.Ws.PermModeValue == Workspace.PermHost;
            if (hostMut && !Inode.IsDir())
            {
                Inode.GuestBegin();
            }
            Errno err = Fs.Ws.SetAttr(rel, mode, uid, gid);
            if (hostMut)
            {
                if (Inode.IsDir())
                {
                    Fs.Ws.WatchNoteInode(Inode);
                }
                else
                {
                    Inode.GuestEndPath(rel);
                }
            }
            if (err != Errno.NOERRNO)
            {
                return TranslateHostError(err);
            }
            Inode.InvalidateMeta();
            return Errno.NOERRNO;
        }
        Inode.SetAttrInMemory(mode, uid, gid, Workspace.WallNow());
        return Errno.NOERRNO;
    }

    private Errno ApplyTimestampStat(in Statx stat)
    {
        if ((stat.Mask & (Linux.STATX_ATIME | Linux.STATX_MTIME)) == 0)
        {
            return Errno.NOERRNO;
        }
        long now = Workspace.WallNow();
        long? at = null, mt = null;
        if ((stat.Mask & Linux.STATX_ATIME) != 0)
        {
            at = ResolveTime(stat.Atime, now);
        }
        if ((stat.Mask & Linux.STATX_MTIME) != 0)
        {
            mt = ResolveTime(stat.Mtime, now);
        }
        if (IsDead())
        {
            return Errno.ENOENT;
        }
        Inode.GuestBegin();
        Errno err = Fs.Ws.ChtimesRel(Path(), at, mt);
        Inode.GuestEndPath(Path());
        return err != Errno.NOERRNO ? TranslateHostError(err) : Errno.NOERRNO;
    }

    // fsutilx.ResolveStatxTime: UTIME_NOW is now.
    private static long ResolveTime(StatxTimestamp ts, long now) =>
        ts.Nsec == Linux.UTIME_NOW ? now : (ts.Sec * 1_000_000_000L) + ts.Nsec;

    // --- Xattrs (xattr.go) ---

    public XattrTarget XattrTarget(HostHandle? h) => new(Inode, IsDead() ? "" : Path(), h);

    public Errno ListXattr(Credentials creds, ulong size, HostHandle? h, out List<string>? names)
    {
        Fs.Ws.MaybeRefreshMeta(false);
        names = null;
        _ = Refresh();
        Errno err = Fs.Ws.XattrList(XattrTarget(h), out List<string> all);
        return err != Errno.NOERRNO ? err : FsutilxPkg.FilterXattrList(all, creds, size, out names);
    }

    public Errno GetXattr(Credentials creds, in GetXattrOptions opts, HostHandle? h, out ByteString value)
    {
        Fs.Ws.MaybeRefreshMeta(false);
        value = default;
        _ = Refresh();
        Entry e = Inode.Snapshot();
        Errno err = FsutilxPkg.CheckGetXattr(creds, new FileMode((ushort)e.Attr.Mode), new KUID(e.Attr.UID), new KGID(e.Attr.GID), opts.Name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = Fs.Ws.XattrGet(XattrTarget(h), opts.Name, out byte[] raw);
        return err != Errno.NOERRNO ? err : FsutilxPkg.FinishGetXattr(creds, opts, raw, out value);
    }

    public Errno SetXattr(Credentials creds, Mount mnt, in SetXattrOptions opts, HostHandle? h)
    {
        Entry e = Inode.Snapshot();
        Errno err = FsutilxPkg.CheckSetXattr(creds, new FileMode((ushort)e.Attr.Mode), new KUID(e.Attr.UID), new KGID(e.Attr.GID), opts.Name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = mnt.CheckBeginWrite();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = FsutilxPkg.PrepareSetXattrValue(creds, new KUID(e.Attr.UID), new KGID(e.Attr.GID), opts, out byte[] value);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            string xname = opts.Name;
            uint xflags = opts.Flags;
            err = MutateXattr(xname, h, (ws, t) => ws.XattrSet(t, xname, value, xflags));
            return err;
        }
        finally
        {
            mnt.EndWrite();
        }
    }

    public Errno RemoveXattr(Credentials creds, Mount mnt, string name, HostHandle? h)
    {
        Entry e = Inode.Snapshot();
        Errno err = FsutilxPkg.CheckRemoveXattr(creds, new FileMode((ushort)e.Attr.Mode), new KUID(e.Attr.UID), new KGID(e.Attr.GID), name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = mnt.CheckBeginWrite();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return MutateXattr(name, h, (ws, t) => ws.XattrRemove(t, name));
        }
        finally
        {
            mnt.EndWrite();
        }
    }

    private Errno MutateXattr(string name, HostHandle? h, Func<Workspace, XattrTarget, Errno> change)
    {
        XattrTarget t = XattrTarget(h);
        Errno err;
        bool native = Fs.Ws.NativeXattrForPublic(Inode, name);
        if (native && Inode.IsDir())
        {
            Fs.Mu.Lock();
            try
            {
                err = change(Fs.Ws, t);
                if (err == Errno.NOERRNO)
                {
                    Fs.Ws.WatchNoteInode(Inode);
                    if (t.Rel.Length != 0 && t.Rel != ".")
                    {
                        Fs.Ws.WatchNoteRel(t.Rel);
                    }
                }
            }
            finally
            {
                Fs.Mu.Unlock();
            }
        }
        else if (native)
        {
            Inode.GuestBegin();
            err = change(Fs.Ws, t);
            if (h is not null)
            {
                h.GuestEnd(Inode);
            }
            else
            {
                Inode.GuestEndPath(t.Rel);
            }
        }
        else
        {
            err = change(Fs.Ws, t);
        }
        Inode.InvalidateMeta();
        return err;
    }

    /// <summary>open: the file description for this dentry.</summary>
    public Errno Open(IContext ctx, ResolvingPath rp, in OpenOptions opts, HostHandle? created, out FileDescription? fd)
    {
        fd = null;
        AccessTypes ats = VfsPkg.AccessTypesForOpenFlags(opts);
        if (opts.FileExec && !Inode.IsRegular() && !Inode.IsSymlink())
        {
            created?.DecRef();
            return Errno.EACCES;
        }
        if (created is null)
        {
            Errno err = Inode.CheckPermissions(rp.Credentials(), ats);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if ((ats & AccessTypes.MayWrite) != 0)
            {
                err = Inode.CheckWritable();
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
        }
        if (Inode.IsRegular())
        {
            return RegularFD.Open(ctx, this, rp, opts, created, out fd);
        }
        created?.DecRef();
        if (Inode.IsDir())
        {
            if ((opts.Flags & Linux.O_CREAT) != 0 || (ats & AccessTypes.MayWrite) != 0)
            {
                return Errno.EISDIR;
            }
            if ((opts.Flags & Linux.O_DIRECT) != 0)
            {
                return Errno.EINVAL;
            }
            var dfd = new DirFD(this);
            Errno err = dfd.Vfsfd.Init(dfd, opts.Flags, rp.Credentials(), rp.Mount(), Vfsd, new FileDescriptionOptions { AllowDirectIO = true });
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            fd = dfd.Vfsfd;
            return Errno.NOERRNO;
        }
        if (Inode.IsSpecial())
        {
            POSIXAttr attr = Inode.Snapshot().Attr;
            (uint major, uint minor) = Workspace.UnpackRdev(attr.Rdev);
            return ChunkcachePkg.OpenSpecial(ctx, rp, Vfsd, opts, attr.Mode, Inode.Pipe, Inode.Locks, major, minor, out fd);
        }
        return Errno.ELOOP;
    }
}

/// <summary>The VFS filesystem over a Workspace (Go: filesystem).</summary>
internal sealed partial class HostfsFilesystem : IFilesystemImpl
{
    private const int PruneThreshold = 1 << 16;
    private const ulong VirtualInoBit = 1UL << 63;

    public readonly VfsFilesystem Vfsfs = new();
    /// <summary>The workspace; a restored filesystem gets it in CompleteRestore.</summary>
    public Workspace Ws;
    public uint DevMinor { get; private set; }

    // Protects the dentry tree, names, paths, the inode map, and pending.
    public RWMutex Mu;

    // Protects parent, name, path, and dead for readers without Mu.
    public RWMutex AncestryMu;

    public HostfsDentry Root = null!;
    private readonly Dictionary<HostID, Inode> _inodes = [];

    /// <summary>The live inode of a host identity, or null. Callers hold Mu.</summary>
    public Inode? InodeByID(HostID id) => _inodes.GetValueOrDefault(id);
    private readonly HashSet<Inode> _liveInodes = [];
    private List<IRefCounter>? _pending;
    private int _dentryCount;
    private int _pruneAt = PruneThreshold;

    public HostfsFilesystem(Workspace ws, uint devMinor)
    {
        Ws = ws;
        DevMinor = devMinor;
    }

    public void Lock() => Mu.Lock();

    /// <summary>unlock: releases Mu, then drops the references the VFS handed back.</summary>
    public void Unlock(IContext ctx)
    {
        List<IRefCounter>? pending = _pending;
        _pending = null;
        Mu.Unlock();
        if (pending is not null)
        {
            foreach (IRefCounter r in pending)
            {
                r.DecRef(ctx);
            }
        }
    }

    private void DeferDecRef(List<IRefCounter>? list)
    {
        if (list is null || list.Count == 0)
        {
            return;
        }
        (_pending ??= []).AddRange(list);
    }

    private List<Inode> SnapshotInodes()
    {
        Mu.Lock();
        try
        {
            var seen = new HashSet<Inode>(_inodes.Values);
            seen.UnionWith(_liveInodes);
            return [.. seen];
        }
        finally
        {
            Mu.Unlock();
        }
    }

    public void Release(IContext ctx)
    {
        foreach (Inode ino in SnapshotInodes())
        {
            _ = ino.Data.SyncData();
        }
        _ = Ws.Sync();
        Mu.Lock();
        Root?.DecRefLocked();
        Mu.Unlock();
        Vfsfs.VirtualFilesystem().PutAnonBlockDevMinor(DevMinor);
    }

    public Errno DrainDentryCache(IContext ctx) => Errno.EOPNOTSUPP;

    public Errno Sync(IContext ctx)
    {
        Errno first = Errno.NOERRNO;
        foreach (Inode ino in SnapshotInodes())
        {
            Errno err = ino.Data.SyncFile();
            if (first == Errno.NOERRNO)
            {
                first = err;
            }
        }
        Errno werr = Ws.Sync();
        if (first == Errno.NOERRNO)
        {
            first = werr;
        }
        return TranslateHostError(first);
    }

    public string MountOptions() => "";

    internal static ulong VirtualInoFor(string rel)
    {
        // FNV-1a 64 over the bytes of rel.
        ulong h = 14695981039346656037UL;
        foreach (char c in rel)
        {
            h ^= (byte)c;
            h *= 1099511628211UL;
        }
        return h | VirtualInoBit;
    }

    /// <summary>inodeForLocked: shares the inode of a host file between its hard links.</summary>
    public Inode InodeForLocked(in Entry e, string rel, bool updateExisting)
    {
        if (!e.Virtual && e.Info.Kind != HostKind.Symlink)
        {
            if (_inodes.TryGetValue(e.Info.Id, out Inode? found) && found.Kind == e.Info.Kind && !found.Unlinked)
            {
                if (updateExisting)
                {
                    found.Update(e);
                }
                return found;
            }
        }
        var ino = new Inode(this, e);
        if (e.Virtual)
        {
            ino.DemoteToVirtual(rel, e);
        }
        else if (e.Info.Kind != HostKind.Symlink)
        {
            _inodes[e.Info.Id] = ino;
        }
        _liveInodes.Add(ino);
        return ino;
    }

    public HostfsDentry NewDentryLocked(HostfsDentry? parent, string name, string rel, Inode ino)
    {
        var d = new HostfsDentry(this, parent, name, rel, ino);
        ino.Refs++;
        _dentryCount++;
        if (parent is not null)
        {
            parent.AddRef();
            (parent.Children ??= new Dictionary<string, HostfsDentry>(StringComparer.Ordinal))[name] = d;
        }
        return d;
    }

    public void DestroyLocked(HostfsDentry d)
    {
        _dentryCount--;
        Inode ino = d.Inode;
        ino.Refs--;
        if (ino.Refs == 0)
        {
            _liveInodes.Remove(ino);
            (bool virt, HostID id) = ino.Identity();
            if (!virt && _inodes.TryGetValue(id, out Inode? cur) && ReferenceEquals(cur, ino))
            {
                _inodes.Remove(id);
            }
            ino.Destroy();
        }
        d.Parent?.DecRefLocked();
    }

    private static string NameOf(ReadOnlySpan<byte> b) => HostRoot.FromBytes(b);

    // --- Lookup (vfs_lookup.go) ---

    private Errno LookupChildLocked(HostfsDentry parent, string name, out HostfsDentry? d) => LookupChildStatLocked(parent, name, out d, out _);

    private Errno LookupChildStatLocked(HostfsDentry parent, string name, out HostfsDentry? d, out Entry? found)
    {
        d = null;
        found = null;
        long now = Ws.NowNano();
        HostfsDentry? child = parent.Children?.GetValueOrDefault(name);
        if (child is not null)
        {
            if (child.Inode.MetaFresh(now))
            {
                d = child;
                return Errno.NOERRNO;
            }
        }
        else if (parent.Inode.NegHit(name, now))
        {
            return Errno.ENOENT;
        }
        ulong seq = child?.Inode.BeginMeta() ?? 0;
        Errno err = Ws.LookupIn(parent.RelPath, name, out Entry e);
        if (err != Errno.NOERRNO)
        {
            if (IsNotExist(err))
            {
                if (child is not null)
                {
                    DropLocked(child);
                }
                parent.Inode.NegAdd(name, now);
            }
            return TranslateLookupError(err);
        }
        long until = now + Workspace.CacheTTL;
        found = e;
        if (child is not null)
        {
            if (child.Inode.Matches(e))
            {
                child.Inode.CommitMeta(e, seq, until);
                d = child;
                return Errno.NOERRNO;
            }
            DropLocked(child);
        }
        d = AttachChildLocked(parent, name, Workspace.JoinRelPath(parent.RelPath, name), e, until);
        return Errno.NOERRNO;
    }

    private Errno RefreshLocked(HostfsDentry d)
    {
        if (d.Dead)
        {
            return Errno.NOERRNO;
        }
        long now = Ws.NowNano();
        if (d.Inode.MetaFresh(now))
        {
            return Errno.NOERRNO;
        }
        ulong seq = d.Inode.BeginMeta();
        Errno err = Ws.LookupPath(d.RelPath, out Entry e);
        if (err != Errno.NOERRNO)
        {
            if (IsNotExist(err) && !ReferenceEquals(d, Root))
            {
                DropLocked(d);
            }
            return TranslateLookupError(err);
        }
        if (!d.Inode.Matches(e))
        {
            if (!ReferenceEquals(d, Root))
            {
                DropLocked(d);
            }
            return Errno.ENOENT;
        }
        d.Inode.CommitMeta(e, seq, now + Workspace.CacheTTL);
        return Errno.NOERRNO;
    }

    /// <summary>
    /// The fast path of traverseChildLocked and lookupChildLocked: a cached
    /// child whose attributes are still fresh, found without a string.
    /// </summary>
    private HostfsDentry? CachedChildLocked(ResolvingPath rp, HostfsDentry parent, ReadOnlySpan<byte> comp, out bool negative)
    {
        negative = false;
        if (comp.Length > Workspace.MaxFilenameLen)
        {
            return null;
        }
        Span<char> chars = stackalloc char[comp.Length];
        for (int i = 0; i < comp.Length; i++)
        {
            chars[i] = (char)comp[i];
        }
        HostfsDentry? child = null;
        if (parent.Children is null || !parent.Children.GetAlternateLookup<ReadOnlySpan<char>>().TryGetValue(chars, out child))
        {
            // lookupChildStatLocked answers a fresh negative entry from the cache.
            negative = parent.Inode.NegHit(chars, Ws.NowNano());
            return null;
        }
        long now = Ws.NowNano();
        if (!rp.Final() && child.Inode.IsDir() && child.Inode.IdentityFresh(now))
        {
            return child;
        }
        return child.Inode.MetaFresh(now) ? child : null;
    }

    private Errno TraverseChildLocked(ResolvingPath rp, HostfsDentry parent, string name, out HostfsDentry? child)
    {
        if (!rp.Final())
        {
            HostfsDentry? c = parent.Children?.GetValueOrDefault(name);
            if (c is not null && c.Inode.IsDir() && c.Inode.IdentityFresh(Ws.NowNano()))
            {
                child = c;
                return Errno.NOERRNO;
            }
        }
        return LookupChildLocked(parent, name, out child);
    }

    private Errno StepLocked(IContext ctx, ResolvingPath rp, HostfsDentry d, out HostfsDentry? next, out bool followed)
    {
        next = null;
        followed = false;
        if (!d.Inode.IsDir())
        {
            return Errno.ENOTDIR;
        }
        Errno err = d.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ReadOnlySpan<byte> comp = rp.Component;
        if (comp.SequenceEqual("."u8))
        {
            rp.Advance();
            next = d;
            return Errno.NOERRNO;
        }
        if (comp.SequenceEqual(".."u8))
        {
            err = rp.CheckRoot(ctx, d.Vfsd, out bool isRoot);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (isRoot || d.Parent is null)
            {
                rp.Advance();
                next = d;
                return Errno.NOERRNO;
            }
            err = rp.CheckMount(ctx, d.Parent.Vfsd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            rp.Advance();
            next = d.Parent;
            return Errno.NOERRNO;
        }
        if (comp.Length > Workspace.MaxFilenameLen)
        {
            return Errno.ENAMETOOLONG;
        }
        HostfsDentry? child = CachedChildLocked(rp, d, comp, out bool negative);
        if (negative)
        {
            return Errno.ENOENT;
        }
        if (child is null)
        {
            err = TraverseChildLocked(rp, d, NameOf(comp), out child);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        err = rp.CheckMount(ctx, child!.Vfsd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (child.Inode.IsSymlink() && rp.ShouldFollowSymlink())
        {
            next = d;
            return rp.HandleSymlink(HostRoot.CName(child.Inode.Snapshot().Attr.Symlink).AsSpan(0, child.Inode.Snapshot().Attr.Symlink.Length), out followed);
        }
        rp.Advance();
        next = child;
        return Errno.NOERRNO;
    }

    private Errno WalkParentDirLocked(IContext ctx, ResolvingPath rp, HostfsDentry d, out HostfsDentry? parent)
    {
        parent = null;
        while (!rp.Final())
        {
            Errno err = StepLocked(ctx, rp, d, out HostfsDentry? next, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            d = next!;
        }
        if (!d.Inode.IsDir())
        {
            return Errno.ENOTDIR;
        }
        parent = d;
        return Errno.NOERRNO;
    }

    private static ReadOnlySpan<byte> SymlinkBytes(Inode ino)
    {
        string s = ino.Snapshot().Attr.Symlink;
        return HostRoot.CName(s).AsSpan(0, s.Length);
    }

    private Errno ResolveFromLocked(IContext ctx, ResolvingPath rp, HostfsDentry cur, out HostfsDentry? result)
    {
        result = null;
        HostfsDentry d = cur;
        if (d.Inode.IsSymlink() && rp.Done() && rp.ShouldFollowSymlink())
        {
            Errno err = rp.HandleSymlink(SymlinkBytes(d.Inode), out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        else
        {
            while (!rp.Done())
            {
                Errno err = StepLocked(ctx, rp, d, out HostfsDentry? next, out _);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                d = next!;
            }
            Errno rerr = RefreshLocked(d);
            if (rerr != Errno.NOERRNO)
            {
                return rerr;
            }
        }
        if (rp.MustBeDir() && !d.Inode.IsDir())
        {
            return Errno.ENOTDIR;
        }
        result = d;
        return Errno.NOERRNO;
    }

    private Errno ResolveLocked(IContext ctx, ResolvingPath rp, out HostfsDentry? d) =>
        ResolveFromLocked(ctx, rp, (HostfsDentry)rp.Start().Impl(), out d);

    /// <summary>
    /// resolveForRead: resolves under the write lock and runs fn. Go first
    /// tries a read-locked walk over fresh cached dentries; the port takes
    /// the write lock directly, which gives the same results.
    /// </summary>
    private Errno ResolveForRead(IContext ctx, ResolvingPath rp, Func<HostfsDentry, Errno> fn)
    {
        Lock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, out HostfsDentry? d);
            return err != Errno.NOERRNO ? err : fn(d!);
        }
        finally
        {
            Unlock(ctx);
        }
    }

    public Errno AccessAt(IContext ctx, ResolvingPath rp, Credentials creds, AccessTypes ats)
    {
        Ws.MaybeRefreshMeta(false);
        Lock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, out HostfsDentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = d!.Inode.CheckPermissions(creds, ats);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if ((ats & AccessTypes.MayWrite) != 0 && Ws.ReadOnly())
            {
                return Errno.EROFS;
            }
            return VfsPkg.CheckMountAccess(rp, ats, d.Inode.Mode());
        }
        finally
        {
            Unlock(ctx);
        }
    }

    public Errno GetDentryAt(IContext ctx, ResolvingPath rp, GetDentryOptions opts, out VfsDentry? result)
    {
        Ws.MaybeRefreshMeta(false);
        result = null;
        Lock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, out HostfsDentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (opts.CheckSearchable)
            {
                if (!d!.Inode.IsDir())
                {
                    return Errno.ENOTDIR;
                }
                err = d.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            d!.IncRef();
            result = d.Vfsd;
            return Errno.NOERRNO;
        }
        finally
        {
            Unlock(ctx);
        }
    }

    public Errno GetParentDentryAt(IContext ctx, ResolvingPath rp, out VfsDentry? result)
    {
        result = null;
        Lock();
        try
        {
            Errno err = WalkParentDirLocked(ctx, rp, (HostfsDentry)rp.Start().Impl(), out HostfsDentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            d!.IncRef();
            result = d.Vfsd;
            return Errno.NOERRNO;
        }
        finally
        {
            Unlock(ctx);
        }
    }

    public Errno ReadlinkAt(IContext ctx, ResolvingPath rp, out ByteString target)
    {
        Ws.MaybeRefreshMeta(false);
        ByteString t = default;
        Errno err = ResolveForRead(ctx, rp, d =>
        {
            if (!d.Inode.IsSymlink())
            {
                return Errno.EINVAL;
            }
            t = new ByteString(SymlinkBytes(d.Inode));
            return Errno.NOERRNO;
        });
        target = t;
        return err;
    }

    public Errno PrependPath(IContext ctx, VirtualDentry vfsroot, VirtualDentry vd, ref Fspath.Builder b)
    {
        AncestryMu.RLock();
        try
        {
            Mount mnt = vd.Mount;
            var d = (HostfsDentry)vd.Dentry.Impl();
            while (true)
            {
                if (ReferenceEquals(mnt, vfsroot.Mount) && ReferenceEquals(d.Vfsd, vfsroot.Dentry))
                {
                    return VfsPkg.PrependPathAtVFSRootError;
                }
                if (mnt is not null && ReferenceEquals(d.Vfsd, mnt.Root()))
                {
                    return Errno.NOERRNO;
                }
                if (d.Dead)
                {
                    return VfsPkg.PrependPathSyntheticError;
                }
                if (d.Parent is null)
                {
                    return VfsPkg.PrependPathAtNonMountRootError;
                }
                b.PrependComponent(HostRoot.CName(d.Name).AsSpan(0, d.Name.Length));
                d = d.Parent;
            }
        }
        finally
        {
            AncestryMu.RUnlock();
        }
    }

    public bool IsDescendant(VirtualDentry vfsroot, VirtualDentry vd)
    {
        if (!ReferenceEquals(vfsroot.Mount, vd.Mount))
        {
            return false;
        }
        AncestryMu.RLock();
        try
        {
            return IsAncestorLocked((HostfsDentry)vfsroot.Dentry.Impl(), (HostfsDentry)vd.Dentry.Impl());
        }
        finally
        {
            AncestryMu.RUnlock();
        }
    }

    public void WalkAncestors(VfsDentry d, Func<VfsDentry, bool> visit)
    {
        AncestryMu.RLock();
        try
        {
            for (HostfsDentry? cur = (HostfsDentry)d.Impl(); cur is not null; cur = cur.Parent)
            {
                if (!visit(cur.Vfsd))
                {
                    return;
                }
            }
        }
        finally
        {
            AncestryMu.RUnlock();
        }
    }

    private static bool IsAncestorLocked(HostfsDentry anc, HostfsDentry? d)
    {
        for (; d is not null; d = d.Parent)
        {
            if (ReferenceEquals(d, anc))
            {
                return true;
            }
        }
        return false;
    }

    public void DropLocked(HostfsDentry d)
    {
        if (d.Children is not null)
        {
            foreach (HostfsDentry c in d.Children.Values.ToArray())
            {
                DropLocked(c);
            }
        }
        DetachLocked(d);
        DeferDecRef(Vfsfs.VirtualFilesystem().InvalidateDentry(Context.Background(), d.Vfsd));
    }

    public void DetachLocked(HostfsDentry d)
    {
        if (d.Dead)
        {
            return;
        }
        AncestryMu.Lock();
        d.Dead = true;
        AncestryMu.Unlock();
        if (d.Parent?.Children is { } ch && ch.TryGetValue(d.Name, out HostfsDentry? cur) && ReferenceEquals(cur, d))
        {
            ch.Remove(d.Name);
        }
        d.DecRefLocked();
    }

    private void PruneLocked(HostfsDentry d)
    {
        if (d.Children is not null)
        {
            foreach (HostfsDentry c in d.Children.Values.ToArray())
            {
                PruneLocked(c);
            }
        }
        if (!ReferenceEquals(d, Root) && (d.Children is null || d.Children.Count == 0) && d.ReadRefs() == 1 && !d.Inode.PinnedLocked())
        {
            DetachLocked(d);
        }
    }

    private void MaybePruneLocked()
    {
        if (_dentryCount < _pruneAt)
        {
            return;
        }
        PruneLocked(Root);
        if (_dentryCount > _pruneAt / 2)
        {
            _pruneAt *= 2;
        }
    }

    private HostfsDentry AttachChildLocked(HostfsDentry parent, string name, string rel, in Entry e, long until)
    {
        MaybePruneLocked();
        Inode ino = InodeForLocked(e, rel, until != 0);
        bool fresh = ino.Refs == 0;
        HostfsDentry d = NewDentryLocked(parent, name, rel, ino);
        if (fresh && until != 0)
        {
            ino.MarkValid(until);
        }
        return d;
    }

    // --- Open (vfs_open.go) ---

    public Errno OpenAt(IContext ctx, ResolvingPath rp, OpenOptions opts, out FileDescription? fd)
    {
        Ws.MaybeRefreshMeta(false);
        fd = null;
        if ((opts.Flags & Linux.O_TMPFILE) != 0)
        {
            return OpenTmpfile(ctx, rp, opts, out fd);
        }
        if ((opts.Flags & Linux.O_CREAT) == 0)
        {
            HostfsDentry? d = null;
            Errno err = ResolveForRead(ctx, rp, found =>
            {
                found.IncRef();
                d = found;
                return Errno.NOERRNO;
            });
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                return d!.Open(ctx, rp, opts, null, out fd);
            }
            finally
            {
                d!.DecRef(ctx);
            }
        }
        return OpenCreateAt(ctx, rp, opts, out fd);
    }

    // --- O_TMPFILE (tmpfile.go, the VFS half) ---

    // newTmpDentryLocked: a dentry without a parent for an unnamed file. It counts as dead until a link names it.
    private HostfsDentry NewTmpDentryLocked(in Entry e, TmpFile t)
    {
        Inode ino = InodeForLocked(e, ".", true);
        ino.Tmp = t;
        ino.TmpNamed = t.Named;
        ino.SetUnlinked(true);
        t.Parent?.AddRef();
        HostfsDentry d = NewDentryLocked(null, "", JoinRel(".", "O_TMPFILE"), ino);
        d.Dead = true;
        return d;
    }

    private static string JoinRel(string parent, string comp) => Workspace.JoinRelPath(parent, comp);

    // openTmpfile: OpenAt with O_TMPFILE; the path names the directory of the new file.
    private Errno OpenTmpfile(IContext ctx, ResolvingPath rp, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        if ((opts.Flags & Linux.O_ACCMODE) == Linux.O_RDONLY)
        {
            return Errno.EINVAL;
        }
        Lock();
        bool unlocked = false;
        HostfsDentry? d = null;
        try
        {
            Errno err = ResolveLocked(ctx, rp, out HostfsDentry? parent);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (!parent!.Inode.IsDir())
            {
                return Errno.ENOTDIR;
            }
            Credentials creds = rp.Credentials();
            err = parent.Inode.CheckPermissions(creds, AccessTypes.MayWrite | AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (parent.Dead)
            {
                return Errno.ENOENT;
            }
            Mount mnt = rp.Mount();
            err = mnt.CheckBeginWrite();
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                (KUID uid, KGID gid, _) = NewOwner(parent.Inode, creds);
                bool linkable = (opts.Flags & Linux.O_EXCL) == 0;
                err = Ws.CreateTmp(parent.RelPath, (uint)opts.Mode.Value & 0xFFF, uid.Value, gid.Value, linkable, out HostHandle? h, out Entry e, out string leaf);
                if (err != Errno.NOERRNO)
                {
                    return TranslateHostError(err);
                }
                parent.Inode.NoteChildrenChanged();
                var t = new TmpFile { Leaf = leaf, Linkable = linkable, Parent = leaf.Length != 0 ? parent : null };
                d = NewTmpDentryLocked(e, t);
                Unlock(ctx);
                unlocked = true;
                var o = opts;
                o.Flags &= ~(uint)(Linux.O_TMPFILE | Linux.O_DIRECTORY | Linux.O_EXCL);
                return d.Open(ctx, rp, o, h, out fd);
            }
            finally
            {
                mnt.EndWrite();
            }
        }
        finally
        {
            if (!unlocked)
            {
                Unlock(ctx);
            }
            d?.DecRef(ctx);
        }
    }

    // linkTmpLocked: gives the unnamed file of src the name parent/name. Callers hold Mu.
    private Errno LinkTmpLocked(Credentials creds, HostfsDentry src, HostfsDentry parent, string name, string rel)
    {
        Inode ino = src.Inode;
        TmpFile? t = ino.Tmp;
        if (t is null || !t.Linkable || !t.Named)
        {
            return Errno.ENOENT;
        }
        Entry e = ino.Snapshot();
        Errno err = VfsPkg.MayLink(creds, new FileMode((ushort)e.Attr.Mode), null, new KUID(e.Attr.UID), new KGID(e.Attr.GID));
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = Ws.LinkTmp(t, rel, e.Attr);
        if (err != Errno.NOERRNO)
        {
            return TranslateHostError(err);
        }
        ino.Tmp = null;
        ino.TmpNamed = false;
        uint curPerm = ino.Snapshot().Attr.Mode & 0xFFF;
        if (Ws.PermModeValue == Workspace.PermHost && curPerm != (e.Attr.Mode & 0xFFF))
        {
            HostRoot.Ignore(Ws.SetAttr(rel, curPerm, null, null));
        }
        ino.SavedTmpRel = "";
        t.Parent!.DecRefLocked();
        ino.SetUnlinked(false);
        ino.InvalidateMeta();
        src.Parent = parent;
        src.Name = name;
        src.RelPath = rel;
        src.Dead = false;
        (parent.Children ??= new Dictionary<string, HostfsDentry>(StringComparer.Ordinal))[name] = src;
        parent.AddRef();
        src.AddRef();
        return Errno.NOERRNO;
    }

    private Errno OpenCreateAt(IContext ctx, ResolvingPath rp, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        bool mustCreate = (opts.Flags & Linux.O_EXCL) != 0;
        var start = (HostfsDentry)rp.Start().Impl();
        Lock();
        bool unlocked = false;
        void DoUnlock()
        {
            if (!unlocked)
            {
                Unlock(ctx);
                unlocked = true;
            }
        }
        try
        {
            if (rp.Done())
            {
                if (rp.MustBeDir())
                {
                    return Errno.EISDIR;
                }
                if (mustCreate)
                {
                    return Errno.EEXIST;
                }
                Errno rerr = RefreshLocked(start);
                if (rerr != Errno.NOERRNO)
                {
                    return rerr;
                }
                start.IncRef();
                DoUnlock();
                try
                {
                    return start.Open(ctx, rp, opts, null, out fd);
                }
                finally
                {
                    start.DecRef(ctx);
                }
            }
            bool retriedExist = false;
            bool triedFirst = false;
            while (true)
            {
                Errno err = WalkParentDirLocked(ctx, rp, start, out HostfsDentry? parent);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = parent!.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (rp.MustBeDir())
                {
                    return Errno.EISDIR;
                }
                string name = NameOf(rp.Component);
                if (parent.Dead && name != "." && name != "..")
                {
                    return Errno.ENOENT;
                }
                if (!triedFirst && MayCreateFirstLocked(rp, parent, name, mustCreate))
                {
                    triedFirst = true;
                    bool attempted = CreateFirstForOpenLocked(rp, parent, name, opts.Mode, out HostfsDentry? child, out HostHandle? h, out Errno cerr);
                    if (attempted && cerr == Errno.NOERRNO)
                    {
                        DoUnlock();
                        return FinishCreate(ctx, rp, opts, parent, child!, h, name, out fd);
                    }
                    if (attempted && IsExist(cerr))
                    {
                        parent.Inode.CreateFirst = false;
                        parent.Inode.NegDel(name);
                        if (mustCreate)
                        {
                            return Errno.EEXIST;
                        }
                    }
                    else if (attempted)
                    {
                        parent.Inode.CreateFirst = false;
                    }
                }
                err = StepLocked(ctx, rp, parent, out HostfsDentry? next, out bool followed);
                if (followed)
                {
                    if (mustCreate)
                    {
                        return Errno.EEXIST;
                    }
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    start = parent;
                    continue;
                }
                if (err == Errno.ENOENT)
                {
                    Errno createErr = CreateChildForOpenLocked(rp, parent, name, opts.Mode, mustCreate, retriedExist, out HostfsDentry? created, out HostHandle? ch, out bool retry);
                    if (retry)
                    {
                        retriedExist = true;
                        start = parent;
                        continue;
                    }
                    if (createErr != Errno.NOERRNO)
                    {
                        return createErr;
                    }
                    DoUnlock();
                    return FinishCreate(ctx, rp, opts, parent, created!, ch, name, out fd);
                }
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (mustCreate)
                {
                    return Errno.EEXIST;
                }
                if (rp.MustBeDir() && !next!.Inode.IsDir())
                {
                    return Errno.ENOTDIR;
                }
                next!.IncRef();
                DoUnlock();
                try
                {
                    return next.Open(ctx, rp, opts, null, out fd);
                }
                finally
                {
                    next.DecRef(ctx);
                }
            }
        }
        finally
        {
            DoUnlock();
        }
    }

    private static Errno FinishCreate(IContext ctx, ResolvingPath rp, in OpenOptions opts, HostfsDentry parent, HostfsDentry child, HostHandle? h, string name, out FileDescription? fd)
    {
        try
        {
            Errno err = child.Open(ctx, rp, opts, h, out fd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            fd!.SetCreated();
            parent.Inode.Watches.Notify(ctx, HostRoot.CName(name).AsSpan(0, name.Length), Linux.IN_CREATE, 0, EventType.PathEvent, false);
            return Errno.NOERRNO;
        }
        finally
        {
            child.DecRef(ctx);
        }
    }

    private Errno CreateChildForOpenLocked(ResolvingPath rp, HostfsDentry parent, string name, FileMode mode, bool mustCreate, bool retriedExist, out HostfsDentry? child, out HostHandle? h, out bool retry)
    {
        child = null;
        h = null;
        retry = false;
        if (name == "." || name == "..")
        {
            return Errno.EISDIR;
        }
        if (parent.Dead)
        {
            return Errno.ENOENT;
        }
        Errno err = parent.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = rp.Mount().CheckBeginWrite();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            string rel = Workspace.JoinRelPath(parent.RelPath, name);
            (KUID uid, KGID gid, _) = NewOwner(parent.Inode, rp.Credentials());
            err = Ws.CreateHandle(rel, (uint)mode.Value & 0xFFF, uid.Value, gid.Value, out h, out Entry e);
            if (IsExist(err) && !mustCreate && !retriedExist)
            {
                parent.Inode.NegDel(name);
                retry = true;
                return Errno.NOERRNO;
            }
            if (err != Errno.NOERRNO)
            {
                return TranslateHostError(err);
            }
            child = AttachCreatedLocked(parent, name, rel, e);
            return Errno.NOERRNO;
        }
        finally
        {
            rp.Mount().EndWrite();
        }
    }

    private HostfsDentry AttachCreatedLocked(HostfsDentry parent, string name, string rel, in Entry e)
    {
        parent.Inode.NegDel(name);
        parent.Inode.NoteChildrenChanged();
        parent.Inode.CreateFirst = true;
        HostfsDentry child = AttachChildLocked(parent, name, rel, e, Ws.NowNano() + Workspace.CacheTTL);
        child.IncRef();
        return child;
    }

    private bool MayCreateFirstLocked(ResolvingPath rp, HostfsDentry parent, string name, bool mustCreate)
    {
        if (parent.Dead || Ws.ReadOnly())
        {
            return false;
        }
        if (name == "." || name == ".." || name.Length > Workspace.MaxFilenameLen)
        {
            return false;
        }
        if (parent.Children is not null && parent.Children.ContainsKey(name))
        {
            return false;
        }
        if (!mustCreate && !parent.Inode.CreateFirst)
        {
            return false;
        }
        return parent.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite) == Errno.NOERRNO;
    }

    // createFirstForOpenLocked: reports whether it attempted the create.
    private bool CreateFirstForOpenLocked(ResolvingPath rp, HostfsDentry parent, string name, FileMode mode, out HostfsDentry? child, out HostHandle? h, out Errno err)
    {
        child = null;
        h = null;
        err = Errno.NOERRNO;
        if (rp.Mount().CheckBeginWrite() != Errno.NOERRNO)
        {
            return false;
        }
        try
        {
            string rel = Workspace.JoinRelPath(parent.RelPath, name);
            (KUID uid, KGID gid, _) = NewOwner(parent.Inode, rp.Credentials());
            err = Ws.CreateHandle(rel, (uint)mode.Value & 0xFFF, uid.Value, gid.Value, out h, out Entry e);
            if (err != Errno.NOERRNO)
            {
                return true;
            }
            child = AttachCreatedLocked(parent, name, rel, e);
            return true;
        }
        finally
        {
            rp.Mount().EndWrite();
        }
    }

    // --- Mutations (vfs_mutate.go) ---

    /// <summary>newOwner: a set-group-ID parent passes its group on.</summary>
    internal static (KUID Uid, KGID Gid, bool Inherit) NewOwner(Inode parent, Credentials creds)
    {
        Entry e = parent.Snapshot();
        if ((e.Attr.Mode & Linux.ModeSetGID) != 0)
        {
            return (creds.FilesystemKUID, new KGID(e.Attr.GID), true);
        }
        return (creds.FilesystemKUID, creds.FilesystemKGID, false);
    }

    private Errno DoCreateAt(IContext ctx, ResolvingPath rp, bool dir, Func<HostfsDentry, string, string, Errno> create)
    {
        Lock();
        try
        {
            Errno err = WalkParentDirLocked(ctx, rp, (HostfsDentry)rp.Start().Impl(), out HostfsDentry? parent);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = parent!.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            string name = NameOf(rp.Component);
            if (name == "." || name == "..")
            {
                return Errno.EEXIST;
            }
            if (name.Length > Workspace.MaxFilenameLen)
            {
                return Errno.ENAMETOOLONG;
            }
            err = LookupChildLocked(parent, name, out _);
            if (err == Errno.NOERRNO)
            {
                return Errno.EEXIST;
            }
            if (err != Errno.ENOENT)
            {
                return err;
            }
            if (!dir && rp.MustBeDir())
            {
                return Errno.ENOENT;
            }
            if (parent.Dead)
            {
                return Errno.ENOENT;
            }
            Mount mnt = rp.Mount();
            err = mnt.CheckBeginWrite();
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                err = parent.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = create(parent, name, Workspace.JoinRelPath(parent.RelPath, name));
                if (err != Errno.NOERRNO)
                {
                    if (err == Errno.EEXIST)
                    {
                        parent.Inode.NegDel(name);
                    }
                    return err;
                }
                parent.Inode.NegDel(name);
                parent.Inode.NoteChildrenChanged();
                uint ev = Linux.IN_CREATE;
                if (dir)
                {
                    ev |= Linux.IN_ISDIR;
                }
                parent.Inode.Watches.Notify(ctx, HostRoot.CName(name).AsSpan(0, name.Length), ev, 0, EventType.InodeEvent, false);
                return Errno.NOERRNO;
            }
            finally
            {
                mnt.EndWrite();
            }
        }
        finally
        {
            Unlock(ctx);
        }
    }

    public Errno LinkAt(IContext ctx, ResolvingPath rp, VirtualDentry vd) => DoCreateAt(ctx, rp, false, (parent, name, rel) =>
    {
        if (!ReferenceEquals(rp.Mount(), vd.Mount))
        {
            return Errno.EXDEV;
        }
        var src = (HostfsDentry)vd.Dentry.Impl();
        if (src.Dead)
        {
            return LinkTmpLocked(rp.Credentials(), src, parent, name, rel);
        }
        if (src.Inode.IsDir())
        {
            return Errno.EPERM;
        }
        Entry e = src.Inode.Snapshot();
        Errno err = VfsPkg.MayLink(rp.Credentials(), new FileMode((ushort)e.Attr.Mode), null, new KUID(e.Attr.UID), new KGID(e.Attr.GID));
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = Ws.Link(src.RelPath, rel);
        if (err != Errno.NOERRNO)
        {
            return TranslateHostError(err);
        }
        Ws.WatchNoteInode(src.Inode);
        src.Inode.InvalidateMeta();
        src.Inode.Watches.Notify(ctx, default, Linux.IN_ATTRIB, 0, EventType.InodeEvent, false);
        return Errno.NOERRNO;
    });

    public Errno MkdirAt(IContext ctx, ResolvingPath rp, MkdirOptions opts) => DoCreateAt(ctx, rp, true, (parent, name, rel) =>
    {
        (KUID uid, KGID gid, bool inherit) = NewOwner(parent.Inode, rp.Credentials());
        uint mode = (uint)opts.Mode.Value & 0xFFF;
        if (inherit)
        {
            mode |= Linux.S_ISGID;
        }
        Errno err = Ws.Mkdir(rel, mode, uid.Value, gid.Value);
        return err != Errno.NOERRNO ? TranslateHostError(err) : Errno.NOERRNO;
    });

    public Errno SymlinkAt(IContext ctx, ResolvingPath rp, ByteString target) => DoCreateAt(ctx, rp, false, (parent, name, rel) =>
    {
        (KUID uid, KGID gid, _) = NewOwner(parent.Inode, rp.Credentials());
        Errno err = Ws.Symlink(HostRoot.FromBytes(target.Span), rel, uid.Value, gid.Value);
        return err != Errno.NOERRNO ? TranslateHostError(err) : Errno.NOERRNO;
    });

    public Errno MknodAt(IContext ctx, ResolvingPath rp, MknodOptions opts) => DoCreateAt(ctx, rp, false, (parent, name, rel) =>
    {
        (KUID uid, KGID gid, _) = NewOwner(parent.Inode, rp.Credentials());
        uint perm = (uint)opts.Mode.Value & 0xFFF;
        uint ftype = (uint)opts.Mode.Value & Linux.S_IFMT;
        switch (ftype)
        {
            case 0:
            case Linux.S_IFREG:
            {
                Errno err = Ws.CreateFile(rel, perm, uid.Value, gid.Value, out int fd, out _);
                if (err != Errno.NOERRNO)
                {
                    return TranslateHostError(err);
                }
                return TranslateHostError(HostRoot.CloseFd(fd));
            }
            case Linux.S_IFSOCK:
            case Linux.S_IFIFO:
                return MknodLocked(parent, name, rel, ftype | perm, uid.Value, gid.Value, 0, opts.Endpoint);
            case Linux.S_IFCHR:
            case Linux.S_IFBLK:
                if (opts.DevMajor > 0xfff || opts.DevMinor > 0xfffff)
                {
                    return Errno.EINVAL;
                }
                return MknodLocked(parent, name, rel, ftype | perm, uid.Value, gid.Value, Workspace.PackRdev(opts.DevMajor, opts.DevMinor), null);
            default:
                return Errno.EINVAL;
        }
    });

    private Errno MknodLocked(HostfsDentry parent, string name, string rel, uint mode, uint uid, uint gid, ulong rdev, IBoundEndpoint? ep)
    {
        Errno err = Ws.Mknod(rel, mode, uid, gid, rdev);
        if (err != Errno.NOERRNO)
        {
            return TranslateHostError(err);
        }
        err = Ws.LookupIn(parent.RelPath, name, out Entry e);
        if (err != Errno.NOERRNO)
        {
            _ = Ws.UnlinkLast(rel, out _);
            return TranslateHostError(err);
        }
        HostfsDentry d = AttachChildLocked(parent, name, rel, e, Ws.NowNano() + Workspace.CacheTTL);
        d.Inode.Ep = ep;
        return Errno.NOERRNO;
    }

    public Errno BoundEndpointAt(IContext ctx, ResolvingPath rp, BoundEndpointOptions opts, out IBoundEndpoint? bep)
    {
        bep = null;
        Lock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, out HostfsDentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = d!.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (d.Inode.Ep is null)
            {
                return Errno.ECONNREFUSED;
            }
            bep = d.Inode.Ep;
            return Errno.NOERRNO;
        }
        finally
        {
            Unlock(ctx);
        }
    }

    private static Errno MayDelete(Credentials creds, Inode parent, Inode child)
    {
        Errno err = parent.CheckPermissions(creds, AccessTypes.MayWrite | AccessTypes.MayExec);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Entry pe = parent.Snapshot(), ce = child.Snapshot();
        return VfsPkg.CheckDeleteSticky(creds, new FileMode((ushort)pe.Attr.Mode), new KUID(pe.Attr.UID), new KUID(ce.Attr.UID), new KGID(ce.Attr.GID));
    }

    public Errno RenameAt(IContext ctx, ResolvingPath rp, VirtualDentry oldParentVD, ByteString oldNameBytes, RenameOptions opts)
    {
        Lock();
        try
        {
            Errno err = WalkParentDirLocked(ctx, rp, (HostfsDentry)rp.Start().Impl(), out HostfsDentry? newParent);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = Workspace.CheckRenameFlags(opts.Flags);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if ((opts.Flags & Linux.RENAME_WHITEOUT) != 0)
            {
                Credentials creds = rp.Credentials();
                if (!creds.HasCapabilityIn(Linux.CAP_MKNOD, creds.UserNamespace.Root()))
                {
                    return Errno.EPERM;
                }
            }
            string newName = NameOf(rp.Component);
            if (newName == "." || newName == "..")
            {
                return (opts.Flags & Linux.RENAME_NOREPLACE) != 0 ? Errno.EEXIST : Errno.EBUSY;
            }
            if (newName.Length > Workspace.MaxFilenameLen)
            {
                return Errno.ENAMETOOLONG;
            }
            if (!ReferenceEquals(rp.Mount(), oldParentVD.Mount))
            {
                return Errno.EXDEV;
            }
            Mount mnt = rp.Mount();
            err = mnt.CheckBeginWrite();
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                var oldParent = (HostfsDentry)oldParentVD.Dentry.Impl();
                string oldName = NameOf(oldNameBytes.Span);
                if ((opts.Flags & Linux.RENAME_EXCHANGE) != 0)
                {
                    return ExchangeAt(ctx, rp, newParent!, newName, oldParent, oldName, opts);
                }
                err = ResolveRenameTargetsLocked(rp, oldParent, oldName, newParent!, newName, opts, out HostfsDentry? renamed, out HostfsDentry? replaced, out bool noop);
                if (err != Errno.NOERRNO || noop)
                {
                    return err;
                }
                return ExecuteRenameAtLocked(ctx, rp, oldParent, oldName, newParent!, newName, renamed!, replaced, opts);
            }
            finally
            {
                mnt.EndWrite();
            }
        }
        finally
        {
            Unlock(ctx);
        }
    }

    private Errno ResolveRenameTargetsLocked(ResolvingPath rp, HostfsDentry oldParent, string oldName, HostfsDentry newParent, string newName, in RenameOptions opts, out HostfsDentry? renamed, out HostfsDentry? replaced, out bool noop)
    {
        renamed = null;
        replaced = null;
        noop = false;
        Credentials creds = rp.Credentials();
        Errno err = oldParent.Inode.CheckPermissions(creds, AccessTypes.MayWrite | AccessTypes.MayExec);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = LookupChildLocked(oldParent, oldName, out renamed);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = MayDelete(creds, oldParent.Inode, renamed!.Inode);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (renamed.Inode.IsDir())
        {
            if (IsAncestorLocked(renamed, newParent))
            {
                return Errno.EINVAL;
            }
            if (!ReferenceEquals(oldParent, newParent))
            {
                err = renamed.Inode.CheckPermissions(creds, AccessTypes.MayWrite);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
        }
        else if (opts.MustBeDir || rp.MustBeDir())
        {
            return Errno.ENOTDIR;
        }
        err = newParent.Inode.CheckPermissions(creds, AccessTypes.MayWrite | AccessTypes.MayExec);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = LookupChildLocked(newParent, newName, out replaced);
        if (err != Errno.NOERRNO && err != Errno.ENOENT)
        {
            return err;
        }
        if (err != Errno.NOERRNO)
        {
            replaced = null;
        }
        if (replaced is not null)
        {
            if ((opts.Flags & Linux.RENAME_NOREPLACE) != 0)
            {
                return Errno.EEXIST;
            }
            err = MayDelete(creds, newParent.Inode, replaced.Inode);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (replaced.Inode.IsDir())
            {
                if (!renamed.Inode.IsDir())
                {
                    return Errno.EISDIR;
                }
            }
            else if (rp.MustBeDir() || renamed.Inode.IsDir())
            {
                return Errno.ENOTDIR;
            }
            if (ReferenceEquals(renamed, replaced) || (ReferenceEquals(renamed.Inode, replaced.Inode) && !renamed.Inode.IsDir()))
            {
                noop = true;
                return Errno.NOERRNO;
            }
        }
        return newParent.Dead ? Errno.ENOENT : Errno.NOERRNO;
    }

    private Errno ExecuteRenameAtLocked(IContext ctx, ResolvingPath rp, HostfsDentry oldParent, string oldName, HostfsDentry newParent, string newName, HostfsDentry renamed, HostfsDentry? replaced, in RenameOptions opts)
    {
        string oldRel = Workspace.JoinRelPath(oldParent.RelPath, oldName);
        string newRel = Workspace.JoinRelPath(newParent.RelPath, newName);
        VirtualFilesystem vfsObj = rp.VirtualFilesystem();
        MountNamespace mntns = VfsPkg.MountNamespaceFromContext(ctx)!;
        try
        {
            Errno err = vfsObj.PrepareRenameDentry(mntns, renamed.Vfsd, replaced?.Vfsd, out RenameHandle handle);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            vfsObj.RenameBegin(ref handle);
            uint replacedLinks = replaced is not null ? SpecialLinksLocked(replaced) : 0;
            bool whiteout = (opts.Flags & Linux.RENAME_WHITEOUT) != 0;
            List<DemotedSymlink>? demoted;
            err = whiteout ? Ws.RenameWhiteout(oldRel, newRel, out demoted) : Ws.Rename(oldRel, newRel, out demoted);
            if (err != Errno.NOERRNO)
            {
                ApplyDemotedSymlinksLocked(demoted);
                vfsObj.AbortRenameDentry(ref handle, renamed.Vfsd, replaced?.Vfsd);
                return TranslateHostError(err);
            }
            long now = Ws.NowNano();
            Ws.WatchNoteInode(renamed.Inode);
            renamed.Inode.InvalidateMeta();
            oldParent.Inode.InvalidateMeta();
            newParent.Inode.InvalidateMeta();
            if (whiteout)
            {
                oldParent.Inode.NegDel(oldName);
            }
            else
            {
                oldParent.Inode.NegAdd(oldName, now);
            }
            newParent.Inode.NegDel(newName);
            if (replaced is not null)
            {
                replaced.Inode.InvalidateMeta();
                replaced.Inode.NoteReplaced();
                RetireSpecialLocked(replaced.Inode, replacedLinks);
                DetachLocked(replaced);
            }
            MoveLocked(renamed, newParent, newName, newRel);
            ApplyDemotedSymlinksLocked(demoted);
            DeferDecRef(vfsObj.CommitRenameReplaceDentry(ctx, ref handle, renamed.Vfsd, replaced?.Vfsd));
            VfsPkg.InotifyRename(ctx, renamed.Inode.Watches, oldParent.Inode.Watches, newParent.Inode.Watches,
                HostRoot.CName(oldName).AsSpan(0, oldName.Length), HostRoot.CName(newName).AsSpan(0, newName.Length), renamed.Inode.IsDir());
            return Errno.NOERRNO;
        }
        finally
        {
            mntns.DecRef(ctx);
        }
    }

    private void ApplyDemotedSymlinksLocked(List<DemotedSymlink>? demoted)
    {
        if (demoted is null)
        {
            return;
        }
        foreach (DemotedSymlink ds in demoted)
        {
            HostfsDentry? d = FindCachedDentryLocked(ds.Rel);
            if (d is null || !d.Inode.IsSymlink())
            {
                continue;
            }
            if (ds.Entry.Virtual)
            {
                (bool virt, HostID oldID) = d.Inode.Identity();
                if (!virt && _inodes.TryGetValue(oldID, out Inode? cur) && ReferenceEquals(cur, d.Inode))
                {
                    _inodes.Remove(oldID);
                }
                d.Inode.DemoteToVirtual(ds.Rel, ds.Entry);
            }
        }
    }

    private HostfsDentry? FindCachedDentryLocked(string rel)
    {
        if (rel.Length == 0)
        {
            return null;
        }
        if (rel == ".")
        {
            return Root;
        }
        HostfsDentry d = Root;
        foreach (string part in rel.Split('/'))
        {
            if (d.Children is null || !d.Children.TryGetValue(part, out HostfsDentry? next))
            {
                return null;
            }
            d = next;
        }
        return d;
    }

    private void MoveLocked(HostfsDentry d, HostfsDentry newParent, string newName, string newRel)
    {
        HostfsDentry oldParent = d.Parent!;
        if (oldParent.Children is { } ch && ch.TryGetValue(d.Name, out HostfsDentry? cur) && ReferenceEquals(cur, d))
        {
            ch.Remove(d.Name);
        }
        (newParent.Children ??= new Dictionary<string, HostfsDentry>(StringComparer.Ordinal))[newName] = d;
        newParent.AddRef();
        AncestryMu.Lock();
        d.Parent = newParent;
        d.Name = newName;
        RewritePathLocked(d, newRel);
        AncestryMu.Unlock();
        oldParent.DecRefLocked();
    }

    private static void RewritePathLocked(HostfsDentry d, string rel)
    {
        d.RelPath = rel;
        if (d.Children is null)
        {
            return;
        }
        foreach ((string name, HostfsDentry c) in d.Children)
        {
            RewritePathLocked(c, Workspace.JoinRelPath(rel, name));
        }
    }

    public Errno RmdirAt(IContext ctx, ResolvingPath rp)
    {
        Lock();
        try
        {
            Errno err = WalkParentDirLocked(ctx, rp, (HostfsDentry)rp.Start().Impl(), out HostfsDentry? parent);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            Credentials creds = rp.Credentials();
            err = parent!.Inode.CheckPermissions(creds, AccessTypes.MayWrite | AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            string name = NameOf(rp.Component);
            if (name == ".")
            {
                return Errno.EINVAL;
            }
            if (name == "..")
            {
                return Errno.ENOTEMPTY;
            }
            err = LookupChildLocked(parent, name, out HostfsDentry? child);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = MayDelete(creds, parent.Inode, child!.Inode);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (!child.Inode.IsDir())
            {
                return Errno.ENOTDIR;
            }
            Mount mnt = rp.Mount();
            err = mnt.CheckBeginWrite();
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                VirtualFilesystem vfsObj = rp.VirtualFilesystem();
                MountNamespace mntns = VfsPkg.MountNamespaceFromContext(ctx)!;
                try
                {
                    err = vfsObj.PrepareDeleteDentry(mntns, child.Vfsd);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    err = Ws.RmdirRel(child.RelPath);
                    if (err != Errno.NOERRNO)
                    {
                        vfsObj.AbortDeleteDentry(child.Vfsd);
                        return TranslateHostError(err);
                    }
                    parent.Inode.NoteChildrenChanged();
                    parent.Inode.NegAdd(name, Ws.NowNano());
                    if (child.Children is not null)
                    {
                        foreach (HostfsDentry c in child.Children.Values.ToArray())
                        {
                            DropLocked(c);
                        }
                    }
                    DetachLocked(child);
                    parent.Inode.Watches.Notify(ctx, HostRoot.CName(name).AsSpan(0, name.Length), Linux.IN_DELETE | Linux.IN_ISDIR, 0, EventType.InodeEvent, true);
                    DeferDecRef(vfsObj.CommitDeleteDentry(ctx, child.Vfsd));
                    return Errno.NOERRNO;
                }
                finally
                {
                    mntns.DecRef(ctx);
                }
            }
            finally
            {
                mnt.EndWrite();
            }
        }
        finally
        {
            Unlock(ctx);
        }
    }

    public Errno UnlinkAt(IContext ctx, ResolvingPath rp)
    {
        Lock();
        try
        {
            Errno err = WalkParentDirLocked(ctx, rp, (HostfsDentry)rp.Start().Impl(), out HostfsDentry? parent);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (parent!.Dead)
            {
                return Errno.ENOENT;
            }
            long now = Ws.NowNano();
            if (!parent.Inode.IdentityFresh(now))
            {
                err = RefreshLocked(parent);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            Credentials creds = rp.Credentials();
            err = parent.Inode.CheckPermissions(creds, AccessTypes.MayWrite | AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            string name = NameOf(rp.Component);
            if (name == "." || name == "..")
            {
                return Errno.EISDIR;
            }
            err = LookupChildStatLocked(parent, name, out HostfsDentry? child, out Entry? hostEntry);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = MayDelete(creds, parent.Inode, child!.Inode);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (child.Inode.IsDir())
            {
                return Errno.EISDIR;
            }
            if (rp.MustBeDir())
            {
                return Errno.ENOTDIR;
            }
            Mount mnt = rp.Mount();
            err = mnt.CheckBeginWrite();
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                VirtualFilesystem vfsObj = rp.VirtualFilesystem();
                MountNamespace mntns = VfsPkg.MountNamespaceFromContext(ctx)!;
                try
                {
                    err = vfsObj.PrepareDeleteDentry(mntns, child.Vfsd);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    uint links = SpecialLinksLocked(child);
                    bool last;
                    err = hostEntry is { Virtual: false } he
                        ? Ws.UnlinkLastKnown(child.RelPath, he, out last)
                        : Ws.UnlinkLast(child.RelPath, out last);
                    if (err != Errno.NOERRNO)
                    {
                        vfsObj.AbortDeleteDentry(child.Vfsd);
                        return TranslateHostError(err);
                    }
                    RetireSpecialLocked(child.Inode, links);
                    Ws.WatchNoteInode(child.Inode);
                    if (last)
                    {
                        child.Inode.NoteUnlinked();
                    }
                    child.Inode.InvalidateMeta();
                    parent.Inode.NoteChildrenChanged();
                    parent.Inode.NegAdd(name, Ws.NowNano());
                    VfsPkg.InotifyRemoveChild(ctx, child.Inode.Watches, parent.Inode.Watches, HostRoot.CName(name).AsSpan(0, name.Length));
                    DetachLocked(child);
                    DeferDecRef(vfsObj.CommitDeleteDentry(ctx, child.Vfsd));
                    return Errno.NOERRNO;
                }
                finally
                {
                    mntns.DecRef(ctx);
                }
            }
            finally
            {
                mnt.EndWrite();
            }
        }
        finally
        {
            Unlock(ctx);
        }
    }

    private uint SpecialLinksLocked(HostfsDentry d)
    {
        if (!d.Inode.IsSpecial())
        {
            return 0;
        }
        return Ws.LookupPath(d.RelPath, out Entry e) == Errno.NOERRNO ? e.Info.Nlink : 0;
    }

    private void RetireSpecialLocked(Inode ino, uint links)
    {
        if (!ino.IsSpecial() || links > 1)
        {
            return;
        }
        (_, HostID id) = ino.Identity();
        if (_inodes.TryGetValue(id, out Inode? cur) && ReferenceEquals(cur, ino))
        {
            _inodes.Remove(id);
        }
    }

    // --- Stat (vfs_stat.go) ---

    public Errno SetStatAt(IContext ctx, ResolvingPath rp, SetStatOptions opts)
    {
        Ws.MaybeRefreshMeta(false);
        HostfsDentry d;
        Lock();
        try
        {
            Errno rerr = ResolveLocked(ctx, rp, out HostfsDentry? found);
            if (rerr != Errno.NOERRNO)
            {
                return rerr;
            }
            d = found!;
            d.IncRef();
        }
        finally
        {
            Unlock(ctx);
        }
        try
        {
            Errno err = d.SetStat(ctx, rp.Credentials(), rp.Mount(), opts, null);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            uint ev = VfsPkg.InotifyEventFromStatMask(opts.Stat.Mask);
            if (ev != 0)
            {
                d.InotifyWithParent(ctx, ev, 0, EventType.InodeEvent);
            }
            return Errno.NOERRNO;
        }
        finally
        {
            d.DecRef(ctx);
        }
    }

    public Errno StatAt(IContext ctx, ResolvingPath rp, StatOptions opts, out Statx stat)
    {
        Ws.MaybeRefreshMeta(false);
        stat = default;
        HostfsDentry d;
        Lock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, out HostfsDentry? found);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            d = found!;
            Entry e = d.Inode.Snapshot();
            stat = d.Inode.StatxFor(e, DevMinor);
            if (e.IsDir() && Ws.CountsDirLinks)
            {
                d.ApplyDirLinks(e, opts.Mask, ref stat);
            }
        }
        finally
        {
            Unlock(ctx);
        }
        rp.AddMountRootAttr(d.Vfsd, ref stat);
        return Errno.NOERRNO;
    }

    public Errno StatFSAt(IContext ctx, ResolvingPath rp, out Statfs statfs)
    {
        statfs = default;
        Lock();
        Errno err;
        try
        {
            err = ResolveLocked(ctx, rp, out _);
        }
        finally
        {
            Unlock(ctx);
        }
        return err != Errno.NOERRNO ? err : Ws.StatFS(out statfs);
    }

    public Errno GetPosixACLAt(IContext ctx, ResolvingPath rp, ACLType t, out PosixACL? acl)
    {
        acl = null;
        Lock();
        try
        {
            return ResolveLocked(ctx, rp, out _);
        }
        finally
        {
            Unlock(ctx);
        }
    }

    public Errno SetPosixACLAt(IContext ctx, ResolvingPath rp, ACLType t, PosixACL? acl, bool clearSGID, out PosixACL? result, out FileMode mode)
    {
        result = null;
        mode = default;
        return Errno.EOPNOTSUPP;
    }

    // --- Xattrs (xattr.go) ---

    private Errno ResolveXattrDentry(IContext ctx, ResolvingPath rp, out HostfsDentry? d)
    {
        Ws.MaybeRefreshMeta(false);
        Lock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, out d);
            if (err == Errno.NOERRNO)
            {
                d!.IncRef();
            }
            return err;
        }
        finally
        {
            Unlock(ctx);
        }
    }

    public Errno ListXattrAt(IContext ctx, ResolvingPath rp, ulong size, out List<string>? names)
    {
        names = null;
        Errno err = ResolveXattrDentry(ctx, rp, out HostfsDentry? d);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return d!.ListXattr(rp.Credentials(), size, null, out names);
        }
        finally
        {
            d!.DecRef(ctx);
        }
    }

    public Errno GetXattrAt(IContext ctx, ResolvingPath rp, GetXattrOptions opts, out ByteString value)
    {
        value = default;
        Errno err = ResolveXattrDentry(ctx, rp, out HostfsDentry? d);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return d!.GetXattr(rp.Credentials(), opts, null, out value);
        }
        finally
        {
            d!.DecRef(ctx);
        }
    }

    public Errno SetXattrAt(IContext ctx, ResolvingPath rp, SetXattrOptions opts)
    {
        Errno err = ResolveXattrDentry(ctx, rp, out HostfsDentry? d);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = d!.SetXattr(rp.Credentials(), rp.Mount(), opts, null);
            if (err == Errno.NOERRNO)
            {
                d.InotifyWithParent(ctx, Linux.IN_ATTRIB, 0, EventType.InodeEvent);
            }
            return err;
        }
        finally
        {
            d!.DecRef(ctx);
        }
    }

    public Errno RemoveXattrAt(IContext ctx, ResolvingPath rp, string name)
    {
        Errno err = ResolveXattrDentry(ctx, rp, out HostfsDentry? d);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = d!.RemoveXattr(rp.Credentials(), rp.Mount(), name, null);
            if (err == Errno.NOERRNO)
            {
                d.InotifyWithParent(ctx, Linux.IN_ATTRIB, 0, EventType.InodeEvent);
            }
            return err;
        }
        finally
        {
            d!.DecRef(ctx);
        }
    }
}
