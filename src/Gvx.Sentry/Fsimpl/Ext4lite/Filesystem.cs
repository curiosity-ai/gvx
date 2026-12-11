// Port of pkg/sentry/fsimpl/ext4lite/filesystem.go, dentry.go, and
// flusher.go: the VFS filesystem on top of the engine.

using Gvx.Abi;
using Gvx.Refs;
using Gvx.Errors;
using Gvx.Sentry.Blockdev;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Kernel.Pipe;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.Vfs;
using Gvx.Sync;
using BlockdevPkg = Gvx.Sentry.Blockdev.Blockdev;
using ChunkcachePkg = Gvx.Sentry.Fsimpl.Chunkcache.Chunkcache;
using FileMode = Gvx.Abi.FileMode;
using HostLock = System.Threading.Lock;
using PipeT = Gvx.Sentry.Kernel.Pipe.Pipe;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsPkg = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

public static partial class Ext4lite
{
    /// <summary>The filesystem name.</summary>
    public const string Name = "ext4";

    /// <summary>The dentry count at which a lock prunes idle dentries.</summary>
    internal const int PruneThreshold = 1 << 16;

    /// <summary>The largest link count (Linux EXT4_LINK_MAX).</summary>
    internal const uint MaxLinks = 65000;

    /// <summary>The time between two background flushes.</summary>
    internal static readonly TimeSpan DefaultFlushInterval = TimeSpan.FromSeconds(5);

    /// <summary>Overrides the flush interval for tests; zero selects the default.</summary>
    internal static long FlushIntervalNanos;

    /// <summary>Runs after each background flush when set (tests).</summary>
    internal static Action? FlushHook;

    /// <summary>Reports whether vfsfs is an ext4lite filesystem backed by vol.</summary>
    public static bool FilesystemUsesVolume(VfsFilesystem? vfsfs, Volume? vol) =>
        vfsfs is not null && vol is not null && vfsfs.Impl() is Ext4Filesystem fs && fs.Vol == vol;
}

/// <summary>The options of GetFilesystem (Go: InternalFilesystemOptions).</summary>
public sealed class InternalFilesystemOptions
{
    /// <summary>The open volume that the filesystem serves.</summary>
    public Volume? Volume;

    /// <summary>The checkpoint identity of the filesystem; the source when empty.</summary>
    public string UniqueID = "";
}

/// <summary>Implements vfs.FilesystemType (Go: FilesystemType).</summary>
public sealed class FilesystemType : IFilesystemType
{
    public string Name() => Ext4lite.Name;

    public void Release(IContext ctx)
    {
    }

    public Errno GetFilesystem(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, string source, GetFilesystemOptions opts, out VfsFilesystem? fsOut, out VfsDentry? root)
    {
        fsOut = null;
        root = null;
        if (opts.InternalData is not InternalFilesystemOptions iopts || iopts.Volume is null)
        {
            return Errno.EINVAL;
        }
        Volume vol = iopts.Volume;
        if (vol.V.DeferredOrphanCleanup)
        {
            return Errno.EINVAL;
        }
        if (!vol.TryMount())
        {
            return Errno.EBUSY;
        }
        foreach (string note in vol.V.RepairNotes)
        {
            Log.Warningf($"ext4lite: repaired the volume: {note}");
        }
        Errno err;
        if (!vol.V.ReadOnly)
        {
            err = Ext4Error.ToLinuxErr(vol.V.EnsureSessionStarted());
            if (err != Errno.NOERRNO)
            {
                vol.Unmount();
                return err;
            }
        }
        Ext4Error? gerr = vol.V.GetNode(Ext4lite.RootIno, out Node? rootNode);
        if (gerr is not null)
        {
            vol.Unmount();
            return Ext4Error.ToLinuxErr(gerr);
        }
        ulong sectors = vol.V.Statfs().Blocks * (Ext4lite.BlockSize / BlockdevPkg.SectorSize);
        string uniqueID = iopts.UniqueID.Length != 0 ? iopts.UniqueID : source;
        var fs = new Ext4Filesystem(vol, uniqueID, sectors);
        if (!BlockdevPkg.Of(vfsObj).TryAdd(new Options { Stats = vol.V.Stats, Sectors = () => sectors, ReadOnly = vol.V.ReadOnly }, out Device? dev))
        {
            vol.V.PutNode(rootNode!);
            vol.Unmount();
            return Errno.ENOSPC;
        }
        fs.Dev = dev;
        fs.Vfsfs.Init(vfsObj, this, fs);
        fs.Mu.Lock();
        fs.Root = fs.NewDentryLocked(null, default, fs.InodeForNodeLocked(rootNode!));
        fs.Root.IncRef();
        fs.Mu.Unlock();
        vol.DataSync = fs.SyncMapped;
        vol.SetLive(uniqueID, true);
        if (!fs.ReadOnly)
        {
            fs.StartFlusher();
        }
        fsOut = fs.Vfsfs;
        root = fs.Root.Vfsd;
        return Errno.NOERRNO;
    }
}

/// <summary>The attributes of a node in one read (Go: attr).</summary>
internal record struct NodeAttr(ushort Mode, uint Uid, uint Gid, uint Links, ulong Size, Tstamp Atime, Tstamp Mtime, Tstamp Ctime, Tstamp Crtime, uint Rdev, ulong Nblocks);

/// <summary>
/// The VFS object of one inode (Go: inode). The filesystem keeps one for
/// each inode that a dentry names, and it holds one engine reference.
/// </summary>
internal sealed partial class Ext4Inode : ILandlockSlot
{
    public readonly Ext4Filesystem Fs;

    /// <summary>The engine node; null after a failed restore.</summary>
    public Node? N;

    public readonly uint Ino;

    /// <summary>The node type bits, constant for the life of the inode.</summary>
    public readonly ushort Kind;

    /// <summary>The dentries that name this inode. Fs.Mu protects it.</summary>
    public int Refs;

    /// <summary>An O_TMPFILE inode without O_EXCL that linkat may name.</summary>
    public bool TmpLinkable;

    public readonly FileLocks Locks = new();
    public readonly Watches Watches = new();
    public readonly WriteCount WriteCount = new();
    private LandlockFileSlot _landlock;

    /// <summary>Serializes writes, truncates, and write-back of the mapped pages.</summary>
    public readonly HostLock Wmu = new();

    public readonly FileData Data;
    public readonly VFSPipe? Pipe;

    /// <summary>The bound endpoint of a socket node.</summary>
    public IBoundEndpoint? Ep;

    private readonly Lazy<(ByteString Target, Errno Err)> _target;

    public Ext4Inode(Ext4Filesystem fs, Node n, ushort kind)
    {
        Fs = fs;
        N = n;
        Ino = n.Ino;
        Kind = kind;
        Data = new FileData(this);
        if (kind == Ext4lite.ModeFIFO)
        {
            Pipe = new VFSPipe(true, PipeT.DefaultPipeSize);
        }
        _target = new Lazy<(ByteString, Errno)>(ReadTarget);
    }

    public LandlockObject? LandlockLookup() => _landlock.Lookup();

    public void LandlockStoreLocked(LandlockObject obj) => _landlock.Store(obj);

    public void LandlockRemoveLocked(LandlockObject obj) => _landlock.Remove(obj);

    public bool IsDir() => Kind == Ext4lite.ModeDir;

    public bool IsRegular() => Kind == Ext4lite.ModeRegular;

    public bool IsSymlink() => Kind == Ext4lite.ModeSymlink;

    public NodeAttr Attr()
    {
        Node n = N!;
        n.Mu.RLock();
        try
        {
            return new NodeAttr(n.Mode, n.Uid, n.Gid, n.Links, n.Size, n.Atime, n.Mtime, n.Ctime, n.Crtime, n.Rdev, n.Nblocks);
        }
        finally
        {
            n.Mu.RUnlock();
        }
    }

    public (FileMode Mode, KUID Uid, KGID Gid) Owner()
    {
        Node n = N!;
        n.Mu.RLock();
        try
        {
            return ((FileMode)n.Mode, new KUID(n.Uid), new KGID(n.Gid));
        }
        finally
        {
            n.Mu.RUnlock();
        }
    }

    public Errno CheckPermissions(Credentials creds, AccessTypes ats)
    {
        (FileMode mode, KUID uid, KGID gid) = Owner();
        return VfsPkg.GenericCheckPermissions(creds, ats, mode, null, uid, gid);
    }

    /// <summary>Changes the node under its lock and marks it dirty.</summary>
    public void Mutate(Action<Node> f)
    {
        Node n = N!;
        n.Mu.Lock();
        try
        {
            f(n);
            n.MarkDirtyLocked();
        }
        finally
        {
            n.Mu.Unlock();
        }
    }

    public void TouchMCtime()
    {
        Tstamp now = Fs.Now();
        Node n = N!;
        n.Mu.Lock();
        n.Mtime = now;
        n.Ctime = now;
        n.MarkDirtyLocked();
        n.Mu.Unlock();
    }

    public void TouchCtime()
    {
        Tstamp now = Fs.Now();
        Node n = N!;
        n.Mu.Lock();
        n.Ctime = now;
        n.MarkDirtyLocked();
        n.Mu.Unlock();
    }

    public void AddLinks(int delta)
    {
        Tstamp now = Fs.Now();
        Mutate(n =>
        {
            if (delta < 0 && n.Links < (uint)-delta)
            {
                n.Links = 0;
            }
            else
            {
                n.Links = (uint)(n.Links + (long)delta);
            }
            n.Ctime = now;
        });
    }

    /// <summary>Writes back the mapped pages and drops the engine reference. The last dentry went.</summary>
    public void Destroy(IContext ctx)
    {
        if (N is null)
        {
            _ = Data.Release(false);
            return;
        }
        bool flush = !Fs.Saved;
        if (flush)
        {
            N.Mu.RLock();
            flush = N.Links > 0;
            N.Mu.RUnlock();
        }
        Errno err = Data.Release(flush);
        if (err != Errno.NOERRNO)
        {
            Log.Warningf($"ext4lite: write back mapped data of inode {Ino}: {err.Message()}");
        }
        Fs.V!.PutNode(N);
    }

    public ulong Size()
    {
        Node n = N!;
        n.Mu.RLock();
        try
        {
            return n.Size;
        }
        finally
        {
            n.Mu.RUnlock();
        }
    }

    /// <summary>The target of a symlink; read once.</summary>
    public Errno SymlinkTarget(out ByteString target)
    {
        (target, Errno err) = _target.Value;
        return err;
    }

    private (ByteString, Errno) ReadTarget()
    {
        Node n = N!;
        n.Mu.RLock();
        ulong size = n.Size;
        n.Mu.RUnlock();
        byte[] buf = new byte[size];
        Ext4Error? err = n.ReadAt(buf, 0, out int got);
        if (err is not null && got != buf.Length)
        {
            return (default, Ext4Error.ToLinuxErr(err));
        }
        return (new ByteString(buf.AsSpan(0, got)), Errno.NOERRNO);
    }
}

/// <summary>One name of an inode (Go: dentry).</summary>
internal sealed partial class Ext4Dentry : IDentryImpl
{
    public readonly VfsDentry Vfsd = new();
    private long _refs = 1;
    public readonly Ext4Filesystem Fs;
    public Ext4Dentry? Parent;
    public ByteString Name;
    public readonly Ext4Inode Inode;
    public Dictionary<ByteString, Ext4Dentry>? Children;
    public bool Dead;

    public Ext4Dentry(Ext4Filesystem fs, Ext4Dentry? parent, ByteString name, Ext4Inode ino)
    {
        Fs = fs;
        Parent = parent;
        Name = name;
        Inode = ino;
        Vfsd.Init(this);
    }

    public long ReadRefs() => Volatile.Read(ref _refs);

    public void AddRefs(long d) => Interlocked.Add(ref _refs, d);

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
            Fs.Mu.Lock();
            Fs.DestroyLocked(ctx, this);
            Fs.Unlock(ctx);
        }
    }

    public void DecRefLocked(IContext ctx)
    {
        if (Interlocked.Decrement(ref _refs) == 0)
        {
            Fs.DestroyLocked(ctx, this);
        }
    }

    public (Ext4Dentry? Parent, ByteString Name) Names()
    {
        Fs.AncestryMu.RLock();
        try
        {
            return (Parent, Name);
        }
        finally
        {
            Fs.AncestryMu.RUnlock();
        }
    }

    public void InotifyWithParent(IContext ctx, uint events, uint cookie, EventType et)
    {
        if (Inode.IsDir())
        {
            events |= Linux.IN_ISDIR;
        }
        bool deleted = Vfsd.IsDead();
        (Ext4Dentry? parent, ByteString name) = Names();
        if (parent is not null)
        {
            parent.Inode.Watches.Notify(ctx, name.Span, events, cookie, et, deleted);
        }
        Inode.Watches.Notify(ctx, default, events, cookie, et, deleted);
    }

    public Watches? Watches() => Inode.Watches;

    public void OnZeroWatches(IContext ctx)
    {
    }

    public ILandlockSlot? LandlockSlot() => Inode;

    public WriteCount? WriteCount() => Inode.WriteCount;

    /// <summary>The engine node of the dentry.</summary>
    public Node N => Inode.N!;
}

/// <summary>The VFS filesystem of one mounted volume (Go: filesystem).</summary>
internal sealed partial class Ext4Filesystem : IFilesystemImpl
{
    public readonly VfsFilesystem Vfsfs = new();
    public Volume? Vol;
    public VolumeEngine? V;
    public readonly string UniqueID;
    public readonly bool ReadOnly;
    public ulong DevSectors;
    internal VolumeIdentity SavedIdentity;
    public bool Saved;
    public Device? Dev;

    /// <summary>Protects the dentry tree, the inode map, and the pending references.</summary>
    public CrossGoroutineMutex Mu;

    /// <summary>Protects parent and name for readers without Mu.</summary>
    public RWMutex AncestryMu;

    public Ext4Dentry Root = null!;
    public Dictionary<uint, Ext4Inode> Inodes = [];
    private List<IRefCounter>? _pending;
    public int DentryCount;
    public int PruneAt = Ext4lite.PruneThreshold;
    private Flusher? _flusher;

    public Ext4Filesystem(Volume vol, string uniqueID, ulong sectors)
    {
        Vol = vol;
        V = vol.V;
        UniqueID = uniqueID;
        ReadOnly = vol.V.ReadOnly;
        DevSectors = sectors;
    }

    /// <summary>Locks Mu and prunes the dentry cache when it grew past the threshold.</summary>
    public void Lock(IContext ctx)
    {
        Mu.Lock();
        MaybePruneLocked(ctx);
    }

    /// <summary>Unlocks Mu, then drops the references that the VFS handed back.</summary>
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

    public void DeferDecRef(List<IRefCounter>? list)
    {
        if (list is null || list.Count == 0)
        {
            return;
        }
        (_pending ??= []).AddRange(list);
    }

    public Tstamp Now() => V!.Now();

    /// <summary>Checks a write and enters the operation gate. The caller calls EndWrite.</summary>
    public Errno BeginWrite(Mount mnt)
    {
        if (ReadOnly)
        {
            return Errno.EROFS;
        }
        Errno err = Ext4Error.ToLinuxErr(V!.Throttle());
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = mnt.CheckBeginWrite();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        V.Gate.EnterOp();
        return Errno.NOERRNO;
    }

    public void EndWrite(Mount mnt)
    {
        V!.Gate.Exit();
        mnt.EndWrite();
    }

    /// <summary>
    /// Runs op with allocReuseHeld; when it fails for held space, flushes and
    /// runs op again with allocGrowHeld.
    /// </summary>
    public Errno RetryHeld(Func<AllocPolicy, Ext4Error?> op)
    {
        Ext4Error? err = op(AllocPolicy.ReuseHeld);
        if (err is null)
        {
            return Errno.NOERRNO;
        }
        if (!err.Is(Ext4lite.ErrSpaceHeld) && (!Ext4lite.LinuxIs(Errno.ENOSPC, err) || !V!.HasHeld()))
        {
            return Ext4Error.ToLinuxErr(err);
        }
        if (V!.HasHeld())
        {
            Ext4Error? serr = V.Sync();
            if (serr is not null)
            {
                return Ext4Error.ToLinuxErr(serr);
            }
        }
        return Ext4Error.ToLinuxErr(op(AllocPolicy.GrowHeld));
    }

    /// <summary>Runs a flush of mapped pages again after a sync when it waits for held space.</summary>
    public Ext4Error? RetryFlushHeld(Func<Ext4Error?> flush)
    {
        Ext4Error? err = flush();
        if (err is null || !err.Is(Ext4lite.ErrSpaceHeld))
        {
            return err;
        }
        if (V!.HasHeld())
        {
            Ext4Error? serr = V.Sync();
            if (serr is not null)
            {
                return serr;
            }
        }
        return flush();
    }

    /// <summary>Runs op inside BeginWrite and EndWrite, with the held-space retry.</summary>
    public Errno WriteOp(Mount mnt, Func<AllocPolicy, Ext4Error?> op) => RetryHeld(policy =>
    {
        Errno err = BeginWrite(mnt);
        if (err != Errno.NOERRNO)
        {
            return Ext4Error.Of(err);
        }
        try
        {
            return op(policy);
        }
        finally
        {
            EndWrite(mnt);
        }
    });

    public void Release(IContext ctx)
    {
        StopFlusher();
        Mu.Lock();
        Dictionary<uint, Ext4Inode> inodes = Inodes;
        Inodes = [];
        foreach (Ext4Inode ino in inodes.Values)
        {
            ino.Destroy(ctx);
        }
        Mu.Unlock();
        if (Vol is not null)
        {
            Vol.DataSync = null;
            Vol.SetLive(null, false);
            Ext4Error? err = Vol.Close();
            if (err is not null)
            {
                Log.Warningf($"ext4lite: unmount the volume: {err.Message}");
            }
        }
        if (Dev is not null)
        {
            BlockdevPkg.Of(Vfsfs.VirtualFilesystem()).Remove(Dev);
        }
    }

    public string MountSource() => "/dev/" + Dev!.Name;

    public Errno DrainDentryCache(IContext ctx) => Errno.EOPNOTSUPP;

    public Errno Sync(IContext ctx) => SyncAll();

    /// <summary>Writes the mapped pages of every file and flushes the volume.</summary>
    public Errno SyncAll()
    {
        Ext4Error? err = SyncMapped();
        Ext4Error? serr = V!.Sync();
        if (serr is not null)
        {
            err = Ext4Error.Join(err, serr);
        }
        return Ext4Error.ToLinuxErr(err);
    }

    /// <summary>Writes the mapped pages of every regular file.</summary>
    public Ext4Error? SyncMapped()
    {
        var list = new List<Ext4Inode>();
        Mu.Lock();
        foreach (Ext4Inode ino in Inodes.Values)
        {
            if (ino.IsRegular())
            {
                list.Add(ino);
            }
        }
        Mu.Unlock();
        list.Sort(static (a, b) => a.Ino.CompareTo(b.Ino));
        List<Ext4Error?>? errs = null;
        foreach (Ext4Inode ino in list)
        {
            Ext4Error? flushErr = RetryFlushHeld(() => ino.FlushMapped(0, ulong.MaxValue));
            Errno wb;
            lock (ino.Wmu)
            {
                wb = ino.Data.TakeWritebackErr();
            }
            Ext4Error? err = Ext4Error.Join(wb == Errno.NOERRNO ? null : Ext4Error.Of(wb), flushErr);
            if (err is not null)
            {
                (errs ??= []).Add(err);
            }
        }
        return Ext4Error.JoinList(errs);
    }

    public Ext4Dentry NewDentryLocked(Ext4Dentry? parent, ByteString name, Ext4Inode ino)
    {
        var d = new Ext4Dentry(this, parent, name, ino);
        ino.Refs++;
        DentryCount++;
        if (parent is not null)
        {
            parent.IncRef();
            parent.Children ??= new Dictionary<ByteString, Ext4Dentry>(Kernfs.NameComparer.Instance);
            parent.Children[name] = d;
        }
        return d;
    }

    public void DestroyLocked(IContext ctx, Ext4Dentry d)
    {
        DentryCount--;
        Ext4Inode ino = d.Inode;
        ino.Refs--;
        if (ino.Refs == 0)
        {
            Inodes.Remove(ino.Ino);
            ino.Destroy(ctx);
        }
        d.Parent?.DecRefLocked(ctx);
    }

    /// <summary>Takes d out of the tree and drops the tree's reference.</summary>
    public void DetachLocked(IContext ctx, Ext4Dentry d)
    {
        if (d.Dead)
        {
            return;
        }
        d.Dead = true;
        if (d.Parent?.Children is { } ch && ch.TryGetValue(d.Name, out Ext4Dentry? cur) && cur == d)
        {
            ch.Remove(d.Name);
        }
        d.DecRefLocked(ctx);
    }

    private void PruneLocked(IContext ctx, Ext4Dentry d)
    {
        if (d.Children is not null)
        {
            foreach (Ext4Dentry c in d.Children.Values.ToList())
            {
                PruneLocked(ctx, c);
            }
        }
        if (d != Root && (d.Children is null || d.Children.Count == 0) && d.ReadRefs() == 1 && d.Inode.Ep is null)
        {
            DetachLocked(ctx, d);
        }
    }

    private void MaybePruneLocked(IContext ctx)
    {
        if (DentryCount < PruneAt)
        {
            return;
        }
        PruneLocked(ctx, Root);
        if (DentryCount > PruneAt / 2)
        {
            PruneAt *= 2;
        }
    }

    /// <summary>Moves d below newParent with the name newName.</summary>
    public void MoveLocked(IContext ctx, Ext4Dentry d, Ext4Dentry newParent, ByteString newName)
    {
        Ext4Dentry oldParent = d.Parent!;
        if (oldParent.Children is { } ch && ch.TryGetValue(d.Name, out Ext4Dentry? cur) && cur == d)
        {
            ch.Remove(d.Name);
        }
        newParent.Children ??= new Dictionary<ByteString, Ext4Dentry>(Kernfs.NameComparer.Instance);
        newParent.Children[newName] = d;
        newParent.IncRef();
        AncestryMu.Lock();
        d.Parent = newParent;
        d.Name = newName;
        AncestryMu.Unlock();
        oldParent.DecRefLocked(ctx);
    }

    /// <summary>The inode of n; it consumes the engine reference of n when the inode exists.</summary>
    public Ext4Inode InodeForNodeLocked(Node n)
    {
        if (Inodes.TryGetValue(n.Ino, out Ext4Inode? existing))
        {
            V!.PutNode(n);
            return existing;
        }
        n.Mu.RLock();
        ushort kind = (ushort)(n.Mode & Ext4lite.ModeTypeMask);
        n.Mu.RUnlock();
        var ino = new Ext4Inode(this, n, kind);
        Inodes[n.Ino] = ino;
        return ino;
    }

    /// <summary>Looks name up below parent and returns its dentry.</summary>
    public Errno LookupChildLocked(Ext4Dentry parent, ReadOnlySpan<byte> name, out Ext4Dentry? child)
    {
        child = null;
        if (name.Length > Ext4lite.MaxNameLen)
        {
            return Errno.ENAMETOOLONG;
        }
        if (parent.Children is not null && parent.Children.GetAlternateLookup<ReadOnlySpan<byte>>().TryGetValue(name, out Ext4Dentry? c))
        {
            child = c;
            return Errno.NOERRNO;
        }
        Ext4Error? err = parent.N.Lookup(name, out uint ino, out byte ft);
        if (err is not null)
        {
            return Ext4Error.ToLinuxErr(err);
        }
        if (!Inodes.TryGetValue(ino, out Ext4Inode? ci))
        {
            err = V!.GetNode(ino, out Node? n);
            if (err is not null)
            {
                return Ext4Error.ToLinuxErr(err);
            }
            n!.Mu.RLock();
            ushort mode = n.Mode;
            n.Mu.RUnlock();
            if (Ext4lite.FileTypeOfMode(mode) != ft)
            {
                V.PutNode(n);
                return Errno.EUCLEAN;
            }
            ci = InodeForNodeLocked(n);
        }
        else if (Ext4lite.FileTypeOfMode(ci.Kind) != ft)
        {
            return Errno.EUCLEAN;
        }
        child = NewDentryLocked(parent, new ByteString(name), ci);
        return Errno.NOERRNO;
    }

    /// <summary>Starts the background flush of a writable filesystem.</summary>
    public void StartFlusher()
    {
        long ns = Volatile.Read(ref Ext4lite.FlushIntervalNanos);
        TimeSpan interval = ns > 0 ? TimeSpan.FromTicks(ns / 100) : Ext4lite.DefaultFlushInterval;
        _flusher = new Flusher(this, interval);
    }

    /// <summary>Stops the background flush and waits for a running flush to end.</summary>
    public void StopFlusher()
    {
        Flusher? f = _flusher;
        if (f is not null)
        {
            f.Stop();
            _flusher = null;
        }
    }
}

/// <summary>The background flush thread of one filesystem (Go: flusher).</summary>
internal sealed class Flusher
{
    private readonly ManualResetEventSlim _stop = new();
    private readonly Thread _thread;

    public Flusher(Ext4Filesystem fs, TimeSpan interval)
    {
        _thread = new Thread(() =>
        {
            while (!_stop.Wait(interval))
            {
                if (fs.V!.IsClosed())
                {
                    return;
                }
                _ = fs.SyncAll();
                Ext4lite.FlushHook?.Invoke();
            }
        })
        {
            IsBackground = true,
            Name = "ext4lite-flusher",
        };
        _thread.Start();
    }

    public void Stop()
    {
        _stop.Set();
        _thread.Join();
    }
}

/// <summary>Unused: keeps the chunkcache alias referenced for TryIncRef parity.</summary>
internal static class Ext4FsRefs
{
    internal static string Pkg => nameof(ChunkcachePkg);
}
