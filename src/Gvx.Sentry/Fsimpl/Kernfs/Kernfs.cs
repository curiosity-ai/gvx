// Port of pkg/sentry/fsimpl/kernfs/kernfs.go, dentry_list.go, and
// save_restore.go (save and restore are not ported).
//
// Kernfs provides the tools to implement inode-based filesystems. Go
// composes inodes by embedding helper structs (InodeAttrs, InodeNotDirectory,
// InodeNoopRefCount, and so on). The port uses one abstract base class,
// Inode, whose virtual members have the default helper behavior; see
// InodeImplUtil.cs.
//
// Lock ordering:
//
//	Filesystem.Mu
//	  Dentry.DirMu
//	    vfs.VirtualFilesystem mount lock
//	      vfs.Dentry.Mu
//	  (inode implementation locks, if any)
//
// Filesystem deferred-decref lock

using System.Runtime.CompilerServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Sync;
using FileMode = Gvx.Abi.FileMode;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;

namespace Gvx.Sentry.Fsimpl.Kernfs;

/// <summary>
/// Mostly implements vfs.FilesystemImpl for a generic in-memory filesystem
/// (Go kernfs.Filesystem). Concrete filesystems derive from it, call
/// VFSFilesystem().Init with themselves, and implement MountOptions.
/// </summary>
public abstract partial class Filesystem : IFilesystemImpl
{
    private readonly VfsFilesystem _vfsfs = new();

    private readonly System.Threading.Lock _deferredDecRefsMu = new();

    // _deferredDecRefs holds references to drop once Mu is released.
    // _spareDecRefs keeps the list memory for reuse, as Go reslices to [:0].
    private List<IRefCounter> _deferredDecRefs = [];
    private List<IRefCounter>? _spareDecRefs;

    // Mu synchronizes the lifetime of Dentries on this filesystem. Holding it
    // for reading guarantees continued existence of resolved dentries.
    // Dentries can only be DecRef'd while holding it for writing; read
    // critical sections use DeferDecRef.
    internal RWMutex Mu;

    // AncestryMu additionally protects Dentry parent and name.
    internal RWMutex AncestryMu;

    private ulong _nextInoMinusOne;

    // CachedDentries contains all dentries with 0 references. Protected by Mu.
    internal DentryList CachedDentries;
    internal ulong CachedDentriesLen;

    /// <summary>The maximum size of the dentry cache. Zero disables caching. Immutable after mount.</summary>
    public ulong MaxCachedDentries;

    /// <summary>
    /// Preserves lookup errors during creation, including for names longer
    /// than NAME_MAX, as in Linux's proc_lookup_de(). Synthetic mountpoint
    /// creation is exempt. Immutable after mount.
    /// </summary>
    public bool NoNegativeDentries;

    // _root is the root dentry, or null for a disconnected filesystem. The
    // filesystem holds an extra reference on it.
    private Dentry? _root;

    internal void SetRoot(Dentry d) => _root = d;

    // Whether Go's deferredDecRefs slice is not nil: Go keeps its memory
    // after the first deferred drop. Checkpoints save the difference.
    private bool _deferredDecRefsUsed;

    /// <summary>Defers dropping a reference until the next ProcessDeferredDecRefs.</summary>
    internal void DeferDecRef(IRefCounter d)
    {
        lock (_deferredDecRefsMu)
        {
            _deferredDecRefs.Add(d);
            _deferredDecRefsUsed = true;
        }
    }

    /// <summary>Drops a reference on fd, deferring it if fd's dentry belongs to this filesystem.</summary>
    public void SafeDecRefFD(IContext ctx, FileDescription fd)
    {
        if (fd.Dentry().Impl() is Dentry d && ReferenceEquals(d.Fs, this))
        {
            DeferDecRef(fd);
            return;
        }
        fd.DecRef(ctx);
    }

    /// <summary>
    /// Defers dropping a reference on fd until the filesystem processes its
    /// deferred references. Inode methods called with Mu locked, such as
    /// Getlink, must use this rather than SafeDecRefFD.
    /// </summary>
    public void DeferDecRefFD(FileDescription fd) => DeferDecRef(fd);

    /// <summary>Drops a reference on vd, deferring it if vd's dentry belongs to this filesystem.</summary>
    public void SafeDecRef(IContext ctx, VirtualDentry vd)
    {
        if (vd.Dentry.Impl() is Dentry d && ReferenceEquals(d.Fs, this))
        {
            DeferDecRef(vd);
            return;
        }
        vd.DecRef(ctx);
    }

    /// <summary>
    /// Drops all deferred references, last deferred first as Go's deferred
    /// calls run. Mu and Dentry.DirMu must not be locked.
    /// </summary>
    internal void ProcessDeferredDecRefs(IContext ctx)
    {
        List<IRefCounter> list;
        lock (_deferredDecRefsMu)
        {
            list = _deferredDecRefs;
            if (list.Count == 0)
            {
                return;
            }
            _deferredDecRefs = _spareDecRefs ?? [];
            _spareDecRefs = null;
        }
        try
        {
            for (int i = list.Count - 1; i >= 0; i--)
            {
                list[i].DecRef(ctx);
            }
        }
        finally
        {
            list.Clear();
            lock (_deferredDecRefsMu)
            {
                _spareDecRefs ??= list;
            }
        }
    }

    /// <summary>The generic vfs filesystem object.</summary>
    public VfsFilesystem VFSFilesystem() => _vfsfs;

    /// <summary>The root dentry of this filesystem.</summary>
    public Dentry? RootDentry() => _root;

    /// <summary>Allocates a new inode number on this filesystem.</summary>
    public ulong NextIno() => Interlocked.Increment(ref _nextInoMinusOne);

    /// <inheritdoc/>
    public abstract string MountOptions();
}

/// <summary>An intrusive list of dentries in the dentry cache (Go dentryList).</summary>
internal partial struct DentryList
{
    private Dentry? _head;
    private Dentry? _tail;

    public readonly bool Empty() => _head is null;

    public readonly Dentry? Front() => _head;

    public readonly Dentry? Back() => _tail;

    public void PushFront(Dentry e)
    {
        e.LruNext = _head;
        e.LruPrev = null;
        if (_head is not null)
        {
            _head.LruPrev = e;
        }
        else
        {
            _tail = e;
        }
        _head = e;
    }

    public void PushBack(Dentry e)
    {
        e.LruNext = null;
        e.LruPrev = _tail;
        if (_tail is not null)
        {
            _tail.LruNext = e;
        }
        else
        {
            _head = e;
        }
        _tail = e;
    }

    public void Remove(Dentry e)
    {
        Dentry? prev = e.LruPrev, next = e.LruNext;
        if (prev is not null)
        {
            prev.LruNext = next;
        }
        else if (ReferenceEquals(_head, e))
        {
            _head = next;
        }
        if (next is not null)
        {
            next.LruPrev = prev;
        }
        else if (ReferenceEquals(_tail, e))
        {
            _tail = prev;
        }
        e.LruNext = null;
        e.LruPrev = null;
    }
}

/// <summary>
/// A named reference to an inode (Go kernfs.Dentry). Dentries hold one
/// reference on their inode, and child dentries hold one on their parent.
/// Must be initialized by Init or InitRoot before first use.
/// </summary>
public sealed partial class Dentry : IDentryImpl, IRefCounter, ICheckedObject, IMountVisibilityDentry
{
    private const uint DflagsIsDir = 1 << 0;
    private const uint DflagsIsSymlink = 1 << 1;
    private const uint DflagsIsRegular = 1 << 2;

    private readonly VfsDentry _vfsd = new();

    // RefsField is the reference count. At 0 the dentry may be cached or
    // destroyed; -1 means destroyed. Accessed atomically.
    internal long RefsField;

    // Fs is the owning filesystem. Immutable.
    internal Filesystem Fs = null!;

    private uint _flags;

    private Dentry? _parent;

    // Name is protected by Fs.Mu and Fs.AncestryMu.
    internal ByteString Name;

    // Cached and the list links are protected by Fs.Mu.
    internal bool Cached;
    internal Dentry? LruNext;
    internal Dentry? LruPrev;

    // DirMu protects Children and the names of child dentries.
    internal readonly System.Threading.Lock DirMu = new();
    internal Dictionary<ByteString, Dentry>? Children;

    private Inode _inode = null!;

    private uint _deleted;

    /// <summary>Takes a reference. The count may be 0 if Fs.Mu is locked.</summary>
    public void IncRef() => Interlocked.Increment(ref RefsField);

    /// <summary>Takes a reference unless the count is not positive.</summary>
    public bool TryIncRef()
    {
        while (true)
        {
            long r = Volatile.Read(ref RefsField);
            if (r <= 0)
            {
                return false;
            }
            if (Interlocked.CompareExchange(ref RefsField, r + 1, r) == r)
            {
                return true;
            }
        }
    }

    /// <summary>Drops a reference; at zero the dentry is cached or destroyed.</summary>
    public void DecRef(IContext ctx)
    {
        long r = Interlocked.Decrement(ref RefsField);
        if (r == 0)
        {
            if (_inode.Anonymous())
            {
                // Nothing to cache. Skip right to destroy without taking Fs.Mu.
                Destroy(ctx);
                return;
            }
            Fs.Mu.Lock();
            try
            {
                CacheLocked(ctx);
            }
            finally
            {
                Fs.Mu.Unlock();
            }
        }
        else if (r < 0)
        {
            ThrowNoReference();
        }
    }

    internal void DecRefLocked(IContext ctx)
    {
        long r = Interlocked.Decrement(ref RefsField);
        if (r == 0)
        {
            CacheLocked(ctx);
        }
        else if (r < 0)
        {
            ThrowNoReference();
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowNoReference() =>
        throw new InvalidOperationException("kernfs.Dentry.DecRef() called without holding a reference");

    /// <summary>Invalidates the dentry and its children.</summary>
    public void Invalidate(IContext ctx)
    {
        Fs.Mu.RLock();
        try
        {
            Dentry? parent = Parent();
            if (parent is null)
            {
                return;
            }
            Dentry? child;
            lock (parent.DirMu)
            {
                if (parent.Children is null || !parent.Children.TryGetValue(Name, out child) || !ReferenceEquals(child, this))
                {
                    return;
                }
                parent.Children.Remove(Name);
            }
            Fs.InvalidateRemovedChildLocked(ctx, Fs.VFSFilesystem().VirtualFilesystem(), child);
        }
        finally
        {
            Fs.Mu.RUnlock();
            Fs.ProcessDeferredDecRefs(ctx);
        }
    }

    /// <summary>Invalidates the cached child with the given name and its descendants, if present.</summary>
    public void InvalidateChild(IContext ctx, ReadOnlySpan<byte> name)
    {
        Fs.Mu.RLock();
        try
        {
            Dentry? child;
            lock (DirMu)
            {
                if (Children is null || !Children.Remove(new ByteString(name), out child))
                {
                    return;
                }
            }
            Fs.InvalidateRemovedChildLocked(ctx, Fs.VFSFilesystem().VirtualFilesystem(), child);
        }
        finally
        {
            Fs.Mu.RUnlock();
            Fs.ProcessDeferredDecRefs(ctx);
        }
    }

    /// <summary>
    /// Called after the reference count becomes 0. Caches the dentry, or
    /// destroys it if it is unreachable. Fs.Mu must be locked for writing.
    /// </summary>
    internal void CacheLocked(IContext ctx)
    {
        long refs = Volatile.Read(ref RefsField);
        if (refs == -1)
        {
            // Already destroyed.
            return;
        }
        if (refs > 0)
        {
            if (Cached)
            {
                Fs.CachedDentries.Remove(this);
                Fs.CachedDentriesLen--;
                Cached = false;
            }
            return;
        }
        // A deleted and invalidated dentry, or one without a parent, is no
        // longer reachable by path resolution; drop it now.
        bool isDead = _vfsd.IsDead();
        Dentry? parent = Parent();
        if (isDead || parent is null)
        {
            if (!isDead)
            {
                DeferAll(Fs.VFSFilesystem().VirtualFilesystem().InvalidateDentry(ctx, _vfsd));
            }
            if (Cached)
            {
                Fs.CachedDentries.Remove(this);
                Fs.CachedDentriesLen--;
                Cached = false;
            }
            if (IsDeleted())
            {
                _inode.Watches().HandleDeletion(ctx);
            }
            Destroy(ctx);
            parent?.DecRefLocked(ctx);
            return;
        }
        if (_vfsd.IsEvictable())
        {
            EvictLocked(ctx);
            return;
        }
        // If already cached, move to the front of the LRU.
        if (Cached)
        {
            Fs.CachedDentries.Remove(this);
            Fs.CachedDentries.PushFront(this);
            return;
        }
        Fs.CachedDentries.PushFront(this);
        Fs.CachedDentriesLen++;
        Cached = true;
        if (Fs.CachedDentriesLen <= Fs.MaxCachedDentries)
        {
            return;
        }
        Fs.EvictCachedDentryLocked(ctx);
    }

    private void DeferAll(List<IRefCounter>? rcs)
    {
        if (rcs is null)
        {
            return;
        }
        foreach (IRefCounter rc in rcs)
        {
            Fs.DeferDecRef(rc);
        }
    }

    /// <summary>Evicts the dentry if it has no references. Fs.Mu must be locked for writing.</summary>
    internal void EvictLocked(IContext ctx)
    {
        if (Cached)
        {
            Fs.CachedDentries.Remove(this);
            Fs.CachedDentriesLen--;
            Cached = false;
        }
        // The count may have become non-zero from an earlier path resolution
        // after the dentry was cached.
        if (Volatile.Read(ref RefsField) == 0)
        {
            if (!_vfsd.IsDead())
            {
                Dentry parent = Parent()!;
                lock (parent.DirMu)
                {
                    // The victim can't be a mount point, since VFS holds
                    // references on mount points.
                    DeferAll(Fs.VFSFilesystem().VirtualFilesystem().InvalidateDentry(ctx, _vfsd));
                    parent.Children?.Remove(Name);
                }
            }
            Destroy(ctx);
            Parent()?.DecRefLocked(ctx);
        }
    }

    /// <summary>
    /// Destroys the dentry. Its count must be 0, it must be unreachable, and
    /// its vfs dentry must be dead.
    /// </summary>
    private void Destroy(IContext ctx)
    {
        long refs = Volatile.Read(ref RefsField);
        switch (refs)
        {
            case 0:
                Volatile.Write(ref RefsField, -1);
                break;
            case -1:
                throw new InvalidOperationException("dentry.destroy() called on already destroyed dentry");
            default:
                throw new InvalidOperationException("dentry.destroy() called with references on the dentry");
        }
        _inode.UnregisterDentry(this);
        _inode.DecRef(ctx); // IncRef from Init.
        Refs.Refs.Unregister(this);
    }

    /// <inheritdoc/>
    public string RefType() => "kernfs.Dentry";

    /// <inheritdoc/>
    public string LeakMessage() => $"[kernfs.Dentry {Refs.Refs.Ptr(this)}] reference count of {Volatile.Read(ref RefsField)} instead of -1";

    /// <inheritdoc/>
    public bool LogRefs() => false;

    /// <summary>
    /// Initializes this dentry as the root of fs. The caller's reference on
    /// inode moves to the dentry, which gets an extra reference held by fs.
    /// </summary>
    public void InitRoot(Filesystem fs, Inode inode)
    {
        Init(fs, inode);
        fs.SetRoot(this);
        // The filesystem holds an extra reference so that the root is never
        // cached and evicted.
        IncRef();
    }

    /// <summary>Initializes this dentry. The caller's reference on inode moves to the dentry.</summary>
    public void Init(Filesystem fs, Inode inode)
    {
        _vfsd.Init(this);
        Fs = fs;
        _inode = inode;
        Volatile.Write(ref RefsField, 1);
        switch (inode.Mode().FileType().Value)
        {
            case Linux.ModeDirectory:
                _flags |= DflagsIsDir;
                break;
            case Linux.ModeSymlink:
                _flags |= DflagsIsSymlink;
                break;
            case Linux.ModeRegular:
                _flags |= DflagsIsRegular;
                break;
        }
        Refs.Refs.Register(this);
        inode.RegisterDentry(this);
    }

    /// <summary>The generic vfs dentry for this kernfs dentry.</summary>
    public VfsDentry VFSDentry() => _vfsd;

    internal bool IsDeleted() => Volatile.Read(ref _deleted) != 0;

    internal void SetDeleted() => Volatile.Write(ref _deleted, 1);

    internal bool IsDir() => (Volatile.Read(ref _flags) & DflagsIsDir) != 0;

    internal bool IsSymlink() => (Volatile.Read(ref _flags) & DflagsIsSymlink) != 0;

    internal bool IsRegular() => (Volatile.Read(ref _flags) & DflagsIsRegular) != 0;

    /// <summary>Notifies the watches on this dentry and its parent; the parent goes first, as in Linux.</summary>
    public void InotifyWithParent(IContext ctx, uint events, uint cookie, EventType et)
    {
        if (IsDir())
        {
            events |= Linux.IN_ISDIR;
        }
        // An anonymous inode never has a parent.
        if (!_inode.Anonymous())
        {
            Fs.AncestryMu.RLock();
            try
            {
                Parent()?._inode.Watches().Notify(ctx, Name.Span, events, cookie, et, IsDeleted());
            }
            finally
            {
                Fs.AncestryMu.RUnlock();
            }
        }
        _inode.Watches().Notify(ctx, default, events, cookie, et, IsDeleted());
    }

    /// <inheritdoc/>
    public Watches? Watches() => _inode.Watches();

    /// <inheritdoc/>
    public ILandlockSlot? LandlockSlot() => _inode;

    /// <inheritdoc/>
    public void OnZeroWatches(IContext ctx)
    {
    }

    /// <summary>
    /// Inserts child into the dentry cache under name. This does not update
    /// the directory inode. Fs.Mu must be locked for at least reading.
    /// </summary>
    internal void InsertChild(ByteString name, Dentry child)
    {
        lock (DirMu)
        {
            InsertChildLocked(name, child);
        }
    }

    /// <summary>InsertChild with DirMu locked.</summary>
    internal void InsertChildLocked(ByteString name, Dentry child)
    {
        if (!IsDir())
        {
            throw new InvalidOperationException("insertChildLocked called on non-directory Dentry");
        }
        IncRef(); // DecRef in child's Dentry.Destroy.
        child.SetParentRaw(this);
        child.Name = name;
        Children ??= new Dictionary<ByteString, Dentry>(NameComparer.Instance);
        Children[name] = child;
    }

    /// <summary>The dentry's inode.</summary>
    public Inode Inode() => _inode;

    /// <summary>An absolute path to the dentry, relative to the root of its filesystem.</summary>
    public ByteString FSLocalPath()
    {
        var b = new Fspath.Builder();
        _ = Fstree.PrependPath(Fs, default, null, this, ref b);
        b.PrependByte((byte)'/');
        return b.ToByteString();
    }

    /// <summary>
    /// Walks p in this filesystem's dentry tree starting at this dentry,
    /// without following symlinks or checking permissions, and returns the
    /// target with a reference. ".." never goes above this dentry.
    /// </summary>
    public Errno WalkDentryTree(IContext ctx, VirtualFilesystem vfsObj, Fspath.Path p, out Dentry? result)
    {
        result = null;
        Fs.Mu.RLock();
        try
        {
            Dentry? target = this;
            for (Fspath.Iterator pit = p.Begin; pit.Ok(); pit = pit.Next())
            {
                ReadOnlySpan<byte> pc = pit.Component;
                if (target is null)
                {
                    return Errno.ENOENT;
                }
                if (pc.SequenceEqual("."u8))
                {
                    continue;
                }
                if (pc.SequenceEqual(".."u8))
                {
                    if (ReferenceEquals(target, this))
                    {
                        // Don't let ".." go above the start of the walk.
                        continue;
                    }
                    target = target.Parent();
                    continue;
                }
                Errno err = Fs.RevalidateChildLocked(ctx, vfsObj, target, pc, out target);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            if (target is null)
            {
                return Errno.ENOENT;
            }
            target.IncRef();
            result = target;
            return Errno.NOERRNO;
        }
        finally
        {
            Fs.Mu.RUnlock();
            Fs.ProcessDeferredDecRefs(ctx);
        }
    }

    /// <summary>
    /// The parent of this dentry. The filesystem may concurrently move the
    /// dentry; the caller must ensure the result stays valid.
    /// </summary>
    public Dentry? Parent() => Volatile.Read(ref _parent);

    internal void SetParentRaw(Dentry? parent) => Volatile.Write(ref _parent, parent);

    /// <inheritdoc/>
    public bool IsFilesystemRoot() => ReferenceEquals(Fs.RootDentry(), this);

    /// <inheritdoc/>
    public bool IsEmptyDir() => _inode is IEmptyDirInode inode && inode.IsEmptyDir();
}

/// <summary>Kernfs inodes that support xattrs (Go InodeWithXattrs).</summary>
public interface IInodeWithXattrs
{
    Errno GetXattr(IContext ctx, GetXattrOptions opts, out ByteString value);

    Errno SetXattr(IContext ctx, SetXattrOptions opts);

    Errno ListXattr(IContext ctx, ulong size, out List<string>? names);

    Errno RemoveXattr(IContext ctx, string name);
}

/// <summary>
/// Directory inodes that can never contain entries, as Linux's
/// make_empty_dir_inode() (Go emptyDirInode).
/// </summary>
public interface IEmptyDirInode
{
    bool IsEmptyDir();
}

/// <summary>Compares names and looks them up by span without allocating.</summary>
internal sealed class NameComparer : IEqualityComparer<ByteString>, IAlternateEqualityComparer<ReadOnlySpan<byte>, ByteString>
{
    public static readonly NameComparer Instance = new();

    public bool Equals(ByteString x, ByteString y) => x.Span.SequenceEqual(y.Span);

    public int GetHashCode(ByteString obj) => GetHashCode(obj.Span);

    public bool Equals(ReadOnlySpan<byte> alternate, ByteString other) => alternate.SequenceEqual(other.Span);

    public int GetHashCode(ReadOnlySpan<byte> alternate)
    {
        // Names are short; FNV-1a is cheaper than HashCode.AddBytes.
        uint h = 2166136261;
        foreach (byte b in alternate)
        {
            h = (h ^ b) * 16777619;
        }
        return (int)h;
    }

    public ByteString Create(ReadOnlySpan<byte> alternate) => new(alternate);
}
