// Port of pkg/sentry/fsimpl/kernfs/inode_impl_util.go, slot_list.go, and
// static_directory_refs.go, plus the Inode interface of kernfs.go.
//
// Go builds inodes by embedding helpers. The port maps them onto the
// abstract class Inode:
//
//   - InodeAttrs: Inode holds the attributes; InitAttrs is InodeAttrs.Init.
//     Mode, UID, GID, Stat, SetStat, and CheckPermissions default to the
//     InodeAttrs behavior. SetStatAttrs is InodeAttrs.SetStat for types that
//     override SetStat and still want it.
//   - InodeNoopRefCount, InodeTemporary, InodeAlwaysValid, InodeNoStatFS,
//     InodeNotAnonymous, InodeNotSymlink, InodeWatches, InodeFSOwned, and
//     InodeNotDirectory are the defaults of the virtual members.
//   - OrderedChildren is a class. OrderedChildrenInode embeds one and adds
//     the InodeDirectoryNoNewChildren defaults.
//
// Landlock slots are not ported.

using System.Runtime.CompilerServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Sync;
using FileMode = Gvx.Abi.FileMode;
using KtimeFns = Gvx.Sentry.Ktime.Ktime;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Kernfs;

/// <summary>
/// Maps path-based filesystem operations to filesystem nodes (Go
/// kernfs.Inode). Implementations are not responsible for checks common to
/// all filesystems, such as file types and permissions. Inode methods may be
/// called with filesystem-wide locks held and must not reenter VFS unless
/// documented.
/// </summary>
public abstract partial class Inode : ILandlockSlot
{
    // The Landlock object of the file (Go: landlock).
    private LandlockFileSlot _landlock;

    public LandlockObject? LandlockLookup() => _landlock.Lookup();

    public void LandlockStoreLocked(LandlockObject obj) => _landlock.Store(obj);

    public void LandlockRemoveLocked(LandlockObject obj) => _landlock.Remove(obj);

    private uint _devMajor;
    private uint _devMinor;
    private ulong _ino;
    private uint _mode;
    private uint _uid;
    private uint _gid;
    private uint _nlink;
    private uint _blockSize;

    // Timestamps, all nanoseconds from the Unix epoch.
    private long _atime;
    private long _mtime;
    private long _ctime;

    private Watches? _watches;

    // ---- inodeRefs (default: InodeNoopRefCount) ----

    /// <summary>Takes a reference.</summary>
    public virtual void IncRef()
    {
    }

    /// <summary>Drops a reference.</summary>
    public virtual void DecRef(IContext ctx)
    {
    }

    /// <summary>Takes a reference unless none is held.</summary>
    public virtual bool TryIncRef() => true;

    // ---- inodeMetadata (default: InodeAttrs) ----

    /// <summary>Initializes the attributes from creds (Go InodeAttrs.Init).</summary>
    public void InitAttrs(IContext ctx, Credentials creds, uint devMajor, uint devMinor, ulong ino, FileMode mode) =>
        InitAttrsWithIDs(ctx, creds.FilesystemKUID, creds.FilesystemKGID, devMajor, devMinor, ino, mode);

    /// <summary>Initializes the attributes (Go InodeAttrs.InitWithIDs).</summary>
    public void InitAttrsWithIDs(IContext ctx, KUID uid, KGID gid, uint devMajor, uint devMinor, ulong ino, FileMode mode)
    {
        if (mode.FileType().Value == 0)
        {
            throw new InvalidOperationException($"No file type specified in 'mode' for InodeAttrs.Init(): mode=0{Convert.ToString(mode.Value, 8)}");
        }
        uint nlink = mode.FileType().Value == Linux.ModeDirectory ? 2u : 1u;
        _devMajor = devMajor;
        _devMinor = devMinor;
        Volatile.Write(ref _ino, ino);
        Volatile.Write(ref _mode, mode.Value);
        Volatile.Write(ref _uid, uid.Value);
        Volatile.Write(ref _gid, gid.Value);
        Volatile.Write(ref _nlink, nlink);
        Volatile.Write(ref _blockSize, (uint)HostArch.PageSize);
        long now = KtimeFns.NowFromContext(ctx).Nanoseconds();
        Volatile.Write(ref _atime, now);
        Volatile.Write(ref _mtime, now);
        Volatile.Write(ref _ctime, now);
    }

    /// <summary>The device major number.</summary>
    public uint DevMajor() => _devMajor;

    /// <summary>The device minor number.</summary>
    public uint DevMinor() => _devMinor;

    /// <summary>The inode number.</summary>
    public ulong Ino() => Volatile.Read(ref _ino);

    /// <summary>The owner (struct stat st_uid), separated from Stat for performance.</summary>
    public virtual KUID UID() => new(Volatile.Read(ref _uid));

    /// <summary>The group (struct stat st_gid).</summary>
    public virtual KGID GID() => new(Volatile.Read(ref _gid));

    /// <summary>The file mode (struct stat st_mode).</summary>
    public virtual FileMode Mode() => new((ushort)Volatile.Read(ref _mode));

    /// <summary>The link count.</summary>
    public uint Links() => Volatile.Read(ref _nlink);

    /// <summary>Updates atime to now unless the mount forbids it.</summary>
    public void TouchAtime(IContext ctx, Mount mnt)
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
        Volatile.Write(ref _atime, KtimeFns.NowFromContext(ctx).Nanoseconds());
        mnt.EndWrite();
    }

    /// <summary>Updates ctime and mtime to now. Callers serialize calls so both get the same value.</summary>
    public void TouchCMtime(IContext ctx)
    {
        long now = KtimeFns.NowFromContext(ctx).Nanoseconds();
        Volatile.Write(ref _mtime, now);
        Volatile.Write(ref _ctime, now);
    }

    /// <summary>
    /// Returns the metadata of this inode (InodeAttrs.Stat). Implementations
    /// may extend the result with filesystem-specific fields.
    /// </summary>
    public virtual Errno Stat(IContext ctx, VfsFilesystem fs, StatOptions opts, out Statx stat)
    {
        stat = default;
        stat.Mask = Linux.STATX_TYPE | Linux.STATX_MODE | Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_INO | Linux.STATX_NLINK | Linux.STATX_ATIME | Linux.STATX_MTIME | Linux.STATX_CTIME;
        stat.DevMajor = _devMajor;
        stat.DevMinor = _devMinor;
        stat.Ino = Volatile.Read(ref _ino);
        stat.Mode = (ushort)Volatile.Read(ref _mode);
        stat.UID = Volatile.Read(ref _uid);
        stat.GID = Volatile.Read(ref _gid);
        stat.Nlink = Volatile.Read(ref _nlink);
        stat.Blksize = Volatile.Read(ref _blockSize);
        stat.Atime = Linux.NsecToStatxTimestamp(Volatile.Read(ref _atime));
        stat.Mtime = Linux.NsecToStatxTimestamp(Volatile.Read(ref _mtime));
        stat.Ctime = Linux.NsecToStatxTimestamp(Volatile.Read(ref _ctime));
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Updates the metadata of this inode. Implementations check whether the
    /// operation is allowed. The default is InodeAttrs.SetStat.
    /// </summary>
    public virtual Errno SetStat(IContext ctx, VfsFilesystem fs, Credentials creds, SetStatOptions opts) => SetStatAttrs(ctx, fs, creds, opts);

    /// <summary>
    /// InodeAttrs.SetStat: updates mode, owner, and times. Only those and
    /// the size may be set; setting the size does nothing.
    /// </summary>
    public Errno SetStatAttrs(IContext ctx, VfsFilesystem fs, Credentials creds, SetStatOptions opts)
    {
        if (opts.Stat.Mask == 0)
        {
            return Errno.NOERRNO;
        }
        if ((opts.Stat.Mask & ~(uint)(Linux.STATX_MODE | Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_ATIME | Linux.STATX_MTIME | Linux.STATX_SIZE)) != 0)
        {
            return Errno.EPERM;
        }
        if ((opts.Stat.Mask & Linux.STATX_SIZE) != 0 && Mode().IsDir())
        {
            return Errno.EISDIR;
        }
        Errno err = VfsFns.CheckSetStat(ctx, creds, ref opts, Mode(), null, new KUID(Volatile.Read(ref _uid)), new KGID(Volatile.Read(ref _gid)));
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        Statx stat = opts.Stat;
        if ((stat.Mask & Linux.STATX_UID) != 0)
        {
            Volatile.Write(ref _uid, stat.UID);
        }
        if ((stat.Mask & Linux.STATX_GID) != 0)
        {
            Volatile.Write(ref _gid, stat.GID);
        }

        bool clearSID = opts.ClearPrivs;
        if ((stat.Mask & Linux.STATX_MODE) != 0)
        {
            while (true)
            {
                uint old = Volatile.Read(ref _mode);
                uint ft = old & Linux.S_IFMT;
                uint newMode = ft | (uint)(ushort)(stat.Mode & ~(ushort)Linux.S_IFMT);
                if (clearSID)
                {
                    newMode = VfsFns.ClearSUIDAndSGID(newMode);
                }
                if (Interlocked.CompareExchange(ref _mode, newMode, old) == old)
                {
                    clearSID = false;
                    break;
                }
            }
        }

        // SUID and SGID may still need clearing if STATX_MODE was not set.
        if (clearSID)
        {
            while (true)
            {
                uint old = Volatile.Read(ref _mode);
                uint newMode = VfsFns.ClearSUIDAndSGID(old);
                if (Interlocked.CompareExchange(ref _mode, newMode, old) == old)
                {
                    break;
                }
            }
        }

        long now = KtimeFns.NowFromContext(ctx).Nanoseconds();
        if ((stat.Mask & Linux.STATX_ATIME) != 0)
        {
            if (stat.Atime.Nsec == Linux.UTIME_NOW)
            {
                stat.Atime = Linux.NsecToStatxTimestamp(now);
            }
            Volatile.Write(ref _atime, stat.Atime.ToNsec());
        }
        if ((stat.Mask & Linux.STATX_MTIME) != 0)
        {
            if (stat.Mtime.Nsec == Linux.UTIME_NOW)
            {
                stat.Mtime = Linux.NsecToStatxTimestamp(now);
            }
            Volatile.Write(ref _mtime, stat.Mtime.ToNsec());
        }
        return Errno.NOERRNO;
    }

    /// <summary>Checks that creds may access this inode as fs/namei.c:generic_permission() does.</summary>
    public virtual Errno CheckPermissions(IContext ctx, Credentials creds, AccessTypes ats) =>
        VfsFns.GenericCheckPermissions(creds, ats, Mode(), null, new KUID(Volatile.Read(ref _uid)), new KGID(Volatile.Read(ref _gid)));

    /// <summary>Adds n links. Throws if there were none.</summary>
    public void IncLinks(uint n)
    {
        if (Interlocked.Add(ref _nlink, n) <= n)
        {
            throw new InvalidOperationException("InodeLink.IncLinks called with no existing links");
        }
    }

    /// <summary>Drops one link. Throws at zero links.</summary>
    public void DecLinks()
    {
        if (Interlocked.Decrement(ref _nlink) == uint.MaxValue)
        {
            throw new InvalidOperationException("Inode.DecLinks called at 0 links");
        }
    }

    // ---- inodeSymlink (default: InodeNotSymlink) ----

    /// <summary>
    /// Returns the target of a symlink, or EINVAL for other inodes. Called
    /// with no kernfs locks held, so it may reenter.
    /// </summary>
    public virtual Errno Readlink(IContext ctx, Mount mnt, out ByteString target)
    {
        target = default;
        return Errno.EINVAL;
    }

    /// <summary>
    /// Returns the target of a symlink for path resolution: a referenced
    /// VirtualDentry for a magic link, the target path for an ordinary
    /// symlink, or EINVAL for other inodes.
    /// </summary>
    public virtual Errno Getlink(IContext ctx, Mount mnt, out VirtualDentry vd, out ByteString target)
    {
        vd = default;
        target = default;
        return Errno.EINVAL;
    }

    // ---- inodeDirectory (default: InodeNotDirectory) ----

    /// <summary>Reports whether the directory has children.</summary>
    public virtual bool HasChildren() => false;

    /// <summary>Creates a regular file inode.</summary>
    public virtual Errno NewFile(IContext ctx, ByteString name, OpenOptions opts, out Inode? inode) => throw NotDirectory("NewFile");

    /// <summary>Creates a directory inode.</summary>
    public virtual Errno NewDir(IContext ctx, ByteString name, MkdirOptions opts, out Inode? inode) => throw NotDirectory("NewDir");

    /// <summary>Creates a hard link to target and updates its link count.</summary>
    public virtual Errno NewLink(IContext ctx, ByteString name, Inode target, out Inode? inode) => throw NotDirectory("NewLink");

    /// <summary>Creates a symlink inode.</summary>
    public virtual Errno NewSymlink(IContext ctx, ByteString name, ByteString target, out Inode? inode) => throw NotDirectory("NewSymlink");

    /// <summary>Creates a node for mknod.</summary>
    public virtual Errno NewNode(IContext ctx, ByteString name, MknodOptions opts, out Inode? inode) => throw NotDirectory("NewNode");

    /// <summary>Removes a child from this directory.</summary>
    public virtual Errno Unlink(IContext ctx, ByteString name, Inode child) => throw NotDirectory("Unlink");

    /// <summary>Removes an empty child directory and updates link counts as needed.</summary>
    public virtual Errno RmDir(IContext ctx, ByteString name, Inode child) => throw NotDirectory("RmDir");

    /// <summary>
    /// Renames child from oldname in this directory to newname in dstDir.
    /// The caller serializes calls and updates the dentry tree.
    /// </summary>
    public virtual Errno Rename(IContext ctx, ByteString oldname, ByteString newname, Inode child, Inode dstDir) => throw NotDirectory("Rename");

    /// <summary>
    /// Returns the child named name with a reference that moves to the new
    /// dentry. If the child's Keep is false the dentry is dropped at the end
    /// of the filesystem operation unless another reference is taken.
    /// </summary>
    public virtual Errno Lookup(IContext ctx, ReadOnlySpan<byte> name, out Inode? inode) => throw NotDirectory("Lookup");

    /// <summary>
    /// Calls cb on dynamically created entries. offset counts entries of the
    /// whole iteration and sets NextOff; relOffset is where to start among
    /// this method's entries.
    /// </summary>
    public virtual Errno IterDirents(IContext ctx, Mount mnt, IIterDirentsCallback cb, long offset, long relOffset, out long newOffset) => throw NotDirectory("IterDirents");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static InvalidOperationException NotDirectory(string method) => new($"{method} called on non-directory inode");

    // ---- Methods without a generic helper in Go ----

    /// <summary>
    /// Creates a file description for this inode, holding a reference on
    /// d. rp.Done() is true and d contains this inode.
    /// </summary>
    public abstract Errno Open(IContext ctx, ResolvingPath rp, Dentry d, OpenOptions opts, out FileDescription? fd);

    /// <summary>Returns filesystem statistics, or ENOSYS (default: InodeNoStatFS).</summary>
    public virtual Errno StatFS(IContext ctx, VfsFilesystem fs, out Statfs statfs)
    {
        statfs = default;
        return Errno.ENOSYS;
    }

    /// <summary>Whether dentries created by Lookup stay in the dentry tree (default: InodeTemporary).</summary>
    public virtual bool Keep() => false;

    /// <summary>Whether a cached dentry for this inode is still valid (default: InodeAlwaysValid).</summary>
    public virtual bool Valid(IContext ctx, Dentry parent, ReadOnlySpan<byte> name) => true;

    /// <summary>The inotify watches on this inode (InodeWatches), created on first use.</summary>
    public virtual Watches Watches()
    {
        Watches? w = Volatile.Read(ref _watches);
        if (w is not null)
        {
            return w;
        }
        var n = new Watches();
        return Interlocked.CompareExchange(ref _watches, n, null) ?? n;
    }

    /// <summary>Whether the inode never has a name or parent (default: InodeNotAnonymous).</summary>
    public virtual bool Anonymous() => false;

    /// <summary>Called when a dentry for this inode is created (default: InodeFSOwned).</summary>
    public virtual void RegisterDentry(Dentry d)
    {
    }

    /// <summary>Called when a dentry for this inode is destroyed.</summary>
    public virtual void UnregisterDentry(Dentry d)
    {
    }
}

/// <summary>Options for OrderedChildren (Go OrderedChildrenOptions).</summary>
public struct OrderedChildrenOptions
{
    /// <summary>
    /// Whether rename, unlink, and rmdir may modify the children. Writable
    /// users must implement the sticky bit.
    /// </summary>
    public bool Writable;
}

/// <summary>Allows extraction of an OrderedChildren from an Inode (Go inodeWithOrderedChildren).</summary>
public interface IInodeWithOrderedChildren
{
    OrderedChildren Children { get; }
}

/// <summary>A child tracked by OrderedChildren (Go slot).</summary>
internal sealed partial class Slot(ByteString name, Inode inode, bool isStatic)
{
    public readonly ByteString Name = name;
    public readonly Inode Inode = inode;
    public readonly bool Static = isStatic;
    public Slot? Next;
    public Slot? Prev;
}

/// <summary>
/// Tracks the children of a directory inode in insertion order (Go
/// OrderedChildren). The directory holds a reference on each static child,
/// so static inodes outlive their dentries. Must be initialized with Init.
/// </summary>
public sealed partial class OrderedChildren
{
    private bool _writable;

    internal RWMutex Mu;

    private Slot? _head;
    private Slot? _tail;
    private Dictionary<ByteString, Slot>? _set;

    /// <summary>Initializes the children.</summary>
    public void Init(OrderedChildrenOptions opts) => _writable = opts.Writable;

    /// <summary>The number of children. Mu must be held.</summary>
    internal int CountLocked() => _set?.Count ?? 0;

    /// <summary>Drops the references on static children. Call when the directory is destroyed.</summary>
    public void Destroy(IContext ctx)
    {
        Mu.Lock();
        try
        {
            if (_set is not null)
            {
                foreach (Slot s in _set.Values)
                {
                    if (s.Static)
                    {
                        s.Inode.DecRef(ctx);
                    }
                }
            }
            _head = null;
            _tail = null;
            _set = null;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>
    /// Inserts static children, taking over the caller's references.
    /// Returns the number of directories inserted, for the parent's link
    /// count. Go visits the map in random order; the port inserts in the
    /// enumeration order of children.
    /// </summary>
    public uint Populate(IReadOnlyCollection<KeyValuePair<string, Inode>> children)
    {
        if (children.Count == 0)
        {
            return 0;
        }
        Mu.Lock();
        try
        {
            _set ??= new Dictionary<ByteString, Slot>(children.Count, NameComparer.Instance);
            uint links = 0;
            foreach ((string name, Inode child) in children)
            {
                if (child.Mode().IsDir())
                {
                    links++;
                }
                var key = ByteString.FromString(name);
                if (_set.ContainsKey(key))
                {
                    throw new InvalidOperationException($"Collision when attempting to insert child {GoText.Quote(name)}");
                }
                var s = new Slot(key, child, true);
                PushBack(s);
                _set[key] = s;
            }
            return links;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Returns the child named name with a reference that moves to its dentry.</summary>
    public Errno Lookup(IContext ctx, ReadOnlySpan<byte> name, out Inode? inode)
    {
        inode = null;
        Mu.RLock();
        try
        {
            if (_set is null || !_set.GetAlternateLookup<ReadOnlySpan<byte>>().TryGetValue(name, out Slot? s))
            {
                return Errno.ENOENT;
            }
            s.Inode.IncRef(); // Passed to the dentry by Init.
            inode = s.Inode;
            return Errno.NOERRNO;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <summary>Calls fn on all children. Go visits them in map order; the port uses dictionary order.</summary>
    public void ForEachChild(Action<ByteString, Inode> fn)
    {
        Mu.RLock();
        try
        {
            if (_set is null)
            {
                return;
            }
            foreach (Slot s in _set.Values)
            {
                fn(s.Name, s.Inode);
            }
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <summary>GenericDirectoryFD already listed these entries; returns offset.</summary>
    public Errno IterDirents(IContext ctx, Mount mnt, IIterDirentsCallback cb, long offset, long relOffset, out long newOffset)
    {
        newOffset = offset;
        return Errno.NOERRNO;
    }

    /// <summary>Reports whether there are children.</summary>
    public bool HasChildren()
    {
        Mu.RLock();
        try
        {
            return _set is not null && _set.Count > 0;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <summary>
    /// Inserts a dynamic child, ignoring writability: this is not part of the
    /// vfs.FilesystemImpl interface.
    /// </summary>
    public Errno Insert(ByteString name, Inode child) => Insert(name, child, false);

    /// <summary>
    /// Like Insert, but calls makeChild for the child only when the insert
    /// will succeed.
    /// </summary>
    public Errno Inserter(ByteString name, Func<Inode> makeChild, out Inode? child)
    {
        child = null;
        Mu.Lock();
        try
        {
            if (_set is not null && _set.ContainsKey(name))
            {
                return Errno.EEXIST;
            }
            // Must not fail after makeChild.
            child = makeChild();
            var s = new Slot(name, child, false);
            _set ??= new Dictionary<ByteString, Slot>(NameComparer.Instance);
            PushBack(s);
            _set[name] = s;
            return Errno.NOERRNO;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    // A static child's reference moves to the directory.
    private Errno Insert(ByteString name, Inode child, bool isStatic)
    {
        Mu.Lock();
        try
        {
            if (_set is not null && _set.ContainsKey(name))
            {
                return Errno.EEXIST;
            }
            var s = new Slot(name, child, isStatic);
            _set ??= new Dictionary<ByteString, Slot>(NameComparer.Instance);
            PushBack(s);
            _set[name] = s;
            return Errno.NOERRNO;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    private void PushBack(Slot s)
    {
        s.Next = null;
        s.Prev = _tail;
        if (_tail is not null)
        {
            _tail.Next = s;
        }
        else
        {
            _head = s;
        }
        _tail = s;
    }

    private void RemoveSlot(Slot s)
    {
        if (s.Prev is not null)
        {
            s.Prev.Next = s.Next;
        }
        else
        {
            _head = s.Next;
        }
        if (s.Next is not null)
        {
            s.Next.Prev = s.Prev;
        }
        else
        {
            _tail = s.Prev;
        }
        s.Next = null;
        s.Prev = null;
    }

    private void RemoveLocked(ByteString name)
    {
        if (_set is not null && _set.TryGetValue(name, out Slot? s))
        {
            if (s.Static)
            {
                throw new InvalidOperationException($"removeLocked called on a static inode: {s.Inode}");
            }
            _set.Remove(name);
            RemoveSlot(s);
        }
    }

    /// <summary>Removes a child, static or not, and drops the directory's reference on a static one.</summary>
    public Errno RemoveStatic(IContext ctx, ByteString name)
    {
        Slot? s;
        Mu.Lock();
        try
        {
            if (_set is null || !_set.Remove(name, out s))
            {
                return Errno.ENOENT;
            }
            RemoveSlot(s);
        }
        finally
        {
            Mu.Unlock();
        }
        if (s.Static)
        {
            s.Inode.DecRef(ctx);
        }
        return Errno.NOERRNO;
    }

    private Errno CheckExistingLocked(ByteString name, Inode child)
    {
        if (_set is null || !_set.TryGetValue(name, out Slot? s))
        {
            return Errno.ENOENT;
        }
        if (!ReferenceEquals(s.Inode, child))
        {
            throw new InvalidOperationException($"Inode doesn't match what kernfs thinks! Name: {GoText.Quote(name.Span)}");
        }
        return Errno.NOERRNO;
    }

    /// <summary>Removes child named name. Fails with EPERM unless writable.</summary>
    public Errno Unlink(IContext ctx, ByteString name, Inode child)
    {
        if (!_writable)
        {
            return Errno.EPERM;
        }
        Mu.Lock();
        try
        {
            Errno err = CheckExistingLocked(name, child);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            RemoveLocked(name);
            return Errno.NOERRNO;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>
    /// Same as Unlink: checking that child is an empty directory and
    /// updating link counts are not OrderedChildren's job.
    /// </summary>
    public Errno RmDir(IContext ctx, ByteString name, Inode child) => Unlink(ctx, name, child);

    /// <summary>
    /// Moves child from oldname to newname in dstDir, which must also use
    /// OrderedChildren. Callers serialize concurrent renames.
    /// </summary>
    public Errno Rename(IContext ctx, ByteString oldname, ByteString newname, Inode child, Inode dstDir)
    {
        if (!_writable)
        {
            return Errno.EPERM;
        }
        if (dstDir is not IInodeWithOrderedChildren dstIOC)
        {
            return Errno.EXDEV;
        }
        OrderedChildren dst = dstIOC.Children;
        if (!dst._writable)
        {
            return Errno.EPERM;
        }
        Mu.Lock();
        try
        {
            if (ReferenceEquals(dst, this))
            {
                return RenameLocked(oldname, newname, child, this);
            }
            dst.Mu.Lock();
            try
            {
                return RenameLocked(oldname, newname, child, dst);
            }
            finally
            {
                dst.Mu.Unlock();
            }
        }
        finally
        {
            Mu.Unlock();
        }
    }

    private Errno RenameLocked(ByteString oldname, ByteString newname, Inode child, OrderedChildren dst)
    {
        Errno err = CheckExistingLocked(oldname, child);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (dst._set is not null && dst._set.ContainsKey(newname))
        {
            return Errno.EEXIST;
        }
        RemoveLocked(oldname);
        var s = new Slot(newname, child, false);
        dst._set ??= new Dictionary<ByteString, Slot>(NameComparer.Instance);
        dst.PushBack(s);
        dst._set[newname] = s;
        return Errno.NOERRNO;
    }

    /// <summary>The ith child, or null past the end. Valid until Mu is released.</summary>
    internal Slot? NthLocked(long i)
    {
        for (Slot? it = _head; it is not null && i >= 0; it = it.Next)
        {
            if (i == 0)
            {
                return it;
            }
            i--;
        }
        return null;
    }
}

/// <summary>
/// A directory inode over OrderedChildren (Go types that embed
/// OrderedChildren and InodeDirectoryNoNewChildren). Creation methods fail
/// with EPERM unless overridden.
/// </summary>
public abstract partial class OrderedChildrenInode : Inode, IInodeWithOrderedChildren
{
    /// <inheritdoc/>
    public OrderedChildren Children { get; } = new();

    /// <inheritdoc/>
    public override bool HasChildren() => Children.HasChildren();

    /// <inheritdoc/>
    public override Errno Lookup(IContext ctx, ReadOnlySpan<byte> name, out Inode? inode) => Children.Lookup(ctx, name, out inode);

    /// <inheritdoc/>
    public override Errno IterDirents(IContext ctx, Mount mnt, IIterDirentsCallback cb, long offset, long relOffset, out long newOffset) =>
        Children.IterDirents(ctx, mnt, cb, offset, relOffset, out newOffset);

    /// <inheritdoc/>
    public override Errno Unlink(IContext ctx, ByteString name, Inode child) => Children.Unlink(ctx, name, child);

    /// <inheritdoc/>
    public override Errno RmDir(IContext ctx, ByteString name, Inode child) => Children.RmDir(ctx, name, child);

    /// <inheritdoc/>
    public override Errno Rename(IContext ctx, ByteString oldname, ByteString newname, Inode child, Inode dstDir) =>
        Children.Rename(ctx, oldname, newname, child, dstDir);

    /// <inheritdoc/>
    public override Errno NewFile(IContext ctx, ByteString name, OpenOptions opts, out Inode? inode) => NoNewChildren(out inode);

    /// <inheritdoc/>
    public override Errno NewDir(IContext ctx, ByteString name, MkdirOptions opts, out Inode? inode) => NoNewChildren(out inode);

    /// <inheritdoc/>
    public override Errno NewLink(IContext ctx, ByteString name, Inode target, out Inode? inode) => NoNewChildren(out inode);

    /// <inheritdoc/>
    public override Errno NewSymlink(IContext ctx, ByteString name, ByteString target, out Inode? inode) => NoNewChildren(out inode);

    /// <inheritdoc/>
    public override Errno NewNode(IContext ctx, ByteString name, MknodOptions opts, out Inode? inode) => NoNewChildren(out inode);

    private static Errno NoNewChildren(out Inode? inode)
    {
        inode = null;
        return Errno.EPERM;
    }
}

/// <summary>A directory with static contents (Go StaticDirectory).</summary>
public partial class StaticDirectory : OrderedChildrenInode, ICheckedObject
{
    private AtomicRefCount _refs;
    private readonly FileLocks _locks = new();
    private GenericDirectoryFDOptions _fdOpts;

    /// <summary>Creates a static directory holding children (Go NewStaticDir).</summary>
    public static StaticDirectory NewStaticDir(IContext ctx, Credentials creds, uint devMajor, uint devMinor, ulong ino, FileMode perm, IReadOnlyCollection<KeyValuePair<string, Inode>>? children, GenericDirectoryFDOptions fdOpts)
    {
        var inode = new StaticDirectory();
        inode.Init(ctx, creds, devMajor, devMinor, ino, perm, fdOpts);
        inode.InitRefs();
        inode.Children.Init(default);
        if (children is not null)
        {
            inode.IncLinks(inode.Children.Populate(children));
        }
        return inode;
    }

    /// <summary>Initializes the directory. perm must hold only permission bits.</summary>
    public void Init(IContext ctx, Credentials creds, uint devMajor, uint devMinor, ulong ino, FileMode perm, GenericDirectoryFDOptions fdOpts)
    {
        if ((perm.Value & ~Linux.PermissionsMask) != 0)
        {
            throw new InvalidOperationException($"Only permission mask must be set: {perm.Value & Linux.PermissionsMask:x}");
        }
        _fdOpts = fdOpts;
        InitAttrs(ctx, creds, devMajor, devMinor, ino, new FileMode((ushort)(Linux.ModeDirectory | perm.Value)));
    }

    /// <summary>Sets the reference count to one (StaticDirectoryRefs.InitRefs).</summary>
    public void InitRefs() => _refs.InitRefs(this);

    /// <summary>The current reference count.</summary>
    public long ReadRefs() => _refs.ReadRefs();

    /// <inheritdoc/>
    public override void IncRef() => _refs.IncRef(this);

    /// <inheritdoc/>
    public override bool TryIncRef() => _refs.TryIncRef(this);

    /// <inheritdoc/>
    public override void DecRef(IContext ctx)
    {
        if (_refs.DecRef(this))
        {
            Children.Destroy(ctx);
        }
    }

    /// <inheritdoc/>
    public override Errno Open(IContext ctx, ResolvingPath rp, Dentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        Errno err = GenericDirectoryFD.NewGenericDirectoryFD(rp.Mount(), d, rp.Credentials(), Children, _locks, opts, _fdOpts, out GenericDirectoryFD? gfd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = gfd!.VFSFileDescription();
        return Errno.NOERRNO;
    }

    /// <summary>Static directories do not allow attribute changes.</summary>
    public override Errno SetStat(IContext ctx, VfsFilesystem fs, Credentials creds, SetStatOptions opts) => Errno.EPERM;

    /// <inheritdoc/>
    public virtual string RefType() => "kernfs.StaticDirectory";

    /// <inheritdoc/>
    public string LeakMessage() => AtomicRefCount.LeakMessage(this, _refs.ReadRefs());

    /// <inheritdoc/>
    public bool LogRefs() => false;
}
