// Port of the dentry type of pkg/sentry/fsimpl/overlay/overlay.go, with
// directory.go's and regular_file.go's dentry helpers, fstree.go, and
// scratch_xplat.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using Gvx.Sync;
using FileMode = Gvx.Abi.FileMode;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFns = Gvx.Sentry.Vfs.Vfs;
using SyncLock = System.Threading.Lock;

namespace Gvx.Sentry.Fsimpl.Overlay;

/// <summary>Where a name exists among the layers (Go lookupLayer).</summary>
internal enum LookupLayer
{
    // No file on the upper layer, and none or a whiteout on lower layers.
    None,

    // No file on the upper layer, but one on a lower layer.
    Lower,

    // A non-whiteout file on the upper layer.
    Upper,

    // A whiteout on the upper layer.
    UpperWhiteout,
}

internal static class LookupLayerExtensions
{
    public static bool ExistsInOverlay(this LookupLayer ll) => ll is LookupLayer.Lower or LookupLayer.Upper;
}

/// <summary>An overlay dentry (Go overlay.dentry).</summary>
internal sealed partial class Dentry : IDentryImpl, IWriteCounter, IMappable, ICheckedObject
{
    public readonly VfsDentry Vfsd = new();

    // The reference count; -1 once destroyed.
    public long Refs;

    public readonly Filesystem Fs;

    // The mode, owner, and ACLs of the topmost layer, used for permission
    // checks. Protected by CopyMu for writes.
    private uint _mode;
    private uint _uid;
    private uint _gid;
    private PosixACL? _accessACL;
    private PosixACL? _defaultACL;

    // 1 if copied up (UpperVD.Ok()).
    public int CopiedUp;

    // The parent directory and the name in it; null and empty for a root.
    // Protected by Filesystem.RenameMu (and AncestryMu for writes).
    private Dentry? _parent;
    public ByteString Name;

    // Children with dentries and the cached merged dirents of a directory.
    // Protected by DirMu.
    public RWMutex DirMu;
    public Dictionary<ByteString, Dentry>? Children;
    public List<Dirent>? Dirents;

    // The layers. UpperVD can become valid with CopyMu locked for writing;
    // LowerVDs is immutable.
    public RWMutex CopyMu;
    public VirtualDentry UpperVD;
    public VirtualDentry[] LowerVDs = [];

    // The device and inode numbers. Protected by CopyMu for writes.
    private uint _devMajor;
    private uint _devMinor;
    private ulong _ino;

    // Regular files: MapsMu synchronizes copy-up with Mappable methods,
    // DataMu synchronizes copy-up with Translate. LowerMappings tracks
    // mappings to invalidate on copy-up (a gVisor extension).
    // WrappedMappable is the top layer's Mappable; IsMappable is 1 once set.
    public readonly SyncLock MapsMu = new();
    public readonly MappingSet LowerMappings = new();
    public RWMutex DataMu;
    public IMappable? WrappedMappable;
    public int IsMappableFlag;

    public readonly FileLocks Locks = new();

    public readonly WriteCount WriteCountObj = new();

    private Watches? _watches;

    // The key of a directory in Filesystem's directory inode cache.
    public LayerDevNoAndIno DirInoHash;

    // Links in Filesystem.Unused. Protected by the cache lock.
    public Dentry? UnusedPrev;
    public Dentry? UnusedNext;
    public bool UnusedCached;

    // Cached stat of a non-directory on an immutable lower layer. Written
    // once before publication; read only while not copied up.
    public Statx LowerStat;
    public bool HasLowerStat;

    // Whether the topmost layer file had other hard links when the dentry
    // was looked up (Go landlockLinked). Immutable; saved for Go's layout.
    public bool LandlockLinked;

    public Dentry(Filesystem fs)
    {
        Fs = fs;
        Vfsd.Init(this);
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

    public PosixACL? AccessACL
    {
        get => Volatile.Read(ref _accessACL);
        set => Volatile.Write(ref _accessACL, value);
    }

    public PosixACL? DefaultACL
    {
        get => Volatile.Read(ref _defaultACL);
        set => Volatile.Write(ref _defaultACL, value);
    }

    public uint DevMajor
    {
        get => Volatile.Read(ref _devMajor);
        set => Volatile.Write(ref _devMajor, value);
    }

    public uint DevMinor
    {
        get => Volatile.Read(ref _devMinor);
        set => Volatile.Write(ref _devMinor, value);
    }

    public ulong Ino
    {
        get => Volatile.Read(ref _ino);
        set => Volatile.Write(ref _ino, value);
    }

    public Dentry? Parent
    {
        get => Volatile.Read(ref _parent);
        set => Volatile.Write(ref _parent, value);
    }

    // The watches, or null if none were ever added.
    public Watches? WatchesOrNull => Volatile.Read(ref _watches);

    public int WatchesSize() => WatchesOrNull?.Size() ?? 0;

    public void AppendLower(VirtualDentry vd) => LowerVDs = [.. LowerVDs, vd];

    public bool IsCopiedUp() => Volatile.Read(ref CopiedUp) != 0;

    public bool IsOnLower() => LowerVDs.Length > 0;

    public bool IsDir() => (Mode & Linux.S_IFMT) == Linux.S_IFDIR;

    public bool IsSGIDSet() => (Mode & Linux.ModeSetGID) != 0;

    public bool IsRegularFile() => (Mode & Linux.S_IFMT) == Linux.S_IFREG;

    public bool IsSymlink() => (Mode & Linux.S_IFMT) == Linux.S_IFLNK;

    public bool CanBeCopiedUp() => (Mode & Linux.S_IFMT) switch
    {
        Linux.S_IFREG or Linux.S_IFDIR or Linux.S_IFLNK or Linux.S_IFBLK or Linux.S_IFCHR => true,
        _ => false,
    };

    /// <inheritdoc/>
    public WriteCount WriteCount() => WriteCountObj;

    /// <inheritdoc/>
    public void IncRef()
    {
        // Refs may be 0 if RenameMu is locked, which serializes with
        // CheckDropLocked.
        long r = Interlocked.Increment(ref Refs);
        if (r <= 0)
        {
            ThrowNegativeIncRef(r);
        }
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
        long r = Interlocked.Decrement(ref Refs);
        if (r == 0)
        {
            if (Fs.TryCacheUnused(this))
            {
                return;
            }
            Fs.RenameMu.Lock();
            try
            {
                CheckDropLocked(ctx);
            }
            finally
            {
                Fs.RenameMu.Unlock();
            }
        }
        else if (r < 0)
        {
            throw new InvalidOperationException("overlay.dentry.DecRef() called without holding a reference");
        }
    }

    // DecRef with RenameMu already locked for writing.
    public void DecRefLocked(IContext ctx)
    {
        long r = Interlocked.Decrement(ref Refs);
        if (r == 0)
        {
            CheckDropLocked(ctx);
        }
        else if (r < 0)
        {
            throw new InvalidOperationException("overlay.dentry.decRefLocked() called without holding a reference");
        }
    }

    private static void ThrowNegativeIncRef(long r) =>
        throw new InvalidOperationException($"Incrementing negative count {r} on overlay.dentry");

    // Called after the reference count becomes 0 or the dentry is deleted.
    // RenameMu must be locked for writing.
    public void CheckDropLocked(IContext ctx)
    {
        // Only path resolution, which needs RenameMu, takes a reference on a
        // dentry with none; a negative count means destroyed.
        if (Volatile.Read(ref Refs) != 0)
        {
            return;
        }
        // Keep the watches of dentries that were not deleted. Overlays never
        // call InvalidateDentry, so a dead dentry was deleted.
        if (!Vfsd.IsDead() && WatchesSize() > 0)
        {
            Fs.Unused.Remove(this);
            return;
        }
        Fs.CacheOrDestroyLocked(ctx, this);
    }

    // Destroys the dentry. RenameMu must be locked for writing; Refs == 0.
    public void DestroyLocked(IContext ctx)
    {
        // Mark the dentry destroyed and unlink it from the cache atomically,
        // so TryCacheUnused cannot insert it again.
        lock (Fs.Unused.Mu)
        {
            switch (Volatile.Read(ref Refs))
            {
                case 0:
                    Volatile.Write(ref Refs, -1);
                    break;
                case -1:
                    throw new InvalidOperationException("overlay.dentry.destroyLocked() called on already destroyed dentry");
                default:
                    throw new InvalidOperationException("overlay.dentry.destroyLocked() called with references on the dentry");
            }
            Fs.Unused.RemoveLocked(this);
        }

        if (UpperVD.Ok())
        {
            UpperVD.DecRef(ctx);
        }
        foreach (VirtualDentry lowerVD in LowerVDs)
        {
            lowerVD.DecRef(ctx);
        }

        WatchesOrNull?.HandleDeletion(ctx);

        Dentry? parent = Parent;
        if (parent is not null)
        {
            parent.DirMu.Lock();
            if (!Vfsd.IsDead())
            {
                parent.Children?.Remove(Name);
            }
            parent.DirMu.Unlock();
            // Drop the reference on the parent without locking RenameMu again.
            parent.DecRefLocked(ctx);
        }
    }

    /// <inheritdoc/>
    public string RefType() => "overlay.dentry";

    /// <inheritdoc/>
    public string LeakMessage() => $"[overlay.dentry] reference count of {Volatile.Read(ref Refs)} instead of -1";

    /// <inheritdoc/>
    public bool LogRefs() => false;

    /// <inheritdoc/>
    public void InotifyWithParent(IContext ctx, uint events, uint cookie, EventType et)
    {
        if (IsDir())
        {
            events |= Linux.IN_ISDIR;
        }
        // Overlays never call InvalidateDentry, so a dead dentry was deleted.
        bool deleted = Vfsd.IsDead();
        Fs.AncestryMu.RLock();
        try
        {
            // Linux always notifies the parent first.
            Dentry? parent = Parent;
            parent?.WatchesOrNull?.Notify(ctx, Name.Span, events, cookie, et, deleted);
            WatchesOrNull?.Notify(ctx, default, events, cookie, et, deleted);
        }
        finally
        {
            Fs.AncestryMu.RUnlock();
        }
    }

    /// <inheritdoc/>
    public Watches Watches()
    {
        Watches? w = Volatile.Read(ref _watches);
        if (w is not null)
        {
            return w;
        }
        var nw = new Watches();
        return Interlocked.CompareExchange(ref _watches, nw, null) ?? nw;
    }

    /// <inheritdoc/>
    public void OnZeroWatches(IContext ctx)
    {
        if (Volatile.Read(ref Refs) != 0)
        {
            return;
        }
        if (ctx.Value(Filesystem.CtxDropList) is DropList ds)
        {
            ds.Add(this);
            return;
        }
        Fs.RenameMu.Lock();
        try
        {
            CheckDropLocked(ctx);
        }
        finally
        {
            Fs.RenameMu.Unlock();
        }
    }

    // The top layer and whether it is the upper one (Go topLayerInfo).
    public VirtualDentry TopLayer(out bool isUpper)
    {
        if (IsCopiedUp())
        {
            isUpper = true;
            return UpperVD;
        }
        isUpper = false;
        return LowerVDs[0];
    }

    public VirtualDentry TopLayer() => TopLayer(out _);

    // CopyMu may not be held, so this reads the atomic flag, not UpperVD.
    public LookupLayer TopLookupLayer() => IsCopiedUp() ? LookupLayer.Upper : LookupLayer.Lower;

    public Errno CheckPermissions(Credentials creds, AccessTypes ats)
    {
        ats = ScratchFilterAccess(ats);
        if (ats == 0)
        {
            return Errno.NOERRNO;
        }
        return VfsFns.GenericCheckPermissions(creds, ats, new FileMode((ushort)Mode), AccessACL, new KUID(Uid), new KGID(Gid));
    }

    public Errno CheckXattrPermissions(Credentials creds, string name, AccessTypes ats)
    {
        var mode = new FileMode((ushort)Mode);
        var kuid = new KUID(Uid);
        var kgid = new KGID(Gid);
        // Linux skips the read check only for security.*, system.*, and
        // trusted.* xattrs (fs/xattr.c:xattr_permission()).
        if (ats.MayWrite() || VfsFns.XattrReadNeedsFilePermission(name))
        {
            Errno err = CheckXattrFilePermissions(creds, name, ats, mode, kuid, kgid);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        return VfsFns.CheckXattrPermissions(creds, ats, mode, kuid, name);
    }

    // The stat fields that StatInternalTo sets.
    public const uint StatInternalMask = Linux.STATX_TYPE | Linux.STATX_MODE | Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_INO;

    // Writes the fields stored in the dentry (Go statInternalTo).
    public void StatInternalTo(ref Statx stat)
    {
        stat.Mask |= StatInternalMask;
        if (IsDir())
        {
            // As Linux overlayfs for merged directories (ovl_getattr()).
            stat.Nlink = 1;
        }
        stat.UID = Uid;
        stat.GID = Gid;
        stat.Mode = (ushort)Mode;
        stat.Ino = Ino;
        stat.DevMajor = DevMajor;
        stat.DevMinor = DevMinor;
    }

    // CopyMu must be locked for writing.
    public void UpdateAfterSetStatLocked(ref SetStatOptions opts)
    {
        if ((opts.Stat.Mask & Linux.STATX_MODE) != 0)
        {
            // A mode change may change the file's ACL too.
            PosixACL? oldACL = AccessACL;
            if (oldACL is not null)
            {
                PosixACL newACL = oldACL.Chmod(opts.Stat.Mode);
                ushort mode = newACL.Mode(out bool equiv);
                opts.Stat.Mode = (ushort)((opts.Stat.Mode & ~Linux.PermissionsMask) | (mode & Linux.PermissionsMask));
                AccessACL = equiv ? null : newACL;
            }
            Mode = (Mode & Linux.S_IFMT) | (uint)(opts.Stat.Mode & ~Linux.S_IFMT);
        }
        if ((opts.Stat.Mask & Linux.STATX_UID) != 0)
        {
            Uid = opts.Stat.UID;
        }
        if ((opts.Stat.Mask & Linux.STATX_GID) != 0)
        {
            Gid = opts.Stat.GID;
        }
    }

    public Errno MayDelete(Credentials creds, Dentry child)
    {
        if (Fs.Opts.Scratch)
        {
            return Errno.NOERRNO;
        }
        return VfsFns.CheckDeleteSticky(creds, new FileMode((ushort)Mode), new KUID(Uid), new KUID(child.Uid), new KGID(child.Gid));
    }

    public Errno Readlink(IContext ctx, out ByteString target)
    {
        VirtualDentry layerVD = TopLayer();
        var pop = new PathOperation { Root = layerVD, Start = layerVD };
        return Fs.Vfsfs.VirtualFilesystem().ReadlinkAt(ctx, Fs.Creds, ref pop, out target);
    }

    // Reports whether opts only sets the owner to its current value without
    // clearing setid bits (Go isNoopChown).
    public bool IsNoopChown(in SetStatOptions opts)
    {
        uint mode = Mode;
        bool setsMore = (opts.Stat.Mask & ~(Linux.STATX_UID | Linux.STATX_GID)) != 0;
        bool changesUID = (opts.Stat.Mask & Linux.STATX_UID) != 0 && opts.Stat.UID != Uid;
        bool changesGID = (opts.Stat.Mask & Linux.STATX_GID) != 0 && opts.Stat.GID != Gid;
        bool clearsSetid = opts.ClearPrivs && VfsFns.ClearSUIDAndSGID(mode) != mode;
        return !(setsMore || changesUID || changesGID || clearsSetid);
    }

    // scratch_xplat.go.

    // Drops MayWrite on non-special files of a scratch overlay, whose writes
    // go to the upper layer.
    public AccessTypes ScratchFilterAccess(AccessTypes ats)
    {
        if (Fs.Opts.Scratch && !new FileMode((ushort)Mode).IsSpecialFile())
        {
            ats &= ~AccessTypes.MayWrite;
        }
        return ats;
    }

    // Checks Unix socket connect permission without the scratch bypass.
    public Errno CheckBoundEndpointPermissions(Credentials creds) =>
        VfsFns.GenericCheckPermissions(creds, AccessTypes.MayWrite, new FileMode((ushort)Mode), AccessACL, new KUID(Uid), new KGID(Gid));

    // Validates metadata changes; scratch relaxes write-only checks on
    // non-special files (Go checkSetStat).
    public Errno CheckSetStat(IContext ctx, Credentials creds, ref SetStatOptions opts)
    {
        var mode = new FileMode((ushort)Mode);
        var kuid = new KUID(Uid);
        var kgid = new KGID(Gid);
        if (!Fs.Opts.Scratch || mode.IsSpecialFile())
        {
            return VfsFns.CheckSetStat(ctx, creds, ref opts, mode, AccessACL, kuid, kgid);
        }
        SetStatOptions checkOpts = opts;
        checkOpts.NeedWritePerm = false;
        const uint timeMask = Linux.STATX_ATIME | Linux.STATX_MTIME | Linux.STATX_CTIME;
        if ((checkOpts.Stat.Mask & timeMask) != 0 && !VfsFns.CanActAsOwner(creds, kuid))
        {
            if (((checkOpts.Stat.Mask & Linux.STATX_ATIME) == 0 || checkOpts.Stat.Atime.Nsec == Linux.UTIME_NOW) &&
                ((checkOpts.Stat.Mask & Linux.STATX_MTIME) == 0 || checkOpts.Stat.Mtime.Nsec == Linux.UTIME_NOW) &&
                ((checkOpts.Stat.Mask & Linux.STATX_CTIME) == 0 || checkOpts.Stat.Ctime.Nsec == Linux.UTIME_NOW))
            {
                checkOpts.Stat.Mask &= ~timeMask;
            }
        }
        Errno err = VfsFns.CheckSetStat(ctx, creds, ref checkOpts, mode, AccessACL, kuid, kgid);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        opts.Stat.Mode = checkOpts.Stat.Mode;
        return Errno.NOERRNO;
    }

    // Validates hard links in scratch mode: MayLink rules with MayWrite
    // relaxed (Go checkLinkPermissions).
    public Errno CheckLinkPermissions(Credentials creds)
    {
        if (!Fs.Opts.Scratch)
        {
            return Errno.NOERRNO;
        }
        var mode = new FileMode((ushort)Mode);
        var kuid = new KUID(Uid);
        var kgid = new KGID(Gid);
        if (VfsFns.CanActAsOwner(creds, kuid))
        {
            return Errno.NOERRNO;
        }
        const uint sgidExec = Linux.ModeSetGID | Linux.ModeGroupExec;
        if ((Mode & Linux.S_IFMT) != Linux.S_IFREG || (Mode & Linux.ModeSetUID) != 0 || (Mode & sgidExec) == sgidExec)
        {
            return Errno.EPERM;
        }
        if (VfsFns.GenericCheckPermissions(creds, AccessTypes.MayRead, mode, AccessACL, kuid, kgid) != Errno.NOERRNO)
        {
            return Errno.EPERM;
        }
        return Errno.NOERRNO;
    }

    // Clears setid bits and security.capability of a copied-up regular file
    // that an unprivileged caller opens for writing in scratch mode (Go
    // scratchClearPrivsOnWriteOpen). RenameMu is held for reading.
    public Errno ScratchClearPrivsOnWriteOpen(IContext ctx, Credentials creds)
    {
        if (!Fs.Opts.Scratch || !IsRegularFile())
        {
            return Errno.NOERRNO;
        }
        CopyMu.Lock();
        try
        {
            if (!UpperVD.Ok())
            {
                return Errno.NOERRNO;
            }
            uint mode = Mode;
            var kuid = new KUID(Uid);
            var kgid = new KGID(Gid);
            VirtualFilesystem vfsObj = Fs.Vfsfs.VirtualFilesystem();
            // Clear setid bits without CAP_FSETID or when scratch bypassed a
            // missing write permission. security.capability always goes
            // (fs/inode.c:file_remove_privs).
            bool clearSetid = !creds.HasCapabilityOnFile(Linux.CAP_FSETID, kuid, kgid) ||
                VfsFns.GenericCheckPermissions(creds, AccessTypes.MayWrite, new FileMode((ushort)mode), AccessACL, kuid, kgid) != Errno.NOERRNO;
            if (clearSetid)
            {
                uint cleared = VfsFns.ClearSUIDAndSGID(mode);
                if (cleared != mode)
                {
                    var upperPop = new PathOperation { Root = UpperVD, Start = UpperVD };
                    Errno err = vfsObj.SetStatAt(ctx, Fs.Creds, ref upperPop, new SetStatOptions
                    {
                        Stat = new Statx { Mask = Linux.STATX_MODE, Mode = (ushort)(cleared & ~Linux.S_IFMT) },
                        ClearPrivs = true,
                    });
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    Mode = cleared;
                    return Errno.NOERRNO;
                }
            }
            var pop = new PathOperation { Root = UpperVD, Start = UpperVD };
            Errno rerr = vfsObj.RemoveXattrAt(ctx, Fs.Creds, ref pop, Linux.XATTR_SECURITY_CAPABILITY);
            if (rerr != Errno.NOERRNO && rerr != Errno.ENODATA && rerr != Errno.EOPNOTSUPP)
            {
                return rerr;
            }
            return Errno.NOERRNO;
        }
        finally
        {
            CopyMu.Unlock();
        }
    }

    // Strips S_ISGID from files created in a setgid directory whose group
    // the caller is not in (CVE-2018-13405).
    public FileMode ScratchCreateMode(Credentials creds, FileMode mode, bool sgidSet)
    {
        if (sgidSet && VfsFns.ShouldClearSGID(creds, mode, creds.FilesystemKUID, new KGID(Gid)))
        {
            mode = new FileMode((ushort)(mode.Value & ~Linux.S_ISGID));
        }
        return mode;
    }

    // Uses the mounter's credentials for upper layer operations in scratch mode.
    public IContext ScratchUpperCtx(IContext ctx) => Fs.Opts.Scratch ? Auth.ContextWithCredentials(ctx, Fs.Creds) : ctx;

    // Reports whether name is a user.* xattr of a non-special file, whose
    // write check scratch mode relaxes.
    public bool ScratchXattrAllowsWriteBypass(string name) =>
        Fs.Opts.Scratch && !new FileMode((ushort)Mode).IsSpecialFile() && name.StartsWith(Linux.XATTR_USER_PREFIX, StringComparison.Ordinal);

    public Errno CheckXattrFilePermissions(Credentials creds, string name, AccessTypes ats, FileMode mode, KUID kuid, KGID kgid)
    {
        if (ScratchXattrAllowsWriteBypass(name))
        {
            ats &= ~AccessTypes.MayWrite;
            if (ats == 0)
            {
                return Errno.NOERRNO;
            }
        }
        return VfsFns.GenericCheckPermissions(creds, ats, mode, AccessACL, kuid, kgid);
    }

    // The credentials for upper user.* xattr writes in scratch mode.
    public Credentials ScratchXattrUpperCreds(Credentials creds, string name) => ScratchXattrAllowsWriteBypass(name) ? Fs.Creds : creds;
}

/// <summary>The fstree.go helpers.</summary>
internal static class Fstree
{
    public static Dentry ParentOrSelf(Dentry d) => d.Parent ?? d;

    public static void SetParentAndName(Filesystem fs, Dentry d, Dentry newParent, ByteString newName)
    {
        fs.AncestryMu.Lock();
        d.Parent = newParent;
        d.Name = newName;
        fs.AncestryMu.Unlock();
    }

    public static bool IsAncestorDentry(Filesystem fs, Dentry d, Dentry d2) =>
        !ReferenceEquals(d, d2) && IsDescendant(fs, d.Vfsd, d2);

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
        Mount? rootMnt = vfsroot.Ok() ? vfsroot.Mount : null;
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
