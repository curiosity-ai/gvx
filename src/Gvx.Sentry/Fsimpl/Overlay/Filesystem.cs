// Port of pkg/sentry/fsimpl/overlay/filesystem.go: vfs.FilesystemImpl for
// overlay.
//
// Go passes **[]*dentry drop lists that a deferred call drains; the port
// passes a DropList by reference and drains it in finally blocks. Deferred
// calls run last first, so cleanups appear in reverse order of the defers.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.Vfs;
using FileMode = Gvx.Abi.FileMode;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Overlay;

/// <summary>Dentries that may have lost their last reference during an operation (Go *[]*dentry).</summary>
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
}

/// <summary>Layer filesystems that never store POSIX ACLs (Go noPosixACLFilesystem).</summary>
public interface INoPosixACLFilesystem
{
    bool NoPosixACL();
}

/// <summary>Layer filesystems whose inode metadata never changes (Go immutableReadOnlyFilesystem).</summary>
public interface IImmutableReadOnlyFilesystem
{
    bool ImmutableReadOnly();
}

internal sealed partial class Filesystem
{
    private enum CreateType
    {
        NonDirectory,
        Directory,
        SyntheticMountpoint,
    }

    private delegate Errno CreateFunc(Dentry parent, ByteString name, bool haveUpperWhiteout, ref DropList? ds);

    /// <summary>The context key for a drop list (Go CtxDropList).</summary>
    internal static readonly object CtxDropList = new();

    internal static bool IsWhiteout(in Statx stat) =>
        (stat.Mode & Linux.S_IFMT) == Linux.S_IFCHR && stat.RdevMajor == 0 && stat.RdevMinor == 0;

    private static bool IsDot(ReadOnlySpan<byte> name) => name.Length == 1 && name[0] == '.';

    private static bool IsDotDot(ReadOnlySpan<byte> name) => name.Length == 2 && name[0] == '.' && name[1] == '.';

    private static void Append(ref DropList? ds, Dentry d) => (ds ??= DropList.Get()).Add(d);

    // Returns ctx with a drop list that OnZeroWatches appends to instead of
    // locking RenameMu (Go withDropList). RenameMu must be locked.
    private static IContext WithDropList(IContext ctx, ref DropList? ds) => Context.WithValue(ctx, CtxDropList, ds ??= DropList.Get());

    private static PathOperation Pop(VirtualDentry vd) => new() { Root = vd, Start = vd };

    private static PathOperation Pop(VirtualDentry vd, ReadOnlySpan<byte> name) => new() { Root = vd, Start = vd, Path = Fspath.Path.Parse(name) };

    private static void DecRefAll(IContext ctx, List<IRefCounter>? refs)
    {
        if (refs is null)
        {
            return;
        }
        foreach (IRefCounter r in refs)
        {
            r.DecRef(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno DrainDentryCache(IContext ctx) => Errno.EOPNOTSUPP;

    /// <inheritdoc/>
    public Errno Sync(IContext ctx) =>
        Opts.UpperRoot.Ok() ? Opts.UpperRoot.Mount.Filesystem().Impl().Sync(ctx) : Errno.NOERRNO;

    // Unlocks RenameMu for reading, then drops the dentries of ds that
    // TryCacheUnused could not cache (Go renameMuRUnlockAndCheckDrop).
    private void RenameMuRUnlockAndCheckDrop(IContext ctx, ref DropList? ds)
    {
        RenameMu.RUnlock();
        if (ds is null)
        {
            return;
        }
        List<Dentry>? needLock = null;
        foreach (Dentry d in ds)
        {
            if (Volatile.Read(ref d.Refs) == 0 && !TryCacheUnused(d))
            {
                (needLock ??= []).Add(d);
            }
        }
        if (needLock is not null)
        {
            RenameMu.Lock();
            try
            {
                foreach (Dentry d in needLock)
                {
                    d.CheckDropLocked(ctx);
                }
            }
            finally
            {
                RenameMu.Unlock();
            }
        }
        DropList.Put(ds);
        ds = null;
    }

    private void RenameMuUnlockAndCheckDrop(IContext ctx, ref DropList? ds)
    {
        if (ds is null)
        {
            RenameMu.Unlock();
            return;
        }
        try
        {
            foreach (Dentry d in ds)
            {
                d.CheckDropLocked(ctx);
            }
        }
        finally
        {
            RenameMu.Unlock();
        }
        DropList.Put(ds);
        ds = null;
    }

    /// <summary>
    /// Resolves rp.Component with only a read lock on d.DirMu when the child
    /// is cached (Go stepReadLocked). hit is false on a cache miss.
    /// RenameMu is locked; d.DirMu is locked for reading; !rp.Done().
    /// </summary>
    private Errno StepReadLocked(IContext ctx, ResolvingPath rp, Dentry d, out Dentry? next, out LookupLayer layer, out bool followedSymlink, out bool hit)
    {
        next = null;
        layer = LookupLayer.None;
        followedSymlink = false;
        hit = true;
        if (!d.IsDir())
        {
            return Errno.ENOTDIR;
        }
        Errno err = d.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ReadOnlySpan<byte> name = rp.Component;
        if (IsDot(name))
        {
            rp.Advance();
            next = d;
            layer = d.TopLookupLayer();
            return Errno.NOERRNO;
        }
        if (IsDotDot(name))
        {
            Dentry? parent = d.Parent;
            err = rp.CheckRoot(ctx, d.Vfsd, out bool isRoot);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (isRoot || parent is null)
            {
                rp.Advance();
                next = d;
                layer = d.TopLookupLayer();
                return Errno.NOERRNO;
            }
            err = rp.CheckMount(ctx, parent.Vfsd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            rp.Advance();
            next = parent;
            layer = parent.TopLookupLayer();
            return Errno.NOERRNO;
        }
        if ((ulong)name.Length > MaxFilenameLen)
        {
            return Errno.ENAMETOOLONG;
        }
        if (d.Children is null || !d.Children.GetAlternateLookup<ReadOnlySpan<byte>>().TryGetValue(name, out Dentry? child))
        {
            hit = false;
            return Errno.NOERRNO;
        }
        err = rp.CheckMount(ctx, child.Vfsd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (child.IsSymlink() && rp.ShouldFollowSymlink())
        {
            err = child.Readlink(ctx, out ByteString target);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            next = d;
            layer = child.TopLookupLayer();
            return rp.HandleSymlink(target.Span, out followedSymlink);
        }
        rp.Advance();
        next = child;
        layer = child.TopLookupLayer();
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Resolves rp.Component to an existing file in directory d (Go
    /// stepLocked). New dentries with no references go to ds. RenameMu is
    /// locked; d.DirMu is locked; !rp.Done().
    /// </summary>
    private Errno StepLocked(IContext ctx, ResolvingPath rp, Dentry d, ref DropList? ds, out Dentry? next, out LookupLayer layer, out bool followedSymlink)
    {
        next = null;
        layer = LookupLayer.None;
        followedSymlink = false;
        if (!d.IsDir())
        {
            return Errno.ENOTDIR;
        }
        Errno err = d.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ReadOnlySpan<byte> name = rp.Component;
        if (IsDot(name))
        {
            rp.Advance();
            next = d;
            layer = d.TopLookupLayer();
            return Errno.NOERRNO;
        }
        if (IsDotDot(name))
        {
            Dentry? parent = d.Parent;
            err = rp.CheckRoot(ctx, d.Vfsd, out bool isRoot);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (isRoot || parent is null)
            {
                rp.Advance();
                next = d;
                layer = d.TopLookupLayer();
                return Errno.NOERRNO;
            }
            err = rp.CheckMount(ctx, parent.Vfsd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            rp.Advance();
            next = parent;
            layer = parent.TopLookupLayer();
            return Errno.NOERRNO;
        }
        if ((ulong)name.Length > MaxFilenameLen)
        {
            return Errno.ENAMETOOLONG;
        }
        err = GetChildLocked(ctx, d, name, ref ds, out Dentry? child, out LookupLayer topLookupLayer);
        if (err != Errno.NOERRNO)
        {
            layer = topLookupLayer;
            return err;
        }
        err = rp.CheckMount(ctx, child!.Vfsd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (child.IsSymlink() && rp.ShouldFollowSymlink())
        {
            err = child.Readlink(ctx, out ByteString target);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            next = d;
            layer = topLookupLayer;
            return rp.HandleSymlink(target.Span, out followedSymlink);
        }
        rp.Advance();
        next = child;
        layer = topLookupLayer;
        return Errno.NOERRNO;
    }

    // RenameMu is locked; parent.DirMu is locked.
    internal Errno GetChildLocked(IContext ctx, Dentry parent, ReadOnlySpan<byte> name, ref DropList? ds, out Dentry? child, out LookupLayer layer)
    {
        if (parent.Children is not null && parent.Children.GetAlternateLookup<ReadOnlySpan<byte>>().TryGetValue(name, out child))
        {
            layer = child.TopLookupLayer();
            return Errno.NOERRNO;
        }
        Errno err = LookupLocked(ctx, parent, name, out child, out layer);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        parent.Children ??= new Dictionary<ByteString, Dentry>(Kernfs.NameComparer.Instance);
        parent.Children[child!.Name] = child;
        // child starts with no references, so it may be dropped after traversal.
        Append(ref ds, child);
        return Errno.NOERRNO;
    }

    // Returns the layer at index i of d, top first (Go iterLayers).
    private static VirtualDentry LayerAt(Dentry d, bool copiedUp, int i, out bool isUpper)
    {
        if (copiedUp)
        {
            if (i == 0)
            {
                isUpper = true;
                return d.UpperVD;
            }
            i--;
        }
        isUpper = false;
        return d.LowerVDs[i];
    }

    // RenameMu is locked; parent.DirMu is locked.
    private Errno LookupLocked(IContext ctx, Dentry parent, ReadOnlySpan<byte> name, out Dentry? result, out LookupLayer topLookupLayer)
    {
        result = null;
        Dentry child = NewDentry();
        topLookupLayer = LookupLayer.None;
        Errno lookupErr = Errno.NOERRNO;
        VirtualFilesystem vfsObj = Vfsfs.VirtualFilesystem();
        bool copiedUp = parent.IsCopiedUp();
        int nLayers = (copiedUp ? 1 : 0) + parent.LowerVDs.Length;
        for (int i = 0; i < nLayers; i++)
        {
            VirtualDentry parentVD = LayerAt(parent, copiedUp, i, out bool isUpper);
            var cpop = Pop(parentVD, name);
            Errno err = vfsObj.GetDentryAt(ctx, Creds, ref cpop, default, out VirtualDentry childVD);
            if (err == Errno.ENOENT || err == Errno.ENAMETOOLONG)
            {
                // The file does not exist on this layer.
                continue;
            }
            if (err != Errno.NOERRNO)
            {
                lookupErr = err;
                break;
            }
            bool keepGoing;
            try
            {
                keepGoing = LookupLayerLocked(ctx, vfsObj, child, childVD, isUpper, ref topLookupLayer, ref lookupErr);
            }
            finally
            {
                childVD.DecRef(ctx);
            }
            if (!keepGoing)
            {
                break;
            }
        }

        if (lookupErr != Errno.NOERRNO)
        {
            child.DestroyLocked(ctx);
            return lookupErr;
        }
        if (!topLookupLayer.ExistsInOverlay())
        {
            child.DestroyLocked(ctx);
            return Errno.ENOENT;
        }

        // Non-directories took device and inode numbers from the topmost
        // layer, directories from the bottommost. Override them as needed.
        if (child.IsDir())
        {
            var orig = new LayerDevNoAndIno(child.DevMajor, child.DevMinor, child.Ino);
            child.Ino = NewDirIno(orig);
            child.DirInoHash = orig;
            child.DevMajor = DirDevMajor;
            child.DevMinor = DirDevMinor;
        }
        else if (!child.UpperVD.Ok())
        {
            Errno err = GetLowerDevMinor(child.DevMajor, child.DevMinor, out uint childDevMinor);
            if (err != Errno.NOERRNO)
            {
                Log.Infof($"overlay.filesystem.lookupLocked: failed to map lower layer device number ({child.DevMajor}, {child.DevMinor}) to an overlay-specific device number: {err.Message()}");
                child.DestroyLocked(ctx);
                return err;
            }
            child.DevMajor = Linux.UNNAMED_MAJOR;
            child.DevMinor = childDevMinor;
        }

        parent.IncRef();
        child.Parent = parent;
        child.Name = new ByteString(name);
        result = child;
        return Errno.NOERRNO;
    }

    // One step of LookupLocked's layer iteration; returns whether to go on.
    private bool LookupLayerLocked(IContext ctx, VirtualFilesystem vfsObj, Dentry child, VirtualDentry childVD, bool isUpper, ref LookupLayer topLookupLayer, ref Errno lookupErr)
    {
        uint mask = Linux.STATX_TYPE;
        if (topLookupLayer == LookupLayer.None)
        {
            // Mode, owner, and (for non-directories) inode number come from
            // the topmost layer with the file.
            mask |= Linux.STATX_MODE | Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_INO;
        }
        IFilesystemImpl layerImpl = childVD.Mount.Filesystem().Impl();
        uint statMask = mask;
        bool immutableLower = false;
        if (topLookupLayer == LookupLayer.None && !isUpper)
        {
            if (Opts.UpperRoot.Ok())
            {
                statMask |= Linux.STATX_NLINK;
            }
            if (layerImpl is IImmutableReadOnlyFilesystem imm && imm.ImmutableReadOnly())
            {
                immutableLower = true;
                statMask |= Linux.STATX_BASIC_STATS;
            }
        }
        var childPop = Pop(childVD);
        Errno err = vfsObj.StatAt(ctx, Creds, ref childPop, new StatOptions { Mask = statMask }, out Statx stat);
        if (err != Errno.NOERRNO)
        {
            lookupErr = err;
            return false;
        }
        if ((stat.Mask & mask) != mask)
        {
            lookupErr = Errno.EREMOTE;
            return false;
        }
        if (IsWhiteout(stat))
        {
            // The file does not exist on this layer or the ones below.
            if (isUpper)
            {
                topLookupLayer = LookupLayer.UpperWhiteout;
            }
            return false;
        }
        bool isDir = (stat.Mode & Linux.S_IFMT) == Linux.S_IFDIR;
        if (topLookupLayer != LookupLayer.None && !isDir)
        {
            // Directories do not merge with non-directories of lower layers;
            // this layer and those below it are ignored.
            return false;
        }

        // Add this layer to child.
        childVD.IncRef();
        if (isUpper)
        {
            child.UpperVD = childVD;
            child.CopiedUp = 1;
        }
        else
        {
            child.AppendLower(childVD);
        }
        if (topLookupLayer == LookupLayer.None)
        {
            topLookupLayer = isUpper ? LookupLayer.Upper : LookupLayer.Lower;

            // Fetch POSIX ACLs unless the topmost layer never has them.
            PosixACL? acl = null, defaultACL = null;
            if (layerImpl is not INoPosixACLFilesystem noACL || !noACL.NoPosixACL())
            {
                childPop = Pop(childVD);
                err = vfsObj.GetPosixACLAt(ctx, Creds, ref childPop, ACLType.AccessACL, out acl);
                if (err != Errno.NOERRNO)
                {
                    lookupErr = err;
                    return false;
                }
                childPop = Pop(childVD);
                err = vfsObj.GetPosixACLAt(ctx, Creds, ref childPop, ACLType.DefaultACL, out defaultACL);
                if (err != Errno.NOERRNO)
                {
                    lookupErr = err;
                    return false;
                }
            }

            child.Mode = stat.Mode;
            child.AccessACL = acl;
            child.DefaultACL = defaultACL;
            child.Uid = stat.UID;
            child.Gid = stat.GID;
            child.DevMajor = stat.DevMajor;
            child.DevMinor = stat.DevMinor;
            child.Ino = stat.Ino;
            child.LandlockLinked = (statMask & Linux.STATX_NLINK) != 0 && !isDir && (stat.Mask & Linux.STATX_NLINK) != 0 && stat.Nlink > 1;
            if (immutableLower && !isDir)
            {
                Statx cached = stat;
                cached.Attributes &= ~(ulong)Linux.STATX_ATTR_MOUNT_ROOT;
                cached.AttributesMask &= ~(ulong)Linux.STATX_ATTR_MOUNT_ROOT;
                child.LowerStat = cached;
                child.HasLowerStat = true;
            }
        }

        // Only the topmost layer with a non-directory file matters.
        if (!isDir)
        {
            return false;
        }

        // Directories take the bottommost layer's numbers, so the inode number
        // does not change after copy-up.
        child.DevMajor = stat.DevMajor;
        child.DevMinor = stat.DevMinor;
        child.Ino = stat.Ino;

        // Directories merge with lower ones unless they are opaque.
        var xpop = Pop(childVD);
        err = vfsObj.GetXattrAt(ctx, Creds, ref xpop, new GetXattrOptions { Name = XattrOpaque, Size = 1 }, out ByteString opaqueVal);
        return !(err == Errno.NOERRNO && opaqueVal.Span.SequenceEqual("y"u8));
    }

    // Like LookupLocked, but returns only where the file exists (Go
    // lookupLayerLocked). RenameMu is locked; parent.DirMu is locked.
    private Errno LookupLayerOnlyLocked(IContext ctx, Dentry parent, ReadOnlySpan<byte> name, out LookupLayer lookupLayer)
    {
        lookupLayer = LookupLayer.None;
        VirtualFilesystem vfsObj = Vfsfs.VirtualFilesystem();
        bool copiedUp = parent.IsCopiedUp();
        int nLayers = (copiedUp ? 1 : 0) + parent.LowerVDs.Length;
        for (int i = 0; i < nLayers; i++)
        {
            VirtualDentry parentVD = LayerAt(parent, copiedUp, i, out bool isUpper);
            var pop = Pop(parentVD, name);
            Errno err = vfsObj.StatAt(ctx, Creds, ref pop, new StatOptions { Mask = Linux.STATX_TYPE }, out Statx stat);
            if (err == Errno.ENOENT || err == Errno.ENAMETOOLONG)
            {
                continue;
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if ((stat.Mask & Linux.STATX_TYPE) == 0)
            {
                // Linux's overlayfs returns EREMOTE for otherwise unusable files.
                return Errno.EREMOTE;
            }
            if (IsWhiteout(stat))
            {
                if (isUpper)
                {
                    lookupLayer = LookupLayer.UpperWhiteout;
                }
                return Errno.NOERRNO;
            }
            lookupLayer = isUpper ? LookupLayer.Upper : LookupLayer.Lower;
            return Errno.NOERRNO;
        }
        return Errno.NOERRNO;
    }

    // Resolves all but the last component of rp to an existing directory,
    // without checking that it is searchable (Go walkParentDirLocked).
    // RenameMu is locked; !rp.Done().
    private Errno WalkParentDirLocked(IContext ctx, ResolvingPath rp, Dentry d, ref DropList? ds, out Dentry? result)
    {
        result = null;
        while (!rp.Final())
        {
            Errno err = StepOne(ctx, rp, d, ref ds, out Dentry? next);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            d = next!;
        }
        if (!d.IsDir())
        {
            return Errno.ENOTDIR;
        }
        result = d;
        return Errno.NOERRNO;
    }

    // One resolution step: the read-locked fast path, then the write-locked one.
    private Errno StepOne(IContext ctx, ResolvingPath rp, Dentry d, ref DropList? ds, out Dentry? next)
    {
        d.DirMu.RLock();
        Errno err;
        bool hit;
        try
        {
            err = StepReadLocked(ctx, rp, d, out next, out _, out _, out hit);
        }
        finally
        {
            d.DirMu.RUnlock();
        }
        if (!hit)
        {
            d.DirMu.Lock();
            try
            {
                err = StepLocked(ctx, rp, d, ref ds, out next, out _, out _);
            }
            finally
            {
                d.DirMu.Unlock();
            }
        }
        return err;
    }

    // Resolves rp to an existing file (Go resolveLocked). RenameMu is locked.
    private Errno ResolveLocked(IContext ctx, ResolvingPath rp, ref DropList? ds, out Dentry? result)
    {
        result = null;
        var d = (Dentry)rp.Start().Impl();
        while (!rp.Done())
        {
            Errno err = StepOne(ctx, rp, d, ref ds, out Dentry? next);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            d = next!;
        }
        if (rp.MustBeDir() && !d.IsDir())
        {
            return Errno.ENOTDIR;
        }
        result = d;
        return Errno.NOERRNO;
    }

    // Checks that creating a file at rp is permitted, then calls create (Go
    // doCreateAt). !rp.Done(); the final component is not followed.
    private Errno DoCreateAt(IContext ctx, ResolvingPath rp, CreateType ct, CreateFunc create)
    {
        DropList? ds = null;
        RenameMu.RLock();
        try
        {
            var start = (Dentry)rp.Start().Impl();
            Errno err = WalkParentDirLocked(ctx, rp, start, ref ds, out Dentry? parent);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ReadOnlySpan<byte> nameSpan = rp.Component;
            if (IsDot(nameSpan) || IsDotDot(nameSpan))
            {
                return Errno.EEXIST;
            }
            if ((ulong)nameSpan.Length > MaxFilenameLen)
            {
                return Errno.ENAMETOOLONG;
            }
            if (parent!.Vfsd.IsDead())
            {
                return Errno.ENOENT;
            }
            err = parent.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                return err;
            }

            parent.DirMu.Lock();
            try
            {
                // Check whether a file already exists at name.
                if (parent.Children is not null && parent.Children.GetAlternateLookup<ReadOnlySpan<byte>>().ContainsKey(nameSpan))
                {
                    return Errno.EEXIST;
                }
                err = LookupLayerOnlyLocked(ctx, parent, nameSpan, out LookupLayer childLayer);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (childLayer.ExistsInOverlay())
                {
                    return Errno.EEXIST;
                }
                if (ct == CreateType.NonDirectory && rp.MustBeDir())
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
                    err = parent.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite | AccessTypes.MayExec);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    // Copy the parent up so the new file can go in the upper layer.
                    err = parent.CopyUpMaybeSyntheticMountpointLocked(ctx, ct == CreateType.SyntheticMountpoint, false, false);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    var name = new ByteString(nameSpan);
                    err = create(parent, name, childLayer == LookupLayer.UpperWhiteout, ref ds);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    parent.Dirents = null;
                    uint ev = Linux.IN_CREATE;
                    if (ct != CreateType.NonDirectory)
                    {
                        ev |= Linux.IN_ISDIR;
                    }
                    parent.WatchesOrNull?.Notify(WithDropList(ctx, ref ds), name.Span, ev, 0, EventType.InodeEvent, false);
                    return Errno.NOERRNO;
                }
                finally
                {
                    mnt.EndWrite();
                }
            }
            finally
            {
                parent.DirMu.Unlock();
            }
        }
        finally
        {
            RenameMuRUnlockAndCheckDrop(ctx, ref ds);
        }
    }

    private void CleanupRecreateWhiteout(IContext ctx, VirtualFilesystem vfsObj, VirtualDentry parentVD, ByteString name)
    {
        var pop = Pop(parentVD, name.Span);
        Errno err = Overlay.CreateWhiteout(ctx, vfsObj, Creds, ref pop);
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"unrecoverable overlayfs inconsistency: failed to recreate whiteout after failed file creation: {err.Message()}");
        }
    }

    /// <inheritdoc/>
    public Errno AccessAt(IContext ctx, ResolvingPath rp, Credentials creds, AccessTypes ats)
    {
        DropList? ds = null;
        RenameMu.RLock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, ref ds, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = d!.CheckPermissions(creds, ats);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = VfsFns.CheckMountAccess(rp, ats, new FileMode((ushort)d.Mode));
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (!ats.MayWrite())
            {
                return Errno.NOERRNO;
            }
            // A lower file that cannot be copied up cannot be written.
            if (!d.IsCopiedUp() && !d.CanBeCopiedUp())
            {
                return Errno.EACCES;
            }
            return Errno.NOERRNO;
        }
        finally
        {
            RenameMuRUnlockAndCheckDrop(ctx, ref ds);
        }
    }

    /// <inheritdoc/>
    public Errno BoundEndpointAt(IContext ctx, ResolvingPath rp, BoundEndpointOptions opts, out IBoundEndpoint? bep)
    {
        bep = null;
        DropList? ds = null;
        RenameMu.RLock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, ref ds, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = d!.CheckBoundEndpointPermissions(rp.Credentials());
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            var pop = Pop(d.TopLayer());
            return Vfsfs.VirtualFilesystem().BoundEndpointAt(ctx, Creds, ref pop, opts, out bep);
        }
        finally
        {
            RenameMuRUnlockAndCheckDrop(ctx, ref ds);
        }
    }

    /// <inheritdoc/>
    public Errno GetDentryAt(IContext ctx, ResolvingPath rp, GetDentryOptions opts, out VfsDentry? result)
    {
        result = null;
        DropList? ds = null;
        RenameMu.RLock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, ref ds, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (opts.CheckSearchable)
            {
                if (!d!.IsDir())
                {
                    return Errno.ENOTDIR;
                }
                err = d.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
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
            RenameMuRUnlockAndCheckDrop(ctx, ref ds);
        }
    }

    /// <inheritdoc/>
    public Errno GetParentDentryAt(IContext ctx, ResolvingPath rp, out VfsDentry? result)
    {
        result = null;
        DropList? ds = null;
        RenameMu.RLock();
        try
        {
            Errno err = WalkParentDirLocked(ctx, rp, (Dentry)rp.Start().Impl(), ref ds, out Dentry? d);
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
            RenameMuRUnlockAndCheckDrop(ctx, ref ds);
        }
    }

    /// <inheritdoc/>
    public Errno LinkAt(IContext ctx, ResolvingPath rp, VirtualDentry vd) =>
        DoCreateAt(ctx, rp, CreateType.NonDirectory, (Dentry parent, ByteString childName, bool haveUpperWhiteout, ref DropList? ds) =>
        {
            if (!ReferenceEquals(rp.Mount(), vd.Mount))
            {
                return Errno.EXDEV;
            }
            var old = (Dentry)vd.Dentry.Impl();
            if (old.IsDir())
            {
                return Errno.EPERM;
            }
            Errno err = old.CheckLinkPermissions(rp.Credentials());
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = old.CopyUpLocked(ctx);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            VirtualFilesystem vfsObj = Vfsfs.VirtualFilesystem();
            if (haveUpperWhiteout)
            {
                var upop = Pop(parent.UpperVD, childName.Span);
                err = vfsObj.UnlinkAt(ctx, Creds, ref upop);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            Credentials createCreds = CredsForCreate(parent, rp.Credentials(), parent.IsSGIDSet());
            var oldpop = Pop(old.UpperVD);
            var newpop = Pop(parent.UpperVD, childName.Span);
            err = vfsObj.LinkAt(old.ScratchUpperCtx(ctx), createCreds, ref oldpop, ref newpop);
            if (err != Errno.NOERRNO)
            {
                if (haveUpperWhiteout)
                {
                    CleanupRecreateWhiteout(ctx, vfsObj, parent.UpperVD, childName);
                }
                return err;
            }
            old.WatchesOrNull?.Notify(WithDropList(ctx, ref ds), default, Linux.IN_ATTRIB, 0, EventType.InodeEvent, false);
            return Errno.NOERRNO;
        });

    /// <inheritdoc/>
    public Errno MkdirAt(IContext ctx, ResolvingPath rp, MkdirOptions opts)
    {
        CreateType ct = opts.ForSyntheticMountpoint ? CreateType.SyntheticMountpoint : CreateType.Directory;
        return DoCreateAt(ctx, rp, ct, (Dentry parent, ByteString childName, bool haveUpperWhiteout, ref DropList? ds) =>
        {
            VirtualFilesystem vfsObj = Vfsfs.VirtualFilesystem();
            Errno err;
            if (haveUpperWhiteout)
            {
                var upop = Pop(parent.UpperVD, childName.Span);
                err = vfsObj.UnlinkAt(ctx, Creds, ref upop);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            bool sgidSet = parent.IsSGIDSet();
            MkdirOptions mopts = opts;
            if (sgidSet)
            {
                // Directories inherit the SGID bit.
                mopts.Mode = new FileMode((ushort)(mopts.Mode.Value | Linux.ModeSetGID));
            }
            Credentials createCreds = CredsForCreate(parent, rp.Credentials(), sgidSet);
            var pop = Pop(parent.UpperVD, childName.Span);
            err = vfsObj.MkdirAt(ctx, createCreds, ref pop, ref mopts);
            if (err != Errno.NOERRNO)
            {
                if (haveUpperWhiteout)
                {
                    CleanupRecreateWhiteout(ctx, vfsObj, parent.UpperVD, childName);
                }
                return err;
            }

            if (haveUpperWhiteout)
            {
                // The new directory replaces a whiteout, so it must not merge
                // with lower directories it hid (ovl_create_over_whiteout()).
                pop = Pop(parent.UpperVD, childName.Span);
                err = vfsObj.SetXattrAt(ctx, Creds, ref pop, new SetXattrOptions { Name = XattrOpaque, Value = "y"u8.ToArray() });
                if (err != Errno.NOERRNO)
                {
                    pop = Pop(parent.UpperVD, childName.Span);
                    Errno cleanupErr = vfsObj.RmdirAt(ctx, Creds, ref pop);
                    if (cleanupErr != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException($"unrecoverable overlayfs inconsistency: failed to delete upper layer directory after MkdirAt set-opaque failure: {cleanupErr.Message()}");
                    }
                    CleanupRecreateWhiteout(ctx, vfsObj, parent.UpperVD, childName);
                    return err;
                }
            }
            else if (parent.LowerVDs.Length > 0)
            {
                // Nothing exists at the name on the merged parent's lower
                // layers, so marking the directory opaque saves lower lookups
                // (ovl_create_upper()). This is an optimization; it may fail.
                pop = Pop(parent.UpperVD, childName.Span);
                vfsObj.SetXattrAt(ctx, Creds, ref pop, new SetXattrOptions { Name = XattrOpaque, Value = "y"u8.ToArray() });
            }
            return Errno.NOERRNO;
        });
    }

    /// <inheritdoc/>
    public Errno MknodAt(IContext ctx, ResolvingPath rp, MknodOptions opts) =>
        DoCreateAt(ctx, rp, CreateType.NonDirectory, (Dentry parent, ByteString childName, bool haveUpperWhiteout, ref DropList? ds) =>
        {
            // Whiteouts may not be created.
            if ((opts.Mode.Value & Linux.S_IFMT) == Linux.S_IFCHR && opts.DevMajor == 0 && opts.DevMinor == 0)
            {
                return Errno.EPERM;
            }
            VirtualFilesystem vfsObj = Vfsfs.VirtualFilesystem();
            Errno err;
            if (haveUpperWhiteout)
            {
                var upop = Pop(parent.UpperVD, childName.Span);
                err = vfsObj.UnlinkAt(ctx, Creds, ref upop);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            bool sgidSet = parent.IsSGIDSet();
            Credentials createCreds = CredsForCreate(parent, rp.Credentials(), sgidSet);
            MknodOptions mopts = opts;
            mopts.Mode = parent.ScratchCreateMode(rp.Credentials(), opts.Mode, sgidSet);
            var pop = Pop(parent.UpperVD, childName.Span);
            err = vfsObj.MknodAt(ctx, createCreds, ref pop, mopts);
            if (err != Errno.NOERRNO)
            {
                if (haveUpperWhiteout)
                {
                    CleanupRecreateWhiteout(ctx, vfsObj, parent.UpperVD, childName);
                }
                return err;
            }
            return Errno.NOERRNO;
        });

    /// <inheritdoc/>
    public Errno OpenAt(IContext ctx, ResolvingPath rp, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        bool mayCreate = (opts.Flags & Linux.O_CREAT) != 0;
        bool mustCreate = (opts.Flags & (Linux.O_CREAT | Linux.O_EXCL)) == (Linux.O_CREAT | Linux.O_EXCL);

        DropList? ds = null;
        RenameMu.RLock();
        bool unlocked = false;
        Dentry? pinned = null;
        try
        {
            var start = (Dentry)rp.Start().Impl();
            if (rp.Done())
            {
                if (mayCreate && rp.MustBeDir())
                {
                    return Errno.EISDIR;
                }
                if (mustCreate)
                {
                    return Errno.EEXIST;
                }
                // The start is a file at the root of a file bind mount or at
                // a magic link to a file.
                if (rp.MustBeDir() && !start.IsDir())
                {
                    return Errno.ENOTDIR;
                }
                // EnsureOpenableLocked may release RenameMu; pin the dentry.
                start.IncRef();
                pinned = start;
                Errno oerr = start.EnsureOpenableLocked(ctx, rp, opts);
                RenameMuRUnlockAndCheckDrop(ctx, ref ds);
                unlocked = true;
                if (oerr != Errno.NOERRNO)
                {
                    return oerr;
                }
                return start.OpenCopiedUp(ctx, rp, opts, out fd);
            }

            while (true)
            {
                Errno err = WalkParentDirLocked(ctx, rp, start, ref ds, out Dentry? parent);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                // Check search permission in the parent directory.
                err = parent!.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                // Reject opening directories with O_CREAT.
                if (mayCreate && rp.MustBeDir())
                {
                    return Errno.EISDIR;
                }
                // Determine whether to create a file. Warm lookups take the
                // shared read lock first.
                Dentry? child;
                LookupLayer topLookupLayer;
                bool followedSymlink;
                bool hit;
                parent.DirMu.RLock();
                try
                {
                    err = StepReadLocked(ctx, rp, parent, out child, out topLookupLayer, out followedSymlink, out hit);
                }
                finally
                {
                    parent.DirMu.RUnlock();
                }
                if (!hit)
                {
                    parent.DirMu.Lock();
                    try
                    {
                        err = StepLocked(ctx, rp, parent, ref ds, out child, out topLookupLayer, out followedSymlink);
                        if (!followedSymlink && err == Errno.ENOENT && mayCreate)
                        {
                            return CreateAndOpenLocked(ctx, rp, parent, opts, ref ds, topLookupLayer == LookupLayer.UpperWhiteout, out fd);
                        }
                    }
                    finally
                    {
                        parent.DirMu.Unlock();
                    }
                }
                if (followedSymlink)
                {
                    if (mustCreate)
                    {
                        // Opening an existing symlink with O_EXCL fails.
                        return Errno.EEXIST;
                    }
                    if (err != Errno.NOERRNO)
                    {
                        // The VFS handles this symlink resolution error.
                        return err;
                    }
                    start = parent;
                    continue;
                }
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (mustCreate)
                {
                    return Errno.EEXIST;
                }
                if (rp.MustBeDir() && !child!.IsDir())
                {
                    return Errno.ENOTDIR;
                }
                // EnsureOpenableLocked may release RenameMu; pin the dentry.
                child!.IncRef();
                pinned = child;
                err = child.EnsureOpenableLocked(ctx, rp, opts);
                RenameMuRUnlockAndCheckDrop(ctx, ref ds);
                unlocked = true;
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                return child.OpenCopiedUp(ctx, rp, opts, out fd);
            }
        }
        finally
        {
            if (!unlocked)
            {
                RenameMuRUnlockAndCheckDrop(ctx, ref ds);
            }
            pinned?.DecRef(ctx);
        }
    }

    // parent.DirMu is locked; parent has no child named rp.Component.
    private Errno CreateAndOpenLocked(IContext ctx, ResolvingPath rp, Dentry parent, OpenOptions opts, ref DropList? ds, bool haveUpperWhiteout, out FileDescription? result)
    {
        result = null;
        Credentials creds = rp.Credentials();
        Errno err = parent.CheckPermissions(creds, AccessTypes.MayWrite);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (parent.Vfsd.IsDead())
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
            err = parent.CopyUpLocked(ctx);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            VirtualFilesystem vfsObj = Vfsfs.VirtualFilesystem();
            var childName = new ByteString(rp.Component);
            // Unlink the whiteout if there is one.
            if (haveUpperWhiteout)
            {
                var upop = Pop(parent.UpperVD, childName.Span);
                err = vfsObj.UnlinkAt(ctx, Creds, ref upop);
                if (err != Errno.NOERRNO)
                {
                    Log.Warningf($"overlay.filesystem.createAndOpenLocked: failed to unlink whiteout: {err.Message()}");
                    return err;
                }
            }
            // Create the file on the upper layer.
            bool sgidSet = parent.IsSGIDSet();
            Credentials createCreds = CredsForCreate(parent, creds, sgidSet);
            var pop = Pop(parent.UpperVD, childName.Span);
            var uopts = new OpenOptions
            {
                Flags = (opts.Flags & ~FileDescription.FileCreationFlags) | Linux.O_CREAT | Linux.O_EXCL,
                Mode = parent.ScratchCreateMode(creds, opts.Mode, sgidSet),
            };
            err = vfsObj.OpenAt(ctx, createCreds, ref pop, ref uopts, out FileDescription? upperFD);
            if (err != Errno.NOERRNO)
            {
                if (haveUpperWhiteout)
                {
                    CleanupRecreateWhiteout(ctx, vfsObj, parent.UpperVD, childName);
                }
                return err;
            }

            // Look up the new file again for the dentry the FD needs.
            err = GetChildLocked(ctx, parent, childName.Span, ref ds, out Dentry? child, out _);
            if (err != Errno.NOERRNO)
            {
                pop = Pop(parent.UpperVD, childName.Span);
                Errno cleanupErr = vfsObj.UnlinkAt(ctx, Creds, ref pop);
                if (cleanupErr != Errno.NOERRNO)
                {
                    throw new InvalidOperationException($"unrecoverable overlayfs inconsistency: failed to delete upper layer file after OpenAt(O_CREAT) dentry lookup failure: {cleanupErr.Message()}");
                }
                if (haveUpperWhiteout)
                {
                    CleanupRecreateWhiteout(ctx, vfsObj, parent.UpperVD, childName);
                }
                return err;
            }
            // Construct the overlay FD. The file exists now even if the FD
            // cannot be made, so there is no more cleanup.
            parent.Dirents = null;
            uint upperFlags = upperFD!.StatusFlags();
            FileDescriptionOptions upperFDOpts = upperFD.Options();
            err = InitRegularFileFD(ctx, rp, mnt, child!, true, upperFD, upperFlags, upperFDOpts, out result);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            parent.WatchesOrNull?.Notify(WithDropList(ctx, ref ds), childName.Span, Linux.IN_CREATE, 0, EventType.PathEvent, false);
            result!.SetCreated();
            return Errno.NOERRNO;
        }
        finally
        {
            mnt.EndWrite();
        }
    }

    /// <inheritdoc/>
    public Errno ReadlinkAt(IContext ctx, ResolvingPath rp, out ByteString target)
    {
        target = default;
        DropList? ds = null;
        RenameMu.RLock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, ref ds, out Dentry? d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            var pop = Pop(d!.TopLayer());
            return Vfsfs.VirtualFilesystem().ReadlinkAt(ctx, Creds, ref pop, out target);
        }
        finally
        {
            RenameMuRUnlockAndCheckDrop(ctx, ref ds);
        }
    }

    /// <inheritdoc/>
    public Errno RmdirAt(IContext ctx, ResolvingPath rp)
    {
        DropList? ds = null;
        List<IRefCounter>? toDecRef = null;
        RenameMu.RLock();
        try
        {
            try
            {
                return RmdirAtLocked(ctx, rp, ref ds, ref toDecRef);
            }
            finally
            {
                RenameMuRUnlockAndCheckDrop(ctx, ref ds);
            }
        }
        finally
        {
            // DecRef outside RenameMu: forgetting a dead mount point may
            // release this filesystem.
            DecRefAll(ctx, toDecRef);
        }
    }

    private Errno RmdirAtLocked(IContext ctx, ResolvingPath rp, ref DropList? ds, ref List<IRefCounter>? toDecRef)
    {
        Errno err = WalkParentDirLocked(ctx, rp, (Dentry)rp.Start().Impl(), ref ds, out Dentry? parent);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = parent!.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite | AccessTypes.MayExec);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Mount mnt = rp.Mount();
        err = mnt.CheckBeginWrite();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            ReadOnlySpan<byte> nameSpan = rp.Component;
            if (IsDot(nameSpan))
            {
                return Errno.EINVAL;
            }
            if (IsDotDot(nameSpan))
            {
                return Errno.ENOTEMPTY;
            }
            var name = new ByteString(nameSpan);
            VirtualFilesystem vfsObj = rp.VirtualFilesystem();
            MountNamespace mntns = VfsFns.MountNamespaceFromContext(ctx)!;
            try
            {
                parent.DirMu.Lock();
                try
                {
                    // Copy the parent up before possibly holding child.CopyMu.
                    err = parent.CopyUpLocked(ctx);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    // A dentry for the child is needed to check it is empty.
                    err = GetChildLocked(ctx, parent, name.Span, ref ds, out Dentry? child, out _);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    if (!child!.IsDir())
                    {
                        return Errno.ENOTDIR;
                    }
                    err = parent.MayDelete(rp.Credentials(), child);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    child.DirMu.Lock();
                    try
                    {
                        err = child.CollectWhiteoutsForRmdirLocked(ctx, out List<KeyValuePair<ByteString, bool>>? whiteouts);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        child.CopyMu.RLock();
                        try
                        {
                            err = vfsObj.PrepareDeleteDentry(mntns, child.Vfsd);
                            if (err != Errno.NOERRNO)
                            {
                                return err;
                            }
                            bool needWhiteout = true;
                            if (child.UpperVD.Ok())
                            {
                                // Remove the whiteouts on the upper layer.
                                foreach (var (whiteoutName, whiteoutUpper) in whiteouts!)
                                {
                                    if (!whiteoutUpper)
                                    {
                                        continue;
                                    }
                                    var wpop = Pop(child.UpperVD, whiteoutName.Span);
                                    err = vfsObj.UnlinkAt(ctx, Creds, ref wpop);
                                    if (err != Errno.NOERRNO)
                                    {
                                        vfsObj.AbortDeleteDentry(child.Vfsd);
                                        RecreateWhiteouts(ctx, vfsObj, child, whiteouts, "RmdirAt");
                                        return err;
                                    }
                                }
                                // Remove the directory on the upper layer.
                                var pop = Pop(parent.UpperVD, name.Span);
                                err = vfsObj.RmdirAt(ctx, Creds, ref pop);
                                if (err != Errno.NOERRNO)
                                {
                                    vfsObj.AbortDeleteDentry(child.Vfsd);
                                    RecreateWhiteouts(ctx, vfsObj, child, whiteouts, "RmdirAt");
                                    return err;
                                }
                                // Without the directory on lower layers, no
                                // whiteout is needed.
                                Errno lerr = LookupLayerOnlyLocked(ctx, parent, name.Span, out LookupLayer newChildLayer);
                                needWhiteout = !(lerr == Errno.NOERRNO && newChildLayer == LookupLayer.None);
                            }
                            if (needWhiteout)
                            {
                                var pop = Pop(parent.UpperVD, name.Span);
                                err = Overlay.CreateWhiteout(ctx, vfsObj, Creds, ref pop);
                                if (err != Errno.NOERRNO)
                                {
                                    vfsObj.AbortDeleteDentry(child.Vfsd);
                                    if (child.UpperVD.Ok())
                                    {
                                        // The original directory is gone, so do not recover.
                                        throw new InvalidOperationException($"unrecoverable overlayfs inconsistency: failed to create whiteout after removing upper layer directory during RmdirAt: {err.Message()}");
                                    }
                                    return err;
                                }
                            }

                            toDecRef = vfsObj.CommitDeleteDentry(ctx, child.Vfsd);
                            parent.Children?.Remove(name);
                            ReleaseDirIno(child.DirInoHash);
                            Append(ref ds, child);
                            parent.Dirents = null;
                            IContext nctx = WithDropList(ctx, ref ds);
                            // Linux sends the parent's IN_DELETE|IN_ISDIR at
                            // rmdir() time but defers the child's
                            // IN_DELETE_SELF/IN_IGNORED to its last reference.
                            if (Volatile.Read(ref child.Refs) == 0)
                            {
                                child.WatchesOrNull?.HandleDeletion(nctx);
                            }
                            parent.WatchesOrNull?.Notify(nctx, name.Span, Linux.IN_DELETE | Linux.IN_ISDIR, 0, EventType.InodeEvent, true);
                            return Errno.NOERRNO;
                        }
                        finally
                        {
                            child.CopyMu.RUnlock();
                        }
                    }
                    finally
                    {
                        child.DirMu.Unlock();
                    }
                }
                finally
                {
                    parent.DirMu.Unlock();
                }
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

    // Recreates the upper whiteouts of dir that an operation removed before
    // it failed.
    private void RecreateWhiteouts(IContext ctx, VirtualFilesystem vfsObj, Dentry dir, List<KeyValuePair<ByteString, bool>>? whiteouts, string op)
    {
        if (!dir.UpperVD.Ok() || whiteouts is null)
        {
            return;
        }
        foreach (var (whiteoutName, whiteoutUpper) in whiteouts)
        {
            if (!whiteoutUpper)
            {
                continue;
            }
            var pop = Pop(dir.UpperVD, whiteoutName.Span);
            Errno err = Overlay.CreateWhiteout(ctx, vfsObj, Creds, ref pop);
            if (err != Errno.NOERRNO && err != Errno.EEXIST)
            {
                throw new InvalidOperationException($"unrecoverable overlayfs inconsistency: failed to recreate deleted whiteout after {op} failure: {err.Message()}");
            }
        }
    }

    /// <inheritdoc/>
    public Errno SetStatAt(IContext ctx, ResolvingPath rp, SetStatOptions opts)
    {
        DropList? ds = null;
        RenameMu.RLock();
        Errno err = ResolveLocked(ctx, rp, ref ds, out Dentry? d);
        if (err != Errno.NOERRNO)
        {
            RenameMuRUnlockAndCheckDrop(ctx, ref ds);
            return err;
        }
        d!.IncRef();
        try
        {
            err = d.SetStatLocked(ctx, rp, opts);
            if (err == Errno.NOERRNO)
            {
                uint ev = VfsFns.InotifyEventFromStatMask(opts.Stat.Mask);
                if (ev != 0)
                {
                    d.InotifyWithParent(WithDropList(ctx, ref ds), ev, 0, EventType.InodeEvent);
                }
            }
            RenameMuRUnlockAndCheckDrop(ctx, ref ds);
            return err;
        }
        finally
        {
            d.DecRef(ctx);
        }
    }

    /// <inheritdoc/>
    public Errno StatAt(IContext ctx, ResolvingPath rp, StatOptions opts, out Statx stat)
    {
        stat = default;
        Dentry d;
        DropList? ds = null;
        bool locked = false;
        try
        {
            if (rp.Done())
            {
                d = (Dentry)rp.Start().Impl();
            }
            else
            {
                RenameMu.RLock();
                locked = true;
                Errno err = ResolveLocked(ctx, rp, ref ds, out Dentry? rd);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                d = rd!;
            }

            uint layerMask = opts.Mask & ~Dentry.StatInternalMask;
            if (layerMask != 0)
            {
                if (!d.IsCopiedUp() && d.HasLowerStat && (layerMask & ~d.LowerStat.Mask) == 0)
                {
                    stat = d.LowerStat;
                }
                else
                {
                    var pop = Pop(d.TopLayer());
                    Errno err = Vfsfs.VirtualFilesystem().StatAt(ctx, Creds, ref pop, new StatOptions { Mask = layerMask, Sync = opts.Sync }, out stat);
                    if (err != Errno.NOERRNO)
                    {
                        stat = default;
                        return err;
                    }
                    // The layer's STATX_ATTR_MOUNT_ROOT is about the layer mount.
                    stat.Attributes &= ~(ulong)Linux.STATX_ATTR_MOUNT_ROOT;
                    stat.AttributesMask &= ~(ulong)Linux.STATX_ATTR_MOUNT_ROOT;
                }
            }
            d.StatInternalTo(ref stat);
            rp.AddMountRootAttr(d.Vfsd, ref stat);
            return Errno.NOERRNO;
        }
        finally
        {
            if (locked)
            {
                RenameMuRUnlockAndCheckDrop(ctx, ref ds);
            }
        }
    }

    /// <inheritdoc/>
    public Errno StatFSAt(IContext ctx, ResolvingPath rp, out Statfs statfs)
    {
        statfs = default;
        DropList? ds = null;
        RenameMu.RLock();
        try
        {
            Errno err = ResolveLocked(ctx, rp, ref ds, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return StatFS(ctx, out statfs);
        }
        finally
        {
            RenameMuRUnlockAndCheckDrop(ctx, ref ds);
        }
    }

    /// <inheritdoc/>
    public Errno SymlinkAt(IContext ctx, ResolvingPath rp, ByteString target) =>
        DoCreateAt(ctx, rp, CreateType.NonDirectory, (Dentry parent, ByteString childName, bool haveUpperWhiteout, ref DropList? ds) =>
        {
            VirtualFilesystem vfsObj = Vfsfs.VirtualFilesystem();
            Errno err;
            if (haveUpperWhiteout)
            {
                var upop = Pop(parent.UpperVD, childName.Span);
                err = vfsObj.UnlinkAt(ctx, Creds, ref upop);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            Credentials createCreds = CredsForCreate(parent, rp.Credentials(), parent.IsSGIDSet());
            var pop = Pop(parent.UpperVD, childName.Span);
            err = vfsObj.SymlinkAt(ctx, createCreds, ref pop, target);
            if (err != Errno.NOERRNO)
            {
                if (haveUpperWhiteout)
                {
                    CleanupRecreateWhiteout(ctx, vfsObj, parent.UpperVD, childName);
                }
                return err;
            }
            return Errno.NOERRNO;
        });

    /// <inheritdoc/>
    public Errno UnlinkAt(IContext ctx, ResolvingPath rp)
    {
        DropList? ds = null;
        List<IRefCounter>? toDecRef = null;
        RenameMu.RLock();
        try
        {
            try
            {
                return UnlinkAtLocked(ctx, rp, ref ds, ref toDecRef);
            }
            finally
            {
                RenameMuRUnlockAndCheckDrop(ctx, ref ds);
            }
        }
        finally
        {
            DecRefAll(ctx, toDecRef);
        }
    }

    private Errno UnlinkAtLocked(IContext ctx, ResolvingPath rp, ref DropList? ds, ref List<IRefCounter>? toDecRef)
    {
        Errno err = WalkParentDirLocked(ctx, rp, (Dentry)rp.Start().Impl(), ref ds, out Dentry? parent);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = parent!.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite | AccessTypes.MayExec);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Mount mnt = rp.Mount();
        err = mnt.CheckBeginWrite();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            ReadOnlySpan<byte> nameSpan = rp.Component;
            if (IsDot(nameSpan) || IsDotDot(nameSpan))
            {
                return Errno.EISDIR;
            }
            var name = new ByteString(nameSpan);
            VirtualFilesystem vfsObj = rp.VirtualFilesystem();
            MountNamespace mntns = VfsFns.MountNamespaceFromContext(ctx)!;
            try
            {
                parent.DirMu.Lock();
                try
                {
                    Dentry? child;
                    if (rp.MustBeDir())
                    {
                        // A trailing slash makes this fail; the error depends on
                        // the child. Check before copying the parent up.
                        err = GetChildLocked(ctx, parent, name.Span, ref ds, out child, out _);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        return child!.IsDir() ? Errno.EISDIR : Errno.ENOTDIR;
                    }

                    // Copy the parent up before possibly holding child.CopyMu.
                    err = parent.CopyUpLocked(ctx);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    // A dentry for the child is needed to check it is not a directory.
                    err = GetChildLocked(ctx, parent, name.Span, ref ds, out child, out _);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    if (child!.IsDir())
                    {
                        return Errno.EISDIR;
                    }
                    err = parent.MayDelete(rp.Credentials(), child);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    // Hold child.CopyMu so the child is not copied up during deletion.
                    child.CopyMu.RLock();
                    try
                    {
                        // A copy-up without RenameMu may have just finished, so
                        // read the layer only under CopyMu.
                        LookupLayer childLayer = child.TopLookupLayer();
                        err = vfsObj.PrepareDeleteDentry(mntns, child.Vfsd);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        bool needWhiteout = true;
                        if (childLayer == LookupLayer.Upper)
                        {
                            // Remove the file on the upper layer.
                            var pop = Pop(parent.UpperVD, name.Span);
                            err = vfsObj.UnlinkAt(ctx, Creds, ref pop);
                            if (err != Errno.NOERRNO)
                            {
                                vfsObj.AbortDeleteDentry(child.Vfsd);
                                return err;
                            }
                            // Without the file on lower layers, no whiteout is needed.
                            Errno lerr = LookupLayerOnlyLocked(ctx, parent, name.Span, out LookupLayer newChildLayer);
                            needWhiteout = !(lerr == Errno.NOERRNO && newChildLayer == LookupLayer.None);
                        }
                        if (needWhiteout)
                        {
                            var pop = Pop(parent.UpperVD, name.Span);
                            err = Overlay.CreateWhiteout(ctx, vfsObj, Creds, ref pop);
                            if (err != Errno.NOERRNO)
                            {
                                vfsObj.AbortDeleteDentry(child.Vfsd);
                                if (childLayer == LookupLayer.Upper)
                                {
                                    throw new InvalidOperationException($"unrecoverable overlayfs inconsistency: failed to create whiteout after unlinking upper layer file during UnlinkAt: {err.Message()}");
                                }
                                return err;
                            }
                        }

                        toDecRef = vfsObj.CommitDeleteDentry(ctx, child.Vfsd);
                        parent.Children?.Remove(name);
                        if (!child.IsDir())
                        {
                            // Lower non-directories are unreachable behind the
                            // whiteout; let their filesystems release them.
                            foreach (VirtualDentry lowerDentry in child.LowerVDs)
                            {
                                lowerDentry.Dentry.MarkEvictable();
                            }
                        }
                        Append(ref ds, child);
                        VfsFns.InotifyRemoveChild(WithDropList(ctx, ref ds), child.WatchesOrNull, parent.WatchesOrNull, name.Span);
                        parent.Dirents = null;
                        return Errno.NOERRNO;
                    }
                    finally
                    {
                        child.CopyMu.RUnlock();
                    }
                }
                finally
                {
                    parent.DirMu.Unlock();
                }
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

    /// <inheritdoc/>
    public Errno PrependPath(IContext ctx, VirtualDentry vfsroot, VirtualDentry vd, ref Fspath.Builder b) =>
        Fstree.PrependPath(this, vfsroot, vd.Mount, (Dentry)vd.Dentry.Impl(), ref b);

    /// <inheritdoc/>
    public bool IsDescendant(VirtualDentry vfsroot, VirtualDentry vd) =>
        Fstree.IsDescendant(this, vfsroot.Dentry, (Dentry)vd.Dentry.Impl());

    /// <inheritdoc/>
    public void WalkAncestors(VfsDentry d, Func<VfsDentry, bool> visit) => Fstree.WalkAncestors(this, (Dentry)d.Impl(), visit);
}
