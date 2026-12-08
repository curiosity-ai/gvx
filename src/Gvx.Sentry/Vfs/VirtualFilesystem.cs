// Port of pkg/sentry/vfs/vfs.go: VirtualFilesystem state and the path-based
// operations that drive FilesystemImpl methods through a ResolvingPath.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Socket.Unix.Transport;
using FileMode = Gvx.Abi.FileMode;

namespace Gvx.Sentry.Vfs;

/// <summary>
/// Combines Filesystems in trees of Mounts (Go vfs.VirtualFilesystem).
/// Save and restore are not ported.
/// </summary>
public sealed partial class VirtualFilesystem
{
    // MountMu serializes mount mutations (Go mountMu, Linux namespace_sem).
    private readonly Lock _mountMu = new();

    // Mounts maps (parent, point) to mounts for traversal.
    internal readonly MountTable Mounts = new();

    // _mountpoints maps mount points to the mounts at them in all namespaces.
    private readonly Dictionary<Dentry, Dictionary<Mount, byte>> _mountpoints = [];

    internal long LastMountID;
    internal long LastMountNamespaceID;

    /// <summary>The maximum number of mounts in a mount namespace (/proc/sys/fs/mount-max).</summary>
    public int MountMax;

    private long _numFiles;

    private Mount _anonMount = null!;

    private readonly ReaderWriterLockSlim _devicesMu = new(LockRecursionPolicy.SupportsRecursion);
    private readonly Dictionary<DevTuple, RegisteredDevice> _devices = [];

    private readonly Lock _dynCharDevMajorMu = new();
    private readonly HashSet<uint> _dynCharDevMajorUsed = [];
    private readonly Dictionary<SharedDynamicCharDevMajorKey, uint> _dynCharDevMajorShared = [];

    private readonly Lock _anonBlockDevMinorMu = new();
    private uint _anonBlockDevMinorNext;
    private readonly HashSet<uint> _anonBlockDevMinor = [];

    private readonly ReaderWriterLockSlim _fsTypesMu = new(LockRecursionPolicy.SupportsRecursion);
    private readonly Dictionary<string, RegisteredFilesystemType> _fsTypes = [];

    internal readonly Lock FilesystemsMu = new();
    internal readonly Dictionary<Filesystem, byte> Filesystems = [];

    private Bitmap _groupIDBitmap;

    private readonly System.Collections.Concurrent.ConcurrentDictionary<VirtualDentry, MountPromise> _mountPromises = new();

    // Reference counted objects to DecRef once mountMu is released.
    private Dictionary<IRefCounter, int> _toDecRef = [];

    // The high 32 bits count rename starts; the low 32 bits count renames in progress.
    internal ulong RenameStateField;

    private bool _initialized;

    /// <summary>Initializes a VirtualFilesystem with no mounts or filesystem types.</summary>
    public Errno Init(IContext ctx)
    {
        if (_initialized)
        {
            throw new InvalidOperationException("VFS already initialized");
        }
        _initialized = true;
        _anonBlockDevMinorNext = 1;
        _groupIDBitmap = new Bitmap(1024);
        MountMax = DefaultMountMax;
        Errno err = GetAnonBlockDevMinor(out uint anonfsDevMinor);
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"VirtualFilesystem.Init: device number allocation for anonfs failed: {err.Message()}");
        }
        var anonfs = new AnonFilesystem(anonfsDevMinor);
        anonfs.Vfsfs.Init(this, new AnonFilesystemType(), anonfs);
        try
        {
            _anonMount = NewDisconnectedMount(anonfs.Vfsfs, null, new MountOptions { Internal = true });
        }
        finally
        {
            anonfs.Vfsfs.DecRef(ctx);
        }
        return Errno.NOERRNO;
    }

    /// <summary>Drops references on filesystem objects held by the VFS.</summary>
    public void Release(IContext ctx)
    {
        _anonMount.DecRef(ctx);
        foreach (RegisteredFilesystemType fst in _fsTypes.Values)
        {
            fst.FsType.Release(ctx);
        }
    }

    private ResolvingPath GetResolvingPath(Credentials creds, ref PathOperation pop) => ResolvingPath.Create(this, creds, ref pop);

    internal ResolvingPath GetResolvingPathAt(Credentials creds, VirtualDentry vd)
    {
        var pop = new PathOperation { Root = vd, Start = vd };
        return ResolvingPath.Create(this, creds, ref pop);
    }

    /// <summary>Checks whether creds has access ats to the file at pop.</summary>
    public Errno AccessAt(IContext ctx, Credentials creds, AccessTypes ats, ref PathOperation pop)
    {
        if (pop.Scoped())
        {
            return Errno.EINVAL;
        }
        ResolvingPath rp = GetResolvingPath(creds, ref pop);
        try
        {
            while (true)
            {
                Errno err = MaybeBlockOnMountPromise(ctx, rp);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = rp.Mount().Fs.Impl().AccessAt(ctx, rp, creds, ats);
                if (err == Errno.NOERRNO || !rp.HandleError(ctx, err))
                {
                    return err;
                }
            }
        }
        finally
        {
            rp.Release(ctx);
        }
    }

    /// <summary>Returns the existing file at pop with a reference.</summary>
    public Errno GetDentryAt(IContext ctx, Credentials creds, ref PathOperation pop, GetDentryOptions opts, out VirtualDentry vd)
    {
        vd = default;
        ResolvingPath rp = GetResolvingPath(creds, ref pop);
        try
        {
            while (true)
            {
                Errno err = MaybeBlockOnMountPromise(ctx, rp);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = rp.Mount().Fs.Impl().GetDentryAt(ctx, rp, opts, out Dentry? d);
                if (err == Errno.NOERRNO)
                {
                    var res = new VirtualDentry(rp.Mount(), d);
                    err = rp.FinalizeScoped(ctx, res);
                    if (err != Errno.NOERRNO)
                    {
                        d!.DecRef(ctx);
                        return err;
                    }
                    rp.Mount().IncRef();
                    vd = res;
                    return Errno.NOERRNO;
                }
                if (!rp.HandleError(ctx, err))
                {
                    return err;
                }
            }
        }
        finally
        {
            rp.Release(ctx);
        }
    }

    // Preconditions: pop.Path.Begin.Ok().
    private Errno GetParentDirAndName(IContext ctx, Credentials creds, ref PathOperation pop, out VirtualDentry parentVD, out ByteString name)
    {
        parentVD = default;
        name = default;
        if (pop.Scoped())
        {
            return Errno.EINVAL;
        }
        ResolvingPath rp = GetResolvingPath(creds, ref pop);
        try
        {
            while (true)
            {
                Errno err = MaybeBlockOnMountPromise(ctx, rp);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = rp.Mount().Fs.Impl().GetParentDentryAt(ctx, rp, out Dentry? parent);
                if (err == Errno.NOERRNO)
                {
                    parentVD = new VirtualDentry(rp.Mount(), parent);
                    rp.Mount().IncRef();
                    name = new ByteString(rp.Component);
                    return Errno.NOERRNO;
                }
                if (!rp.HandleError(ctx, err))
                {
                    return err;
                }
            }
        }
        finally
        {
            rp.Release(ctx);
        }
    }

    private static Errno EmptyCreatePathError(in PathOperation pop) => pop.Path.Absolute ? Errno.EEXIST : Errno.ENOENT;

    private static Errno EmptyDeletePathError(in PathOperation pop) => pop.Path.Absolute ? Errno.EBUSY : Errno.ENOENT;

    /// <summary>Creates a hard link at newpop to the file at oldpop.</summary>
    public Errno LinkAt(IContext ctx, Credentials creds, ref PathOperation oldpop, ref PathOperation newpop)
    {
        if (oldpop.Scoped() || newpop.Scoped())
        {
            return Errno.EINVAL;
        }
        Errno err = GetDentryAt(ctx, creds, ref oldpop, default, out VirtualDentry oldVD);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!newpop.Path.Begin.Ok())
        {
            oldVD.DecRef(ctx);
            return EmptyCreatePathError(newpop);
        }
        if (newpop.FollowFinalSymlink)
        {
            oldVD.DecRef(ctx);
            Log.Warningf($"VirtualFilesystem.LinkAt: file creation paths can't follow final symlink");
            return Errno.EINVAL;
        }
        ResolvingPath rp = GetResolvingPath(creds, ref newpop);
        try
        {
            while (true)
            {
                err = MaybeBlockOnMountPromise(ctx, rp);
                if (err != Errno.NOERRNO)
                {
                    // Go leaks oldVD here; the port keeps that behavior.
                    return err;
                }
                err = rp.CheckLandlockGate(LandlockOps.Link, Landlock.MakeAccessFS);
                if (err != Errno.NOERRNO)
                {
                    oldVD.DecRef(ctx);
                    return err;
                }
                err = rp.Mount().Fs.Impl().LinkAt(ctx, rp, oldVD);
                if (err == Errno.NOERRNO)
                {
                    oldVD.DecRef(ctx);
                    return Errno.NOERRNO;
                }
                if (!rp.HandleError(ctx, err))
                {
                    oldVD.DecRef(ctx);
                    return err;
                }
            }
        }
        finally
        {
            rp.Release(ctx);
        }
    }

    private delegate Errno CreateOp<TState>(IFilesystemImpl impl, IContext ctx, ResolvingPath rp, ref TState state)
        where TState : allows ref struct;

    // RunCreateOrDelete runs the common loop of MkdirAt, MknodAt, SymlinkAt,
    // RmdirAt, and UnlinkAt.
    private Errno RunPathOp<TState>(IContext ctx, Credentials creds, ref PathOperation pop, LandlockOps op, ulong accessFS, bool checkGate, ref TState state, CreateOp<TState> fn)
        where TState : allows ref struct
    {
        ResolvingPath rp = GetResolvingPath(creds, ref pop);
        try
        {
            while (true)
            {
                Errno err = MaybeBlockOnMountPromise(ctx, rp);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (checkGate)
                {
                    err = rp.CheckLandlockGate(op, accessFS);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                }
                err = fn(rp.Mount().Fs.Impl(), ctx, rp, ref state);
                if (err == Errno.NOERRNO || !rp.HandleError(ctx, err))
                {
                    return err;
                }
            }
        }
        finally
        {
            rp.Release(ctx);
        }
    }

    /// <summary>Creates a directory at pop.</summary>
    public Errno MkdirAt(IContext ctx, Credentials creds, ref PathOperation pop, ref MkdirOptions opts)
    {
        if (pop.Scoped())
        {
            return Errno.EINVAL;
        }
        if (!pop.Path.Begin.Ok())
        {
            return EmptyCreatePathError(pop);
        }
        if (pop.FollowFinalSymlink)
        {
            Log.Warningf($"VirtualFilesystem.MkdirAt: file creation paths can't follow final symlink");
            return Errno.EINVAL;
        }
        // "Under Linux, apart from the permission bits, the S_ISVTX mode bit
        // is also honored." - mkdir(2)
        opts.Mode = new FileMode((ushort)(opts.Mode.Value & (0x1FF /* 0777 */ | Linux.S_ISVTX)));
        MkdirOptions o = opts;
        return RunPathOp(ctx, creds, ref pop, LandlockOps.Mkdir, Linux.LANDLOCK_ACCESS_FS_MAKE_DIR, true, ref o,
            static (IFilesystemImpl impl, IContext c, ResolvingPath rp, ref MkdirOptions s) => impl.MkdirAt(c, rp, s));
    }

    /// <summary>Creates a file of the given mode at pop.</summary>
    public Errno MknodAt(IContext ctx, Credentials creds, ref PathOperation pop, in MknodOptions opts)
    {
        if (pop.Scoped())
        {
            return Errno.EINVAL;
        }
        if (!pop.Path.Begin.Ok())
        {
            return EmptyCreatePathError(pop);
        }
        if (pop.FollowFinalSymlink)
        {
            Log.Warningf($"VirtualFilesystem.MknodAt: file creation paths can't follow final symlink");
            return Errno.EINVAL;
        }
        MknodOptions o = opts;
        return RunPathOp(ctx, creds, ref pop, LandlockOps.Mknod, Landlock.MknodAccessFS(opts.Mode), true, ref o,
            static (IFilesystemImpl impl, IContext c, ResolvingPath rp, ref MknodOptions s) => impl.MknodAt(c, rp, s));
    }

    /// <summary>Opens the file at pop. Returns a FileDescription with a reference.</summary>
    public Errno OpenAt(IContext ctx, Credentials creds, ref PathOperation pop, ref OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        Fsmetric.Opens.Increment();
        opts.Flags &= ~(uint)Linux.O_CLOEXEC;
        opts.Flags &= Linux.ValidOpenFlags;
        if ((opts.Flags & Linux.O_SYNC) != 0)
        {
            opts.Flags |= Linux.O_DSYNC;
        }
        if ((opts.Flags & Linux.O_TMPFILE) != 0)
        {
            if ((opts.Flags & Linux.O_DIRECTORY) == 0 || (opts.Flags & Linux.O_CREAT) != 0 || (opts.Flags & Linux.O_ACCMODE) == Linux.O_RDONLY)
            {
                return Errno.EINVAL;
            }
        }
        if ((opts.Flags & Linux.O_PATH) != 0)
        {
            opts.Flags &= (uint)Linux.ValidOPathFlags;
        }
        opts.Mode = new FileMode((ushort)(opts.Mode.Value & (0x1FF /* 0777 */ | Linux.S_ISUID | Linux.S_ISGID | Linux.S_ISVTX)));
        if ((opts.Flags & Linux.O_NOFOLLOW) != 0)
        {
            pop.FollowFinalSymlink = false;
        }
        if ((opts.Flags & Linux.O_PATH) != 0)
        {
            return OpenOPathFD(ctx, creds, ref pop, opts.Flags, out fd);
        }
        ResolvingPath rp = GetResolvingPath(creds, ref pop);
        try
        {
            if ((opts.Flags & Linux.O_DIRECTORY) != 0)
            {
                rp.SetMustBeDir();
            }
            while (true)
            {
                Errno err = MaybeBlockOnMountPromise(ctx, rp);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = rp.CheckLandlockGate(LandlockOps.Open, Landlock.OpenAccessFS);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = rp.Mount().Fs.Impl().OpenAt(ctx, rp, opts, out FileDescription? f);
                if (err == Errno.NOERRNO)
                {
                    bool release = true;
                    try
                    {
                        err = rp.FinalizeScoped(ctx, f!.VirtualDentry());
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        if (opts.FileExec)
                        {
                            if (f.Mount().Options().Flags.NoExec)
                            {
                                return Errno.EACCES;
                            }
                            err = f.Stat(ctx, new StatOptions { Mask = Linux.STATX_TYPE }, out Statx stat);
                            if (err != Errno.NOERRNO)
                            {
                                return err;
                            }
                            if ((stat.Mask & Linux.STATX_TYPE) == 0 || (stat.Mode & Linux.S_IFMT) != Linux.S_IFREG)
                            {
                                return Errno.EACCES;
                            }
                        }
                        release = false;
                    }
                    finally
                    {
                        if (release)
                        {
                            f!.DecRef(ctx);
                        }
                    }
                    f.Dentry().InotifyWithParent(ctx, Linux.IN_OPEN, 0, EventType.PathEvent);
                    if ((opts.Flags & Linux.O_TRUNC) != 0 && !f.IsCreated())
                    {
                        f.Dentry().InotifyWithParent(ctx, Linux.IN_MODIFY, 0, EventType.PathEvent);
                    }
                    fd = f;
                    return Errno.NOERRNO;
                }
                if (!rp.HandleError(ctx, err))
                {
                    return err;
                }
            }
        }
        finally
        {
            rp.Release(ctx);
        }
    }

    /// <summary>Returns the target of the symlink at pop.</summary>
    public Errno ReadlinkAt(IContext ctx, Credentials creds, ref PathOperation pop, out ByteString target)
    {
        target = default;
        if (pop.Scoped())
        {
            return Errno.EINVAL;
        }
        ResolvingPath rp = GetResolvingPath(creds, ref pop);
        try
        {
            while (true)
            {
                Errno err = MaybeBlockOnMountPromise(ctx, rp);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = rp.Mount().Fs.Impl().ReadlinkAt(ctx, rp, out target);
                if (err == Errno.NOERRNO || !rp.HandleError(ctx, err))
                {
                    return err;
                }
            }
        }
        finally
        {
            rp.Release(ctx);
        }
    }

    /// <summary>Renames the file at oldpop to newpop.</summary>
    public Errno RenameAt(IContext ctx, Credentials creds, ref PathOperation oldpop, ref PathOperation newpop, in RenameOptions opts)
    {
        if (oldpop.Scoped() || newpop.Scoped())
        {
            return Errno.EINVAL;
        }
        if (!oldpop.Path.Begin.Ok())
        {
            return EmptyDeletePathError(oldpop);
        }
        if (oldpop.FollowFinalSymlink)
        {
            Log.Warningf($"VirtualFilesystem.RenameAt: source path can't follow final symlink");
            return Errno.EINVAL;
        }
        Errno err = GetParentDirAndName(ctx, creds, ref oldpop, out VirtualDentry oldParentVD, out ByteString oldName);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (oldName.Equals("."u8) || oldName.Equals(".."u8))
        {
            oldParentVD.DecRef(ctx);
            return Errno.EBUSY;
        }
        if (!newpop.Path.Begin.Ok())
        {
            oldParentVD.DecRef(ctx);
            return EmptyDeletePathError(newpop);
        }
        if (newpop.FollowFinalSymlink)
        {
            oldParentVD.DecRef(ctx);
            Log.Warningf($"VirtualFilesystem.RenameAt: destination path can't follow final symlink");
            return Errno.EINVAL;
        }
        ResolvingPath rp = GetResolvingPath(creds, ref newpop);
        try
        {
            RenameOptions renameOpts = opts;
            if (oldpop.Path.Dir)
            {
                renameOpts.MustBeDir = true;
            }
            while (true)
            {
                err = MaybeBlockOnMountPromise(ctx, rp);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = rp.CheckLandlockGate(LandlockOps.Rename, Landlock.MakeAccessFS | Landlock.RemoveAccessFS);
                if (err != Errno.NOERRNO)
                {
                    oldParentVD.DecRef(ctx);
                    return err;
                }
                err = rp.Mount().Fs.Impl().RenameAt(ctx, rp, oldParentVD, oldName, renameOpts);
                if (err == Errno.NOERRNO)
                {
                    oldParentVD.DecRef(ctx);
                    return Errno.NOERRNO;
                }
                if (!rp.HandleError(ctx, err))
                {
                    oldParentVD.DecRef(ctx);
                    return err;
                }
            }
        }
        finally
        {
            rp.Release(ctx);
        }
    }

    /// <summary>Removes the directory at pop.</summary>
    public Errno RmdirAt(IContext ctx, Credentials creds, ref PathOperation pop)
    {
        if (pop.Scoped())
        {
            return Errno.EINVAL;
        }
        if (!pop.Path.Begin.Ok())
        {
            return EmptyDeletePathError(pop);
        }
        if (pop.FollowFinalSymlink)
        {
            Log.Warningf($"VirtualFilesystem.RmdirAt: file deletion paths can't follow final symlink");
            return Errno.EINVAL;
        }
        byte unused = 0;
        return RunPathOp(ctx, creds, ref pop, LandlockOps.Rmdir, Linux.LANDLOCK_ACCESS_FS_REMOVE_DIR, true, ref unused,
            static (IFilesystemImpl impl, IContext c, ResolvingPath rp, ref byte _) => impl.RmdirAt(c, rp));
    }

    /// <summary>Changes metadata of the file at pop.</summary>
    public Errno SetStatAt(IContext ctx, Credentials creds, ref PathOperation pop, in SetStatOptions opts)
    {
        if (pop.Scoped())
        {
            return Errno.EINVAL;
        }
        SetStatOptions o = opts;
        return RunPathOp(ctx, creds, ref pop, 0, 0, false, ref o,
            static (IFilesystemImpl impl, IContext c, ResolvingPath rp, ref SetStatOptions s) => impl.SetStatAt(c, rp, s));
    }

    /// <summary>Returns metadata of the file at pop.</summary>
    public Errno StatAt(IContext ctx, Credentials creds, ref PathOperation pop, in StatOptions opts, out Statx stat)
    {
        stat = default;
        if (pop.Scoped())
        {
            return Errno.EINVAL;
        }
        ResolvingPath rp = GetResolvingPath(creds, ref pop);
        try
        {
            while (true)
            {
                Errno err = MaybeBlockOnMountPromise(ctx, rp);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = rp.Mount().Fs.Impl().StatAt(ctx, rp, opts, out stat);
                if (err == Errno.NOERRNO)
                {
                    if ((opts.Mask & Linux.STATX_MNT_ID) != 0)
                    {
                        stat.MntID = rp.Mount().ID;
                        stat.Mask |= Linux.STATX_MNT_ID;
                    }
                    return Errno.NOERRNO;
                }
                stat = default;
                if (!rp.HandleError(ctx, err))
                {
                    return err;
                }
            }
        }
        finally
        {
            rp.Release(ctx);
        }
    }

    /// <summary>Returns metadata of the filesystem containing the file at pop.</summary>
    public Errno StatFSAt(IContext ctx, Credentials creds, ref PathOperation pop, out Statfs statfs)
    {
        statfs = default;
        if (pop.Scoped())
        {
            return Errno.EINVAL;
        }
        ResolvingPath rp = GetResolvingPath(creds, ref pop);
        try
        {
            while (true)
            {
                Errno err = MaybeBlockOnMountPromise(ctx, rp);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = rp.Mount().Fs.Impl().StatFSAt(ctx, rp, out statfs);
                if (err == Errno.NOERRNO)
                {
                    statfs.Flags |= rp.Mount().MountFlags();
                    return Errno.NOERRNO;
                }
                statfs = default;
                if (!rp.HandleError(ctx, err))
                {
                    return err;
                }
            }
        }
        finally
        {
            rp.Release(ctx);
        }
    }

    /// <summary>Creates a symlink at pop with the given target.</summary>
    public Errno SymlinkAt(IContext ctx, Credentials creds, ref PathOperation pop, ByteString target)
    {
        if (pop.Scoped())
        {
            return Errno.EINVAL;
        }
        if (!pop.Path.Begin.Ok())
        {
            return EmptyCreatePathError(pop);
        }
        if (pop.FollowFinalSymlink)
        {
            Log.Warningf($"VirtualFilesystem.SymlinkAt: file creation paths can't follow final symlink");
            return Errno.EINVAL;
        }
        return RunPathOp(ctx, creds, ref pop, LandlockOps.Symlink, Linux.LANDLOCK_ACCESS_FS_MAKE_SYM, true, ref target,
            static (IFilesystemImpl impl, IContext c, ResolvingPath rp, ref ByteString t) => impl.SymlinkAt(c, rp, t));
    }

    /// <summary>Deletes the non-directory file at pop.</summary>
    public Errno UnlinkAt(IContext ctx, Credentials creds, ref PathOperation pop)
    {
        if (pop.Scoped())
        {
            return Errno.EINVAL;
        }
        if (!pop.Path.Begin.Ok())
        {
            return EmptyDeletePathError(pop);
        }
        if (pop.FollowFinalSymlink)
        {
            Log.Warningf($"VirtualFilesystem.UnlinkAt: file deletion paths can't follow final symlink");
            return Errno.EINVAL;
        }
        byte unused = 0;
        return RunPathOp(ctx, creds, ref pop, LandlockOps.Unlink, Linux.LANDLOCK_ACCESS_FS_REMOVE_FILE, true, ref unused,
            static (IFilesystemImpl impl, IContext c, ResolvingPath rp, ref byte _) => impl.UnlinkAt(c, rp));
    }

    /// <summary>Returns the bound Unix socket endpoint at pop.</summary>
    public Errno BoundEndpointAt(IContext ctx, Credentials creds, ref PathOperation pop, in BoundEndpointOptions opts, out IBoundEndpoint? bep)
    {
        bep = null;
        if (pop.Scoped())
        {
            return Errno.EINVAL;
        }
        ResolvingPath rp = GetResolvingPath(creds, ref pop);
        try
        {
            while (true)
            {
                Errno err = MaybeBlockOnMountPromise(ctx, rp);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = rp.Mount().Fs.Impl().BoundEndpointAt(ctx, rp, opts, out bep);
                if (err == Errno.NOERRNO || !rp.HandleError(ctx, err))
                {
                    return err;
                }
            }
        }
        finally
        {
            rp.Release(ctx);
        }
    }

    /// <summary>Returns the extended attribute names of the file at pop.</summary>
    public Errno ListXattrAt(IContext ctx, Credentials creds, ref PathOperation pop, ulong size, out List<string>? names)
    {
        names = null;
        if (pop.Scoped())
        {
            return Errno.EINVAL;
        }
        ResolvingPath rp = GetResolvingPath(creds, ref pop);
        try
        {
            while (true)
            {
                Errno err = MaybeBlockOnMountPromise(ctx, rp);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = rp.Mount().Fs.Impl().ListXattrAt(ctx, rp, size, out names);
                if (err == Errno.NOERRNO)
                {
                    return err;
                }
                if (err == Errno.EOPNOTSUPP)
                {
                    // Linux falls back to the security subsystem, which has no attributes by default.
                    names = null;
                    return Errno.NOERRNO;
                }
                if (!rp.HandleError(ctx, err))
                {
                    return err;
                }
            }
        }
        finally
        {
            rp.Release(ctx);
        }
    }

    /// <summary>Returns the value of an extended attribute of the file at pop.</summary>
    public Errno GetXattrAt(IContext ctx, Credentials creds, ref PathOperation pop, in GetXattrOptions opts, out ByteString value)
    {
        value = default;
        if (pop.Scoped())
        {
            return Errno.EINVAL;
        }
        ResolvingPath rp = GetResolvingPath(creds, ref pop);
        try
        {
            while (true)
            {
                Errno err = MaybeBlockOnMountPromise(ctx, rp);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = rp.Mount().Fs.Impl().GetXattrAt(ctx, rp, opts, out value);
                if (err == Errno.NOERRNO || !rp.HandleError(ctx, err))
                {
                    return err;
                }
            }
        }
        finally
        {
            rp.Release(ctx);
        }
    }

    /// <summary>Sets an extended attribute of the file at pop.</summary>
    public Errno SetXattrAt(IContext ctx, Credentials creds, ref PathOperation pop, in SetXattrOptions opts)
    {
        if (pop.Scoped())
        {
            return Errno.EINVAL;
        }
        SetXattrOptions o = opts;
        return RunPathOp(ctx, creds, ref pop, 0, 0, false, ref o,
            static (IFilesystemImpl impl, IContext c, ResolvingPath rp, ref SetXattrOptions s) => impl.SetXattrAt(c, rp, s));
    }

    /// <summary>Removes an extended attribute of the file at pop.</summary>
    public Errno RemoveXattrAt(IContext ctx, Credentials creds, ref PathOperation pop, string name)
    {
        if (pop.Scoped())
        {
            return Errno.EINVAL;
        }
        return RunPathOp(ctx, creds, ref pop, 0, 0, false, ref name,
            static (IFilesystemImpl impl, IContext c, ResolvingPath rp, ref string n) => impl.RemoveXattrAt(c, rp, n));
    }

    /// <summary>Returns the POSIX ACL of the file at pop. No permission checks.</summary>
    public Errno GetPosixACLAt(IContext ctx, Credentials creds, ref PathOperation pop, ACLType t, out PosixACL? acl)
    {
        acl = null;
        if (pop.Scoped())
        {
            return Errno.EINVAL;
        }
        ResolvingPath rp = GetResolvingPath(creds, ref pop);
        try
        {
            while (true)
            {
                Errno err = MaybeBlockOnMountPromise(ctx, rp);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = rp.Mount().Fs.Impl().GetPosixACLAt(ctx, rp, t, out acl);
                if (err == Errno.NOERRNO || !rp.HandleError(ctx, err))
                {
                    return err;
                }
            }
        }
        finally
        {
            rp.Release(ctx);
        }
    }

    /// <summary>Sets the POSIX ACL of the file at pop. Returns the resulting ACL and mode.</summary>
    public Errno SetPosixACLAt(IContext ctx, Credentials creds, ref PathOperation pop, ACLType t, PosixACL? acl, bool clearSGID, out PosixACL? result, out FileMode mode)
    {
        result = null;
        mode = default;
        if (pop.Scoped())
        {
            return Errno.EINVAL;
        }
        ResolvingPath rp = GetResolvingPath(creds, ref pop);
        try
        {
            while (true)
            {
                Errno err = MaybeBlockOnMountPromise(ctx, rp);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = rp.Mount().Fs.Impl().SetPosixACLAt(ctx, rp, t, acl, clearSGID, out result, out mode);
                if (err == Errno.NOERRNO || !rp.HandleError(ctx, err))
                {
                    return err;
                }
            }
        }
        finally
        {
            rp.Release(ctx);
        }
    }

    /// <summary>Drains unused cached dentries from the filesystem containing pop.</summary>
    public Errno DrainDentryCache(IContext ctx, Credentials creds, ref PathOperation pop)
    {
        Errno err = GetDentryAt(ctx, creds, ref pop, default, out VirtualDentry vd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Filesystem fs = vd.Mount.Filesystem();
        fs.IncRef();
        vd.DecRef(ctx);
        try
        {
            return fs.Impl().DrainDentryCache(ctx);
        }
        finally
        {
            fs.DecRef(ctx);
        }
    }

    /// <summary>Syncs all filesystems (sync(2)). Returns the first error.</summary>
    public Errno SyncAllFilesystems(IContext ctx)
    {
        Errno retErr = Errno.NOERRNO;
        foreach (Filesystem fs in GetFilesystems())
        {
            Errno err = fs.Impl().Sync(ctx);
            if (err != Errno.NOERRNO && retErr == Errno.NOERRNO)
            {
                retErr = err;
            }
            fs.DecRef(ctx);
        }
        return retErr;
    }

    /// <summary>Returns every live Filesystem with a reference on each.</summary>
    public List<Filesystem> GetFilesystems()
    {
        var fss = new List<Filesystem>();
        lock (FilesystemsMu)
        {
            foreach (Filesystem fs in Filesystems.Keys)
            {
                if (fs.TryIncRef())
                {
                    fss.Add(fs);
                }
            }
        }
        return fss;
    }

    /// <summary>
    /// Creates the missing directories of currentPath, including the last
    /// component. Errors other than errnos are thrown with Go's message.
    /// </summary>
    public Errno MkdirAllAt(IContext ctx, string currentPath, VirtualDentry root, Credentials creds, ref MkdirOptions mkdirOpts, bool mustBeDir)
    {
        byte[] pathBytes = System.Text.Encoding.UTF8.GetBytes(currentPath);
        if (pathBytes.Length >= Linux.PATH_MAX)
        {
            return Errno.ENAMETOOLONG;
        }
        var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(pathBytes), FollowFinalSymlink = true };
        Errno err = StatAt(ctx, creds, ref pop, new StatOptions { Mask = Linux.STATX_TYPE }, out Statx stat);
        pop.FollowFinalSymlink = false;
        if (err == Errno.NOERRNO)
        {
            if (mustBeDir && ((stat.Mask & Linux.STATX_TYPE) == 0 || (stat.Mode & Linux.FileTypeMask) != Linux.ModeDirectory))
            {
                return Errno.ENOTDIR;
            }
            return Errno.NOERRNO;
        }
        if (err != Errno.ENOENT)
        {
            throw new VfsException($"stat failed for \"{currentPath}\" during directory creation: {err.Message()}", err);
        }
        string parent = currentPath.TrimEnd('/');
        int i = parent.LastIndexOf('/');
        if (i > 0)
        {
            err = MkdirAllAt(ctx, parent[..i], root, creds, ref mkdirOpts, true);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        err = MkdirAt(ctx, creds, ref pop, ref mkdirOpts);
        if (err != Errno.NOERRNO)
        {
            Errno statErr = StatAt(ctx, creds, ref pop, new StatOptions { Mask = Linux.STATX_TYPE }, out stat);
            if (statErr == Errno.NOERRNO && (stat.Mask & Linux.STATX_TYPE) != 0 && (stat.Mode & Linux.FileTypeMask) == Linux.ModeDirectory)
            {
                return Errno.NOERRNO;
            }
            throw new VfsException($"failed to create directory \"{currentPath}\": {err.Message()}", err);
        }
        return Errno.NOERRNO;
    }

    /// <summary>Creates the parents of target and a directory for the mount point at target.</summary>
    public void MakeSyntheticMountpoint(IContext ctx, string target, VirtualDentry root, Credentials creds)
    {
        var mkdirOpts = new MkdirOptions { Mode = new FileMode(0x1FF /* 0777 */), ForSyntheticMountpoint = true };
        try
        {
            Errno err = MkdirAllAt(ctx, GoPath.Clean(target[..(target.LastIndexOf('/') + 1)]), root, creds, ref mkdirOpts, true);
            if (err != Errno.NOERRNO)
            {
                throw new VfsException($"failed to create parent directory of mountpoint \"{target}\": {err.Message()}", err);
            }
        }
        catch (VfsException e) when (!e.Message.StartsWith("failed to create parent", StringComparison.Ordinal))
        {
            throw new VfsException($"failed to create parent directory of mountpoint \"{target}\": {e.Message}", e.Errno);
        }
        try
        {
            Errno err = MkdirAllAt(ctx, target, root, creds, ref mkdirOpts, false);
            if (err != Errno.NOERRNO)
            {
                throw new VfsException($"failed to create mountpoint \"{target}\": {err.Message()}", err);
            }
        }
        catch (VfsException e) when (!e.Message.StartsWith("failed to create mountpoint", StringComparison.Ordinal))
        {
            throw new VfsException($"failed to create mountpoint \"{target}\": {e.Message}", e.Errno);
        }
    }

    /// <summary>Hands the delayed references to the caller, who drops them outside mountMu.</summary>
    public List<IRefCounter> PopDelayedDecRefs()
    {
        var rcs = new List<IRefCounter>();
        foreach (var (rc, n) in _toDecRef)
        {
            for (int i = 0; i < n; i++)
            {
                rcs.Add(rc);
            }
        }
        _toDecRef.Clear();
        return rcs;
    }

    internal void DelayDecRef(IRefCounter rc)
    {
        ref int v = ref System.Runtime.InteropServices.CollectionsMarshal.GetValueRefOrAddDefault(_toDecRef, rc, out _);
        v++;
    }

    internal void LockMounts() => _mountMu.Enter();

    internal void UnlockMounts(IContext ctx)
    {
        if (_toDecRef.Count == 0)
        {
            _mountMu.Exit();
            return;
        }
        Dictionary<IRefCounter, int> toDecRef = _toDecRef;
        _toDecRef = [];
        _mountMu.Exit();
        foreach (var (rc, n) in toDecRef)
        {
            for (int i = 0; i < n; i++)
            {
                rc.DecRef(ctx);
            }
        }
    }

    /// <summary>The number of live file descriptions (Linux nr_files).</summary>
    public long NumFiles()
    {
        long n = Volatile.Read(ref _numFiles);
        return n > 0 ? n : 0;
    }

    internal void AddNumFiles(long d) => Interlocked.Add(ref _numFiles, d);
}

/// <summary>An error with Go's fmt.Errorf text that wraps an errno.</summary>
public sealed class VfsException(string message, Errno errno) : Exception(message)
{
    /// <summary>The wrapped errno.</summary>
    public Errno Errno { get; } = errno;
}
