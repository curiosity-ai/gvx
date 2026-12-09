// Port of pkg/sentry/fsimpl/overlay/regular_file.go, io_xplat.go, and the
// open and setstat helpers of filesystem.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using BlockdevPkg = Gvx.Sentry.Blockdev.Blockdev;
using BlockdevOp = Gvx.Sentry.Blockdev.Op;
using FileMode = Gvx.Abi.FileMode;
using VfsFns = Gvx.Sentry.Vfs.Vfs;
using SyncLock = System.Threading.Lock;

namespace Gvx.Sentry.Fsimpl.Overlay;

internal sealed partial class Dentry
{
    // May release RenameMu while copying data (see CopyUpForWriteLocked).
    // RenameMu is locked for reading; the caller holds a reference.
    public Errno EnsureOpenableLocked(IContext ctx, ResolvingPath rp, in OpenOptions opts)
    {
        AccessTypes ats = VfsFns.AccessTypesForOpenFlags(opts);
        Errno err = CheckPermissions(rp.Credentials(), ats);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (IsDir())
        {
            if (ats.MayWrite())
            {
                return Errno.EISDIR;
            }
            if ((opts.Flags & Linux.O_CREAT) != 0)
            {
                return Errno.EISDIR;
            }
            if ((opts.Flags & Linux.O_DIRECT) != 0)
            {
                return Errno.EINVAL;
            }
            return Errno.NOERRNO;
        }
        if (!ats.MayWrite())
        {
            return Errno.NOERRNO;
        }
        // Reject writes to an executing file, as Linux's may_open() and
        // handle_truncate(), before copy-up creates an upper file with no
        // write count.
        err = WriteCountObj.CheckWrite();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!IsCopiedUp() && !CanBeCopiedUp())
        {
            return Errno.EPERM;
        }
        if (new FileMode((ushort)Mode).IsSpecialFile())
        {
            return Errno.NOERRNO;
        }

        // Copy up.
        Mount mnt = rp.Mount();
        err = mnt.CheckBeginWrite();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = (opts.Flags & Linux.O_TRUNC) != 0 ? CopyUpForTruncateLocked(ctx) : CopyUpForWriteLocked(ctx);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return ScratchClearPrivsOnWriteOpen(ctx, rp.Credentials());
        }
        finally
        {
            mnt.EndWrite();
        }
    }

    // Opens the dentry. Writable opens of non-special files require that it
    // was copied up (Go openCopiedUp).
    public Errno OpenCopiedUp(IContext ctx, ResolvingPath rp, in OpenOptions opts, out FileDescription? result)
    {
        result = null;
        Mount mnt = rp.Mount();
        // Directory FDs open the layers when they read entries.
        uint ftype = Mode & Linux.S_IFMT;
        if (ftype == Linux.S_IFDIR)
        {
            var dfd = new DirectoryFD(this);
            Errno derr = dfd.Vfsfd.Init(dfd, opts.Flags, rp.Credentials(), mnt, Vfsd, new FileDescriptionOptions { UseDentryMetadata = true });
            if (derr != Errno.NOERRNO)
            {
                return derr;
            }
            result = dfd.Vfsfd;
            return Errno.NOERRNO;
        }

        VirtualDentry layerVD = TopLayer(out bool isUpper);
        var pop = new PathOperation { Root = layerVD, Start = layerVD };
        OpenOptions lopts = opts;
        Errno err = rp.VirtualFilesystem().OpenAt(ctx, Fs.Creds, ref pop, ref lopts, out FileDescription? layerFD);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (ftype != Linux.S_IFREG)
        {
            result = layerFD;
            return Errno.NOERRNO;
        }
        return Fs.InitRegularFileFD(ctx, rp, mnt, this, isUpper, layerFD!, layerFD!.StatusFlags(), layerFD.Options(), out result);
    }

    // RenameMu is held for reading; the caller holds a reference.
    public Errno SetStatLocked(IContext ctx, ResolvingPath rp, SetStatOptions opts)
    {
        Errno err = CheckSetStat(ctx, rp.Credentials(), ref opts);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (opts.NeedWritePerm)
        {
            // truncate(2), unlike ftruncate(2), gets write access, so it fails
            // with ETXTBSY on an executing file (fs/open.c:do_sys_truncate()).
            err = WriteCountObj.CheckWrite();
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        Mount mnt = rp.Mount();
        err = mnt.CheckBeginWrite();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if (!IsCopiedUp() && IsNoopChown(opts))
            {
                return Errno.NOERRNO;
            }
            err = CopyUpForWriteLocked(ctx);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            // CopyMu serializes attribute changes.
            CopyMu.Lock();
            try
            {
                VirtualFilesystem vfsObj = Fs.Vfsfs.VirtualFilesystem();
                var upperPop = new PathOperation { Root = UpperVD, Start = UpperVD };
                err = vfsObj.SetStatAt(ctx, Fs.Creds, ref upperPop, opts);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                // Changing owners or truncating may clear setid bits.
                bool hadSetid = (Mode & (Linux.S_ISUID | Linux.S_ISGID)) != 0;
                bool setsMode = (opts.Stat.Mask & Linux.STATX_MODE) != 0;
                bool mayClearSetid = (opts.Stat.Mask & (Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_SIZE)) != 0;
                if ((hadSetid || setsMode) && mayClearSetid)
                {
                    upperPop = new PathOperation { Root = UpperVD, Start = UpperVD };
                    err = vfsObj.StatAt(ctx, Fs.Creds, ref upperPop, new StatOptions { Mask = Linux.STATX_MODE }, out Statx stat);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    opts.Stat.Mode = stat.Mode;
                    opts.Stat.Mask |= Linux.STATX_MODE;
                }
                UpdateAfterSetStatLocked(ref opts);
                return Errno.NOERRNO;
            }
            finally
            {
                CopyMu.Unlock();
            }
        }
        finally
        {
            mnt.EndWrite();
        }
    }

    // memmap.Mappable.

    /// <inheritdoc/>
    public Errno AddMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
        lock (MapsMu)
        {
            Errno err = WrappedMappable!.AddMapping(ctx, ms, ar, offset, writable);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (!IsCopiedUp())
            {
                LowerMappings.AddMapping(ms, ar, offset, writable);
            }
            return Errno.NOERRNO;
        }
    }

    /// <inheritdoc/>
    public void RemoveMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
        lock (MapsMu)
        {
            WrappedMappable!.RemoveMapping(ctx, ms, ar, offset, writable);
            if (!IsCopiedUp())
            {
                LowerMappings.RemoveMapping(ms, ar, offset, writable);
            }
        }
    }

    /// <inheritdoc/>
    public Errno CopyMapping(IContext ctx, IMappingSpace ms, AddrRange srcAR, AddrRange dstAR, ulong offset, bool writable)
    {
        lock (MapsMu)
        {
            Errno err = WrappedMappable!.CopyMapping(ctx, ms, srcAR, dstAR, offset, writable);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (!IsCopiedUp())
            {
                LowerMappings.AddMapping(ms, dstAR, offset, writable);
            }
            return Errno.NOERRNO;
        }
    }

    /// <inheritdoc/>
    public Errno Translate(IContext ctx, MappableRange required, MappableRange optional, AccessType at, out Translation[] ts, out bool busError)
    {
        DataMu.RLock();
        try
        {
            return WrappedMappable!.Translate(ctx, required, optional, at, out ts, out busError);
        }
        finally
        {
            DataMu.RUnlock();
        }
    }

    /// <inheritdoc/>
    public bool MayUseHugepages() => false; // Go embeds memmap.MappableNoHugepages.

    /// <inheritdoc/>
    public Errno InvalidateUnsavable(IContext ctx)
    {
        lock (MapsMu)
        {
            return WrappedMappable!.InvalidateUnsavable(ctx);
        }
    }
}

internal sealed partial class Filesystem
{
    // Builds a regular file description, accounting upper layer I/O to the
    // block device when needed (Go initRegularFileFD).
    public Errno InitRegularFileFD(IContext ctx, ResolvingPath rp, Mount mnt, Dentry d, bool copiedUp, FileDescription layerFD, uint layerFlags, FileDescriptionOptions layerFDOpts, out FileDescription? result)
    {
        result = null;
        RegularFileFD fd = ShouldAccountUpperTmpfsIO() ? new IORegularFileFD(d, copiedUp, layerFD, layerFlags) : new RegularFileFD(d, copiedUp, layerFD, layerFlags);
        Errno err = fd.Vfsfd.Init(fd, layerFlags, rp.Credentials(), mnt, d.Vfsd, layerFDOpts);
        if (err != Errno.NOERRNO)
        {
            layerFD.DecRef(ctx);
            return err;
        }
        result = fd.Vfsfd;
        return Errno.NOERRNO;
    }
}

/// <summary>An overlay regular file description (Go overlay.regularFileFD).</summary>
internal partial class RegularFileFD(Dentry d, bool copiedUp, FileDescription cachedFD, uint cachedFlags) : OverlayFD(d)
{
    protected readonly SyncLock Mu = new();

    // Whether CachedFD is the upper file. Protected by Mu.
    protected bool CopiedUpFD = copiedUp;

    // The lower file until CopiedUpFD, then the upper file. Protected by Mu.
    protected FileDescription? CachedFD = cachedFD;

    // The last known CachedFD.StatusFlags(). Protected by Mu.
    private uint _cachedFlags = cachedFlags;

    // Returns the current layer FD with a reference (Go getCurrentFD).
    protected Errno GetCurrentFD(IContext ctx, out FileDescription? fd)
    {
        lock (Mu)
        {
            Errno err = CurrentFDLocked(ctx, out fd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            fd!.IncRef();
            return Errno.NOERRNO;
        }
    }

    // Mu is held.
    protected Errno CurrentFDLocked(IContext ctx, out FileDescription? result)
    {
        result = null;
        Dentry d = Dentry();
        uint statusFlags = Vfsfd.StatusFlags();
        if (!CopiedUpFD && d.IsCopiedUp())
        {
            // Switch to the copied-up file.
            VirtualDentry upperVD = d.TopLayer();
            var pop = new PathOperation { Root = upperVD, Start = upperVD };
            var opts = new OpenOptions { Flags = statusFlags };
            Errno err = Filesystem().Vfsfs.VirtualFilesystem().OpenAt(ctx, d.Fs.Creds, ref pop, ref opts, out FileDescription? upperFD);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            Errno oldOffErr = CachedFD!.Seek(ctx, 0, Linux.SEEK_CUR, out long oldOff);
            if (oldOffErr == Errno.NOERRNO)
            {
                err = upperFD!.Seek(ctx, oldOff, Linux.SEEK_SET, out _);
                if (err != Errno.NOERRNO)
                {
                    upperFD.DecRef(ctx);
                    return err;
                }
            }
            CachedFD.DecRef(ctx);
            CopiedUpFD = true;
            CachedFD = upperFD;
            _cachedFlags = statusFlags;
        }
        else if (_cachedFlags != statusFlags)
        {
            Errno err = CachedFD!.SetStatusFlags(ctx, d.Fs.Creds, statusFlags);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            _cachedFlags = statusFlags;
        }
        result = CachedFD;
        return Errno.NOERRNO;
    }

    public override void Release(IContext ctx)
    {
        // Release owns the cache after the last reference.
        CachedFD!.DecRef(ctx);
        CachedFD = null;
    }

    public override Errno OnClose(IContext ctx)
    {
        // Linux v6.18 flushes the selected underlying file. Use CachedFD
        // without switching layers: a lower CachedFD never wrote the upper
        // file.
        FileDescription wrappedFD;
        lock (Mu)
        {
            uint statusFlags = Vfsfd.StatusFlags();
            if (_cachedFlags != statusFlags)
            {
                Errno err = CachedFD!.SetStatusFlags(ctx, Filesystem().Creds, statusFlags);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                _cachedFlags = statusFlags;
            }
            wrappedFD = CachedFD!;
            // A copy-up may drop the cache's reference once Mu is unlocked.
            wrappedFD.IncRef();
        }
        try
        {
            return wrappedFD.OnClose(ctx);
        }
        finally
        {
            wrappedFD.DecRef(ctx);
        }
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        uint layerMask = opts.Mask & ~Fsimpl.Overlay.Dentry.StatInternalMask;
        if (layerMask != 0)
        {
            Errno err = GetCurrentFD(ctx, out FileDescription? wrappedFD);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = wrappedFD!.Stat(ctx, new StatOptions { Mask = layerMask, Sync = opts.Sync }, out stat);
            wrappedFD.DecRef(ctx);
            if (err != Errno.NOERRNO)
            {
                stat = default;
                return err;
            }
            // The layer's STATX_ATTR_MOUNT_ROOT is about the layer mount;
            // FileDescription.Stat sets it for this description.
            stat.Attributes &= ~(ulong)Linux.STATX_ATTR_MOUNT_ROOT;
            stat.AttributesMask &= ~(ulong)Linux.STATX_ATTR_MOUNT_ROOT;
        }
        Dentry().StatInternalTo(ref stat);
        return Errno.NOERRNO;
    }

    public override Errno Allocate(IContext ctx, ulong mode, ulong offset, ulong length)
    {
        Errno err = GetCurrentFD(ctx, out FileDescription? wrappedFD);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return wrappedFD!.Allocate(ctx, mode, offset, length);
        }
        finally
        {
            wrappedFD!.DecRef(ctx);
        }
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts)
    {
        Dentry d = Dentry();
        Errno err = d.CheckSetStat(ctx, Auth.CredentialsFromContext(ctx), ref opts);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Mount mnt = Vfsfd.Mount();
        err = mnt.CheckBeginWrite();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            // CopiedUp is never cleared, so this check needs no locks.
            if (!d.IsCopiedUp())
            {
                if (d.IsNoopChown(opts))
                {
                    return Errno.NOERRNO;
                }
                d.Fs.RenameMu.RLock();
                err = d.CopyUpForWriteLocked(ctx);
                d.Fs.RenameMu.RUnlock();
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            err = GetCurrentFD(ctx, out FileDescription? wrappedFD);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                // CopyMu serializes attribute changes.
                d.CopyMu.Lock();
                try
                {
                    err = wrappedFD!.SetStat(d.ScratchUpperCtx(ctx), opts);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    // Changing owners or truncating may clear setid bits.
                    if ((opts.Stat.Mask & (Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_SIZE)) != 0)
                    {
                        err = wrappedFD.Stat(ctx, new StatOptions { Mask = Linux.STATX_MODE }, out Statx stat);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        opts.Stat.Mode = stat.Mode;
                        opts.Stat.Mask |= Linux.STATX_MODE;
                    }
                    d.UpdateAfterSetStatLocked(ref opts);
                    return Errno.NOERRNO;
                }
                finally
                {
                    d.CopyMu.Unlock();
                }
            }
            finally
            {
                wrappedFD!.DecRef(ctx);
            }
        }
        finally
        {
            mnt.EndWrite();
        }
    }

    public override Errno StatFS(IContext ctx, out Statfs statfs) => Filesystem().StatFS(ctx, out statfs);

    public override EventMask Readiness(EventMask mask)
    {
        IContext ctx = Context.Background();
        Errno err = GetCurrentFD(ctx, out FileDescription? wrappedFD);
        if (err != Errno.NOERRNO)
        {
            // Readiness cannot fail; use CachedFD, as VFS1 did (b/171089913).
            Log.Warningf($"overlay.regularFileFD.Readiness: currentFDLocked failed: {err.Message()}");
            lock (Mu)
            {
                wrappedFD = CachedFD!;
                wrappedFD.IncRef();
            }
        }
        try
        {
            return wrappedFD!.Readiness(mask);
        }
        finally
        {
            wrappedFD!.DecRef(ctx);
        }
    }

    public override Errno EventRegister(Entry e)
    {
        lock (Mu)
        {
            Errno err = CurrentFDLocked(Context.Background(), out FileDescription? wrappedFD);
            if (err != Errno.NOERRNO)
            {
                Log.Warningf($"overlay.regularFileFD.EventRegister: currentFDLocked failed: {err.Message()}");
                wrappedFD = CachedFD;
            }
            return wrappedFD!.EventRegister(e);
        }
    }

    public override void EventUnregister(Entry e)
    {
        lock (Mu)
        {
            CachedFD!.EventUnregister(e);
        }
    }

    public override bool Epollable()
    {
        lock (Mu)
        {
            Errno err = CurrentFDLocked(Context.Background(), out FileDescription? wrappedFD);
            if (err != Errno.NOERRNO)
            {
                Log.Warningf($"overlay.regularFileFD.Epollable: currentFDLocked failed: {err.Message()}");
                wrappedFD = CachedFD;
            }
            return wrappedFD!.Epollable();
        }
    }

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        Errno err = GetCurrentFD(ctx, out FileDescription? wrappedFD);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return wrappedFD!.PRead(ctx, dst, offset, opts, out n);
        }
        finally
        {
            wrappedFD!.DecRef(ctx);
        }
    }

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        n = 0;
        // Mu serializes the file offset.
        lock (Mu)
        {
            Errno err = CurrentFDLocked(ctx, out FileDescription? wrappedFD);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return wrappedFD!.Read(ctx, dst, opts, out n);
        }
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = 0;
        Errno err = GetCurrentFD(ctx, out FileDescription? wrappedFD);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = wrappedFD!.PWrite(ctx, src, offset, opts, out n);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return UpdateSetUserGroupIDs(ctx, wrappedFD, n);
        }
        finally
        {
            wrappedFD!.DecRef(ctx);
        }
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        n = 0;
        // Mu serializes the file offset.
        lock (Mu)
        {
            Errno err = CurrentFDLocked(ctx, out FileDescription? wrappedFD);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = wrappedFD!.Write(ctx, src, opts, out n);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return UpdateSetUserGroupIDs(ctx, wrappedFD, n);
        }
    }

    // Writing can clear setid bits; refresh the mode when it might have.
    private Errno UpdateSetUserGroupIDs(IContext ctx, FileDescription wrappedFD, long written)
    {
        Dentry d = Dentry();
        if (written == 0 || (d.Mode & (Linux.S_ISUID | Linux.S_ISGID)) == 0)
        {
            return Errno.NOERRNO;
        }
        Errno err = wrappedFD.Stat(ctx, new StatOptions { Mask = Linux.STATX_MODE }, out Statx stat);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        d.CopyMu.Lock();
        d.Mode = stat.Mode;
        d.CopyMu.Unlock();
        return Errno.NOERRNO;
    }

    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        result = 0;
        // Mu serializes the file offset.
        lock (Mu)
        {
            Errno err = CurrentFDLocked(ctx, out FileDescription? wrappedFD);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return wrappedFD!.Seek(ctx, offset, whence, out result);
        }
    }

    public override Errno Sync(IContext ctx, SyncOptions opts)
    {
        FileDescription wrappedFD;
        lock (Mu)
        {
            if (!Dentry().IsCopiedUp())
            {
                return Errno.NOERRNO;
            }
            Errno err = CurrentFDLocked(ctx, out FileDescription? fd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            wrappedFD = fd!;
            wrappedFD.IncRef();
        }
        try
        {
            return opts.DataOnly ? wrappedFD.SyncData(ctx) : wrappedFD.Sync(ctx);
        }
        finally
        {
            wrappedFD.DecRef(ctx);
        }
    }

    public override Errno Ioctl(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result)
    {
        result = 0;
        Errno err = GetCurrentFD(ctx, out FileDescription? wrappedFD);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return wrappedFD!.Ioctl(ctx, uio, sysno, args, out result);
        }
        finally
        {
            wrappedFD!.DecRef(ctx);
        }
    }

    public override Errno ConfigureMMap(IContext ctx, MMapOpts opts)
    {
        Errno err = EnsureMappable(ctx, opts);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return VfsFns.GenericConfigureMMap(Vfsfd, Dentry(), opts);
    }

    // Ensures that the dentry has a Mappable for the top layer.
    private Errno EnsureMappable(IContext ctx, MMapOpts opts)
    {
        Dentry d = Dentry();
        // Fast path.
        if (Volatile.Read(ref d.IsMappableFlag) != 0)
        {
            return Errno.NOERRNO;
        }
        // Only regular files may be mapped; others, such as /dev/zero, may
        // behave unpredictably.
        if ((d.Mode & Linux.S_IFMT) != Linux.S_IFREG)
        {
            return Errno.ENODEV;
        }
        lock (Mu)
        {
            d.CopyMu.RLock();
            try
            {
                if (Volatile.Read(ref d.IsMappableFlag) != 0)
                {
                    return Errno.NOERRNO;
                }
                Errno err = CurrentFDLocked(ctx, out FileDescription? wrappedFD);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = wrappedFD!.ConfigureMMap(ctx, opts);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (opts.MappingIdentity is not null)
                {
                    opts.MappingIdentity.DecRef(ctx);
                    opts.MappingIdentity = null;
                }
                // Use this Mappable for every mapping of the layer, unless
                // another call won.
                lock (d.MapsMu)
                {
                    d.DataMu.Lock();
                    if (d.WrappedMappable is null)
                    {
                        d.WrappedMappable = opts.Mappable;
                        Volatile.Write(ref d.IsMappableFlag, 1);
                    }
                    d.DataMu.Unlock();
                }
                return Errno.NOERRNO;
            }
            finally
            {
                d.CopyMu.RUnlock();
            }
        }
    }
}

/// <summary>
/// A regular file description that charges upper layer reads and writes of
/// a block-backed rootfs overlay to its device (Go ioRegularFileFD).
/// </summary>
internal sealed partial class IORegularFileFD(Dentry d, bool copiedUp, FileDescription cachedFD, uint cachedFlags) : RegularFileFD(d, copiedUp, cachedFD, cachedFlags)
{
    private void AccountIO(IContext ctx, BlockdevOp op, ulong n)
    {
        Filesystem fs = Filesystem();
        BlockdevPkg.AccountIO(ctx, fs.Vfsfs.VirtualFilesystem(), fs.DirDevMajor, fs.DirDevMinor, op, n, 1);
    }

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        FileDescription wrappedFD;
        bool fromUpper;
        lock (Mu)
        {
            Errno err = CurrentFDLocked(ctx, out FileDescription? fd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            fromUpper = CopiedUpFD;
            wrappedFD = fd!;
            wrappedFD.IncRef();
        }
        try
        {
            Errno err = wrappedFD.PRead(ctx, dst, offset, opts, out n);
            if (n > 0 && fromUpper)
            {
                AccountIO(ctx, BlockdevOp.Read, (ulong)n);
            }
            return err;
        }
        finally
        {
            wrappedFD.DecRef(ctx);
        }
    }

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        n = 0;
        lock (Mu)
        {
            Errno err = CurrentFDLocked(ctx, out FileDescription? wrappedFD);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            bool fromUpper = CopiedUpFD;
            err = wrappedFD!.Read(ctx, dst, opts, out n);
            if (n > 0 && fromUpper)
            {
                AccountIO(ctx, BlockdevOp.Read, (ulong)n);
            }
            return err;
        }
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        Errno err = base.PWrite(ctx, src, offset, opts, out n);
        if (n > 0)
        {
            AccountIO(ctx, BlockdevOp.Write, (ulong)n);
        }
        return err;
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        Errno err = base.Write(ctx, src, opts, out n);
        if (n > 0)
        {
            AccountIO(ctx, BlockdevOp.Write, (ulong)n);
        }
        return err;
    }
}
