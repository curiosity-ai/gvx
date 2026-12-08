// Port of dentry.open, openSocketByConnecting, openSpecialFile, and
// createAndOpenChildLocked from pkg/sentry/fsimpl/gofer/filesystem.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using FsmetricPkg = Gvx.Sentry.Fsmetric;
using HostPkg = Gvx.Sentry.Fsimpl.Host.Host;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Gofer;

internal sealed partial class Dentry
{
    // Log a rejected fifo open, and opens of unimplemented devices, once.
    private static int s_logRejectedFifoOpenOnce;
    private static int s_logUnimplementedCharDevOpenOnce;
    private static int s_logUnimplementedBlockDevOpenOnce;

    /// <summary>
    /// Opens the file (Go dentry.open). Preconditions: the caller holds no
    /// locks, since opening pipes may block indefinitely.
    /// </summary>
    public Errno Open(IContext ctx, ResolvingPath rp, OpenOptions opts, out FileDescription? vfd)
    {
        vfd = null;
        AccessTypes ats = VfsFns.AccessTypesForOpenFlags(opts);
        Inode i = Inode;

        uint ft = i.FileType();
        if (opts.FileExec && ft != Linux.S_IFREG && ft != Linux.S_IFLNK)
        {
            // Only regular files may be executed; reject before the open can
            // block, as fs/namei.c:may_open() does. Symlinks produce ELOOP below.
            return Errno.EACCES;
        }
        Errno err = CheckPermissions(rp.Credentials(), ats);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (ats.MayWrite())
        {
            // Reject writes to a file that is being executed, as Linux does
            // in may_open() and handle_truncate().
            err = i.WriteCount.CheckWrite();
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }

        Mount mnt = rp.Mount();
        bool trunc = (opts.Flags & Linux.O_TRUNC) != 0 && i.FileType() == Linux.S_IFREG;
        if (trunc)
        {
            err = mnt.CheckBeginWrite();
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            // Lock MetadataMu *while* we open a regular file with O_TRUNC,
            // because open(2) changes the file size on the server.
            i.MetadataMu.Enter();
        }
        try
        {
            switch (i.FileType())
            {
                case Linux.S_IFREG:
                    if (!Fs.Opts.RegularFilesUseSpecialFileFD)
                    {
                        // Exec opens need a readable handle even without read
                        // permission; the sentry must read the executable.
                        bool needReadHandle = ats.MayRead() || opts.FileExec;
                        err = EnsureSharedHandle(ctx, needReadHandle, ats.MayWrite(), trunc);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        err = RegularFileFD.New(mnt, this, opts.Flags, rp.Credentials(), out RegularFileFD? rfd);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        vfd = rfd!.Vfsfd;
                    }
                    break;
                case Linux.S_IFDIR:
                    {
                        // Can't open directories with O_CREAT.
                        if ((opts.Flags & Linux.O_CREAT) != 0)
                        {
                            return Errno.EISDIR;
                        }
                        // Can't open directories writably.
                        if ((ats & AccessTypes.MayWrite) != 0)
                        {
                            return Errno.EISDIR;
                        }
                        if ((opts.Flags & Linux.O_DIRECT) != 0)
                        {
                            return Errno.EINVAL;
                        }
                        if (!i.IsSynthetic())
                        {
                            err = EnsureSharedHandle(ctx, (ats & AccessTypes.MayRead) != 0, false, false);
                            if (err != Errno.NOERRNO)
                            {
                                return err;
                            }
                        }
                        var dfd = new DirectoryFD(i.Locks);
                        err = dfd.Vfsfd.Init(dfd, opts.Flags, rp.Credentials(), mnt, Vfsd, new FileDescriptionOptions());
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        if (i.ReadFD >= 0)
                        {
                            FsmetricPkg.GoferOpensHost.Increment();
                        }
                        else
                        {
                            FsmetricPkg.GoferOpens9P.Increment();
                        }
                        vfd = dfd.Vfsfd;
                        return Errno.NOERRNO;
                    }
                case Linux.S_IFLNK:
                    // Can't open symlinks without O_PATH, which the VFS handles.
                    return Errno.ELOOP;
                case Linux.S_IFSOCK:
                    if (i.IsSynthetic())
                    {
                        return Errno.ENXIO;
                    }
                    if (Fs.Iopts.OpenSocketsByConnecting)
                    {
                        return OpenSocketByConnecting(ctx, opts, out vfd);
                    }
                    break;
                case Linux.S_IFIFO:
                    if (i.IsSynthetic())
                    {
                        return i.Pipe!.Open(ctx, mnt, Vfsd, opts.Flags, i.Locks, out vfd);
                    }
                    if (Fs.Opts.DisableFifoOpen)
                    {
                        if (Interlocked.Exchange(ref s_logRejectedFifoOpenOnce, 1) == 0)
                        {
                            Log.Warningf($"Rejecting attempt to open fifo/pipe from host filesystem: {GoText.Quote(LoadName().Span)}. If you want to allow this, set flag --host-fifo=open");
                        }
                        return Errno.EPERM;
                    }
                    break;
                case Linux.S_IFCHR:
                    {
                        bool emulate = false;
                        VirtualFilesystem vfsObj = rp.VirtualFilesystem();
                        switch (Fs.Opts.CharDevicePolicy)
                        {
                            case CharDevicePolicy.EmulatedOnly:
                                if (!vfsObj.IsDeviceRegistered(DeviceKind.CharDevice, i.RdevMajor, i.RdevMinor))
                                {
                                    if (Interlocked.Exchange(ref s_logUnimplementedCharDevOpenOnce, 1) == 0)
                                    {
                                        Log.Warningf($"Opening character device {i.RdevMajor}:{i.RdevMinor} ({GoText.Quote(LoadName().Span)}), which the sentry does not implement; the open will fail with ENXIO. If you want to allow this device to be opened on the host instead, set flag --character-device-policy=prefer-emulated");
                                    }
                                }
                                emulate = true;
                                break;
                            case CharDevicePolicy.PreferEmulated:
                                emulate = vfsObj.IsDeviceRegistered(DeviceKind.CharDevice, i.RdevMajor, i.RdevMinor);
                                break;
                        }
                        if (emulate)
                        {
                            return vfsObj.OpenDeviceSpecialFile(ctx, mnt, Vfsd, DeviceKind.CharDevice, i.RdevMajor, i.RdevMinor, opts, out vfd);
                        }
                        break;
                    }
                case Linux.S_IFBLK:
                    // Unreachable: block devices are rejected at walk time and
                    // cannot be created. Never pass them through to the host;
                    // fail as a block device with no driver does.
                    if (Interlocked.Exchange(ref s_logUnimplementedBlockDevOpenOnce, 1) == 0)
                    {
                        Log.Warningf($"Opening block device {i.RdevMajor}:{i.RdevMinor} ({GoText.Quote(LoadName().Span)}), which the sentry does not implement; the open will fail with ENXIO.");
                    }
                    return Errno.ENXIO;
            }

            if (vfd is null)
            {
                err = OpenSpecialFile(ctx, mnt, opts, out vfd);
                if (err != Errno.NOERRNO)
                {
                    vfd = null;
                    return err;
                }
            }

            if (trunc)
            {
                // Update the size in memory even if metadata is not
                // authoritative, because the mappings have to be updated.
                // MetadataMu is held.
                i.UpdateSizeLocked(0);
                if (i.CachedMetadataAuthoritative())
                {
                    TouchCMtimeLocked();
                }
            }
            return Errno.NOERRNO;
        }
        finally
        {
            if (trunc)
            {
                i.MetadataMu.Exit();
                mnt.EndWrite();
            }
        }
    }

    private Errno OpenSocketByConnecting(IContext ctx, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        FsmetricPkg.GoferOpensByConnecting.Increment();
        if ((opts.Flags & Linux.O_DIRECT) != 0)
        {
            return Errno.EINVAL;
        }
        // Socket type 0 means "do not care about the socket type".
        Fs.RenameMu.RLock();
        Errno err;
        int sockFD;
        try
        {
            err = Connect(ctx, 0, out sockFD);
        }
        finally
        {
            Fs.RenameMu.RUnlock();
        }
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Mount? hostMount = KernelT.KernelFromContext(ctx)?.HostMount();
        err = HostPkg.NewFD(ctx, hostMount!, sockFD, new Host.NewFDOptions { HaveFlags = true, Flags = opts.Flags }, out fd);
        if (err != Errno.NOERRNO)
        {
            Gvx.Interop.Posix.Close(sockFD);
            return err;
        }
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Opens a special file with its own handle (Go openSpecialFile).
    /// Preconditions: !synthetic; no locks are held if this is a pipe.
    /// </summary>
    private Errno OpenSpecialFile(IContext ctx, Mount mnt, OpenOptions opts, out FileDescription? vfd)
    {
        vfd = null;
        AccessTypes ats = VfsFns.AccessTypesForOpenFlags(opts);
        if ((opts.Flags & Linux.O_DIRECT) != 0 && !Inode.IsRegularFile())
        {
            return Errno.EINVAL;
        }
        // The server is assumed to insert O_NONBLOCK in the open flags of all
        // named pipes, as all existing gofers do. This makes named pipe opens
        // racy; see Go.
        bool isBlockingOpenOfNamedPipe = Inode.FileType() == Linux.S_IFIFO && (opts.Flags & Linux.O_NONBLOCK) == 0;
        // Exec opens need a readable handle even without read permission.
        bool needReadHandle = ats.MayRead() || opts.FileExec;
        Handle h;
        while (true)
        {
            Errno err = OpenHandle(ctx, needReadHandle, ats.MayWrite(), (opts.Flags & Linux.O_TRUNC) != 0, out h);
            if (err != Errno.NOERRNO)
            {
                if (isBlockingOpenOfNamedPipe && ats == AccessTypes.MayWrite && err == Errno.ENXIO)
                {
                    // An O_WRONLY|O_NONBLOCK open of a named pipe fails with
                    // ENXIO when an O_WRONLY open would block for lack of readers.
                    err = HostNamedPipe.SleepBetweenNamedPipeOpenChecks(ctx);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    continue;
                }
                return err;
            }
            break;
        }
        if (isBlockingOpenOfNamedPipe && ats == AccessTypes.MayRead && h.Fd >= 0)
        {
            Errno err = HostNamedPipe.BlockUntilNonblockingPipeHasWriter(ctx, h.Fd);
            if (err != Errno.NOERRNO)
            {
                h.Close(ctx);
                return err;
            }
        }
        Errno nerr = SpecialFileFD.New(h, mnt, this, opts.Flags, Auth.CredentialsFromContext(ctx), out SpecialFileFD? fd);
        if (nerr != Errno.NOERRNO)
        {
            h.Close(ctx);
            return nerr;
        }
        vfd = fd!.Vfsfd;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Creates and opens a child (Go createAndOpenChildLocked).
    /// Preconditions: Fs.RenameMu is locked; OpMu is locked for writing; !synthetic.
    /// </summary>
    public Errno CreateAndOpenChildLocked(IContext ctx, ResolvingPath rp, OpenOptions opts, ref DropList? ds, out FileDescription? vfd)
    {
        vfd = null;
        Errno err = CheckPermissions(rp.Credentials(), AccessTypes.MayWrite);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (IsDeleted())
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
            Credentials creds = rp.Credentials();
            var name = new ByteString(rp.Component);
            // If the parent is a setgid directory, use the parent's GID
            // rather than the caller's.
            KGID kgid = creds.FilesystemKGID;
            if ((Inode.Mode & Linux.S_ISGID) != 0)
            {
                kgid = new KGID(Inode.Gid);
            }

            err = Inode.OpenCreate(ctx, name, opts.Flags & Linux.O_ACCMODE, opts.Mode, creds.FilesystemKUID, kgid, true, this, out Dentry? childOut, out Handle h);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            Dentry child = childOut!;

            // Incorporate the handle opened by the create.
            bool useRegularFileFD = child.Inode.FileType() == Linux.S_IFREG && !Fs.Opts.RegularFilesUseSpecialFileFD;
            if (useRegularFileFD)
            {
                bool readable = false;
                bool writable = false;
                child.Inode.HandleMu.Lock();
                if (VfsFns.MayReadFileWithOpenFlags(opts.Flags))
                {
                    readable = true;
                    if (h.Fd != -1)
                    {
                        child.Inode.ReadFD = h.Fd;
                        child.Inode.MmapFD = h.Fd;
                        child.Inode.MmapFile.SetFD(h.Fd);
                    }
                }
                if (VfsFns.MayWriteFileWithOpenFlags(opts.Flags))
                {
                    writable = true;
                    child.Inode.WriteFD = h.Fd;
                }
                child.Inode.UpdateHandles(ctx, h, readable, writable);
                child.Inode.HandleMu.Unlock();
            }
            // Insert the dentry into the tree. OpMu is held for writing, so
            // there can not be a cached child with this name.
            lock (ChildrenMu)
            {
                CacheNewChildLocked(child, name);
                DropList.AppendNewChild(ref ds, this, child);
                if (Inode.CachedMetadataAuthoritative())
                {
                    TouchCMtime();
                    ClearDirentsLocked();
                }
            }

            // Finally, construct a file description for the created file.
            FileDescription childVFSFD;
            if (useRegularFileFD)
            {
                err = RegularFileFD.New(mnt, child, opts.Flags, creds, out RegularFileFD? fd);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                childVFSFD = fd!.Vfsfd;
            }
            else
            {
                err = SpecialFileFD.New(h, mnt, child, opts.Flags, creds, out SpecialFileFD? fd);
                if (err != Errno.NOERRNO)
                {
                    h.Close(ctx);
                    return err;
                }
                childVFSFD = fd!.Vfsfd;
            }
            Inode.Watches.Notify(WithCheckCachingList(ctx, ref ds), name, Linux.IN_CREATE, 0, EventType.PathEvent, false);
            childVFSFD.SetCreated();
            vfd = childVFSFD;
            return Errno.NOERRNO;
        }
        finally
        {
            mnt.EndWrite();
        }
    }

    /// <summary>
    /// Connects to the socket file (Go dentry.connect).
    /// Preconditions: !synthetic; Fs.RenameMu is locked.
    /// </summary>
    public Errno Connect(IContext ctx, uint sockType, out int sockFD)
    {
        Credentials? creds = Auth.CredentialsOrNilFromContext(ctx);
        // The host reports these IDs as the client's SO_PEERCRED, which Linux
        // derives from the effective (not filesystem) IDs.
        uint euid = Gvx.Lisafs.Lisafs.NoUID;
        uint egid = Gvx.Lisafs.Lisafs.NoGID;
        uint[] groups = [];
        if (creds is not null)
        {
            euid = creds.EffectiveKUID.Value;
            egid = creds.EffectiveKGID.Value;
            groups = new uint[creds.ExtraKGIDs.Length];
            for (int k = 0; k < groups.Length; k++)
            {
                groups[k] = creds.ExtraKGIDs[k].Value;
            }
        }
        return Inode.ConnectImpl(ctx, sockType, euid, egid, groups, this, out sockFD);
    }
}
