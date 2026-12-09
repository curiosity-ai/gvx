// Port of pkg/sentry/vfs/file_description.go, file_description_refs.go,
// lock.go, and write_count.go (FileDescription methods).

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Arch;
using LockType = Gvx.Sentry.Fsimpl.LockType;
using Locks = Gvx.Sentry.Fsimpl.Locks;
using Lock = System.Threading.Lock;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Memmap;
using Gvx.Segment;
using Gvx.Usermem;
using Gvx.Waiter;
using FileLock = Gvx.Sentry.Fsimpl.Lock;
using FileMode = Gvx.Abi.FileMode;

namespace Gvx.Sentry.Vfs;

/// <summary>Options for FileDescription.Init (Go FileDescriptionOptions).</summary>
public struct FileDescriptionOptions
{
    public bool AllowDirectIO;
    public bool DenyPRead;
    public bool DenyPWrite;
    public bool UseDentryMetadata;
    public bool DenySpliceIn;
    public bool SpecialFile;
}

/// <summary>Options for FileDescriptionImpl.Sync (Go SyncOptions).</summary>
public struct SyncOptions
{
    public bool DataOnly;
}

/// <summary>A directory entry (Go vfs.Dirent).</summary>
public struct Dirent
{
    public ByteString Name;
    public byte Type;
    public ulong Ino;
    public long NextOff;
}

/// <summary>Receives directory entries (Go IterDirentsCallback).</summary>
public interface IIterDirentsCallback
{
    Errno Handle(Dirent dirent);
}

/// <summary>An IIterDirentsCallback over a delegate (Go IterDirentsCallbackFunc).</summary>
public sealed class IterDirentsCallbackFunc(Func<Dirent, Errno> f) : IIterDirentsCallback
{
    public Errno Handle(Dirent dirent) => f(dirent);
}

/// <summary>Registers waitables for SIGIO delivery (Go FileAsync).</summary>
public interface IFileAsync
{
    Errno Register(IWaitable w);

    void Unregister(IWaitable w);
}

/// <summary>
/// The architecture-neutral form of linux.EpollEvent. The ABI layout
/// differs between amd64 and arm64; system call code converts.
/// </summary>
public struct EpollEvent
{
    public uint Events;
    public int Data0;
    public int Data1;
}

/// <summary>
/// An open file description (Go vfs.FileDescription). Implementations own
/// one and call Init with themselves as the implementation.
/// </summary>
public sealed partial class FileDescription : IRefCounter, ICheckedObject, IWaitable, IMappingIdentity
{
    private AtomicRefCount _refs;

    private Credentials _creds = null!;

    private readonly Lock _flagsMu = new();
    private uint _statusFlags;
    private uint _fmodeFlags;
    private IFileAsync? _asyncHandler;

    internal readonly Lock EpollMu = new();
    internal Dictionary<EpollInterest, byte>? Epolls;

    private VirtualDentry _vd;
    private FileDescriptionOptions _opts;
    private int _usedLockBSD;
    private FileDescriptionImpl _impl = null!;

    /// <summary>The creation flags that do not persist in status flags.</summary>
    public const uint FileCreationFlags = Linux.O_CREAT | Linux.O_EXCL | Linux.O_NOCTTY | Linux.O_TRUNC;

    /// <summary>Marks the file as created by the open that returned it.</summary>
    public void SetCreated() => _fmodeFlags |= Linux.FMODE_CREATED;

    /// <summary>Reports whether the open that returned the file created it.</summary>
    public bool IsCreated() => (_fmodeFlags & Linux.FMODE_CREATED) != 0;

    /// <summary>
    /// Initializes fd with one reference. Takes references on mnt and d.
    /// Fails with EROFS if a writable open meets a read-only mount.
    /// </summary>
    public Errno Init(FileDescriptionImpl impl, uint flags, Credentials creds, Mount mnt, Dentry d, in FileDescriptionOptions opts)
    {
        if (Vfs.MayWriteFileWithOpenFlags(flags))
        {
            if (!opts.SpecialFile)
            {
                Errno err = mnt.CheckBeginWrite();
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            _fmodeFlags |= Linux.FMODE_WRITE;
        }
        if (Vfs.MayReadFileWithOpenFlags(flags))
        {
            _fmodeFlags |= Linux.FMODE_READ;
        }
        _refs.InitRefs(this);
        _creds = creds;
        _statusFlags = flags & ~FileCreationFlags;
        _vd = new VirtualDentry(mnt, d);
        mnt.IncRef();
        d.IncRef();
        _opts = opts;
        _impl = impl;
        mnt.Vfs.AddNumFiles(1);
        return Errno.NOERRNO;
    }

    /// <summary>The current reference count.</summary>
    public long ReadRefs() => _refs.ReadRefs();

    public void IncRef() => _refs.IncRef(this);

    public bool TryIncRef() => _refs.TryIncRef(this);

    /// <summary>Drops a reference; the last one releases the file.</summary>
    public void DecRef(IContext ctx)
    {
        if (!_refs.DecRef(this))
        {
            return;
        }
        uint ev = IsWritable() ? (uint)Linux.IN_CLOSE_WRITE : Linux.IN_CLOSE_NOWRITE;
        Dentry().InotifyWithParent(ctx, ev, 0, EventType.PathEvent);

        Dictionary<EpollInterest, byte>? epolls;
        lock (EpollMu)
        {
            epolls = Epolls;
            Epolls = null;
        }
        if (epolls is not null)
        {
            foreach (EpollInterest epi in epolls.Keys)
            {
                EpollInstance ep = epi.Epoll;
                lock (ep.InterestMu)
                {
                    if (ep.Interest is not null && ep.Interest.ContainsKey(epi.Key))
                    {
                        EventUnregister(epi.WaiterEntry);
                        ep.RemoveLocked(epi);
                    }
                }
            }
        }
        if (Volatile.Read(ref _usedLockBSD) != 0)
        {
            _impl.UnlockBSD(Context.Background(), this);
        }
        if (_impl.SupportsLocks())
        {
            _impl.UnlockPOSIX(ctx, this, new Range<ulong>(0, FileLock.LockEOF));
        }
        lock (_flagsMu)
        {
            if ((_statusFlags & Linux.O_ASYNC) != 0 && _asyncHandler is not null)
            {
                _impl.UnregisterFileAsyncHandler(this);
            }
            _asyncHandler = null;
        }
        _impl.Release(ctx);
        if (IsWritable() && !_opts.SpecialFile)
        {
            _vd.Mount.EndWrite();
        }
        _vd.Mount.Vfs.AddNumFiles(-1);
        _vd.DecRef(ctx);
    }

    public string RefType() => "vfs.FileDescription";

    public string LeakMessage() => AtomicRefCount.LeakMessage(this, _refs.ReadRefs());

    public bool LogRefs() => false;

    /// <summary>The Mount, without a reference.</summary>
    public Mount Mount() => _vd.Mount;

    /// <summary>The Dentry, without a reference.</summary>
    public Dentry Dentry() => _vd.Dentry;

    /// <summary>The location of the file, without a reference.</summary>
    public VirtualDentry VirtualDentry() => _vd;

    /// <summary>The options passed to Init.</summary>
    public FileDescriptionOptions Options() => _opts;

    /// <summary>The status flags (O_APPEND and friends).</summary>
    public uint StatusFlags() => Volatile.Read(ref _statusFlags);

    /// <summary>Sets the settable status flags (fcntl F_SETFL).</summary>
    public Errno SetStatusFlags(IContext ctx, Credentials creds, uint flags)
    {
        uint oldFlags = StatusFlags();
        if (((flags ^ oldFlags) & Linux.O_APPEND) != 0)
        {
            Errno err = Stat(ctx, new StatOptions { Mask = 0, Sync = Linux.AT_STATX_DONT_SYNC }, out Statx stat);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if ((stat.AttributesMask & Linux.STATX_ATTR_APPEND) != 0 && (stat.Attributes & Linux.STATX_ATTR_APPEND) != 0)
            {
                return Errno.EPERM;
            }
        }
        if ((flags & Linux.O_NOATIME) != 0 && (oldFlags & Linux.O_NOATIME) == 0)
        {
            Errno err = Stat(ctx, new StatOptions { Mask = Linux.STATX_UID, Sync = Linux.AT_STATX_DONT_SYNC }, out Statx stat);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if ((stat.Mask & Linux.STATX_UID) == 0)
            {
                return Errno.EPERM;
            }
            if (!Vfs.CanActAsOwner(creds, new KUID(stat.UID)))
            {
                return Errno.EPERM;
            }
        }
        if ((flags & Linux.O_DIRECT) != 0 && !_opts.AllowDirectIO)
        {
            return Errno.EINVAL;
        }
        uint settableFlags = (uint)(Linux.O_APPEND | Linux.O_ASYNC | Linux.O_DIRECT | Linux.O_NOATIME | Linux.O_NONBLOCK);
        lock (_flagsMu)
        {
            if (_asyncHandler is not null)
            {
                if ((_statusFlags & Linux.O_ASYNC) == 0 && (flags & Linux.O_ASYNC) != 0)
                {
                    Errno err = _impl.RegisterFileAsyncHandler(this);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                }
                else if ((_statusFlags & Linux.O_ASYNC) != 0 && (flags & Linux.O_ASYNC) == 0)
                {
                    _impl.UnregisterFileAsyncHandler(this);
                }
            }
            Volatile.Write(ref _statusFlags, (oldFlags & ~settableFlags) | (flags & settableFlags));
        }
        return Errno.NOERRNO;
    }

    /// <summary>Reports whether the file was opened for reading.</summary>
    public bool IsReadable() => (_fmodeFlags & Linux.FMODE_READ) != 0;

    /// <summary>Reports whether the file was opened for writing.</summary>
    public bool IsWritable() => (_fmodeFlags & Linux.FMODE_WRITE) != 0;

    /// <summary>The implementation passed to Init.</summary>
    public FileDescriptionImpl Impl() => _impl;

    /// <summary>Called when a file descriptor referring to fd is closed.</summary>
    public Errno OnClose(IContext ctx) => _impl.OnClose(ctx);

    private ResolvingPath DentryRP(IContext ctx) => _vd.Mount.Vfs.GetResolvingPathAt(Auth.CredentialsFromContext(ctx), _vd);

    /// <summary>Returns metadata for the file.</summary>
    public Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        Errno err;
        if (_opts.UseDentryMetadata)
        {
            ResolvingPath rp = DentryRP(ctx);
            err = _vd.Mount.Fs.Impl().StatAt(ctx, rp, opts, out stat);
            rp.Release(ctx);
        }
        else
        {
            err = _impl.Stat(ctx, opts, out stat);
        }
        if (err == Errno.NOERRNO)
        {
            if ((opts.Mask & Linux.STATX_MNT_ID) != 0)
            {
                stat.MntID = _vd.Mount.ID;
                stat.Mask |= Linux.STATX_MNT_ID;
            }
            if (ReferenceEquals(_vd.Dentry, _vd.Mount.RootDentry))
            {
                stat.Attributes |= Linux.STATX_ATTR_MOUNT_ROOT;
            }
            stat.AttributesMask |= Linux.STATX_ATTR_MOUNT_ROOT;
        }
        return err;
    }

    /// <summary>Updates metadata for the file.</summary>
    public Errno SetStat(IContext ctx, SetStatOptions opts)
    {
        if (_opts.UseDentryMetadata)
        {
            ResolvingPath rp = DentryRP(ctx);
            Errno e = _vd.Mount.Fs.Impl().SetStatAt(ctx, rp, opts);
            rp.Release(ctx);
            return e;
        }
        Errno err = _impl.SetStat(ctx, opts);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        uint ev = Vfs.InotifyEventFromStatMask(opts.Stat.Mask);
        if (ev != 0)
        {
            Dentry().InotifyWithParent(ctx, ev, 0, EventType.InodeEvent);
        }
        return Errno.NOERRNO;
    }

    /// <summary>Returns metadata for the file's filesystem.</summary>
    public Errno StatFS(IContext ctx, out Statfs statfs)
    {
        if (_opts.UseDentryMetadata)
        {
            ResolvingPath rp = DentryRP(ctx);
            Errno e = _vd.Mount.Fs.Impl().StatFSAt(ctx, rp, out statfs);
            rp.Release(ctx);
            return e;
        }
        return _impl.StatFS(ctx, out statfs);
    }

    /// <summary>Extends or punches holes in the file (fallocate(2)).</summary>
    public Errno Allocate(IContext ctx, ulong mode, ulong offset, ulong length)
    {
        if (!IsWritable())
        {
            return Errno.EBADF;
        }
        Errno err = _impl.Allocate(ctx, mode, offset, length);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Dentry().InotifyWithParent(ctx, Linux.IN_MODIFY, 0, EventType.PathEvent);
        return Errno.NOERRNO;
    }

    public EventMask Readiness(EventMask mask) => _impl.Readiness(mask);

    public Errno EventRegister(Entry e) => _impl.EventRegister(e);

    public void EventUnregister(Entry e) => _impl.EventUnregister(e);

    /// <summary>Reports whether the file can be added to an epoll instance.</summary>
    public bool Epollable() => _impl.Epollable();

    /// <summary>Reads from the file at offset into dst.</summary>
    public Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        if (_opts.DenyPRead)
        {
            return Errno.ESPIPE;
        }
        if (!IsReadable())
        {
            return Errno.EBADF;
        }
        long start = Fsmetric.StartReadWait();
        Errno err = _impl.PRead(ctx, dst, offset, opts, out n);
        if (n > 0)
        {
            Dentry().InotifyWithParent(ctx, Linux.IN_ACCESS, 0, EventType.PathEvent);
        }
        Fsmetric.Reads.Increment();
        Fsmetric.FinishReadWait(Fsmetric.ReadWait, start);
        return err;
    }

    /// <summary>Reads from the file into dst at the file offset.</summary>
    public Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        n = 0;
        if (!IsReadable())
        {
            return Errno.EBADF;
        }
        long start = Fsmetric.StartReadWait();
        Errno err = _impl.Read(ctx, dst, opts, out n);
        if (n > 0)
        {
            Dentry().InotifyWithParent(ctx, Linux.IN_ACCESS, 0, EventType.PathEvent);
        }
        Fsmetric.Reads.Increment();
        Fsmetric.FinishReadWait(Fsmetric.ReadWait, start);
        return err;
    }

    /// <summary>Writes src to the file at offset.</summary>
    public Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = 0;
        if (_opts.DenyPWrite)
        {
            return Errno.ESPIPE;
        }
        if (!IsWritable())
        {
            return Errno.EBADF;
        }
        Errno err = _impl.PWrite(ctx, src, offset, opts, out n);
        if (n > 0)
        {
            Dentry().InotifyWithParent(ctx, Linux.IN_MODIFY, 0, EventType.PathEvent);
        }
        return err;
    }

    /// <summary>Writes src to the file at the file offset.</summary>
    public Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        n = 0;
        if (!IsWritable())
        {
            return Errno.EBADF;
        }
        Errno err = _impl.Write(ctx, src, opts, out n);
        if (n > 0)
        {
            Dentry().InotifyWithParent(ctx, Linux.IN_MODIFY, 0, EventType.PathEvent);
        }
        return err;
    }

    /// <summary>Calls cb on each directory entry from the file offset.</summary>
    public Errno IterDirents(IContext ctx, IIterDirentsCallback cb)
    {
        try
        {
            return _impl.IterDirents(ctx, cb);
        }
        finally
        {
            Dentry().InotifyWithParent(ctx, Linux.IN_ACCESS, 0, EventType.PathEvent);
        }
    }

    /// <summary>Changes the file offset.</summary>
    public Errno Seek(IContext ctx, long offset, int whence, out long result) => _impl.Seek(ctx, offset, whence, out result);

    /// <summary>Syncs data and metadata (fsync(2)).</summary>
    public Errno Sync(IContext ctx) => _impl.Sync(ctx, new SyncOptions { DataOnly = false });

    /// <summary>Syncs data (fdatasync(2)).</summary>
    public Errno SyncData(IContext ctx) => _impl.Sync(ctx, new SyncOptions { DataOnly = true });

    /// <summary>Configures a memory mapping of the file.</summary>
    public Errno ConfigureMMap(IContext ctx, MMapOpts opts) => _impl.ConfigureMMap(ctx, opts);

    /// <summary>Implements ioctl(2).</summary>
    public Errno Ioctl(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result) => _impl.Ioctl(ctx, uio, sysno, args, out result);

    /// <summary>Returns the extended attribute names of the file.</summary>
    public Errno ListXattr(IContext ctx, ulong size, out List<string>? names)
    {
        if (_opts.UseDentryMetadata)
        {
            ResolvingPath rp = DentryRP(ctx);
            Errno e = _vd.Mount.Fs.Impl().ListXattrAt(ctx, rp, size, out names);
            rp.Release(ctx);
            return e;
        }
        Errno err = _impl.ListXattr(ctx, size, out names);
        if (err == Errno.EOPNOTSUPP)
        {
            names = null;
            return Errno.NOERRNO;
        }
        return err;
    }

    /// <summary>Returns the value of an extended attribute.</summary>
    public Errno GetXattr(IContext ctx, in GetXattrOptions opts, out ByteString value)
    {
        if (_opts.UseDentryMetadata)
        {
            ResolvingPath rp = DentryRP(ctx);
            Errno e = _vd.Mount.Fs.Impl().GetXattrAt(ctx, rp, opts, out value);
            rp.Release(ctx);
            return e;
        }
        return _impl.GetXattr(ctx, opts, out value);
    }

    /// <summary>Sets an extended attribute.</summary>
    public Errno SetXattr(IContext ctx, in SetXattrOptions opts)
    {
        if (_opts.UseDentryMetadata)
        {
            ResolvingPath rp = DentryRP(ctx);
            Errno e = _vd.Mount.Fs.Impl().SetXattrAt(ctx, rp, opts);
            rp.Release(ctx);
            return e;
        }
        Errno err = _impl.SetXattr(ctx, opts);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Dentry().InotifyWithParent(ctx, Linux.IN_ATTRIB, 0, EventType.InodeEvent);
        return Errno.NOERRNO;
    }

    /// <summary>Removes an extended attribute.</summary>
    public Errno RemoveXattr(IContext ctx, string name)
    {
        if (_opts.UseDentryMetadata)
        {
            ResolvingPath rp = DentryRP(ctx);
            Errno e = _vd.Mount.Fs.Impl().RemoveXattrAt(ctx, rp, name);
            rp.Release(ctx);
            return e;
        }
        Errno err = _impl.RemoveXattr(ctx, name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Dentry().InotifyWithParent(ctx, Linux.IN_ATTRIB, 0, EventType.InodeEvent);
        return Errno.NOERRNO;
    }

    /// <summary>Returns the POSIX ACL of the file.</summary>
    public Errno GetPosixACL(IContext ctx, ACLType t, out PosixACL? acl)
    {
        if (_opts.UseDentryMetadata)
        {
            ResolvingPath rp = DentryRP(ctx);
            Errno e = _vd.Mount.Fs.Impl().GetPosixACLAt(ctx, rp, t, out acl);
            rp.Release(ctx);
            return e;
        }
        return _impl.GetPosixACL(ctx, t, out acl);
    }

    /// <summary>Sets the POSIX ACL of the file.</summary>
    public Errno SetPosixACL(IContext ctx, ACLType t, PosixACL? acl, bool clearSGID, out PosixACL? result, out FileMode mode)
    {
        if (_opts.UseDentryMetadata)
        {
            ResolvingPath rp = DentryRP(ctx);
            Errno e = _vd.Mount.Fs.Impl().SetPosixACLAt(ctx, rp, t, acl, clearSGID, out result, out mode);
            rp.Release(ctx);
            return e;
        }
        return _impl.SetPosixACL(ctx, t, acl, clearSGID, out result, out mode);
    }

    /// <summary>Syncs the filesystem containing the file (syncfs(2)).</summary>
    public Errno SyncFS(IContext ctx) => _vd.Mount.Fs.Impl().Sync(ctx);

    /// <summary>The name shown for mappings of the file.</summary>
    public string MappedName(IContext ctx)
    {
        VirtualDentry vfsroot = Vfs.RootFromContext(ctx);
        _vd.Mount.Vfs.PathnameWithDeleted(ctx, vfsroot, _vd, out ByteString s);
        if (vfsroot.Ok())
        {
            vfsroot.DecRef(ctx);
        }
        return s.ToString();
    }

    /// <summary>The device ID of the file, or 0.</summary>
    public ulong DeviceID()
    {
        if (Stat(Context.Background(), new StatOptions { Mask = 0, Sync = Linux.AT_STATX_DONT_SYNC }, out Statx stat) != Errno.NOERRNO)
        {
            return 0;
        }
        return Linux.MakeDeviceID((ushort)stat.DevMajor, stat.DevMinor);
    }

    /// <summary>The inode number of the file, or 0.</summary>
    public ulong InodeID()
    {
        Errno err = Stat(Context.Background(), new StatOptions { Mask = Linux.STATX_INO, Sync = Linux.AT_STATX_DONT_SYNC }, out Statx stat);
        if (err != Errno.NOERRNO || (stat.Mask & Linux.STATX_INO) == 0)
        {
            return 0;
        }
        return stat.Ino;
    }

    /// <summary>Writes back a mapped range (Go Msync).</summary>
    public Errno Msync(IContext ctx, MappableRange mr) => Sync(ctx);

    /// <summary>Reports whether the file supports file locks.</summary>
    public bool SupportsLocks() => _impl.SupportsLocks();

    /// <summary>Takes a BSD lock (flock(2)).</summary>
    public Errno LockBSD(IContext ctx, int ownerPID, LockType lockType, bool block)
    {
        Volatile.Write(ref _usedLockBSD, 1);
        return _impl.LockBSD(ctx, this, ownerPID, lockType, block);
    }

    /// <summary>Releases the BSD lock held by fd.</summary>
    public Errno UnlockBSD(IContext ctx) => _impl.UnlockBSD(ctx, this);

    /// <summary>Takes a POSIX lock on r for uid.</summary>
    public Errno LockPOSIX(IContext ctx, object uid, int ownerPID, LockType t, Range<ulong> r, bool block) =>
        _impl.LockPOSIX(ctx, uid, ownerPID, t, r, block);

    /// <summary>Releases POSIX locks on r for uid.</summary>
    public Errno UnlockPOSIX(IContext ctx, object uid, Range<ulong> r) => _impl.UnlockPOSIX(ctx, uid, r);

    /// <summary>Tests whether uid could take a POSIX lock (F_GETLK).</summary>
    public Errno TestPOSIX(IContext ctx, object uid, LockType t, Range<ulong> r, out Flock flock) => _impl.TestPOSIX(ctx, uid, t, r, out flock);

    /// <summary>Converts a struct flock range to a lock range.</summary>
    public Errno ComputeLockRange(IContext ctx, ulong start, ulong length, short whence, out Range<ulong> r)
    {
        r = default;
        long off;
        switch (whence)
        {
            case Linux.SEEK_SET:
                off = 0;
                break;
            case Linux.SEEK_CUR:
            {
                Errno err = Seek(ctx, 0, Linux.SEEK_CUR, out long curOff);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                off = curOff;
                break;
            }
            case Linux.SEEK_END:
            {
                Errno err = Stat(ctx, new StatOptions { Mask = Linux.STATX_SIZE }, out Statx stat);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                off = (long)stat.Size;
                break;
            }
            default:
                return Errno.EINVAL;
        }
        return FileLock.ComputeRange((long)start, (long)length, off, out r);
    }

    /// <summary>Reads until dst is full; EOF after some bytes becomes io.ErrUnexpectedEOF.</summary>
    public Errno ReadFull(IContext ctx, IOSequence dst, long offset, out long total)
    {
        total = 0;
        while (dst.NumBytes > 0)
        {
            Errno err = PRead(ctx, dst, offset + total, default, out long n);
            total += n;
            if (err == GoErr.EOF && total != 0)
            {
                return GoErr.UnexpectedEOF;
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            dst = dst.DropFirst(n);
        }
        return Errno.NOERRNO;
    }

    /// <summary>The SIGIO handler, or null.</summary>
    public IFileAsync? AsyncHandler()
    {
        lock (_flagsMu)
        {
            return _asyncHandler;
        }
    }

    internal IFileAsync? AsyncHandlerRaw => _asyncHandler;

    /// <summary>Installs a SIGIO handler made by newHandler if none exists, and returns the handler.</summary>
    public Errno SetAsyncHandler(Func<IFileAsync> newHandler, out IFileAsync? handler)
    {
        lock (_flagsMu)
        {
            if (_asyncHandler is null)
            {
                _asyncHandler = newHandler();
                if ((_statusFlags & Linux.O_ASYNC) != 0)
                {
                    Errno err = _impl.RegisterFileAsyncHandler(this);
                    if (err != Errno.NOERRNO)
                    {
                        _asyncHandler = null;
                        handler = null;
                        return err;
                    }
                }
            }
            handler = _asyncHandler;
            return Errno.NOERRNO;
        }
    }

    /// <summary>Returns the privileges executing the file would grant.</summary>
    public Errno GetFilePrivileges(IContext ctx, out FilePrivileges filePrivs)
    {
        filePrivs = default;
        Errno err = Stat(ctx, new StatOptions { Mask = Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_MODE }, out Statx stat);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var fp = new FilePrivileges { SetUserID = new KUID(Auth.NoID), SetGroupID = new KGID(Auth.NoID), HasCaps = false };
        if (Mount().Options().Flags.NoSUID)
        {
            filePrivs = fp;
            return Errno.NOERRNO;
        }
        if ((stat.Mask & Linux.STATX_MODE) != 0)
        {
            if ((stat.Mode & Linux.ModeSetUID) != 0 && (stat.Mask & Linux.STATX_UID) != 0)
            {
                fp.SetUserID = new KUID(stat.UID);
            }
            if ((stat.Mode & Linux.ModeSetGID) != 0 && (stat.Mask & Linux.STATX_GID) != 0)
            {
                fp.SetGroupID = new KGID(stat.GID);
            }
        }
        err = GetXattr(ctx, new GetXattrOptions { Name = Linux.XATTR_SECURITY_CAPABILITY, Size = Linux.XATTR_CAPS_SZ_3, RawCapability = true }, out ByteString fileCaps);
        if (err is Errno.ENODATA or Errno.EOPNOTSUPP)
        {
            filePrivs = fp;
            return Errno.NOERRNO;
        }
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = Auth.VfsCapDataOf(fileCaps.Span, out VfsNsCapData vfsCaps);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fp.HasCaps = true;
        fp.PermittedCaps = new CapabilitySet(vfsCaps.VfsCapData.Permitted());
        fp.InheritableCaps = new CapabilitySet(vfsCaps.VfsCapData.Inheritable());
        fp.Effective = (vfsCaps.VfsCapData.MagicEtc & Linux.VFS_CAP_FLAGS_EFFECTIVE) > 0;
        fp.CapRootID = new KUID(vfsCaps.RootID);
        filePrivs = fp;
        return Errno.NOERRNO;
    }

    /// <summary>The credentials of the opener.</summary>
    public Credentials Credentials() => _creds;

    /// <summary>Denies writes to the file while it is executed.</summary>
    public void DenyWriteAccess()
    {
        if (Dentry().Impl() is IWriteCounter impl)
        {
            impl.WriteCount().DenyWrite();
        }
    }

    /// <summary>Allows writes again after DenyWriteAccess.</summary>
    public void AllowWriteAccess()
    {
        if (Dentry().Impl() is IWriteCounter impl)
        {
            impl.WriteCount().AllowWrite();
        }
    }
}

/// <summary>
/// The file locks of one file (Go vfs.FileLocks): BSD and POSIX lock sets,
/// allocated on first use.
/// </summary>
public sealed partial class FileLocks
{
    internal sealed class Sets
    {
        public readonly Locks Bsd = new();
        public readonly Locks Posix = new();
    }

    private Sets? _locks;

    private Sets Get()
    {
        Sets? l = Volatile.Read(ref _locks);
        if (l is not null)
        {
            return l;
        }
        var n = new Sets();
        return Interlocked.CompareExchange(ref _locks, n, null) ?? n;
    }

    /// <summary>Takes a BSD lock for uid.</summary>
    public Errno LockBSD(IContext ctx, object uid, int ownerID, LockType t, bool block)
    {
        Errno err = Get().Bsd.LockRegion(ctx, uid, ownerID, t, new Range<ulong>(0, FileLock.LockEOF), block);
        return err is Errno.NOERRNO or Errno.EAGAIN ? err : Errno.ERESTARTSYS;
    }

    /// <summary>Releases uid's BSD lock.</summary>
    public void UnlockBSD(object uid) => Volatile.Read(ref _locks)?.Bsd.UnlockRegion(uid, new Range<ulong>(0, FileLock.LockEOF));

    /// <summary>Takes a POSIX lock on r for uid.</summary>
    public Errno LockPOSIX(IContext ctx, object uid, int ownerPID, LockType t, Range<ulong> r, bool block)
    {
        Errno err = Get().Posix.LockRegion(ctx, uid, ownerPID, t, r, block);
        return err is Errno.NOERRNO or Errno.EAGAIN ? err : Errno.ERESTARTSYS;
    }

    /// <summary>Releases uid's POSIX locks on r.</summary>
    public Errno UnlockPOSIX(IContext ctx, object uid, Range<ulong> r)
    {
        Volatile.Read(ref _locks)?.Posix.UnlockRegion(uid, r);
        return Errno.NOERRNO;
    }

    /// <summary>Tests whether uid could take a POSIX lock on r.</summary>
    public Errno TestPOSIX(IContext ctx, object uid, LockType t, Range<ulong> r, out Flock flock)
    {
        Sets? l = Volatile.Read(ref _locks);
        flock = l is null ? new Flock { Type = Linux.F_UNLCK } : l.Posix.TestRegion(uid, t, r);
        return Errno.NOERRNO;
    }
}
