// Port of pkg/sentry/fsimpl/host: host.go, inode_refs.go, and
// save_restore.go. Host files imported as file descriptors: the container's
// stdio, its console TTY, and fds passed in by the runtime.
// Host Unix sockets become sockets of pkg/sentry/socket/unix over a
// transport.HostSender (newEndpoint).

using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Safemem;
using Gvx.Sentry.Checkpoint;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using AtomicUint32 = Gvx.AtomicBitops.Uint32;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using EventfdPkg = Gvx.Sentry.Fsimpl.Eventfd.Eventfd;
using FdnotifierPkg = Gvx.Fdnotifier.Fdnotifier;
using FileMode = Gvx.Abi.FileMode;
using HostfdPkg = Gvx.Sentry.Hostfd.Hostfd;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KFilesystem = Gvx.Sentry.Fsimpl.Kernfs.Filesystem;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using MmapCachedFile = Gvx.Sentry.Fsutil.MmapCachedFile;
using Timespec = Gvx.Interop.Timespec;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsFns = Gvx.Sentry.Vfs.Vfs;
using WaiterQueue = Gvx.Waiter.Queue;

namespace Gvx.Sentry.Fsimpl.Host;

/// <summary>Options of NewFD (Go NewFDOptions).</summary>
public struct NewFDOptions
{
    /// <summary>Whether the host fd may be saved and restored by value; RestoreKey maps it after restore.</summary>
    public bool Savable;

    /// <summary>Identifies the host fd after restore when Savable.</summary>
    public ResourceID RestoreKey;

    /// <summary>Whether the host fd may be restored.</summary>
    public bool Restorable;

    /// <summary>Whether the fd is a TTY.</summary>
    public bool IsTTY;

    /// <summary>Whether Flags replaces the host fd's flags.</summary>
    public bool HaveFlags;

    /// <summary>The flags of the new file description when HaveFlags.</summary>
    public uint Flags;

    /// <summary>Whether UID and GID override the host owner, and the host mode is cached.</summary>
    public bool VirtualOwner;

    public KUID UID;

    public KGID GID;

    /// <summary>Whether operations that may change the host file are refused.</summary>
    public bool Readonly;
}

/// <summary>Package functions of host.</summary>
public static class Host
{
    // The modes stored with a virtual owner (Go virtualOwnerModes).
    internal const uint VirtualOwnerModes = Linux.STATX_MODE | Linux.STATX_UID | Linux.STATX_GID;

    // Open flags that host files support (Go supportedOpenFlags).
    internal const uint SupportedOpenFlags = (uint)(Linux.O_ACCMODE | Linux.O_NONBLOCK | Linux.O_DSYNC | Linux.O_SYNC | Linux.O_APPEND);

    private static readonly Lazy<ulong?> s_hostEventFdDevice = new(() =>
    {
        Errno err = HostSys.EventfdDevice(out ulong dev);
        if (err != Errno.NOERRNO)
        {
            Log.Warningf($"failed to create dummy eventfd: {err}. Importing eventfds will fail");
            return null;
        }
        return dev;
    });

    /// <summary>
    /// Creates a host-backed Unix socket endpoint over hostFD and its
    /// notification queue (Go newEndpoint).
    /// </summary>
    internal static Errno NewEndpoint(IContext ctx, int hostFD, WaiterQueue queue, out Gvx.Sentry.Socket.Unix.Transport.IEndpoint? ep)
    {
        ep = null;
        // An external endpoint over the host fd.
        ByteString addr = ByteString.FromString(string.Create(CultureInfo.InvariantCulture, $"hostfd:[{hostFD}]"));
        if (Gvx.Sentry.Socket.Unix.Transport.HostSender.NewHostSender(hostFD, addr, out var e) is { } err)
        {
            return err.ToError();
        }
        ep = Gvx.Sentry.Socket.Unix.Transport.Transport.NewExternal(e!.SockType(), Gvx.Sentry.UniqueId.UniqueId.GlobalProviderFromContext(ctx), queue, e, e);
        return Errno.NOERRNO;
    }

    /// <summary>Whether fd is a terminal (Go IsTTY).</summary>
    public static bool IsTTY(int fd) => HostSys.IsTTY(fd);

    /// <summary>Returns the restore key of an application fd (Go MakeResourceID).</summary>
    public static ResourceID MakeResourceID(string containerName, int fd) =>
        new(containerName, "host:" + fd.ToString(CultureInfo.InvariantCulture));

    // Whether dev is the device of host eventfds (Go isHostEventFdDevice).
    internal static bool IsHostEventFdDevice(ulong dev) => s_hostEventFdDevice.Value is { } d && d == dev;

    /// <summary>Returns a new host filesystem; there is one, for Kernel.HostMount (Go NewFilesystem).</summary>
    public static Errno NewFilesystem(VirtualFilesystem vfsObj, out VfsFilesystem? fs)
    {
        fs = null;
        Errno err = vfsObj.GetAnonBlockDevMinor(out uint devMinor);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var hfs = new HostFilesystem(devMinor);
        hfs.VFSFilesystem().Init(vfsObj, new FilesystemType(), hfs);
        fs = hfs.VFSFilesystem();
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Returns a file description for hostFD, which it takes over (Go NewFD).
    /// mnt must be Kernel.HostMount. Throws with Go's message for a mount of
    /// another filesystem and for refused read-only imports.
    /// </summary>
    public static Errno NewFD(IContext ctx, Mount mnt, int hostFD, in NewFDOptions opts, out FileDescription? fd)
    {
        fd = null;
        if (mnt.Filesystem().Impl() is not HostFilesystem fs)
        {
            throw new VfsException($"can't import host FDs into filesystems of type *{mnt.Filesystem().Impl().GetType().Name}", Errno.EINVAL);
        }
        Errno err;
        if (opts.Readonly)
        {
            if (opts.IsTTY)
            {
                // Access checks for TTYs are not implemented yet.
                throw new VfsException("readonly file descriptor may currently not be a TTY", Errno.EINVAL);
            }
            err = HostSys.GetFlags(hostFD, out uint rflags);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if ((rflags & Linux.O_ACCMODE) != Linux.O_RDONLY)
            {
                throw new VfsException("readonly file descriptor may only be opened as O_RDONLY on the host", Errno.EINVAL);
            }
        }

        err = HostSys.Fstat(hostFD, out HostStat stat);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        uint flags = opts.Flags;
        if (!opts.HaveFlags)
        {
            // Inherit the flags of the imported fd.
            err = HostSys.GetFlags(hostFD, out flags);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        FileMode fileType = new FileMode((ushort)stat.Mode).FileType();
        if (fileType.Value == 0 && IsHostEventFdDevice(stat.Dev))
        {
            // An eventfd needs no inode.
            return EventfdPkg.NewFromHost(ctx, mnt.Filesystem().VirtualFilesystem(), hostFD, flags, out fd);
        }
        err = HostInode.New(ctx, fs, hostFD, opts.Savable, opts.RestoreKey, fileType, opts.IsTTY, opts.Readonly, out HostInode? i);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (opts.VirtualOwner)
        {
            i!.VirtualOwner.Enable(opts.UID.Value, opts.GID.Value, stat.Mode);
        }
        i!.Restorable = opts.Restorable;

        var d = new KDentry();
        d.Init(fs, i);
        try
        {
            // The file description's offset starts at 0, even for seekable
            // files.
            return i.OpenFile(ctx, d, mnt, fileType, flags, out fd);
        }
        finally
        {
            // OpenFile takes its own reference on d.
            d.DecRef(ctx);
        }
    }
}

/// <summary>The host filesystem type; GetFilesystem is never called (Go filesystemType).</summary>
internal sealed class FilesystemType : IFilesystemType
{
    public Errno GetFilesystem(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, string source, GetFilesystemOptions opts, out VfsFilesystem? fs, out VfsDentry? root) =>
        throw new InvalidOperationException("host.filesystemType.GetFilesystem should never be called");

    public string Name() => "none";

    public void Release(IContext ctx)
    {
    }
}

/// <summary>The host filesystem (Go filesystem).</summary>
internal sealed partial class HostFilesystem(uint devMinor) : KFilesystem
{
    public readonly uint DevMinor = devMinor;

    public override void Release(IContext ctx)
    {
        VFSFilesystem().VirtualFilesystem().PutAnonBlockDevMinor(DevMinor);
        base.Release(ctx);
    }

    /// <summary>Host files have synthetic paths host:[ino].</summary>
    public override Errno PrependPath(IContext ctx, VirtualDentry vfsroot, VirtualDentry vd, ref Fspath.Builder b)
    {
        var inode = (HostInode)((KDentry)vd.Dentry.Impl()).Inode();
        b.PrependComponent(System.Text.Encoding.ASCII.GetBytes($"host:[{inode.InoNum.ToString(CultureInfo.InvariantCulture)}]"));
        return VfsFns.PrependPathSyntheticError;
    }

    public override string MountOptions() => "";
}

/// <summary>
/// An owner and mode that override the host file's (Go virtualOwner), so the
/// application can change them without changing the host.
/// </summary>
internal sealed partial class VirtualOwner
{
    // Immutable after creation.
    public bool Enabled;

    // Serializes updates and their checks; readers load the fields atomically.
    public readonly System.Threading.Lock Mu = new();
    private AtomicUint32 _uid;
    private AtomicUint32 _gid;
    private AtomicUint32 _mode;

    public void Enable(uint uid, uint gid, uint mode)
    {
        Enabled = true;
        _uid.Store(uid);
        _gid.Store(gid);
        _mode.Store(mode);
    }

    /// <summary>Changes permissions, keeping the file type (Go setModeLocked).</summary>
    public void SetModeLocked(ushort mode) => _mode.Store((_mode.Load() & Linux.S_IFMT) | ((uint)mode & ~(uint)Linux.S_IFMT));

    /// <summary>Updates the IDs that mask selects (Go setIDsLocked).</summary>
    public void SetIDsLocked(uint mask, uint uid, uint gid)
    {
        if ((mask & Linux.STATX_UID) != 0)
        {
            _uid.Store(uid);
        }
        if ((mask & Linux.STATX_GID) != 0)
        {
            _gid.Store(gid);
        }
    }

    public uint AtomicUID() => _uid.Load();

    public uint AtomicGID() => _gid.Load();

    public uint AtomicMode() => _mode.Load();
}

/// <summary>An imported host file (Go inode).</summary>
internal sealed partial class HostInode : KInode, IMappable, ITTYOperations, ICheckedObject
{
    private AtomicRefCount _refs;

    internal readonly FileLocks Locks = new();

    /// <summary>The host fd. Immutable except on restore.</summary>
    internal int HostFD;

    /// <summary>Identifies HostFD after restore.</summary>
    internal ResourceID RestoreKey;

    /// <summary>The inode number, unique within the filesystem.</summary>
    internal ulong InoNum;

    // The file type (a S_IFMT mask).
    internal ushort Ftype;

    // Whether HostFD works with epoll_ctl(2); it is then non-blocking.
    internal bool Epollable;

    // Whether lseek(HostFD) works; offsets are meaningful only then.
    internal bool Seekable;

    internal bool Savable;
    internal bool Restorable;

    // Whether operations that may change the host file are refused.
    internal bool Readonly;

    internal uint DevMinorNum;

    /// <summary>The queue for blocking operations.</summary>
    internal readonly WaiterQueue Queue = new();

    internal readonly VirtualOwner VirtualOwner = new();

    private readonly System.Threading.Lock _mapsMu = new();
    private readonly MappingSet _mappings = new();

    /// <summary>Implements memmap.File for HostFD; it closes HostFD.</summary>
    internal readonly MmapCachedFile MmapFile = new();

    private readonly System.Threading.Lock _bufMu = new();
    private AtomicUint32 _haveBuf;

    // Go's buf slice: _buf[_bufOff:_bufEnd] of the backing array _buf, whose
    // capacity follows Go's append growth (it is part of a checkpoint).
    private byte[]? _buf;
    private int _bufOff;
    private int _bufEnd;

    /// <summary>The kernel TTY if this is a terminal. Immutable.</summary>
    internal TTY? Tty;

    internal readonly System.Threading.Lock TermiosMu = new();

    /// <summary>The cached termios of a TTY. Protected by TermiosMu.</summary>
    internal KernelTermios Termios;

    private readonly System.Threading.Lock _ttyNodeMu = new();
    private ITTYNode? _ttyNode;

    /// <summary>Creates the inode of hostFD (Go newInode).</summary>
    internal static Errno New(IContext ctx, HostFilesystem fs, int hostFD, bool savable, ResourceID restoreKey, FileMode fileType, bool isTTY, bool readOnly, out HostInode? inode)
    {
        inode = null;
        Errno serr = HostSys.Seek(hostFD, 0, Linux.SEEK_CUR, out _);
        bool seekable = serr != Errno.ESPIPE;
        // Regular files must be seekable to be memory-mappable.
        if (!seekable && fileType.Value == Linux.S_IFREG)
        {
            Log.Infof($"host.newInode: host FD {hostFD} is a non-seekable regular file");
            return Errno.ESPIPE;
        }
        var i = new HostInode
        {
            HostFD = hostFD,
            InoNum = fs.NextIno(),
            Ftype = fileType.Value,
            DevMinorNum = fs.DevMinor,
            Epollable = HostSys.IsEpollable(hostFD),
            Seekable = seekable,
            Savable = savable,
            RestoreKey = restoreKey,
            Readonly = readOnly,
        };
        if (isTTY)
        {
            // The index is unused: a devpts node exposing the TTY gives it a
            // device number (TTYNode).
            i.Tty = TTY.NewTTY(0, i);
            i.Termios = Linux.DefaultReplicaTermios;
        }
        i._refs.InitRefs(i);
        i.MmapFile.SetFD(hostFD);

        // A descriptor that can return EWOULDBLOCK is made non-blocking; the
        // sentry handles blocking.
        if (i.Epollable)
        {
            Errno err = HostSys.SetNonblock(hostFD, true);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = FdnotifierPkg.AddFD(hostFD, i.Queue);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        inode = i;
        return Errno.NOERRNO;
    }

    // ---- refs (Go inodeRefs) ----

    public override void IncRef() => _refs.IncRef(this);

    public override bool TryIncRef() => _refs.TryIncRef(this);

    public override void DecRef(IContext ctx)
    {
        if (!_refs.DecRef(this))
        {
            return;
        }
        ITTYNode? node;
        lock (_ttyNodeMu)
        {
            node = _ttyNode;
            _ttyNode = null;
        }
        node?.Remove(ctx);
        if (HostFD >= 0 && Epollable)
        {
            FdnotifierPkg.RemoveFD(HostFD);
        }
        // MmapFile closes HostFD. The fdnotifier event may race with
        // RemoveFD, so notify the queue explicitly.
        Queue.Notify(EventMask.EventHUp | EventMask.ReadableEvents | EventMask.WritableEvents);
        MmapFile.MappableRelease();
    }

    public string RefType() => "host.inode";

    public string LeakMessage() => AtomicRefCount.LeakMessage(this, _refs.ReadRefs());

    public bool LogRefs() => false;

    void ITTYOperations.IncRef() => IncRef();

    void ITTYOperations.DecRef(IContext ctx) => DecRef(ctx);

    // ---- metadata ----

    /// <summary>The inode represents a donated fd, so it is anonymous.</summary>
    public override bool Anonymous() => true;

    internal Errno HostStatOf(out HostStat s)
    {
        Errno err = HostSys.Fstat(HostFD, out s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (VirtualOwner.Enabled)
        {
            s.Uid = VirtualOwner.AtomicUID();
            s.Gid = VirtualOwner.AtomicGID();
            s.Mode = VirtualOwner.AtomicMode();
        }
        return Errno.NOERRNO;
    }

    public override Errno CheckPermissions(IContext ctx, Credentials creds, AccessTypes ats)
    {
        Errno err = HostStatOf(out HostStat s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return VfsFns.GenericCheckPermissions(creds, ats, new FileMode((ushort)s.Mode), null, new KUID(s.Uid), new KGID(s.Gid));
    }

    public override FileMode Mode()
    {
        Errno err = HostStatOf(out HostStat s);
        if (err != Errno.NOERRNO)
        {
            // fstat(2) of the host fd should not fail.
            throw new InvalidOperationException($"failed to retrieve mode from host fd {HostFD}: {err}");
        }
        return new FileMode((ushort)s.Mode);
    }

    public override KUID UID() => new(VirtualOwner.AtomicUID());

    public override KGID GID() => new(VirtualOwner.AtomicGID());

    public override Errno Stat(IContext ctx, VfsFilesystem vfsfs, StatOptions opts, out Statx stat)
    {
        stat = default;
        if ((opts.Mask & Linux.STATX__RESERVED) != 0)
        {
            return Errno.EINVAL;
        }
        if ((opts.Sync & Linux.AT_STATX_SYNC_TYPE) == Linux.AT_STATX_SYNC_TYPE)
        {
            return Errno.EINVAL;
        }
        // Ask the host for known flags only.
        uint mask = opts.Mask & Linux.STATX_ALL;
        Errno err = HostSys.Statx(HostFD, (int)opts.Sync, mask, out Statx s);
        if (err == Errno.ENOSYS)
        {
            // Fall back to fstat(2) without statx(2).
            return StatxFromStat(out stat);
        }
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // Blksize, attributes, and device numbers are always filled; the
        // inode number is ours.
        stat.Mask = Linux.STATX_INO;
        stat.Blksize = s.Blksize;
        stat.Attributes = s.Attributes & ~(ulong)Linux.STATX_ATTR_MOUNT_ROOT;
        stat.Ino = InoNum;
        stat.AttributesMask = s.AttributesMask & ~(ulong)Linux.STATX_ATTR_MOUNT_ROOT;
        stat.DevMajor = Linux.UNNAMED_MAJOR;
        stat.DevMinor = DevMinorNum;

        // Copy the other fields the host returned. Rdev is never copied, so
        // host device numbers stay hidden.
        stat.Mask |= s.Mask & Linux.STATX_ALL;
        if ((s.Mask & Linux.STATX_TYPE) != 0)
        {
            stat.Mode |= (ushort)((VirtualOwner.Enabled ? VirtualOwner.AtomicMode() : s.Mode) & Linux.S_IFMT);
        }
        if ((s.Mask & Linux.STATX_MODE) != 0)
        {
            stat.Mode |= (ushort)((VirtualOwner.Enabled ? VirtualOwner.AtomicMode() : s.Mode) & ~(uint)Linux.S_IFMT);
        }
        if ((s.Mask & Linux.STATX_NLINK) != 0)
        {
            stat.Nlink = s.Nlink;
        }
        if ((s.Mask & Linux.STATX_UID) != 0)
        {
            stat.UID = VirtualOwner.Enabled ? VirtualOwner.AtomicUID() : s.UID;
        }
        if ((s.Mask & Linux.STATX_GID) != 0)
        {
            stat.GID = VirtualOwner.Enabled ? VirtualOwner.AtomicGID() : s.GID;
        }
        if ((s.Mask & Linux.STATX_ATIME) != 0)
        {
            stat.Atime = s.Atime;
        }
        if ((s.Mask & Linux.STATX_BTIME) != 0)
        {
            stat.Btime = s.Btime;
        }
        if ((s.Mask & Linux.STATX_CTIME) != 0)
        {
            stat.Ctime = s.Ctime;
        }
        if ((s.Mask & Linux.STATX_MTIME) != 0)
        {
            stat.Mtime = s.Mtime;
        }
        if ((s.Mask & Linux.STATX_SIZE) != 0)
        {
            stat.Size = s.Size;
        }
        if ((s.Mask & Linux.STATX_BLOCKS) != 0)
        {
            stat.Blocks = s.Blocks;
        }
        return Errno.NOERRNO;
    }

    // A best-effort Stat without statx(2) (Go statxFromStat).
    private Errno StatxFromStat(out Statx stat)
    {
        stat = default;
        Errno err = HostStatOf(out HostStat s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        stat = new Statx
        {
            Mask = Linux.STATX_BASIC_STATS,
            Blksize = (uint)s.Blksize,
            Nlink = (uint)s.Nlink,
            UID = s.Uid,
            GID = s.Gid,
            Mode = (ushort)s.Mode,
            Ino = InoNum,
            Size = (ulong)s.Size,
            Blocks = (ulong)s.Blocks,
            Atime = s.Atim,
            Ctime = s.Ctim,
            Mtime = s.Mtim,
            DevMajor = Linux.UNNAMED_MAJOR,
            DevMinor = DevMinorNum,
        };
        return Errno.NOERRNO;
    }

    public override Errno SetStat(IContext ctx, VfsFilesystem fs, Credentials creds, SetStatOptions opts)
    {
        if (Readonly)
        {
            return Errno.EPERM;
        }
        uint m = opts.Stat.Mask;
        if (m == 0)
        {
            return Errno.NOERRNO;
        }
        uint supportedModes = Linux.STATX_MODE | Linux.STATX_SIZE | Linux.STATX_ATIME | Linux.STATX_MTIME;
        bool locked = false;
        if (VirtualOwner.Enabled)
        {
            if ((m & Host.VirtualOwnerModes) != 0)
            {
                // Any virtual owner update holds the lock.
                VirtualOwner.Mu.Enter();
                locked = true;
            }
            supportedModes |= Host.VirtualOwnerModes;
        }
        try
        {
            return SetStatLocked(ctx, creds, ref opts, m, supportedModes);
        }
        finally
        {
            if (locked)
            {
                VirtualOwner.Mu.Exit();
            }
        }
    }

    private Errno SetStatLocked(IContext ctx, Credentials creds, ref SetStatOptions opts, uint m, uint supportedModes)
    {
        if ((m & ~supportedModes) != 0)
        {
            return Errno.EPERM;
        }
        Errno err = HostStatOf(out HostStat hostStat);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = VfsFns.CheckSetStat(ctx, creds, ref opts, new FileMode((ushort)hostStat.Mode), null, new KUID(hostStat.Uid), new KGID(hostStat.Gid));
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if ((m & Linux.STATX_MODE) != 0)
        {
            if (!VirtualOwner.Enabled)
            {
                Log.Warningf($"sentry seccomp filters don't allow making fchmod(2) syscall");
                return Errno.EPERM;
            }
            VirtualOwner.SetModeLocked(opts.Stat.Mode);
        }
        if ((m & Linux.STATX_SIZE) != 0)
        {
            if ((hostStat.Mode & Linux.S_IFMT) != Linux.S_IFREG)
            {
                return Errno.EINVAL;
            }
            err = HostSys.Ftruncate(HostFD, (long)opts.Stat.Size);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ulong oldSize = (ulong)hostStat.Size;
            if (opts.Stat.Size < oldSize)
            {
                ulong oldpgend = HostArch.PageRoundUp(oldSize, out _);
                ulong newpgend = HostArch.PageRoundUp(opts.Stat.Size, out _);
                if (oldpgend != newpgend)
                {
                    lock (_mapsMu)
                    {
                        // Linux truncate_setsize() unmaps with evencows=1.
                        _mappings.Invalidate(new MappableRange(newpgend, oldpgend), new InvalidateOpts { InvalidatePrivate = true });
                    }
                }
            }
        }
        if ((m & (Linux.STATX_ATIME | Linux.STATX_MTIME)) != 0)
        {
            ReadOnlySpan<Timespec> ts =
            [
                HostSys.ToTimespec(opts.Stat.Atime, (m & Linux.STATX_ATIME) == 0),
                HostSys.ToTimespec(opts.Stat.Mtime, (m & Linux.STATX_MTIME) == 0),
            ];
            err = HostSys.SetTimestamps(HostFD, ts);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        if (VirtualOwner.Enabled && (m & (Linux.STATX_UID | Linux.STATX_GID)) != 0)
        {
            VirtualOwner.SetIDsLocked(m, opts.Stat.UID, opts.Stat.GID);
        }
        return Errno.NOERRNO;
    }

    // ---- open ----

    /// <summary>Reopens the file, as through /proc/[pid]/fd (Go Open).</summary>
    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        // A socket cannot be reopened through /proc/[pid]/fd.
        if (Mode().FileType().Value == Linux.S_IFSOCK)
        {
            return Errno.ENXIO;
        }
        Errno err = HostStatOf(out HostStat stat);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return OpenFile(ctx, d, rp.Mount(), new FileMode((ushort)stat.Mode).FileType(), opts.Flags, out fd);
    }

    /// <summary>Opens a file description of the inode (Go inode.open).</summary>
    internal Errno OpenFile(IContext ctx, KDentry d, Mount mnt, FileMode fileType, uint flags, out FileDescription? fd)
    {
        fd = null;
        flags &= Host.SupportedOpenFlags;
        switch (fileType.Value)
        {
            case Linux.S_IFSOCK:
                {
                    if (Tty is not null)
                    {
                        Log.Warningf($"cannot use host socket fd {HostFD} as TTY");
                        return Errno.ENOTTY;
                    }
                    Errno serr = Host.NewEndpoint(ctx, HostFD, Queue, out var ep);
                    if (serr != Errno.NOERRNO)
                    {
                        return serr;
                    }
                    // Only Unix sockets can be imported.
                    return Gvx.Sentry.Socket.Unix.Socket.NewFileDescription(ep!, ep!.Type(), flags, null, mnt, d.VFSDentry(), Locks, AuthPkg.CredentialsFromContext(ctx), out fd);
                }
            case Linux.S_IFREG:
            case Linux.S_IFIFO:
            case Linux.S_IFCHR:
                {
                    if (Tty is not null)
                    {
                        return OpenTTY(ctx, mnt, d.VFSDentry(), new OpenOptions { Flags = flags }, out fd);
                    }
                    var hfd = new HostFileDescription(this);
                    Errno err = hfd.Init(flags, AuthPkg.CredentialsFromContext(ctx), mnt, d.VFSDentry(), new FileDescriptionOptions
                    {
                        SpecialFile = fileType.IsSpecialFile(),
                    });
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    fd = hfd.Vfsfd;
                    return Errno.NOERRNO;
                }
            default:
                Log.Warningf($"cannot import host fd {HostFD} with file type {Convert.ToString(fileType.Value, 8)}");
                return Errno.EPERM;
        }
    }

    /// <summary>Opens the TTY (Go OpenTTY).</summary>
    public Errno OpenTTY(IContext ctx, Mount mnt, VfsDentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        if (Tty is null)
        {
            throw new InvalidOperationException("OpenTTY called on non-TTY host inode");
        }
        uint flags = opts.Flags & Host.SupportedOpenFlags;
        // Every TTYFileDescription holds a reference on the inode. A caller
        // through a TTYNode holds none, so the inode may be gone.
        if (!TryIncRef())
        {
            return Errno.EIO;
        }
        var tfd = new TTYFileDescription(this);
        bool isHostMount = mnt.Filesystem().Impl() is HostFilesystem;
        Errno err = tfd.Init(flags, AuthPkg.CredentialsFromContext(ctx), mnt, d, new FileDescriptionOptions
        {
            SpecialFile = true,
            // Through a node of another filesystem, the TTY has the node's
            // metadata, as device special files do.
            UseDentryMetadata = !isHostMount,
        });
        if (err != Errno.NOERRNO)
        {
            DecRef(ctx);
            return err;
        }
        fd = tfd.Vfsfd;
        return Errno.NOERRNO;
    }

    /// <summary>Sets the node exposing the TTY, replacing any other without removing it.</summary>
    internal void SetTTYNode(ITTYNode? node)
    {
        lock (_ttyNodeMu)
        {
            _ttyNode = node;
        }
    }

    // ---- pipe buffer (save_restore.go) ----

    /// <summary>Reads bytes a save drained from the host pipe (Go readFromBuf).</summary>
    internal Errno ReadFromBuf(IContext ctx, ref IOSequence dst, out long n)
    {
        n = 0;
        if (_haveBuf.Load() == 0)
        {
            return Errno.NOERRNO;
        }
        lock (_bufMu)
        {
            if (_buf is null || _bufOff == _bufEnd)
            {
                return Errno.NOERRNO;
            }
            Errno err = dst.CopyOut(ctx, _buf.AsSpan(_bufOff, _bufEnd - _bufOff), out int c);
            dst = dst.DropFirst(c);
            _bufOff += c;
            if (_bufOff == _bufEnd)
            {
                _haveBuf.Store(0);
                _buf = null;
                _bufOff = 0;
                _bufEnd = 0;
            }
            n = c;
            return err;
        }
    }

    /// <summary>
    /// Drains a host pipe before save, so its bytes can be read after restore
    /// (Go beforeSave). Throws if the inode is not savable.
    /// </summary>
    internal void BeforeSave()
    {
        if (!Savable)
        {
            throw new InvalidOperationException("host.inode is not savable");
        }
        if (Ftype != Linux.S_IFIFO)
        {
            return;
        }
        // The pipe fd may not be readable; tolerate EBADF.
        lock (_bufMu)
        {
            var buf = new byte[HostArch.PageSize];
            while (true)
            {
                Errno err = HostfdPkg.Preadv2(HostFD, BlockSeq.Of(Block.FromSafeSlice(buf)), -1, 0, out ulong n);
                if (n != 0)
                {
                    AppendBufLocked(buf.AsSpan(0, (int)n));
                }
                if (err != Errno.NOERRNO)
                {
                    if (err == GoErr.EOF || err == Errno.EAGAIN || err == Errno.EBADF)
                    {
                        break;
                    }
                    throw new InvalidOperationException($"host.inode.beforeSave: buffering from pipe failed: {err}");
                }
            }
            if (_bufEnd != _bufOff)
            {
                _haveBuf.Store(1);
            }
        }
    }

    // Go: i.buf = append(i.buf, p...).
    private void AppendBufLocked(ReadOnlySpan<byte> p)
    {
        int len = _bufEnd - _bufOff;
        int cap = (_buf?.Length ?? 0) - _bufOff;
        if (len + p.Length > cap)
        {
            var grown = new byte[GoSliceGrowth.Cap(cap, len + p.Length, 1, noscan: true)];
            if (_buf is not null)
            {
                _buf.AsSpan(_bufOff, len).CopyTo(grown);
            }
            _buf = grown;
            _bufOff = 0;
            _bufEnd = len;
        }
        p.CopyTo(_buf.AsSpan(_bufEnd));
        _bufEnd += p.Length;
    }

    /// <summary>
    /// Remaps the host fd after restore (Go afterLoad). fdmap maps restore
    /// keys to new host fds.
    /// </summary>
    internal void AfterLoad(IReadOnlyDictionary<ResourceID, int> fdmap)
    {
        if (!Restorable)
        {
            Log.Infof($"Skipping host FD ({RestoreKey}) that is not restorable");
            HostFD = -1;
            return;
        }
        if (!fdmap.TryGetValue(RestoreKey, out int fd))
        {
            throw new InvalidOperationException($"no host FD available for {RestoreKey}");
        }
        Log.Debugf($"Remapping host FD from {HostFD} to {fd}");
        HostFD = fd;
        MmapFile.SetFD(fd);
        if (Epollable)
        {
            Errno err = HostSys.SetNonblock(HostFD, true);
            if (err != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"host.inode.afterLoad: failed to set host FD {HostFD} non-blocking: {err}");
            }
            err = FdnotifierPkg.AddFD(HostFD, Queue);
            if (err != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"host.inode.afterLoad: fdnotifier.AddFD({HostFD}) failed: {err}");
            }
        }
    }

    // ---- memmap.Mappable ----

    public Errno AddMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
        MmapFile.AddMapping(ar, offset);
        lock (_mapsMu)
        {
            _mappings.AddMapping(ms, ar, offset, writable);
        }
        return Errno.NOERRNO;
    }

    public void RemoveMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
        MmapFile.RemoveMapping(ar, offset);
        lock (_mapsMu)
        {
            _mappings.RemoveMapping(ms, ar, offset, writable);
        }
    }

    public Errno CopyMapping(IContext ctx, IMappingSpace ms, AddrRange srcAR, AddrRange dstAR, ulong offset, bool writable) =>
        AddMapping(ctx, ms, dstAR, offset, writable);

    public Errno Translate(IContext ctx, MappableRange required, MappableRange optional, AccessType at, out Translation[] ts, out bool busError)
    {
        busError = false;
        ts = [new Translation(optional, MmapFile, optional.Start, AccessType.AnyAccess)];
        return Errno.NOERRNO;
    }

    /// <summary>MappableNoHugepages.</summary>
    public bool MayUseHugepages() => false;

    /// <summary>
    /// Mappings stay valid after restore even when HostFD becomes -1; they
    /// then fail every access.
    /// </summary>
    public Errno InvalidateUnsavable(IContext ctx) => Errno.NOERRNO;
}

/// <summary>A node in another filesystem that exposes a host TTY (Go TTYNode).</summary>
public interface ITTYNode
{
    /// <summary>Removes the node. Called when the TTY's host inode is released, unless SetTTYNode replaced it.</summary>
    void Remove(IContext ctx);
}

/// <summary>Reads and writes a host fd without boxing (Go hostfd.ReadWriterAt from a sync.Pool).</summary>
internal sealed class HostReadWriter : IReader, IWriter
{
    [ThreadStatic]
    private static HostReadWriter? t_cached;

    private int _fd;
    private long _offset;
    private uint _flags;

    /// <summary>Returns a reader and writer at offset (Go GetReadWriterAt).</summary>
    public static HostReadWriter Get(int fd, long offset, uint flags)
    {
        var rw = t_cached ?? new HostReadWriter();
        t_cached = null;
        rw._fd = fd;
        rw._offset = offset;
        rw._flags = flags;
        return rw;
    }

    /// <summary>Returns rw to the per-thread cache (Go PutReadWriterAt).</summary>
    public static void Put(HostReadWriter rw)
    {
        rw._fd = -1;
        t_cached = rw;
    }

    public Errno ReadToBlocks(BlockSeq dsts, out ulong n)
    {
        if (dsts.IsEmpty)
        {
            n = 0;
            return Errno.NOERRNO;
        }
        Errno err = HostfdPkg.Preadv2(_fd, dsts, _offset, _flags, out n);
        if (_offset >= 0)
        {
            _offset += (long)n;
        }
        return err;
    }

    public Errno WriteFromBlocks(BlockSeq srcs, out ulong n)
    {
        if (srcs.IsEmpty)
        {
            n = 0;
            return Errno.NOERRNO;
        }
        Errno err = HostfdPkg.Pwritev2(_fd, srcs, _offset, _flags, out n);
        if (_offset >= 0)
        {
            _offset += (long)n;
        }
        return err;
    }
}
