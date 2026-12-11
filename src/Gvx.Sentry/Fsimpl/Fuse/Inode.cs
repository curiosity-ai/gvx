// Port of pkg/sentry/fsimpl/fuse/inode.go, inode_connection.go,
// inode_refs.go, and seqatomic_time_unsafe.go.
//
// Go's inode embeds kernfs helpers; FuseInode derives from kernfs.Inode and
// overrides the attribute methods, so the base attribute fields stay unused.
// entryTime is one 64-bit value, so a volatile access replaces Go's
// SeqCount. Landlock slots are not ported.

using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Refs;
using Gvx.Sentry.Fsimpl.Kernfs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using FileMode = Gvx.Abi.FileMode;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KtimeT = Gvx.Sentry.Ktime.Time;
using SyncLock = System.Threading.Lock;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Fuse;

/// <summary>A file handle returned by FUSE_CREATE (Go fileHandle).</summary>
internal struct FileHandle
{
    public bool New;
    public ulong Handle;
    public uint Flags;
}

/// <summary>Options of setAttr (Go fhOptions).</summary>
internal struct FhOptions
{
    public bool UseFh;
    public ulong Fh;
}

/// <summary>A FUSE inode (Go inode).</summary>
internal sealed class FuseInode : KInode, IInodeWithOrderedChildren, IInodeWithXattrs, ICheckedObject
{
    private AtomicRefCount _refs;

    /// <summary>The children, as Go's embedded OrderedChildren.</summary>
    public OrderedChildren Children { get; } = new();

    /// <summary>The owning filesystem. Immutable.</summary>
    internal readonly FuseFilesystem Fs;

    // NodeID identifies the inode between userspace and the sentry; Generation
    // tells inodes apart when a node ID is reused. Both are immutable.
    internal ulong NodeID;
    internal readonly ulong Generation;

    // The time at which the entry must be revalidated, in nanoseconds.
    // Reads are atomic; writes need AttrMu.
    private long _entryTime;

    // The version of the last attribute change.
    internal AtomicBitops.Uint64 AttrVersion;

    // The time at which the attributes become invalid. AttrMu protects it.
    internal KtimeT AttrTime;

    // The result of following a symbolic link.
    private ByteString _link;

    // Fh caches the handle of FUSE_CREATE, so Open sends no FUSE_OPEN.
    internal FileHandle Fh;

    internal readonly FileLocks Locks = new();

    /// <summary>Protects the attributes below.</summary>
    internal readonly SyncLock AttrMu = new();

    private AtomicBitops.Uint64 _ino;
    internal AtomicBitops.Uint32 Uid;
    internal AtomicBitops.Uint32 Gid;
    private AtomicBitops.Uint32 _mode;

    // Timestamps in nanoseconds from the Unix epoch.
    private AtomicBitops.Int64 _atime;
    private AtomicBitops.Int64 _mtime;
    private AtomicBitops.Int64 _ctime;

    internal AtomicBitops.Uint64 Size;
    private AtomicBitops.Uint64 _blocks;

    // The link count. Atomic, not protected by AttrMu.
    private AtomicBitops.Uint32 _nlink;

    // Zero if unknown.
    private AtomicBitops.Uint32 _blockSize;

    internal FuseInode(FuseFilesystem fs, ulong nodeID, ulong generation)
    {
        Fs = fs;
        NodeID = nodeID;
        Generation = generation;
    }

    public override FileMode Mode()
    {
        lock (AttrMu)
        {
            return FileModeLocked();
        }
    }

    public override KUID UID()
    {
        lock (AttrMu)
        {
            return new KUID(Uid.Load());
        }
    }

    public override KGID GID()
    {
        lock (AttrMu)
        {
            return new KGID(Gid.Load());
        }
    }

    // filemode returns the mode. AttrMu must be held.
    internal FileMode FileModeLocked() => new((ushort)_mode.Load());

    /// <summary>Sets ctime and mtime to now (Go touchCMtime). AttrMu must be held.</summary>
    internal void TouchCMtime()
    {
        long now = Fs.Clock.Now().Nanoseconds();
        _mtime.Store(now);
        _ctime.Store(now);
    }

    /// <summary>Sets atime to now (Go touchAtime). AttrMu must be held.</summary>
    internal void TouchAtime() => _atime.Store(Fs.Clock.Now().Nanoseconds());

    /// <summary>Initializes the attributes (Go init). isValidType(mode) holds. AttrMu must be held.</summary>
    internal void Init(Credentials creds, uint devMajor, uint devMinor, ulong nodeid, FileMode mode, uint nlink)
    {
        NodeID = nodeid;
        _ino.Store(nodeid);
        _mode.Store(mode.Value);
        Uid.Store(creds.FilesystemKUID.Value);
        Gid.Store(creds.FilesystemKGID.Value);
        _nlink.Store(nlink);
        _blockSize.Store(4096); // Default block size.

        long now = Fs.Clock.Now().Nanoseconds();
        _atime.Store(now);
        _mtime.Store(now);
        _ctime.Store(now);
    }

    /// <summary>Sets the reference count to one.</summary>
    internal void InitRefs() => _refs.InitRefs(this);

    public override void IncRef() => _refs.IncRef(this);

    public override bool TryIncRef() => _refs.TryIncRef(this);

    public override void DecRef(IContext ctx)
    {
        if (_refs.DecRef(this))
        {
            Children.Destroy(ctx);
        }
    }

    /// <inheritdoc/>
    public string RefType() => "fuse.inode";

    /// <inheritdoc/>
    public string LeakMessage() => AtomicRefCount.LeakMessage(this, _refs.ReadRefs());

    /// <inheritdoc/>
    public bool LogRefs() => false;

    public override bool HasChildren() => Children.HasChildren();

    /// <summary>Returns the thread ID of the task of ctx, or 0 (Go pidFromContext).</summary>
    internal static uint PidFromContext(IContext ctx) =>
        KernelT.TaskFromContext(ctx) is { } t ? (uint)t.ThreadID().Value : 0;

    // umaskFromContext returns the umask of the task of ctx, or 0.
    private static uint UmaskFromContext(IContext ctx) =>
        KernelT.TaskFromContext(ctx) is { } t ? t.FSContext().Umask() : 0;

    // updateEntryTime sets the entry deadline. AttrMu must be held.
    internal void UpdateEntryTimeLocked(long entrySec, long entryNSec)
    {
        KtimeT entryTime = Ktime.Ktime.FromTimespec(new Timespec { Sec = entrySec, Nsec = entryNSec });
        Volatile.Write(ref _entryTime, Fs.Clock.Now().AddTime(entryTime).Nanoseconds());
    }

    // allowCredentials checks that creds may call into the filesystem, as
    // Linux's fuse_allow_current_process(). A daemon gets ptrace-like power
    // over its callers, so by default only the mount owner may, which
    // excludes setuid and setgid processes. allow_other lifts this.
    private bool AllowCredentials(Credentials creds)
    {
        if (Fs.Opts.AllowOther)
        {
            // Linux also requires current_in_userns(fc->user_ns); connections
            // have no user namespace here.
            return true;
        }
        return creds.RealKUID == Fs.Opts.Uid &&
            creds.EffectiveKUID == Fs.Opts.Uid &&
            creds.SavedKUID == Fs.Opts.Uid &&
            creds.RealKGID == Fs.Opts.Gid &&
            creds.EffectiveKGID == Fs.Opts.Gid &&
            creds.SavedKGID == Fs.Opts.Gid;
    }

    // ---- inode_connection.go ----

    /// <summary>Makes a request with a fixed-size payload and unmarshals the reply (Go call).</summary>
    internal Errno Call<TIn, TOut>(IContext ctx, uint opcode, in TIn @in, out TOut @out)
        where TIn : unmanaged
        where TOut : unmanaged
    {
        @out = default;
        Request req = Fs.Conn.NewRequest(AuthPkg.CredentialsFromContext(ctx), PidFromContext(ctx), NodeID, opcode, in @in);
        return Finish(ctx, req, out @out);
    }

    /// <summary>Makes a request with a variable-size payload and unmarshals the reply (Go call).</summary>
    internal Errno CallM<TIn, TOut>(IContext ctx, uint opcode, in TIn @in, out TOut @out)
        where TIn : struct, IMarshallable
        where TOut : unmanaged
    {
        @out = default;
        Request req = Fs.Conn.NewRequestM(AuthPkg.CredentialsFromContext(ctx), PidFromContext(ctx), NodeID, opcode, in @in);
        return Finish(ctx, req, out @out);
    }

    private Errno Finish<TOut>(IContext ctx, Request req, out TOut @out) where TOut : unmanaged
    {
        @out = default;
        Errno err = Fs.Conn.Call(ctx, req, out Response? res);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = res!.Error();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return res.UnmarshalPayload(out @out);
    }

    /// <summary>Makes a request that expects no reply payload (Go callNoReply).</summary>
    internal Errno CallNoReply<TIn>(IContext ctx, uint opcode, in TIn @in) where TIn : unmanaged
    {
        Request req = Fs.Conn.NewRequest(AuthPkg.CredentialsFromContext(ctx), PidFromContext(ctx), NodeID, opcode, in @in);
        return FinishNoReply(ctx, req);
    }

    /// <summary>Makes a request with a variable-size payload that expects no reply payload (Go callNoReply).</summary>
    internal Errno CallNoReplyM<TIn>(IContext ctx, uint opcode, in TIn @in) where TIn : struct, IMarshallable
    {
        Request req = Fs.Conn.NewRequestM(AuthPkg.CredentialsFromContext(ctx), PidFromContext(ctx), NodeID, opcode, in @in);
        return FinishNoReply(ctx, req);
    }

    private Errno FinishNoReply(IContext ctx, Request req)
    {
        Errno err = Fs.Conn.Call(ctx, req, out Response? res);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return res!.Error();
    }

    /// <summary>Makes a request and returns the raw response (Go callRaw).</summary>
    internal Errno CallRaw<TIn>(IContext ctx, uint opcode, in TIn payload, out Response? res) where TIn : unmanaged
    {
        Request req = Fs.Conn.NewRequest(AuthPkg.CredentialsFromContext(ctx), PidFromContext(ctx), NodeID, opcode, in payload);
        return Fs.Conn.Call(ctx, req, out res);
    }

    /// <summary>Makes a request with a variable-size payload and returns the raw response (Go callRaw).</summary>
    internal Errno CallRawM<TIn>(IContext ctx, uint opcode, in TIn payload, out Response? res) where TIn : struct, IMarshallable
    {
        Request req = Fs.Conn.NewRequestM(AuthPkg.CredentialsFromContext(ctx), PidFromContext(ctx), NodeID, opcode, in payload);
        return Fs.Conn.Call(ctx, req, out res);
    }

    // ---- entries ----

    // newEntry asks the server to create or look up an entry and builds its
    // inode from the reply. Shared by FUSE_MKNOD, FUSE_MKDIR, FUSE_SYMLINK,
    // FUSE_LINK, FUSE_LOOKUP, and FUSE_CREATE.
    private Errno NewEntry<TIn>(IContext ctx, uint fileType, uint opcode, in TIn payload, out KInode? inode) where TIn : struct, IMarshallable
    {
        inode = null;
        Errno err;
        FUSECreateOut @out = default;
        if (opcode == Linux.FUSE_CREATE)
        {
            err = CallM(ctx, opcode, in payload, out @out);
        }
        else
        {
            err = CallM(ctx, opcode, in payload, out @out.FUSEEntryOut);
        }
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (@out.FUSEEntryOut.NodeID == 0)
        {
            return opcode == Linux.FUSE_LOOKUP ? Errno.ENOENT : Errno.EIO;
        }
        if (@out.FUSEEntryOut.NodeID == Linux.FUSE_ROOT_ID)
        {
            return Errno.EIO;
        }
        if (opcode != Linux.FUSE_LOOKUP && ((@out.FUSEEntryOut.Attr.Mode & Linux.S_IFMT) ^ fileType) != 0)
        {
            return Errno.EIO;
        }
        err = Fs.NewInode(ctx, @out.FUSEEntryOut, out FuseInode? child);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (opcode == Linux.FUSE_CREATE)
        {
            // FUSE_CREATE returns a file handle. Keep it in the child so that
            // Open uses it; Open clears Fh.New once it does.
            child!.Fh.New = true;
            child.Fh.Handle = @out.FUSEOpenOut.Fh;
            child.Fh.Flags = @out.FUSEOpenOut.OpenFlag;
        }
        inode = child;
        return Errno.NOERRNO;
    }

    // ---- attributes ----

    /// <summary>Returns the cached attributes as a FUSEAttr (Go getFUSEAttr). AttrMu must be held.</summary>
    internal FUSEAttr GetFUSEAttr()
    {
        const long ns = 1_000_000_000L;
        return new FUSEAttr
        {
            Ino = _ino.Load(),
            UID = Uid.Load(),
            GID = Gid.Load(),
            Size = Size.Load(),
            Blocks = _blocks.Load(),
            Mode = FileModeLocked().Value,
            BlkSize = _blockSize.Load(),
            Atime = (ulong)(_atime.Load() / ns),
            Mtime = (ulong)(_mtime.Load() / ns),
            Ctime = (ulong)(_ctime.Load() / ns),
            AtimeNsec = (uint)(_atime.Load() % ns),
            MtimeNsec = (uint)(_mtime.Load() % ns),
            CtimeNsec = (uint)(_ctime.Load() % ns),
            Nlink = _nlink.Load(),
        };
    }

    /// <summary>Converts a FUSEAttr to a Statx (Go statFromFUSEAttr).</summary>
    internal static Statx StatFromFUSEAttr(in FUSEAttr attr, uint mask, uint devMinor)
    {
        var stat = new Statx { Mask = mask, Blksize = attr.BlkSize, DevMajor = Linux.UNNAMED_MAJOR, DevMinor = devMinor };
        (ushort rdevMajor, uint rdevMinor) = Linux.DecodeDeviceID(attr.Rdev);
        stat.RdevMajor = rdevMajor;
        stat.RdevMinor = rdevMinor;
        if ((mask & (Linux.STATX_MODE | Linux.STATX_TYPE)) != 0)
        {
            stat.Mode = (ushort)attr.Mode;
        }
        if ((mask & Linux.STATX_NLINK) != 0)
        {
            stat.Nlink = attr.Nlink;
        }
        if ((mask & Linux.STATX_UID) != 0)
        {
            stat.UID = attr.UID;
        }
        if ((mask & Linux.STATX_GID) != 0)
        {
            stat.GID = attr.GID;
        }
        if ((mask & Linux.STATX_ATIME) != 0)
        {
            stat.Atime = new StatxTimestamp { Sec = (long)attr.Atime, Nsec = attr.AtimeNsec };
        }
        if ((mask & Linux.STATX_MTIME) != 0)
        {
            stat.Mtime = new StatxTimestamp { Sec = (long)attr.Mtime, Nsec = attr.MtimeNsec };
        }
        if ((mask & Linux.STATX_CTIME) != 0)
        {
            stat.Ctime = new StatxTimestamp { Sec = (long)attr.Ctime, Nsec = attr.CtimeNsec };
        }
        if ((mask & Linux.STATX_INO) != 0)
        {
            stat.Ino = attr.Ino;
        }
        if ((mask & Linux.STATX_SIZE) != 0)
        {
            stat.Size = attr.Size;
        }
        if ((mask & Linux.STATX_BLOCKS) != 0)
        {
            stat.Blocks = attr.Blocks;
        }
        return stat;
    }

    /// <summary>
    /// Fetches the attributes with FUSE_GETATTR and updates the cache unless
    /// the local version is newer (Go getAttr). AttrMu must be held.
    /// </summary>
    internal Errno GetAttr(IContext ctx, uint flags, ulong fh, out FUSEAttr attr)
    {
        attr = default;
        var @in = new FUSEGetAttrIn { GetAttrFlags = flags, Fh = fh };
        Errno err = Call(ctx, Linux.FUSE_GETATTR, in @in, out FUSEAttrOut @out);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        // A newer local version wins.
        lock (Fs.Conn.Mu)
        {
            ulong attributeVersion = Fs.Conn.AttributeVersion.Load();
            if (attributeVersion != 0 && AttrVersion.Load() > attributeVersion)
            {
                attr = GetFUSEAttr();
                return Errno.NOERRNO;
            }
        }
        UpdateAttrs(@out.Attr, (long)@out.AttrValid, @out.AttrValidNsec);
        attr = @out.Attr;
        return Errno.NOERRNO;
    }

    /// <summary>Refreshes the attributes for internal use: read, write, lseek (Go reviseAttr). AttrMu must be held.</summary>
    internal Errno ReviseAttr(IContext ctx, uint flags, ulong fh) => GetAttr(ctx, flags, fh, out _);

    // fattrMaskFromStats converts a statx mask to the FATTR mask of
    // include/linux/fs.h. Go walks a map; the OR does not depend on order.
    private static uint FattrMaskFromStats(uint mask)
    {
        uint fuseAttrMask = 0;
        if ((mask & Linux.STATX_MODE) != 0)
        {
            fuseAttrMask |= Linux.FATTR_MODE;
        }
        if ((mask & Linux.STATX_UID) != 0)
        {
            fuseAttrMask |= Linux.FATTR_UID;
        }
        if ((mask & Linux.STATX_GID) != 0)
        {
            fuseAttrMask |= Linux.FATTR_GID;
        }
        if ((mask & Linux.STATX_SIZE) != 0)
        {
            fuseAttrMask |= Linux.FATTR_SIZE;
        }
        if ((mask & Linux.STATX_ATIME) != 0)
        {
            fuseAttrMask |= Linux.FATTR_ATIME;
        }
        if ((mask & Linux.STATX_MTIME) != 0)
        {
            fuseAttrMask |= Linux.FATTR_MTIME;
        }
        if ((mask & Linux.STATX_CTIME) != 0)
        {
            fuseAttrMask |= Linux.FATTR_CTIME;
        }
        return fuseAttrMask;
    }

    /// <summary>Sends FUSE_SETATTR and caches the reply (Go setAttr). AttrMu must be held.</summary>
    internal Errno SetAttr(IContext ctx, SetStatOptions opts, FhOptions fhOpts)
    {
        // Keep the file type when assigning a new mode.
        uint fattrMask = FattrMaskFromStats(opts.Stat.Mask);
        if (fhOpts.UseFh)
        {
            fattrMask |= Linux.FATTR_FH;
        }
        if ((opts.Stat.Mask & Linux.STATX_ATIME) != 0 && opts.Stat.Atime.Nsec == Linux.UTIME_NOW)
        {
            fattrMask |= Linux.FATTR_ATIME_NOW;
        }
        // As in Go, UTIME_NOW for mtime sets FATTR_ATIME_NOW.
        if ((opts.Stat.Mask & Linux.STATX_MTIME) != 0 && opts.Stat.Mtime.Nsec == Linux.UTIME_NOW)
        {
            fattrMask |= Linux.FATTR_ATIME_NOW;
        }
        var @in = new FUSESetAttrIn
        {
            Valid = fattrMask,
            Fh = fhOpts.Fh,
            Size = opts.Stat.Size,
            Atime = (ulong)opts.Stat.Atime.Sec,
            Mtime = (ulong)opts.Stat.Mtime.Sec,
            Ctime = (ulong)opts.Stat.Ctime.Sec,
            AtimeNsec = opts.Stat.Atime.Nsec,
            MtimeNsec = opts.Stat.Mtime.Nsec,
            CtimeNsec = opts.Stat.Ctime.Nsec,
            Mode = (uint)(ushort)(FileModeLocked().FileType().Value | opts.Stat.Mode),
            UID = opts.Stat.UID,
            GID = opts.Stat.GID,
        };
        Errno err = Call(ctx, Linux.FUSE_SETATTR, in @in, out FUSEAttrOut @out);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        UpdateAttrs(@out.Attr, (long)@out.AttrValid, @out.AttrValidNsec);
        return Errno.NOERRNO;
    }

    /// <summary>Caches attributes from the server (Go updateAttrs). AttrMu must be held.</summary>
    internal void UpdateAttrs(in FUSEAttr attr, long validSec, long validNSec)
    {
        lock (Fs.Conn.Mu)
        {
            AttrVersion.Store(Fs.Conn.AttributeVersion.Add(1));
        }
        AttrTime = Fs.Clock.Now().AddTime(Ktime.Ktime.FromTimespec(new Timespec { Sec = validSec, Nsec = validNSec }));

        _ino.Store(attr.Ino);

        _mode.Store((attr.Mode & 0xFFF /* 07777 */) | (_mode.Load() & Linux.S_IFMT));
        Uid.Store(attr.UID);
        Gid.Store(attr.GID);

        _atime.Store(attr.ATimeNsec());
        _mtime.Store(attr.MTimeNsec());
        _ctime.Store(attr.CTimeNsec());

        Size.Store(attr.Size);
        _blocks.Store(attr.Blocks);
        _nlink.Store(attr.Nlink);

        if (!Fs.Opts.DefaultPermissions)
        {
            _mode.Store(_mode.Load() & ~(uint)Linux.S_ISVTX);
        }
    }

    /// <summary>Checks permissions; by default the server decides (Go CheckPermissions).</summary>
    public override Errno CheckPermissions(IContext ctx, Credentials creds, AccessTypes ats)
    {
        if (!AllowCredentials(creds))
        {
            return Errno.EACCES;
        }

        // fusefs leaves permission checks to the server, unless the
        // default_permissions mount option asks for standard Unix checks.
        lock (AttrMu)
        {
            bool refreshed = false;
            bool local = Fs.Opts.DefaultPermissions || ((ats & AccessTypes.MayExec) != 0 && FileModeLocked().FileType().Value == Linux.S_IFREG);
            if (local && Fs.Clock.Now().After(AttrTime))
            {
                refreshed = true;
                Errno gerr = GetAttr(ctx, 0, 0, out _);
                if (gerr != Errno.NOERRNO)
                {
                    return gerr;
                }
            }

            if (Fs.Opts.DefaultPermissions || ((ats & AccessTypes.MayExec) != 0 && FileModeLocked().FileType().Value == Linux.S_IFREG))
            {
                Errno err = VfsFns.GenericCheckPermissions(creds, ats, new FileMode((ushort)_mode.Load()), null, new KUID(Uid.Load()), new KGID(Gid.Load()));
                if (err == Errno.EACCES && !refreshed)
                {
                    Errno gerr = GetAttr(ctx, 0, 0, out _);
                    if (gerr != Errno.NOERRNO)
                    {
                        return gerr;
                    }
                    return VfsFns.GenericCheckPermissions(creds, ats, new FileMode((ushort)_mode.Load()), null, new KUID(Uid.Load()), new KGID(Gid.Load()));
                }
                return err;
            }

            if ((ats & (AccessTypes.MayRead | AccessTypes.MayWrite | AccessTypes.MayExec)) != 0)
            {
                if (Fs.Conn.NoAccess.Load())
                {
                    return Errno.NOERRNO;
                }
                var @in = new FUSEAccessIn { Mask = (uint)ats };
                Errno err = CallNoReply(ctx, Linux.FUSE_ACCESS, in @in);
                if (err == Errno.ENOSYS)
                {
                    Fs.Conn.NoAccess.Store(true);
                    return Errno.NOERRNO;
                }
                return err;
            }
            return Errno.NOERRNO;
        }
    }

    /// <summary>Opens the inode, sending FUSE_OPEN or FUSE_OPENDIR as needed (Go Open).</summary>
    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry d, OpenOptions opts, out FileDescription? vfd)
    {
        vfd = null;
        lock (AttrMu)
        {
            if ((opts.Flags & (uint)Linux.O_LARGEFILE) == 0 && Size.Load() > Linux.MAX_NON_LFS)
            {
                return Errno.EOVERFLOW;
            }
            opts.Flags &= (uint)(Linux.O_ACCMODE | Linux.O_CREAT | Linux.O_EXCL | Linux.O_TRUNC |
                Linux.O_DIRECTORY | Linux.O_NOFOLLOW | Linux.O_NONBLOCK | Linux.O_NOCTTY |
                Linux.O_APPEND | Linux.O_DIRECT);

            FuseFileDescription fd;
            uint opcode;
            FileMode ft = FileModeLocked().FileType();
            switch (ft.Value)
            {
                case Linux.S_IFREG:
                    fd = new RegularFileFD();
                    opcode = Linux.FUSE_OPEN;
                    break;
                case Linux.S_IFDIR:
                    if ((opts.Flags & Linux.O_CREAT) != 0)
                    {
                        return Errno.EISDIR;
                    }
                    if ((VfsFns.AccessTypesForOpenFlags(opts) & AccessTypes.MayWrite) != 0)
                    {
                        return Errno.EISDIR;
                    }
                    if ((opts.Flags & Linux.O_DIRECT) != 0)
                    {
                        return Errno.EINVAL;
                    }
                    fd = new DirectoryFD();
                    opcode = Linux.FUSE_OPENDIR;
                    break;
                case Linux.S_IFLNK:
                    return Errno.ELOOP;
                default:
                    WarnUnknownType(ft);
                    return Errno.EINVAL;
            }

            fd.SetLocks(Locks);
            // FOPEN_KEEP_CACHE is the default flag for noOpen.
            fd.OpenFlag = Linux.FOPEN_KEEP_CACHE;

            // Send an open request unless FUSE_CREATE returned the handle, or
            // the server does not support open for regular files.
            bool willSendOpen = !Fh.New && (!Fs.Conn.NoOpen || FileModeLocked().IsDir());

            bool truncateRegFile = (opts.Flags & Linux.O_TRUNC) != 0 && FileModeLocked().FileType().Value == Linux.S_IFREG;
            if (truncateRegFile && !(willSendOpen && Fs.Conn.AtomicOTrunc))
            {
                // Without atomic O_TRUNC, or without an open request, truncate
                // before Open. libfuse: "If [atomic O_TRUNC is] disabled, and an
                // application specifies O_TRUNC, fuse first calls truncate()
                // and then open() with O_TRUNC filtered out."
                var sopts = new SetStatOptions { Stat = new Statx { Size = 0, Mask = Linux.STATX_SIZE } };
                Errno err = SetAttr(ctx, sopts, new FhOptions { UseFh = false });
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }

            if (Fh.New)
            {
                fd.OpenFlag = Fh.Flags;
                fd.Fh = Fh.Handle;
                Fh.New = false;
            }
            else if (willSendOpen)
            {
                var @in = new FUSEOpenIn { Flags = opts.Flags & ~(uint)(Linux.O_CREAT | Linux.O_EXCL | Linux.O_NOCTTY) };
                // Clear O_TRUNC if the server does not support it.
                if (!Fs.Conn.AtomicOTrunc)
                {
                    @in.Flags &= ~(uint)Linux.O_TRUNC;
                }
                Errno err = Call(ctx, opcode, in @in, out FUSEOpenOut @out);
                if (err != Errno.NOERRNO)
                {
                    if (err == Errno.ENOSYS && !FileModeLocked().IsDir())
                    {
                        Fs.Conn.NoOpen = true;
                        // The refused open was to carry O_TRUNC; truncate with SETATTR.
                        if (truncateRegFile && Fs.Conn.AtomicOTrunc)
                        {
                            var sopts = new SetStatOptions { Stat = new Statx { Size = 0, Mask = Linux.STATX_SIZE } };
                            Errno serr = SetAttr(ctx, sopts, new FhOptions { UseFh = false });
                            if (serr != Errno.NOERRNO)
                            {
                                return serr;
                            }
                        }
                    }
                    else
                    {
                        return err;
                    }
                }
                else
                {
                    fd.OpenFlag = @out.OpenFlag;
                    fd.Fh = @out.Fh;
                    // With atomic O_TRUNC, the open truncated the file.
                    if (truncateRegFile && Fs.Conn.AtomicOTrunc)
                    {
                        lock (Fs.Conn.Mu)
                        {
                            AttrVersion.Store(Fs.Conn.AttributeVersion.Add(1));
                        }
                        Size.Store(0);
                        TouchCMtime();
                    }
                }
            }
            if (FileModeLocked().IsDir())
            {
                fd.OpenFlag &= ~(uint)Linux.FOPEN_DIRECT_IO;
            }

            fd.DirectIO = (fd.OpenFlag & Linux.FOPEN_DIRECT_IO) != 0;
            var fdOptions = new FileDescriptionOptions();
            if ((fd.OpenFlag & Linux.FOPEN_NONSEEKABLE) != 0)
            {
                fdOptions.DenyPRead = true;
                fdOptions.DenyPWrite = true;
                fd.Nonseekable = true;
            }

            Errno ierr = fd.Vfsfd.Init(fd, opts.Flags, rp.Credentials(), rp.Mount(), d.VFSDentry(), fdOptions);
            if (ierr != Errno.NOERRNO)
            {
                return ierr;
            }
            vfd = fd.Vfsfd;
            return Errno.NOERRNO;
        }
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static void WarnUnknownType(FileMode ft) => Log.Warningf($"Open on unknown file type: {ft.Value}");

    /// <summary>Revalidates a cached entry with FUSE_LOOKUP once it expires (Go Valid).</summary>
    public override bool Valid(IContext ctx, KDentry parent, ReadOnlySpan<byte> name)
    {
        KtimeT now = Fs.Clock.Now();
        if (KtimeT.FromNanoseconds(Volatile.Read(ref _entryTime)).After(now))
        {
            return true;
        }

        lock (AttrMu)
        {
            if (KtimeT.FromNanoseconds(Volatile.Read(ref _entryTime)).After(now))
            {
                return true;
            }

            var @in = new FUSELookupIn { Name = new CString(new ByteString(name)) };
            Request req = Fs.Conn.NewRequestM(AuthPkg.CredentialsFromContext(ctx), PidFromContext(ctx), ((FuseInode)parent.Inode()).NodeID, Linux.FUSE_LOOKUP, in @in);
            if (Fs.Conn.Call(ctx, req, out Response? res) != Errno.NOERRNO)
            {
                return false;
            }
            if (res!.Error() != Errno.NOERRNO)
            {
                return false;
            }
            if (res.UnmarshalPayload(out FUSEEntryOut @out) != Errno.NOERRNO)
            {
                return false;
            }
            if (NodeID != @out.NodeID)
            {
                return false;
            }
            // Like Go, enforce fuse_stale_inode() but not fuse_invalid_attr().
            if (Generation != @out.Generation)
            {
                return false;
            }
            if (((_mode.RacyLoad() ^ @out.Attr.Mode) & Linux.S_IFMT) != 0)
            {
                return false;
            }
            UpdateEntryTimeLocked((long)@out.EntryValid, @out.EntryValidNSec);
            return true;
        }
    }

    /// <summary>Looks up a child with FUSE_LOOKUP (Go Lookup).</summary>
    public override Errno Lookup(IContext ctx, ReadOnlySpan<byte> name, out KInode? inode)
    {
        var @in = new FUSELookupIn { Name = new CString(new ByteString(name)) };
        return NewEntry(ctx, 0, Linux.FUSE_LOOKUP, in @in, out inode);
    }

    /// <summary>
    /// Keeps looked-up dentries in the tree (Go Keep): inodes from Lookup
    /// may name files on the server that can be unlinked or removed.
    /// </summary>
    public override bool Keep() => true;

    /// <summary>Lists nothing; directoryFD lists entries (Go IterDirents).</summary>
    public override Errno IterDirents(IContext ctx, Mount mnt, IIterDirentsCallback cb, long offset, long relOffset, out long newOffset)
    {
        newOffset = offset;
        return Errno.NOERRNO;
    }

    /// <summary>Creates a regular file with FUSE_CREATE, or FUSE_MKNOD if the server lacks it (Go NewFile).</summary>
    public override Errno NewFile(IContext ctx, ByteString name, OpenOptions opts, out KInode? inode)
    {
        opts.Flags &= (uint)(Linux.O_ACCMODE | Linux.O_CREAT | Linux.O_EXCL | Linux.O_TRUNC |
            Linux.O_DIRECTORY | Linux.O_NOFOLLOW | Linux.O_NONBLOCK | Linux.O_NOCTTY);
        if (!Fs.Conn.NoCreate)
        {
            var cin = new FUSECreateIn
            {
                CreateMeta = new FUSECreateMeta
                {
                    Flags = opts.Flags,
                    Mode = opts.Mode.Value | (uint)Linux.S_IFREG,
                    Umask = UmaskFromContext(ctx),
                },
                Name = new CString(name),
            };
            Errno err = NewEntry(ctx, Linux.S_IFREG, Linux.FUSE_CREATE, in cin, out inode);
            if (err == Errno.NOERRNO || err != Errno.ENOSYS)
            {
                return err;
            }
            Fs.Conn.NoCreate = true;
        }
        // The MKNOD reply carries no file handle, so Open sends FUSE_OPEN.
        var @in = new FUSEMknodIn
        {
            MknodMeta = new FUSEMknodMeta
            {
                Mode = opts.Mode.Value | (uint)Linux.S_IFREG,
                Rdev = 0,
                Umask = UmaskFromContext(ctx),
            },
            Name = new CString(name),
        };
        return NewEntry(ctx, Linux.S_IFREG, Linux.FUSE_MKNOD, in @in, out inode);
    }

    /// <summary>Creates a node with FUSE_MKNOD (Go NewNode).</summary>
    public override Errno NewNode(IContext ctx, ByteString name, MknodOptions opts, out KInode? inode)
    {
        var @in = new FUSEMknodIn
        {
            MknodMeta = new FUSEMknodMeta
            {
                Mode = opts.Mode.Value,
                Rdev = Linux.MakeDeviceID((ushort)opts.DevMajor, opts.DevMinor),
                Umask = UmaskFromContext(ctx),
            },
            Name = new CString(name),
        };
        return NewEntry(ctx, opts.Mode.FileType().Value, Linux.FUSE_MKNOD, in @in, out inode);
    }

    /// <summary>Creates a symlink with FUSE_SYMLINK (Go NewSymlink).</summary>
    public override Errno NewSymlink(IContext ctx, ByteString name, ByteString target, out KInode? inode)
    {
        var @in = new FUSESymlinkIn { Name = new CString(name), Target = new CString(target) };
        return NewEntry(ctx, Linux.S_IFLNK, Linux.FUSE_SYMLINK, in @in, out inode);
    }

    /// <summary>Creates a hard link with FUSE_LINK (Go NewLink).</summary>
    public override Errno NewLink(IContext ctx, ByteString name, KInode target, out KInode? inode)
    {
        var targetInode = (FuseInode)target;
        var @in = new FUSELinkIn { OldNodeID = targetInode.NodeID, Name = new CString(name) };
        return NewEntry(ctx, targetInode.Mode().FileType().Value, Linux.FUSE_LINK, in @in, out inode);
    }

    /// <summary>Removes a child with FUSE_UNLINK (Go Unlink).</summary>
    public override Errno Unlink(IContext ctx, ByteString name, KInode child)
    {
        var @in = new FUSEUnlinkIn { Name = new CString(name) };
        return CallNoReplyM(ctx, Linux.FUSE_UNLINK, in @in);
    }

    /// <summary>Creates a directory with FUSE_MKDIR (Go NewDir).</summary>
    public override Errno NewDir(IContext ctx, ByteString name, MkdirOptions opts, out KInode? inode)
    {
        var @in = new FUSEMkdirIn
        {
            MkdirMeta = new FUSEMkdirMeta { Mode = opts.Mode.Value, Umask = UmaskFromContext(ctx) },
            Name = new CString(name),
        };
        return NewEntry(ctx, Linux.S_IFDIR, Linux.FUSE_MKDIR, in @in, out inode);
    }

    /// <summary>Removes a directory with FUSE_RMDIR (Go RmDir).</summary>
    public override Errno RmDir(IContext ctx, ByteString name, KInode child)
    {
        var @in = new FUSERmDirIn { Name = new CString(name) };
        return CallNoReplyM(ctx, Linux.FUSE_RMDIR, in @in);
    }

    /// <summary>Renames a child with FUSE_RENAME (Go Rename).</summary>
    public override Errno Rename(IContext ctx, ByteString oldname, ByteString newname, KInode child, KInode dstDir)
    {
        var dstDirInode = (FuseInode)dstDir;
        var @in = new FUSERenameIn { Newdir = dstDirInode.NodeID, Oldname = new CString(oldname), Newname = new CString(newname) };
        return CallNoReplyM(ctx, Linux.FUSE_RENAME, in @in);
    }

    /// <summary>Returns the symlink target for path resolution (Go Getlink).</summary>
    public override Errno Getlink(IContext ctx, Mount mnt, out VirtualDentry vd, out ByteString target)
    {
        vd = default;
        return Readlink(ctx, mnt, out target);
    }

    /// <summary>Reads the symlink target with FUSE_READLINK and caches it (Go Readlink).</summary>
    public override Errno Readlink(IContext ctx, Mount mnt, out ByteString target)
    {
        target = default;
        lock (AttrMu)
        {
            if ((FileModeLocked().FileType().Value & Linux.S_IFLNK) == 0)
            {
                return Errno.EINVAL;
            }
            if (_link.Length == 0)
            {
                Request req = Fs.Conn.NewRequestM(AuthPkg.CredentialsFromContext(ctx), PidFromContext(ctx), NodeID, Linux.FUSE_READLINK, default(FUSEEmptyIn));
                Errno err = Fs.Conn.Call(ctx, req, out Response? res);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = res!.Error();
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                _link = new ByteString(res.Data.AsSpan((int)Linux.SizeOfFUSEHeaderOut));
                if (!mnt.Options().ReadOnly)
                {
                    AttrTime = KtimeT.ZeroTime;
                }
            }
            target = _link;
            return Errno.NOERRNO;
        }
    }

    /// <summary>Returns the attributes, fetching them when stale (Go Stat).</summary>
    public override Errno Stat(IContext ctx, VfsFilesystem fs, StatOptions opts, out Statx stat)
    {
        Credentials creds = AuthPkg.CredentialsFromContext(ctx);
        if (!AllowCredentials(creds))
        {
            if (opts.Mask == 0)
            {
                stat = new Statx { DevMajor = Linux.UNNAMED_MAJOR, DevMinor = Fs.DevMinor };
                return Errno.NOERRNO;
            }
            stat = default;
            return Errno.EACCES;
        }

        // FUSE_STATX is not supported, so neither is btime.
        opts.Mask &= Linux.STATX_BASIC_STATS;

        lock (AttrMu)
        {
            bool sync;
            if (opts.Mask == 0)
            {
                sync = false;
            }
            else if (opts.Sync == Linux.AT_STATX_FORCE_SYNC)
            {
                sync = true;
            }
            else if (opts.Sync == Linux.AT_STATX_DONT_SYNC)
            {
                sync = false;
            }
            else
            {
                // Per-field cache validity is not supported.
                sync = AttrTime.Before(Fs.Clock.Now());
            }

            if (sync)
            {
                Errno err = GetAttr(ctx, 0, 0, out FUSEAttr attr);
                if (err != Errno.NOERRNO)
                {
                    stat = default;
                    return err;
                }
                stat = StatFromFUSEAttr(attr, opts.Mask, Fs.DevMinor);
                return Errno.NOERRNO;
            }
            stat = StatFromFUSEAttr(GetFUSEAttr(), opts.Mask, Fs.DevMinor);
            return Errno.NOERRNO;
        }
    }

    /// <summary>Returns filesystem statistics with FUSE_STATFS (Go StatFS).</summary>
    public override Errno StatFS(IContext ctx, VfsFilesystem fs, out Statfs statfs)
    {
        if (!AllowCredentials(AuthPkg.CredentialsFromContext(ctx)))
        {
            statfs = new Statfs { Type = Linux.FUSE_SUPER_MAGIC };
            return Errno.NOERRNO;
        }
        Errno err = CallM(ctx, Linux.FUSE_STATFS, default(FUSEEmptyIn), out FUSEStatfsOut @out);
        if (err != Errno.NOERRNO)
        {
            statfs = default;
            return err;
        }
        statfs = new Statfs
        {
            Type = Linux.FUSE_SUPER_MAGIC,
            Blocks = @out.Blocks,
            BlocksFree = @out.BlocksFree,
            BlocksAvailable = @out.BlocksAvailable,
            Files = @out.Files,
            FilesFree = @out.FilesFree,
            BlockSize = @out.BlockSize,
            NameLength = @out.NameLength,
            FragmentSize = @out.FragmentSize,
        };
        return Errno.NOERRNO;
    }

    /// <summary>Sets attributes with FUSE_SETATTR (Go SetStat).</summary>
    public override Errno SetStat(IContext ctx, VfsFilesystem fs, Credentials creds, SetStatOptions opts)
    {
        if (!AllowCredentials(creds))
        {
            return Errno.EACCES;
        }
        lock (AttrMu)
        {
            Errno err = VfsFns.CheckSetStat(ctx, creds, ref opts, FileModeLocked(), null, new KUID(Uid.Load()), new KGID(Gid.Load()));
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (opts.Stat.Mask == 0)
            {
                return Errno.NOERRNO;
            }
            return SetAttr(ctx, opts, new FhOptions { UseFh = false });
        }
    }

    /// <summary>Gets an xattr with FUSE_GETXATTR (Go GetXattr).</summary>
    public Errno GetXattr(IContext ctx, GetXattrOptions opts, out ByteString value)
    {
        value = default;
        var @in = new FUSEGetXattrIn
        {
            Hdr = new FUSEGetXattrHdr { Size = (uint)opts.Size },
            Name = new CString(ByteString.FromString(opts.Name)),
        };
        Errno err = CallRawM(ctx, Linux.FUSE_GETXATTR, in @in, out Response? res);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = res!.Error();
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        if (opts.Size == 0)
        {
            err = res.UnmarshalPayload(out FUSEGetXattrOut @out);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            value = new ByteString(new byte[@out.Size]);
            return Errno.NOERRNO;
        }
        if (!res.HasPayload())
        {
            return Errno.NOERRNO;
        }
        value = new ByteString(res.Payload());
        return Errno.NOERRNO;
    }

    /// <summary>Sets an xattr with FUSE_SETXATTR (Go SetXattr).</summary>
    public Errno SetXattr(IContext ctx, SetXattrOptions opts)
    {
        byte[] value = opts.Value ?? [];
        var @in = new FUSESetXattrIn
        {
            Hdr = new FUSESetXattrHdr { Size = (uint)value.Length, Flags = opts.Flags },
            Name = new CString(ByteString.FromString(opts.Name)),
            Value = value,
        };
        return CallNoReplyM(ctx, Linux.FUSE_SETXATTR, in @in);
    }

    /// <summary>Lists xattrs with FUSE_LISTXATTR (Go ListXattr).</summary>
    public Errno ListXattr(IContext ctx, ulong size, out List<string>? names)
    {
        names = null;
        var @in = new FUSEGetXattrHdr { Size = (uint)size };
        Errno err = CallRaw(ctx, Linux.FUSE_LISTXATTR, in @in, out Response? res);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = res!.Error();
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        if (size == 0)
        {
            err = res.UnmarshalPayload(out FUSEGetXattrOut @out);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (@out.Size == 0)
            {
                return Errno.NOERRNO;
            }
            if (@out.Size > Linux.XATTR_LIST_MAX)
            {
                return Errno.E2BIG;
            }
            names = [new string('\0', (int)@out.Size - 1)];
            return Errno.NOERRNO;
        }

        if (!res.HasPayload())
        {
            return Errno.NOERRNO;
        }
        ReadOnlySpan<byte> payload = res.Payload();
        if (payload.Length > Linux.XATTR_LIST_MAX)
        {
            return Errno.E2BIG;
        }

        int start = 0;
        for (int idx = 0; idx < payload.Length; idx++)
        {
            if (payload[idx] == 0)
            {
                ReadOnlySpan<byte> name = payload[start..idx];
                if (name.Length > Linux.XATTR_NAME_MAX)
                {
                    names = null;
                    return Errno.ERANGE;
                }
                names ??= [];
                names.Add(Encoding.UTF8.GetString(name));
                start = idx + 1;
            }
        }
        return Errno.NOERRNO;
    }

    /// <summary>Removes an xattr with FUSE_REMOVEXATTR (Go RemoveXattr).</summary>
    public Errno RemoveXattr(IContext ctx, string name)
    {
        var @in = new CString(ByteString.FromString(name));
        return CallNoReplyM(ctx, Linux.FUSE_REMOVEXATTR, in @in);
    }
}
