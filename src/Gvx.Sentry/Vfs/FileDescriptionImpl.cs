// Port of the FileDescriptionImpl interface in file_description.go and the
// helpers in file_description_impl_util.go.
//
// Go composes implementations by embedding helper structs
// (FileDescriptionDefaultImpl, LockFD, NoLockFD, BadLockFD,
// DirectoryFileDescriptionDefaultImpl, DentryMetadataFileDescriptionImpl).
// The port uses one abstract base class whose virtual methods have the
// FileDescriptionDefaultImpl behavior:
//
//   - Locks: the base behaves as NoLockFD until InitLocks (Go LockFD.Init)
//     installs a FileLocks; then it behaves as LockFD. BadLockFD
//     implementations override the lock methods with BadLockFD helpers.
//   - DirectoryFileDescriptionImpl is a subclass with the directory defaults.
//   - DynamicBytesFileDescriptionImpl is a subclass.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using LockType = Gvx.Sentry.Fsimpl.LockType;
using Locks = Gvx.Sentry.Fsimpl.Locks;
using Lock = System.Threading.Lock;
using Gvx.Sentry.Memmap;
using Gvx.Segment;
using Gvx.Usermem;
using Gvx.Waiter;
using FileMode = Gvx.Abi.FileMode;

namespace Gvx.Sentry.Vfs;

/// <summary>
/// File-specific behavior of a FileDescription (Go FileDescriptionImpl
/// with the FileDescriptionDefaultImpl defaults).
/// </summary>
public abstract class FileDescriptionImpl
{
    private FileLocks? _locks;

    /// <summary>Releases resources when the last reference to the file is dropped.</summary>
    public abstract void Release(IContext ctx);

    /// <summary>Called when a file descriptor for the file is closed.</summary>
    public virtual Errno OnClose(IContext ctx) => Errno.NOERRNO;

    /// <summary>Returns file metadata.</summary>
    public abstract Errno Stat(IContext ctx, StatOptions opts, out Statx stat);

    /// <summary>Updates file metadata.</summary>
    public abstract Errno SetStat(IContext ctx, SetStatOptions opts);

    public virtual Errno StatFS(IContext ctx, out Statfs statfs)
    {
        statfs = default;
        return Errno.ENOSYS;
    }

    public virtual Errno Allocate(IContext ctx, ulong mode, ulong offset, ulong length) => Errno.ENODEV;

    public virtual EventMask Readiness(EventMask mask) => EventMask.ReadableEvents | EventMask.WritableEvents;

    public virtual Errno EventRegister(Entry e) => Errno.NOERRNO;

    public virtual void EventUnregister(Entry e)
    {
    }

    public virtual bool Epollable() => false;

    public virtual Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        return Errno.EINVAL;
    }

    public virtual Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        n = 0;
        return Errno.EINVAL;
    }

    public virtual Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.EINVAL;
    }

    public virtual Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.EINVAL;
    }

    public virtual Errno IterDirents(IContext ctx, IIterDirentsCallback cb) => Errno.ENOTDIR;

    public virtual Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        result = 0;
        return Errno.ESPIPE;
    }

    public virtual Errno Sync(IContext ctx, SyncOptions opts) => Errno.EINVAL;

    public virtual Errno ConfigureMMap(IContext ctx, MMapOpts opts) => Errno.ENODEV;

    public virtual Errno Ioctl(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result)
    {
        result = 0;
        uint cmd = args[1].Uint();
        if (cmd == Linux.FICLONE || cmd == Linux.FICLONERANGE || cmd == Linux.FIDEDUPERANGE)
        {
            return Errno.EOPNOTSUPP;
        }
        return Errno.ENOTTY;
    }

    public virtual Errno ListXattr(IContext ctx, ulong size, out List<string>? names)
    {
        names = null;
        return Errno.EOPNOTSUPP;
    }

    public virtual Errno GetXattr(IContext ctx, GetXattrOptions opts, out ByteString value)
    {
        value = default;
        return Errno.EOPNOTSUPP;
    }

    public virtual Errno SetXattr(IContext ctx, SetXattrOptions opts) => Errno.EOPNOTSUPP;

    public virtual Errno RemoveXattr(IContext ctx, string name) => Errno.EOPNOTSUPP;

    public virtual Errno GetPosixACL(IContext ctx, ACLType t, out PosixACL? acl)
    {
        acl = null;
        return Errno.NOERRNO;
    }

    public virtual Errno SetPosixACL(IContext ctx, ACLType t, PosixACL? acl, bool clearSGID, out PosixACL? result, out FileMode mode)
    {
        result = null;
        mode = default;
        return Errno.EOPNOTSUPP;
    }

    /// <summary>Installs file locks (Go LockFD.Init). Without it the file has NoLockFD behavior.</summary>
    protected void InitLocks(FileLocks locks) => _locks = locks;

    /// <summary>The file locks (Go LockFD.Locks), or null.</summary>
    public FileLocks? Locks() => _locks;

    public virtual bool SupportsLocks() => _locks is not null;

    public virtual Errno LockBSD(IContext ctx, object uid, int ownerPID, LockType t, bool block) =>
        _locks is null ? Errno.ENOLCK : _locks.LockBSD(ctx, uid, ownerPID, t, block);

    public virtual Errno UnlockBSD(IContext ctx, object uid)
    {
        if (_locks is null)
        {
            return Errno.ENOLCK;
        }
        _locks.UnlockBSD(uid);
        return Errno.NOERRNO;
    }

    public virtual Errno LockPOSIX(IContext ctx, object uid, int ownerPID, LockType t, Range<ulong> r, bool block) =>
        _locks is null ? Errno.ENOLCK : _locks.LockPOSIX(ctx, uid, ownerPID, t, r, block);

    public virtual Errno UnlockPOSIX(IContext ctx, object uid, Range<ulong> r) =>
        _locks is null ? Errno.ENOLCK : _locks.UnlockPOSIX(ctx, uid, r);

    public virtual Errno TestPOSIX(IContext ctx, object uid, LockType t, Range<ulong> r, out Flock flock)
    {
        if (_locks is null)
        {
            flock = default;
            return Errno.ENOLCK;
        }
        return _locks.TestPOSIX(ctx, uid, t, r, out flock);
    }

    /// <summary>Registers fd's async handler (FileDescriptionDefaultImpl behavior).</summary>
    public virtual Errno RegisterFileAsyncHandler(FileDescription fd) => fd.AsyncHandlerRaw!.Register(fd);

    /// <summary>Unregisters fd's async handler.</summary>
    public virtual void UnregisterFileAsyncHandler(FileDescription fd) => fd.AsyncHandlerRaw!.Unregister(fd);
}

/// <summary>The BadLockFD behavior: every lock operation fails with EBADF.</summary>
public static class BadLockFD
{
    public static Errno Lock() => Errno.EBADF;

    public static Errno Test(out Flock flock)
    {
        flock = default;
        return Errno.EBADF;
    }
}

/// <summary>Implementations whose file has the directory defaults (Go DirectoryFileDescriptionDefaultImpl).</summary>
public abstract class DirectoryFileDescriptionImpl : FileDescriptionImpl
{
    public override Errno Allocate(IContext ctx, ulong mode, ulong offset, ulong length) => Errno.EISDIR;

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        return Errno.EISDIR;
    }

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        n = 0;
        return Errno.EISDIR;
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.EISDIR;
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.EISDIR;
    }
}

/// <summary>Helpers for files whose metadata comes from the dentry (Go DentryMetadataFileDescriptionImpl).</summary>
public static class DentryMetadataFileDescriptionImpl
{
    /// <summary>Go panics if Stat reaches the implementation.</summary>
    public static Errno Stat() => throw new InvalidOperationException("illegal call to DentryMetadataFileDescriptionImpl.Stat");

    /// <summary>Go panics if SetStat reaches the implementation.</summary>
    public static Errno SetStat() => throw new InvalidOperationException("illegal call to DentryMetadataFileDescriptionImpl.SetStat");
}

/// <summary>Notifies pollers of dynamic content changes (Go DynamicBytesPoller).</summary>
public sealed partial class DynamicBytesPoller
{
    /// <summary>The events signalled on a change (Go DynamicBytesPollEvents).</summary>
    public const EventMask DynamicBytesPollEvents = EventMask.EventPri | EventMask.EventErr;

    private readonly Queue _queue = new();
    private ulong _seq;

    /// <summary>Signals a content change.</summary>
    public void Notify()
    {
        Interlocked.Increment(ref _seq);
        _queue.Notify(EventMask.ReadableEvents | DynamicBytesPollEvents);
    }

    public void EventRegister(Entry e) => _queue.EventRegister(e);

    public void EventUnregister(Entry e) => _queue.EventUnregister(e);

    /// <summary>The number of changes so far.</summary>
    public ulong Seq() => Volatile.Read(ref _seq);
}

/// <summary>Produces the content of a dynamic file (Go DynamicBytesSource).</summary>
public interface IDynamicBytesSource
{
    Errno Generate(IContext ctx, System.Buffers.ArrayBufferWriter<byte> buf);
}

/// <summary>
/// Marks a source whose Go Generate writes each line with its own Write or
/// Fprintf call. A checkpoint holds the capacity of Go's buffer, which
/// follows the sizes of the writes.
/// </summary>
public interface IGoLineWrites;

/// <summary>A dynamic source that can be polled for changes (Go PollableDynamicBytesSource).</summary>
public interface IPollableDynamicBytesSource : IDynamicBytesSource
{
    DynamicBytesPoller GetDynamicBytesPoller(IContext ctx);
}

/// <summary>A source with fixed content (Go StaticData).</summary>
public sealed class StaticData(ByteString data) : IDynamicBytesSource
{
    /// <summary>The content.</summary>
    public ByteString Data { get; } = data;

    public Errno Generate(IContext ctx, System.Buffers.ArrayBufferWriter<byte> buf)
    {
        System.Buffers.BuffersExtensions.Write(buf, Data.Span);
        return Errno.NOERRNO;
    }
}

/// <summary>A dynamic source that accepts writes (Go WritableDynamicBytesSource).</summary>
public interface IWritableDynamicBytesSource : IDynamicBytesSource
{
    Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n);
}

/// <summary>
/// Reads files whose content is generated on demand (Go
/// DynamicBytesFileDescriptionImpl). Content is regenerated when a read
/// does not continue where the last one ended.
/// </summary>
public abstract partial class DynamicBytesFileDescriptionImpl : FileDescriptionImpl
{
    private FileDescription _vfsfd = null!;
    private IDynamicBytesSource _data = null!;
    private readonly Lock _mu = new();
    private readonly System.Buffers.ArrayBufferWriter<byte> _buf = new();
    private long _off;
    private long _lastRead;

    /// <summary>Must be called before first use.</summary>
    public void Init(FileDescription vfsfd, IDynamicBytesSource data)
    {
        _vfsfd = vfsfd;
        _data = data;
    }

    private Errno PreadLocked(IContext ctx, IOSequence dst, long offset, out long n)
    {
        n = 0;
        if (offset != _lastRead)
        {
            _buf.ResetWrittenCount();
        }
        if (_buf.WrittenCount == 0)
        {
            Errno gerr = _data.Generate(ctx, _buf);
            if (gerr != Errno.NOERRNO)
            {
                _buf.ResetWrittenCount();
                _lastRead = 0;
                return gerr;
            }
            NoteGenerated();
        }
        ReadOnlySpan<byte> bs = _buf.WrittenSpan;
        if (offset >= bs.Length)
        {
            return GoErr.EOF;
        }
        Errno err = dst.CopyOut(ctx, bs[(int)offset..], out int c);
        _lastRead = offset + c;
        n = c;
        return err;
    }

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        lock (_mu)
        {
            return PreadLocked(ctx, dst, offset, out n);
        }
    }

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        lock (_mu)
        {
            Errno err = PreadLocked(ctx, dst, Volatile.Read(ref _off), out n);
            Interlocked.Add(ref _off, n);
            return err;
        }
    }

    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        result = 0;
        lock (_mu)
        {
            switch (whence)
            {
                case Linux.SEEK_SET:
                    break;
                case Linux.SEEK_CUR:
                    offset += Volatile.Read(ref _off);
                    break;
                default:
                    return Errno.EINVAL;
            }
            if (offset < 0)
            {
                return Errno.EINVAL;
            }
            if (offset != _lastRead)
            {
                _buf.ResetWrittenCount();
                Errno err = _data.Generate(ctx, _buf);
                if (err != Errno.NOERRNO)
                {
                    _buf.ResetWrittenCount();
                    Volatile.Write(ref _off, 0);
                    _lastRead = 0;
                    return err;
                }
                NoteGenerated();
                _lastRead = offset;
            }
            Volatile.Write(ref _off, offset);
            result = offset;
            return Errno.NOERRNO;
        }
    }

    private Errno PwriteLocked(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = 0;
        if ((opts.Flags & ~(uint)(Linux.RWF_HIPRI | Linux.RWF_DSYNC | Linux.RWF_SYNC)) != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        Errno err = Vfs.CheckLimit(ctx, offset, src.NumBytes, out long limit);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        src = src.TakeFirst(limit);
        if (_data is not IWritableDynamicBytesSource writable)
        {
            return Errno.EIO;
        }
        err = writable.Write(ctx, _vfsfd, src, offset, out long w);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        _buf.ResetWrittenCount();
        n = w;
        return Errno.NOERRNO;
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        lock (_mu)
        {
            return PwriteLocked(ctx, src, offset, opts, out n);
        }
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        lock (_mu)
        {
            Errno err = PwriteLocked(ctx, src, Volatile.Read(ref _off), opts, out n);
            Interlocked.Add(ref _off, n);
            return err;
        }
    }

    /// <summary>The current file offset.</summary>
    public long Offset() => Volatile.Read(ref _off);
}

public static partial class Vfs
{
    /// <summary>Configures opts to map m with fd as the mapping identity (Go GenericConfigureMMap).</summary>
    public static Errno GenericConfigureMMap(FileDescription fd, IMappable m, MMapOpts opts)
    {
        if (opts.Offset + opts.Length > long.MaxValue)
        {
            return Errno.EOVERFLOW;
        }
        opts.Mappable = m;
        opts.MappingIdentity = fd;
        fd.IncRef();
        return Errno.NOERRNO;
    }

    /// <summary>GenericConfigureMMap for device proxies, which must populate mappings.</summary>
    public static Errno GenericProxyDeviceConfigureMMap(FileDescription fd, IMappable m, MMapOpts opts)
    {
        if (opts.PlatformEffect < MMapPlatformEffect.PlatformEffectPopulate)
        {
            opts.PlatformEffect = MMapPlatformEffect.PlatformEffectPopulate;
        }
        opts.RequirePlatformEffect = true;
        return GenericConfigureMMap(fd, m, opts);
    }
}
