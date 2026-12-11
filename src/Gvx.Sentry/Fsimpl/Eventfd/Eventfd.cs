// Port of pkg/sentry/fsimpl/eventfd/eventfd.go. save_restore.go is not
// ported, because the VFS layer has no checkpoint support yet.
//
// Host eventfds use Linux host system calls; NewFromHost and HostFD fail
// with ENOSYS on other hosts.

using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using FdNotifier = Gvx.Fdnotifier.Fdnotifier;
using HostLock = System.Threading.Lock;

namespace Gvx.Sentry.Fsimpl.Eventfd;

/// <summary>Creates event fds (Go package eventfd).</summary>
public static class Eventfd
{
    /// <summary>Creates a new event fd (Go New).</summary>
    public static Errno New(IContext ctx, VirtualFilesystem vfsObj, ulong initVal, bool semMode, uint flags, out FileDescription? fd)
    {
        fd = null;
        VirtualDentry vd = vfsObj.NewAnonVirtualDentry("[eventfd]");
        try
        {
            var efd = new EventFileDescription(initVal, semMode);
            Errno err = efd.Vfsfd.Init(efd, flags, Auth.CredentialsFromContext(ctx), vd.Mount, vd.Dentry, new FileDescriptionOptions
            {
                UseDentryMetadata = true,
                DenyPRead = true,
                DenyPWrite = true,
                DenySpliceIn = true,
            });
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            fd = efd.Vfsfd;
            return Errno.NOERRNO;
        }
        finally
        {
            vd.DecRef(ctx);
        }
    }

    /// <summary>Creates a new event fd backed by the given host eventfd (Go NewFromHost).</summary>
    public static Errno NewFromHost(IContext ctx, VirtualFilesystem vfsObj, int hostfd, uint flags, out FileDescription? fd)
    {
        bool semMode = (flags & Linux.EFD_SEMAPHORE) != 0;
        Errno err = New(ctx, vfsObj, 0, semMode, flags, out fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var efd = (EventFileDescription)fd!.Impl();
        efd.SetHostFD(hostfd);
        err = FdNotifier.AddFD(hostfd, efd.Queue);
        if (err != Errno.NOERRNO)
        {
            fd = null;
            return err;
        }
        return Errno.NOERRNO;
    }
}

/// <summary>
/// Implements FileDescriptionImpl for file-based event notification
/// (Go EventFileDescription). Eventfds are usually internal to the Sentry,
/// but some may be converted into a host-backed eventfd.
/// </summary>
public sealed partial class EventFileDescription : FileDescriptionImpl
{
    /// <summary>The file description.</summary>
    public readonly FileDescription Vfsfd = new();

    // Queue notifies interested parties when the event object becomes
    // readable or writable.
    internal readonly Queue Queue = new();

    private readonly HostLock _mu = new();

    // _val is the current value of the event counter. Protected by _mu.
    private ulong _val;

    // _semMode is immutable after construction.
    private readonly bool _semMode;

    // _hostfd is the backing host eventfd, or -1. Protected by _mu.
    private int _hostfd = -1;

    // _sentryOwnedHostfd is set when HostFD created _hostfd. Protected by _mu.
    private bool _sentryOwnedHostfd;

    internal EventFileDescription(ulong initVal, bool semMode)
    {
        _val = initVal;
        _semMode = semMode;
    }

    // NewFromHost owns the unshared file.
    internal void SetHostFD(int hostfd) => _hostfd = hostfd;

    /// <summary>
    /// Returns the host eventfd of this event, creating it on first use. The
    /// descriptor is borrowed; callers keep a reference on the file while
    /// they use it.
    /// </summary>
    public Errno HostFD(out int hostfd)
    {
        lock (_mu)
        {
            if (_hostfd >= 0)
            {
                hostfd = _hostfd;
                return Errno.NOERRNO;
            }
            hostfd = -1;
            if (!OperatingSystem.IsLinux() && !OperatingSystem.IsAndroid())
            {
                return Errno.ENOSYS;
            }
            int flags = Linux.EFD_NONBLOCK;
            if (_semMode)
            {
                flags |= Linux.EFD_SEMAPHORE;
            }
            // eventfd2 accepts a 32-bit initial value, but writes can raise
            // the counter above that before a device asks for a host fd.
            uint initVal = (uint)_val;
            int fd = Posix.Eventfd(initVal, flags);
            if (fd < 0)
            {
                return HostErrno.FromResult(fd);
            }
            Errno err = Errno.NOERRNO;
            ulong rest = _val - initVal;
            if (rest != 0)
            {
                err = HostWrite(fd, rest);
            }
            if (err == Errno.NOERRNO)
            {
                err = FdNotifier.AddFD(fd, Queue);
            }
            if (err != Errno.NOERRNO)
            {
                CloseHost(fd);
                return err;
            }
            _val = 0;
            _hostfd = fd;
            _sentryOwnedHostfd = true;
            hostfd = fd;
            return Errno.NOERRNO;
        }
    }

    /// <summary>Reports whether HostFD created the host eventfd; only such fds support save and restore.</summary>
    public bool SentryOwnsHostFD()
    {
        lock (_mu)
        {
            return _sentryOwnedHostfd;
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void CloseHost(int fd)
    {
        int r = Posix.Close(fd);
        if (r < 0)
        {
            Log.Warningf($"close({fd}) eventfd failed: {HostErrno.FromResult(r).Message()}");
        }
    }

    public override void Release(IContext ctx)
    {
        lock (_mu)
        {
            if (_hostfd >= 0)
            {
                FdNotifier.RemoveFD(_hostfd);
                CloseHost(_hostfd);
                _hostfd = -1;
                _sentryOwnedHostfd = false;
            }
        }
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        n = 0;
        if (dst.NumBytes < 8)
        {
            return Errno.EINVAL;
        }
        Errno err = ReadValue(ctx, dst);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        n = 8;
        return Errno.NOERRNO;
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        n = 0;
        if (src.NumBytes != 8)
        {
            return Errno.EINVAL;
        }
        Span<byte> buf = stackalloc byte[8];
        Errno err = src.CopyIn(ctx, buf, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = Signal(BinaryPrimitives.ReadUInt64LittleEndian(buf));
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        n = 8;
        return Errno.NOERRNO;
    }

    private Errno HostReadLocked(IContext ctx, IOSequence dst)
    {
        Span<byte> buf = stackalloc byte[8];
        long r = Posix.Read(_hostfd, buf);
        if (r < 0)
        {
            return HostErrno.FromResult(r);
        }
        return dst.CopyOut(ctx, buf, out _);
    }

    private Errno ReadValue(IContext ctx, IOSequence dst)
    {
        ulong val;
        lock (_mu)
        {
            if (_hostfd >= 0)
            {
                return HostReadLocked(ctx, dst);
            }
            // The read cannot complete while the value is zero.
            if (_val == 0)
            {
                return Errno.EWOULDBLOCK;
            }
            if (_semMode)
            {
                val = 1;
                // As in Linux, this happens even if writing to memory fails.
                _val--;
            }
            else
            {
                val = _val;
                _val = 0;
            }
        }
        // Notify writers even if the event was already writable, because a
        // writer may be waiting to write the maximum value.
        Queue.Notify(EventMask.WritableEvents);
        Span<byte> buf = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(buf, val);
        return dst.CopyOut(ctx, buf, out _);
    }

    private static Errno HostWrite(int fd, ulong val)
    {
        Span<byte> buf = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(buf, val);
        long r = Posix.Write(fd, buf);
        return r < 0 ? HostErrno.FromResult(r) : Errno.NOERRNO;
    }

    /// <summary>Signals the event fd (Go Signal).</summary>
    public Errno Signal(ulong val)
    {
        if (val == ulong.MaxValue)
        {
            return Errno.EINVAL;
        }
        int fd;
        lock (_mu)
        {
            fd = _hostfd;
            if (fd < 0)
            {
                // Only writes that keep the value at or below the maximum
                // uint64 minus 1 are allowed.
                if (val > ulong.MaxValue - 1 - _val)
                {
                    return Errno.EWOULDBLOCK;
                }
                _val += val;
            }
        }
        if (fd >= 0)
        {
            return HostWrite(fd, val);
        }
        // Always trigger a notification.
        Queue.Notify(EventMask.ReadableEvents);
        return Errno.NOERRNO;
    }

    public override EventMask Readiness(EventMask mask)
    {
        lock (_mu)
        {
            if (_hostfd >= 0)
            {
                return FdNotifier.NonBlockingPoll(_hostfd, mask);
            }
            EventMask ready = 0;
            if (_val > 0)
            {
                ready |= EventMask.ReadableEvents;
            }
            if (_val < ulong.MaxValue - 1)
            {
                ready |= EventMask.WritableEvents;
            }
            return mask & ready;
        }
    }

    public override Errno EventRegister(Entry e)
    {
        Queue.EventRegister(e);
        lock (_mu)
        {
            if (_hostfd >= 0)
            {
                Errno err = FdNotifier.UpdateFD(_hostfd);
                if (err != Errno.NOERRNO)
                {
                    Queue.EventUnregister(e);
                    return err;
                }
            }
        }
        return Errno.NOERRNO;
    }

    public override void EventUnregister(Entry e)
    {
        Queue.EventUnregister(e);
        lock (_mu)
        {
            if (_hostfd >= 0)
            {
                Errno err = FdNotifier.UpdateFD(_hostfd);
                if (err != Errno.NOERRNO)
                {
                    throw new InvalidOperationException("UpdateFD:" + err.Message());
                }
            }
        }
    }

    public override bool Epollable() => true;
}
