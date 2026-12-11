// Port of pkg/sentry/fsimpl/signalfd/signalfd.go.

using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using KTask = Gvx.Sentry.Kernel.Task;
using SyncLock = System.Threading.Lock;

namespace Gvx.Sentry.Fsimpl.Signalfd;

/// <summary>Creates signal fds (Go package signalfd).</summary>
public static class Signalfd
{
    /// <summary>Creates a new signal fd for target (Go New).</summary>
    public static Errno New(VirtualFilesystem vfsObj, KTask target, SignalSet mask, uint flags, out FileDescription? fd)
    {
        fd = null;
        VirtualDentry vd = vfsObj.NewAnonVirtualDentry("[signalfd]");
        try
        {
            var sfd = new SignalFileDescription(target, mask);
            target.SignalRegister(sfd.SignalEntry);
            Errno err = sfd.Vfsfd.Init(sfd, flags, target.Credentials(), vd.Mount, vd.Dentry, new FileDescriptionOptions
            {
                UseDentryMetadata = true,
                DenyPRead = true,
                DenyPWrite = true,
            });
            if (err != Errno.NOERRNO)
            {
                target.SignalUnregister(sfd.SignalEntry);
                return err;
            }
            fd = sfd.Vfsfd;
            return Errno.NOERRNO;
        }
        finally
        {
            vd.DecRef(target);
        }
    }
}

/// <summary>Implements FileDescriptionImpl for signal fds (Go SignalFileDescription).</summary>
/// <remarks>
/// As in Go, reads dequeue from the task that created the fd, not the
/// reading task.
/// </remarks>
public sealed partial class SignalFileDescription : FileDescriptionImpl, IEventListener
{
    /// <summary>The file description.</summary>
    public readonly FileDescription Vfsfd = new();

    // _target is the original signal target task.
    private readonly KTask _target;

    // _queue is the queue for listeners.
    private readonly Queue _queue = new();

    // _mu protects _entry.
    private readonly SyncLock _mu = new();

    // _entry is the entry in the task signal queue.
    private readonly Entry _entry = new();

    internal SignalFileDescription(KTask target, SignalSet mask)
    {
        _target = target;
        _entry.Init(this, (EventMask)mask.Value);
    }

    internal Entry SignalEntry => _entry;

    /// <summary>Returns the signal mask.</summary>
    public SignalSet Mask()
    {
        lock (_mu)
        {
            return new SignalSet((ulong)_entry.Mask);
        }
    }

    /// <summary>Sets the signal mask.</summary>
    public void SetMask(SignalSet mask)
    {
        lock (_mu)
        {
            _target.SignalUnregister(_entry);
            _entry.Init(this, (EventMask)mask.Value);
            _target.SignalRegister(_entry);
        }
        // A signal that was already pending may now be readable.
        _queue.Notify(EventMask.EventIn);
    }

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        n = 0;
        if (_target.Sigtimedwait(Mask(), 0, out SignalInfo info) != Errno.NOERRNO)
        {
            // There must be no signal available.
            return Errno.EWOULDBLOCK;
        }
        var infoNative = new SignalfdSiginfo
        {
            Signo = (uint)info.Signo,
            Errno = info.Errno,
            Code = info.Code,
            PID = (uint)info.PID(),
            UID = (uint)info.UID(),
            Status = info.Status(),
            Overrun = (uint)info.Overrun(),
            Addr = info.Addr(),
            Int = (int)info.Sigval(),
            Ptr = info.Sigval(),
        };
        ReadOnlySpan<byte> b = MemoryMarshal.AsBytes(new ReadOnlySpan<SignalfdSiginfo>(in infoNative));
        // A partial copy-out is fine.
        if (dst.NumBytes < b.Length)
        {
            b = b[..(int)dst.NumBytes];
        }
        Errno err = dst.CopyOut(ctx, b, out int c);
        n = c;
        return err;
    }

    public override EventMask Readiness(EventMask mask)
    {
        lock (_mu)
        {
            if ((mask & EventMask.ReadableEvents) != 0 && (_target.PendingSignals().Value & (ulong)_entry.Mask) != 0)
            {
                return EventMask.ReadableEvents;
            }
            return 0;
        }
    }

    public override Errno EventRegister(Entry e)
    {
        _queue.EventRegister(e);
        return Errno.NOERRNO;
    }

    public override void EventUnregister(Entry e) => _queue.EventUnregister(e);

    /// <summary>Implements IEventListener.NotifyEvent: always reports data available.</summary>
    public void NotifyEvent(EventMask mask) => _queue.Notify(EventMask.EventIn);

    public override bool Epollable() => true;

    public override void Release(IContext ctx) => _target.SignalUnregister(_entry);

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();
}
