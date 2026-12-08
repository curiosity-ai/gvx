// Port of pkg/sentry/fsimpl/timerfd/timerfd.go.

using System.Buffers.Binary;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Ktime;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using KTime = Gvx.Sentry.Ktime.Time;

namespace Gvx.Sentry.Fsimpl.Timerfd;

/// <summary>Creates timer fds (Go package timerfd).</summary>
public static class Timerfd
{
    /// <summary>Returns a new timer fd (Go New).</summary>
    public static Errno New(IContext ctx, VirtualFilesystem vfsObj, ISampledClock clock, uint flags, out FileDescription? fd) =>
        New(ctx, vfsObj, clock, flags, ThreadPoolTimerScheduler.Instance, out fd);

    /// <summary>Returns a new timer fd whose timer wakes up through scheduler.</summary>
    public static Errno New(IContext ctx, VirtualFilesystem vfsObj, ISampledClock clock, uint flags, ITimerScheduler scheduler, out FileDescription? fd)
    {
        fd = null;
        VirtualDentry vd = vfsObj.NewAnonVirtualDentry("[timerfd]");
        try
        {
            var tfd = new TimerFileDescription(clock, scheduler);
            Errno err = tfd.Vfsfd.Init(tfd, flags, Auth.CredentialsFromContext(ctx), vd.Mount, vd.Dentry, new FileDescriptionOptions
            {
                UseDentryMetadata = true,
                DenyPRead = true,
                DenyPWrite = true,
            });
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            fd = tfd.Vfsfd;
            return Errno.NOERRNO;
        }
        finally
        {
            vd.DecRef(ctx);
        }
    }
}

/// <summary>
/// Implements FileDescriptionImpl for timer fds, and IListener for its
/// timer (Go TimerFileDescription).
/// </summary>
public sealed class TimerFileDescription : FileDescriptionImpl, IListener
{
    private const int SizeofUint64 = 8;

    /// <summary>The file description.</summary>
    public readonly FileDescription Vfsfd = new();

    private readonly Queue _events = new();
    private readonly SampledTimer _timer;

    // _clock is the clock the timer fd was created with. The timer runs on
    // it, except when armed with a relative CLOCK_REALTIME time (see
    // SetTime). Immutable.
    private readonly ISampledClock _clock;

    // _val is the number of expirations since the last successful Read or
    // SetTime. Accessed atomically.
    private ulong _val;

    // _resetVal clears _val inside SetWithClock; cached so SetTime does not
    // allocate a closure.
    private readonly Action _resetVal;

    internal TimerFileDescription(ISampledClock clock, ITimerScheduler scheduler)
    {
        _clock = clock;
        _resetVal = () => Volatile.Write(ref _val, 0);
        _timer = new SampledTimer(clock, this, scheduler);
    }

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        n = 0;
        if (dst.NumBytes < SizeofUint64)
        {
            return Errno.EINVAL;
        }
        ulong val = Interlocked.Exchange(ref _val, 0);
        if (val == 0)
        {
            return Errno.EWOULDBLOCK;
        }
        Span<byte> buf = stackalloc byte[SizeofUint64];
        BinaryPrimitives.WriteUInt64LittleEndian(buf, val);
        Errno err = dst.CopyOut(ctx, buf, out _);
        if (err != Errno.NOERRNO)
        {
            // Linux does not undo consuming the number of expirations even
            // if writing to userspace fails.
            return err;
        }
        n = SizeofUint64;
        return Errno.NOERRNO;
    }

    /// <summary>Returns the clock the timer fd was created with.</summary>
    public ISampledClock Clock() => _clock;

    /// <summary>Returns the timer's setting and the time at which it was observed.</summary>
    public (KTime Now, Setting Setting) GetTime() => _timer.Get();

    /// <summary>
    /// Atomically changes the timer's setting and clock, resets the number
    /// of expirations to 0, and returns the previous setting and the time at
    /// which it was observed.
    /// </summary>
    public (KTime Now, Setting Old) SetTime(ISampledClock c, Setting s) => _timer.SetWithClock(c, s, _resetVal);

    public override EventMask Readiness(EventMask mask)
    {
        EventMask ready = 0;
        if (Volatile.Read(ref _val) != 0)
        {
            ready |= EventMask.ReadableEvents;
        }
        return ready;
    }

    public override Errno EventRegister(Entry e)
    {
        _events.EventRegister(e);
        return Errno.NOERRNO;
    }

    public override void EventUnregister(Entry e) => _events.EventUnregister(e);

    public override bool Epollable() => true;

    /// <summary>Pauses the timer.</summary>
    public void PauseTimer() => _timer.Pause();

    /// <summary>Resumes the timer.</summary>
    public void ResumeTimer() => _timer.Resume();

    public override void Release(IContext ctx) => _timer.Destroy();

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();

    /// <summary>Implements IListener.NotifyTimer.</summary>
    public void NotifyTimer(ulong exp)
    {
        Interlocked.Add(ref _val, exp);
        _events.Notify(EventMask.ReadableEvents);
    }
}
