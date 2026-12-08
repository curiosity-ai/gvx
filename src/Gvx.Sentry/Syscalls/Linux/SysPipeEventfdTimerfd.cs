// Port of pkg/sentry/syscalls/linux/sys_pipe.go, sys_eventfd.go, and
// sys_timerfd.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Fsimpl.Pipefs;
using Gvx.Sentry.Fsimpl.Timerfd;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Ktime;
using Gvx.Sentry.Vfs;
using static Gvx.Abi.Linux;
using EventfdPkg = Gvx.Sentry.Fsimpl.Eventfd.Eventfd;
using KTask = Gvx.Sentry.Kernel.Task;
using KtimePkg = Gvx.Sentry.Ktime.Ktime;
using TimerfdPkg = Gvx.Sentry.Fsimpl.Timerfd.Timerfd;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    /// <summary>pipe(2).</summary>
    public static Errno Pipe(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, Pipe2Impl(t, args[0].Pointer(), 0));

    /// <summary>pipe2(2).</summary>
    public static Errno Pipe2(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, Pipe2Impl(t, args[0].Pointer(), args[1].Int()));

    private static Errno Pipe2Impl(KTask t, Addr addr, int flags)
    {
        if ((flags & ~(O_NONBLOCK | O_CLOEXEC)) != 0)
        {
            return Errno.EINVAL;
        }
        var err = Pipefs.NewConnectedPipeFDs(t, t.Kernel().PipeMount()!, (uint)(flags & O_NONBLOCK), out var r, out var w);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = t.NewFDs(0, [r!, w!], new FDFlags((flags & O_CLOEXEC) != 0), out var fds);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = t.CopyOutSpan<int>(addr, fds, out _);
            if (err != Errno.NOERRNO)
            {
                foreach (int fd in fds!)
                {
                    t.FDTable()!.Remove(t, fd)?.DecRef(t);
                }
                return err;
            }
            return Errno.NOERRNO;
        }
        finally
        {
            r!.DecRef(t);
            w!.DecRef(t);
        }
    }

    /// <summary>eventfd2(2).</summary>
    public static Errno Eventfd2(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Eventfd2Impl(t, args[0].Uint(), args[1].Uint(), out rval, out ctrl);

    /// <summary>eventfd(2).</summary>
    public static Errno Eventfd(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Eventfd2Impl(t, args[0].Uint(), 0, out rval, out ctrl);

    private static Errno Eventfd2Impl(KTask t, uint initVal, uint flags, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        const uint allOps = EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC;
        if ((flags & ~allOps) != 0)
        {
            return Errno.EINVAL;
        }
        uint fileFlags = O_RDWR;
        if ((flags & EFD_NONBLOCK) != 0)
        {
            fileFlags |= O_NONBLOCK;
        }
        bool semMode = (flags & EFD_SEMAPHORE) != 0;
        var err = EventfdPkg.New(t, t.Kernel().VFS(), initVal, semMode, fileFlags, out var file);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = t.NewFDFrom(0, file!, new FDFlags((flags & EFD_CLOEXEC) != 0), out int fd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            rval = (ulong)(long)fd;
            return Errno.NOERRNO;
        }
        finally
        {
            file!.DecRef(t);
        }
    }

    /// <summary>timerfd_create(2).</summary>
    public static Errno TimerfdCreate(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int clockID = args[0].Int();
        int flags = args[1].Int();
        if ((flags & ~(TFD_CLOEXEC | TFD_NONBLOCK)) != 0)
        {
            return Errno.EINVAL;
        }
        uint fileFlags = O_RDWR;
        if ((flags & TFD_NONBLOCK) != 0)
        {
            fileFlags |= O_NONBLOCK;
        }
        ISampledClock clock;
        switch (clockID)
        {
            case CLOCK_REALTIME:
                clock = t.Kernel().RealtimeClock();
                break;
            case CLOCK_MONOTONIC:
                clock = t.Kernel().MonotonicClock();
                break;
            case CLOCK_BOOTTIME:
                clock = t.Kernel().BoottimeClock();
                break;
            default:
                return Errno.EINVAL;
        }
        var err = TimerfdPkg.New(t, t.Kernel().VFS(), clock, fileFlags, out var file);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = t.NewFDFrom(0, file!, new FDFlags((flags & TFD_CLOEXEC) != 0), out int fd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            rval = (ulong)(long)fd;
            return Errno.NOERRNO;
        }
        finally
        {
            file!.DecRef(t);
        }
    }

    /// <summary>timerfd_settime(2).</summary>
    public static Errno TimerfdSettime(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int flags = args[1].Int();
        var newValAddr = args[2].Pointer();
        var oldValAddr = args[3].Pointer();
        if ((flags & ~(TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET)) != 0)
        {
            return Errno.EINVAL;
        }
        var file = t.GetFile(args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            if (file.Impl() is not TimerFileDescription tfd)
            {
                return Errno.EINVAL;
            }
            var err = t.CopyIn(newValAddr, out Itimerspec newVal);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            bool abs = (flags & TFD_TIMER_ABSTIME) != 0;
            var c = tfd.Clock();
            if (!abs && c == t.Kernel().RealtimeClock())
            {
                c = t.Kernel().MonotonicClock();
            }
            err = KtimePkg.SettingFromItimerspec(newVal, abs, c, out var newS);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            var (tm, oldS) = tfd.SetTime(c, newS);
            if (oldValAddr.Value != 0)
            {
                var oldVal = KtimePkg.ItimerspecFromSetting(tm, oldS);
                return t.CopyOut(oldValAddr, oldVal);
            }
            return Errno.NOERRNO;
        }
        finally
        {
            file.DecRef(t);
        }
    }

    /// <summary>timerfd_gettime(2).</summary>
    public static Errno TimerfdGettime(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var file = t.GetFile(args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            if (file.Impl() is not TimerFileDescription tfd)
            {
                return Errno.EINVAL;
            }
            var (tm, s) = tfd.GetTime();
            return t.CopyOut(args[1].Pointer(), KtimePkg.ItimerspecFromSetting(tm, s));
        }
        finally
        {
            file.DecRef(t);
        }
    }
}
