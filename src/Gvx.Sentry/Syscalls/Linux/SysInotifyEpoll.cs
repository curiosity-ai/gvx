// Port of pkg/sentry/syscalls/linux/sys_inotify.go, sys_inotify_xplat.go,
// and sys_epoll.go.

using System.Buffers.Binary;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Vfs;
using Gvx.Waiter;
using Notification = Gvx.Sync.Notification;
using static Gvx.Abi.Linux;
using ArchKind = Gvx.Sentry.Arch.Arch;
using FspathPath = Gvx.Fspath.Path;
using KTask = Gvx.Sentry.Kernel.Task;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    private const int InotifyAllFlags = IN_NONBLOCK | IN_CLOEXEC;

    /// <summary>inotify_init1(2).</summary>
    public static Errno InotifyInit1(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        InotifyInit1Impl(t, args[0].Int(), out rval, out ctrl);

    /// <summary>inotify_init(2).</summary>
    public static Errno InotifyInit(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        InotifyInit1Impl(t, 0, out rval, out ctrl);

    private static Errno InotifyInit1Impl(KTask t, int flags, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        if ((flags & ~InotifyAllFlags) != 0)
        {
            return Errno.EINVAL;
        }
        var err = t.Kernel().VFS().NewInotifyFD(t, (uint)flags, out var ino);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = t.NewFDFrom(0, ino!, new FDFlags((flags & IN_CLOEXEC) != 0), out int fd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            rval = (ulong)(long)fd;
            return Errno.NOERRNO;
        }
        finally
        {
            ino!.DecRef(t);
        }
    }

    private static Errno FdToInotify(KTask t, int fd, out Inotify? ino, out FileDescription? f)
    {
        ino = null;
        f = t.GetFile(fd);
        if (f is null)
        {
            return Errno.EBADF;
        }
        if (f.Impl() is not Inotify i)
        {
            f.DecRef(t);
            f = null;
            return Errno.EINVAL;
        }
        ino = i;
        return Errno.NOERRNO;
    }

    /// <summary>inotify_add_watch(2), the upstream form that table_xplat.go replaces.</summary>
    public static Errno InotifyAddWatch(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        InotifyAddWatchImpl(t, args, admit: false, out rval, out ctrl);

    /// <summary>inotify_add_watch(2) as the gvx table binds it (Go: inotifyAddWatchXplat).</summary>
    internal static Errno InotifyAddWatchXplat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        InotifyAddWatchImpl(t, args, admit: true, out rval, out ctrl);

    private static Errno InotifyAddWatchImpl(KTask t, in SyscallArguments args, bool admit, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        uint mask = args[2].Uint();
        if ((mask & ALL_INOTIFY_BITS) == 0)
        {
            return Errno.EINVAL;
        }
        bool follow = (mask & IN_DONT_FOLLOW) == 0;
        var err = FdToInotify(t, args[0].Int(), out var ino, out var f);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = CopyInPath(t, args[1].Pointer(), out var pathBytes);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            var path = FspathPath.Parse(pathBytes);
            if ((mask & IN_ONLYDIR) != 0)
            {
                path = path with { Dir = true };
            }
            err = GetTaskPathOperation(t, AT_FDCWD, path, EmptyPath.Disallow, follow, 0, out var tpop);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                err = t.Kernel().VFS().GetDentryAt(t, t.Credentials(), ref tpop.Pop, default, out var d);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                try
                {
                    if (admit && d.Dentry.Impl() is IInotifyWatchAdmitter a)
                    {
                        err = a.AdmitInotifyWatch();
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                    }
                    rval = (ulong)(long)ino!.AddWatch(d.Dentry, mask);
                    return Errno.NOERRNO;
                }
                finally
                {
                    d.DecRef(t);
                }
            }
            finally
            {
                tpop.Release(t);
            }
        }
        finally
        {
            f!.DecRef(t);
        }
    }

    /// <summary>inotify_rm_watch(2).</summary>
    public static Errno InotifyRmWatch(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var err = FdToInotify(t, args[0].Int(), out var ino, out var f);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return ino!.RmWatch(t, args[1].Int());
        }
        finally
        {
            f!.DecRef(t);
        }
    }

    // sys_epoll.go.

    // The size of struct epoll_event for the task's architecture.
    private static int SizeofEpollEvent(KTask t) => t.Arch().Arch() == ArchKind.ARM64 ? 16 : 12;

    private static Errno CopyInEpollEvent(KTask t, Addr addr, out EpollEvent ev)
    {
        ev = default;
        Span<byte> b = stackalloc byte[16];
        b = b[..SizeofEpollEvent(t)];
        var err = t.CopyInBytes(addr, b, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        int off = b.Length == 16 ? 8 : 4;
        ev.Events = BinaryPrimitives.ReadUInt32LittleEndian(b);
        ev.Data0 = BinaryPrimitives.ReadInt32LittleEndian(b[off..]);
        ev.Data1 = BinaryPrimitives.ReadInt32LittleEndian(b[(off + 4)..]);
        return Errno.NOERRNO;
    }

    /// <summary>epoll_create1(2).</summary>
    public static Errno EpollCreate1(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        int flags = args[0].Int();
        if ((flags & ~EPOLL_CLOEXEC) != 0)
        {
            return Fail(out rval, out ctrl, Errno.EINVAL);
        }
        return NewEpollFD(t, (flags & EPOLL_CLOEXEC) != 0, out rval, out ctrl);
    }

    /// <summary>epoll_create(2).</summary>
    public static Errno EpollCreate(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        if (args[0].Int() <= 0)
        {
            return Fail(out rval, out ctrl, Errno.EINVAL);
        }
        return NewEpollFD(t, false, out rval, out ctrl);
    }

    private static Errno NewEpollFD(KTask t, bool cloexec, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var err = t.Kernel().VFS().NewEpollInstanceFD(t, out var file);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = t.NewFDFrom(0, file!, new FDFlags(cloexec), out int fd);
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

    /// <summary>epoll_ctl(2).</summary>
    public static Errno EpollCtl(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int epfd = args[0].Int();
        int op = args[1].Int();
        int fd = args[2].Int();
        EpollEvent ev = default;
        if (op != EPOLL_CTL_DEL)
        {
            var err = CopyInEpollEvent(t, args[3].Pointer(), out ev);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        var epfile = t.GetFile(epfd);
        if (epfile is null)
        {
            return Errno.EBADF;
        }
        try
        {
            var file = t.GetFile(fd);
            if (file is null)
            {
                return Errno.EBADF;
            }
            try
            {
                if (!file.Epollable())
                {
                    return Errno.EPERM;
                }
                if (epfile.Impl() is not EpollInstance ep || epfile == file)
                {
                    return Errno.EINVAL;
                }
                return op switch
                {
                    EPOLL_CTL_ADD => ep.AddInterest(file, fd, ev),
                    EPOLL_CTL_DEL => ep.DeleteInterest(file, fd),
                    EPOLL_CTL_MOD => ep.ModifyInterest(file, fd, ev),
                    _ => Errno.EINVAL,
                };
            }
            finally
            {
                file.DecRef(t);
            }
        }
        finally
        {
            epfile.DecRef(t);
        }
    }

    // Go: waitEpoll.
    private static Errno WaitEpoll(KTask t, int epfd, Addr eventsAddr, int maxEvents, long timeoutInNanos, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int size = SizeofEpollEvent(t);
        int epMaxEvents = int.MaxValue / size;
        if (maxEvents <= 0 || maxEvents > epMaxEvents)
        {
            return Errno.EINVAL;
        }
        var epfile = t.GetFile(epfd);
        if (epfile is null)
        {
            return Errno.EBADF;
        }
        Entry? w = null;
        try
        {
            if (epfile.Impl() is not EpollInstance ep)
            {
                return Errno.EINVAL;
            }
            Span<EpollEvent> eventsArr = stackalloc EpollEvent[16];
            Notification? ch = null;
            bool haveDeadline = false;
            Ktime.Time deadline = default;
            while (true)
            {
                // Go appends to the 16-event stack array; more ready events
                // grow it, here into an array from the pool.
                var buf = new EpollEventBuffer(eventsArr);
                try
                {
                    int n = ep.ReadEvents(ref buf, maxEvents);
                    if (n != 0)
                    {
                        var err = CopyOutEpollEvents(t, eventsAddr, buf.Span[..n], size, out int copiedEvents);
                        if (copiedEvents != 0)
                        {
                            rval = (ulong)copiedEvents;
                            return Errno.NOERRNO;
                        }
                        return err;
                    }
                }
                finally
                {
                    buf.Dispose();
                }
                if (timeoutInNanos == 0)
                {
                    return Errno.NOERRNO;
                }
                if (ch is null)
                {
                    w = Entry.NewChannelEntry(EventMask.ReadableEvents, out ch);
                    var err = epfile.EventRegister(w);
                    if (err != Errno.NOERRNO)
                    {
                        w = null;
                        return err;
                    }
                }
                else
                {
                    if (timeoutInNanos > 0 && !haveDeadline)
                    {
                        deadline = t.Kernel().MonotonicClock().Now().Add(timeoutInNanos);
                        haveDeadline = true;
                    }
                    var err = t.BlockWithDeadline(ch, haveDeadline, deadline);
                    if (err != Errno.NOERRNO)
                    {
                        return err == Errno.ETIMEDOUT ? Errno.NOERRNO : err;
                    }
                }
            }
        }
        finally
        {
            if (w is not null)
            {
                epfile.EventUnregister(w);
            }
            epfile.DecRef(t);
        }
    }

    // Go: linux.CopyEpollEventSliceOut. copied counts whole events.
    private static Errno CopyOutEpollEvents(KTask t, Addr addr, ReadOnlySpan<EpollEvent> events, int size, out int copied)
    {
        var b = t.CopyScratchBuffer(events.Length * size);
        int off = size == 16 ? 8 : 4;
        for (int i = 0; i < events.Length; i++)
        {
            var e = b.Slice(i * size, size);
            e.Clear();
            BinaryPrimitives.WriteUInt32LittleEndian(e, events[i].Events);
            BinaryPrimitives.WriteInt32LittleEndian(e[off..], events[i].Data0);
            BinaryPrimitives.WriteInt32LittleEndian(e[(off + 4)..], events[i].Data1);
        }
        var err = t.CopyOutBytes(addr, b, out int n);
        copied = n / size;
        return err;
    }

    /// <summary>epoll_wait(2).</summary>
    public static Errno EpollWait(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        WaitEpoll(t, args[0].Int(), args[1].Pointer(), args[2].Int(), (long)args[3].Int() * 1000000, out rval, out ctrl);

    /// <summary>epoll_pwait(2).</summary>
    public static Errno EpollPwait(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        var err = SetTempSignalSet(t, args[4].Pointer(), args[5].Uint());
        if (err != Errno.NOERRNO)
        {
            return Fail(out rval, out ctrl, err);
        }
        return EpollWait(t, sysno, args, out rval, out ctrl);
    }

    /// <summary>epoll_pwait2(2).</summary>
    public static Errno EpollPwait2(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        var timeoutPtr = args[3].Pointer();
        long timeoutInNanos = -1;
        if (timeoutPtr.Value != 0)
        {
            var err = Marshalling.Marshaller.CopyIn(t, timeoutPtr, out Abi.Timespec timeout);
            if (err != Errno.NOERRNO)
            {
                return Fail(out rval, out ctrl, err);
            }
            timeoutInNanos = timeout.ToNsec();
        }
        var e2 = SetTempSignalSet(t, args[4].Pointer(), args[5].Uint());
        if (e2 != Errno.NOERRNO)
        {
            return Fail(out rval, out ctrl, e2);
        }
        return WaitEpoll(t, args[0].Int(), args[1].Pointer(), args[2].Int(), timeoutInNanos, out rval, out ctrl);
    }
}
