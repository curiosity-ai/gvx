// Port of pkg/sentry/syscalls/linux/sys_aio.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Usermem;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Fsimpl.Eventfd;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Mm;
using Gvx.Sentry.Vfs;
using static Gvx.Abi.Linux;
using KTask = Gvx.Sentry.Kernel.Task;
using KTime = Gvx.Sentry.Ktime.Time;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    /// <summary>io_setup(2).</summary>
    public static Errno IoSetup(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int nrEvents = args[0].Int();
        Addr idAddr = args[1].Pointer();

        // Linux uses the native long as the aio ID. The context pointer must
        // be zero initially.
        var err = t.CopyIn(idAddr, out ulong idIn);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (idIn != 0)
        {
            return Errno.EINVAL;
        }
        var mm = t.MemoryManager()!;
        err = mm.NewAIOContext(t, (uint)nrEvents, out ulong id);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = t.CopyOut(idAddr, id);
        if (err != Errno.NOERRNO)
        {
            mm.DestroyAIOContext(t, id);
            return err;
        }
        return Errno.NOERRNO;
    }

    /// <summary>io_destroy(2).</summary>
    public static Errno IoDestroy(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        ulong id = args[0].Uint64();
        var ctx = t.MemoryManager()!.DestroyAIOContext(t, id);
        if (ctx is null)
        {
            // Does not exist.
            return Errno.EINVAL;
        }
        // Drain completed requests and wait for pending requests until there
        // are no more.
        while (true)
        {
            ctx.Drain();
            var ch = ctx.WaitChannel();
            if (ch is null)
            {
                return Errno.NOERRNO;
            }
            // The task cannot be interrupted during the wait. Equivalent to
            // TASK_UNINTERRUPTIBLE in Linux.
            t.UninterruptibleSleepStart();
            ch.Receive();
            t.UninterruptibleSleepFinish();
        }
    }

    /// <summary>io_getevents(2).</summary>
    public static Errno IoGetevents(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        ulong id = args[0].Uint64();
        int minEvents = args[1].Int();
        int events = args[2].Int();
        Addr eventsAddr = args[3].Pointer();
        Addr timespecAddr = args[4].Pointer();

        if (minEvents < 0 || minEvents > events)
        {
            return Errno.EINVAL;
        }
        if (!t.MemoryManager()!.LookupAIOContext(t, id, out var ctx))
        {
            return Errno.EINVAL;
        }

        bool haveDeadline = false;
        KTime deadline = default;
        if (timespecAddr.Value != 0)
        {
            var err = CopyTimespecIn(t, timespecAddr, out var d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (!d.Valid())
            {
                return Errno.EINVAL;
            }
            deadline = t.Kernel().MonotonicClock().Now().Add(d.ToDuration());
            haveDeadline = true;
        }

        for (int count = 0; count < events; count++)
        {
            object? v;
            if (count >= minEvents)
            {
                if (!ctx!.PopRequest(out v))
                {
                    rval = (ulong)count;
                    return Errno.NOERRNO;
                }
            }
            else
            {
                var err = WaitForRequest(ctx!, t, haveDeadline, deadline, out v);
                if (err != Errno.NOERRNO)
                {
                    if (count > 0 || err == Errno.ETIMEDOUT)
                    {
                        rval = (ulong)count;
                        return Errno.NOERRNO;
                    }
                    // Go: ConvertIntr(err, EINTR); the port reports interruption as EINTR.
                    return err;
                }
            }

            var ev = (IOEvent)v!;
            var cerr = t.CopyOut(eventsAddr, in ev);
            if (cerr != Errno.NOERRNO)
            {
                if (count > 0)
                {
                    rval = (ulong)count;
                    return Errno.NOERRNO;
                }
                return cerr;
            }
            eventsAddr = new Addr(eventsAddr.Value + (ulong)IOEventSize);
        }
        rval = (ulong)events;
        return Errno.NOERRNO;
    }

    private static Errno WaitForRequest(AIOContext ctx, KTask t, bool haveDeadline, KTime deadline, out object? v)
    {
        while (true)
        {
            if (ctx.PopRequest(out v))
            {
                return Errno.NOERRNO;
            }
            var done = ctx.WaitChannel();
            if (done is null)
            {
                // Context has been destroyed.
                return Errno.EINVAL;
            }
            var err = t.BlockWithDeadline(done, haveDeadline, deadline);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
    }

    private static Errno MemoryFor(KTask t, in IOCallback cb, out IOSequence ioseq)
    {
        ioseq = default;
        long bytes = (long)cb.Bytes;
        if (bytes < 0)
        {
            // Linux also requires that this field fit in ssize_t.
            return Errno.EINVAL;
        }
        switch (cb.OpCode)
        {
            case IOCB_CMD_PREAD:
            case IOCB_CMD_PWRITE:
                return t.SingleIOSequence(new Addr(cb.Buf), bytes, default, out ioseq);
            case IOCB_CMD_PREADV:
            case IOCB_CMD_PWRITEV:
                // Go passes the 64-bit count; IovecsIOSequence rejects it above UIO_MAXIOV.
                return t.IovecsIOSequence(new Addr(cb.Buf), (int)Math.Min(bytes, int.MaxValue), default, out ioseq);
            case IOCB_CMD_FSYNC:
            case IOCB_CMD_FDSYNC:
            case IOCB_CMD_NOOP:
                return Errno.NOERRNO;
            default:
                // Not a supported command.
                return Errno.EINVAL;
        }
    }

    /// <summary>io_cancel(2). Not supported, as in Go.</summary>
    public static Errno IoCancel(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        return Errno.ENOSYS;
    }

    /// <summary>io_submit(2).</summary>
    public static Errno IoSubmit(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        ulong id = args[0].Uint64();
        int nrEvents = args[1].Int();
        Addr addr = args[2].Pointer();
        if (nrEvents < 0)
        {
            return Errno.EINVAL;
        }
        for (int i = 0; i < nrEvents; i++)
        {
            if (t.Arch().Width() != 8)
            {
                return Errno.ENOSYS;
            }
            var err = t.CopyIn(addr, out ulong cbAddrP);
            if (err == Errno.NOERRNO)
            {
                var cbAddr = new Addr(cbAddrP);
                err = t.CopyIn(cbAddr, out IOCallback cb);
                if (err == Errno.NOERRNO)
                {
                    err = SubmitCallback(t, id, in cb, cbAddr);
                }
            }
            if (err != Errno.NOERRNO)
            {
                if (i > 0)
                {
                    // Partial success.
                    rval = (ulong)i;
                    return Errno.NOERRNO;
                }
                return err;
            }
            addr = new Addr(addr.Value + (ulong)t.Arch().Width());
        }
        rval = (ulong)nrEvents;
        return Errno.NOERRNO;
    }

    private static Errno SubmitCallback(KTask t, ulong id, in IOCallback cb, Addr cbAddr)
    {
        if (cb.Reserved2 != 0)
        {
            return Errno.EINVAL;
        }
        var fd = t.GetFile(cb.FD);
        if (fd is null)
        {
            return Errno.EBADF;
        }
        FileDescription? eventFD = null;
        try
        {
            if ((cb.Flags & IOCB_FLAG_RESFD) != 0)
            {
                eventFD = t.GetFile(cb.ResFD);
                if (eventFD is null)
                {
                    return Errno.EBADF;
                }
                if (eventFD.Impl() is not EventFileDescription)
                {
                    return Errno.EINVAL;
                }
            }
            var err = MemoryFor(t, in cb, out var ioseq);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            switch (cb.OpCode)
            {
                case IOCB_CMD_PREAD:
                case IOCB_CMD_PREADV:
                case IOCB_CMD_PWRITE:
                case IOCB_CMD_PWRITEV:
                    if (cb.Offset < 0)
                    {
                        return Errno.EINVAL;
                    }
                    break;
            }
            if (!t.MemoryManager()!.LookupAIOContext(t, id, out var aioCtx))
            {
                return Errno.EINVAL;
            }
            err = aioCtx!.Prepare();
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            // The callback releases these references.
            eventFD?.IncRef();
            fd.IncRef();
            t.QueueAIO(new AioRequest(fd, eventFD, cbAddr, cb, ioseq, aioCtx).Run);
            return Errno.NOERRNO;
        }
        finally
        {
            eventFD?.DecRef(t);
            fd.DecRef(t);
        }
    }

    // The callback of one request (Go: getAIOCallback).
    private sealed class AioRequest(FileDescription fd, FileDescription? eventFD, Addr cbAddr, IOCallback cb, IOSequence ioseq, AIOContext aioCtx)
    {
        public void Run(IContext ctx)
        {
            try
            {
                if (aioCtx.Dead())
                {
                    aioCtx.CancelPendingRequest();
                    return;
                }
                var ev = new IOEvent { Data = cb.Data, Obj = cbAddr.Value };
                Errno err = Errno.NOERRNO;
                switch (cb.OpCode)
                {
                    case IOCB_CMD_PREAD:
                    case IOCB_CMD_PREADV:
                        err = fd.PRead(ctx, ioseq, cb.Offset, default, out ev.Result);
                        break;
                    case IOCB_CMD_PWRITE:
                    case IOCB_CMD_PWRITEV:
                        err = fd.PWrite(ctx, ioseq, cb.Offset, default, out ev.Result);
                        break;
                    case IOCB_CMD_FSYNC:
                    case IOCB_CMD_FDSYNC:
                        err = fd.Sync(ctx);
                        break;
                }
                if (err != Errno.NOERRNO)
                {
                    err = HandleIOError(ctx, ev.Result != 0, err, Errno.NOERRNO, "aio", fd);
                    if (err != Errno.NOERRNO)
                    {
                        ev.Result = -(long)KTask.ExtractErrno(err);
                    }
                }
                // Queue the result for delivery.
                aioCtx.FinishRequest(ev);
                // Notify the event file after queueing the result, to avoid
                // racing with the thread it may wake.
                if (eventFD is not null)
                {
                    ((EventFileDescription)eventFD.Impl()).Signal(1);
                }
            }
            finally
            {
                eventFD?.DecRef(ctx);
                fd.DecRef(ctx);
            }
        }
    }
}
