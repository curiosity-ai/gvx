// Port of pkg/sentry/syscalls/linux/sys_read_write.go. Socket receive
// timeouts in blockPolicy wait for the socket package.

using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using static Gvx.Abi.Linux;
using KTask = Gvx.Sentry.Kernel.Task;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    /// <summary>read(2).</summary>
    public static Errno Read(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        rval = 0;
        var file = t.GetFile(args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            long si = (long)args[2].SizeT();
            if (si < 0)
            {
                return Errno.EINVAL;
            }
            var err = t.SingleIOSequence(args[1].Pointer(), si, default, out var dst);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = DoRead(t, file, dst, default, out long n);
            t.IOUsage().AccountReadSyscall(n);
            rval = (ulong)n;
            return HandleIOError(t, n != 0, err, Errno.ERESTARTSYS, "read", file);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    /// <summary>readv(2).</summary>
    public static Errno Readv(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        rval = 0;
        var file = t.GetFile(args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            var err = t.IovecsIOSequence(args[1].Pointer(), args[2].Int(), default, out var dst);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = DoRead(t, file, dst, default, out long n);
            t.IOUsage().AccountReadSyscall(n);
            rval = (ulong)n;
            return HandleIOError(t, n != 0, err, Errno.ERESTARTSYS, "readv", file);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    // Go: read.
    private static Errno DoRead(KTask t, FileDescription file, IOSequence dst, ReadOptions opts, out long total)
    {
        var err = file.Read(t, dst, opts, out long n);
        total = n;
        if (err != Errno.EAGAIN)
        {
            return err;
        }
        if (!BlockPolicy(t, file, out var deadline, out bool hasDeadline))
        {
            return err;
        }
        var w = Entry.NewChannelEntry(EventMaskRead, out var ch);
        err = file.EventRegister(w);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        while (true)
        {
            dst = dst.DropFirst(n);
            err = file.Read(t, dst, opts, out n);
            total += n;
            if (err != Errno.EAGAIN)
            {
                break;
            }
            err = t.BlockWithDeadline(ch, hasDeadline, deadline);
            if (err != Errno.NOERRNO)
            {
                if (err == Errno.ETIMEDOUT)
                {
                    err = Errno.EAGAIN;
                }
                break;
            }
        }
        file.EventUnregister(w);
        return err;
    }

    /// <summary>pread64(2).</summary>
    public static Errno Pread64(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        rval = 0;
        ulong size = args[2].SizeT();
        long offset = args[3].Int64();
        var file = t.GetFile(args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            if (offset < 0 || offset + (long)size < 0)
            {
                return Errno.EINVAL;
            }
            long si = (long)size;
            if (si < 0)
            {
                return Errno.EINVAL;
            }
            var err = t.SingleIOSequence(args[1].Pointer(), si, default, out var dst);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = DoPread(t, file, dst, offset, default, out long n);
            t.IOUsage().AccountReadSyscall(n);
            rval = (ulong)n;
            return HandleIOError(t, n != 0, err, Errno.ERESTARTSYS, "pread64", file);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    /// <summary>preadv(2).</summary>
    public static Errno Preadv(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        rval = 0;
        long offset = args[3].Int64();
        var file = t.GetFile(args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            if (offset < 0)
            {
                return Errno.EINVAL;
            }
            var err = t.IovecsIOSequence(args[1].Pointer(), args[2].Int(), default, out var dst);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = DoPread(t, file, dst, offset, default, out long n);
            t.IOUsage().AccountReadSyscall(n);
            rval = (ulong)n;
            return HandleIOError(t, n != 0, err, Errno.ERESTARTSYS, "preadv", file);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    /// <summary>preadv2(2).</summary>
    public static Errno Preadv2(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        rval = 0;
        long offset = args[3].Int64();
        int flags = args[5].Int();
        var file = t.GetFile(args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            if (offset < -1)
            {
                return Errno.EINVAL;
            }
            var err = t.IovecsIOSequence(args[1].Pointer(), args[2].Int(), default, out var dst);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            var opts = new ReadOptions { Flags = (uint)flags };
            long n;
            err = offset == -1 ? DoRead(t, file, dst, opts, out n) : DoPread(t, file, dst, offset, opts, out n);
            t.IOUsage().AccountReadSyscall(n);
            rval = (ulong)n;
            return HandleIOError(t, n != 0, err, Errno.ERESTARTSYS, "preadv2", file);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    // Go: pread.
    private static Errno DoPread(KTask t, FileDescription file, IOSequence dst, long offset, ReadOptions opts, out long total)
    {
        var err = file.PRead(t, dst, offset, opts, out long n);
        total = n;
        if (err != Errno.EAGAIN)
        {
            return err;
        }
        if (!BlockPolicy(t, file, out var deadline, out bool hasDeadline))
        {
            return err;
        }
        var w = Entry.NewChannelEntry(EventMaskRead, out var ch);
        err = file.EventRegister(w);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        while (true)
        {
            dst = dst.DropFirst(n);
            err = file.PRead(t, dst, offset + total, opts, out n);
            total += n;
            if (err != Errno.EAGAIN)
            {
                break;
            }
            err = t.BlockWithDeadline(ch, hasDeadline, deadline);
            if (err != Errno.NOERRNO)
            {
                if (err == Errno.ETIMEDOUT)
                {
                    err = Errno.EAGAIN;
                }
                break;
            }
        }
        file.EventUnregister(w);
        return err;
    }

    /// <summary>write(2).</summary>
    public static Errno Write(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        rval = 0;
        var file = t.GetFile(args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            long si = (long)args[2].SizeT();
            if (si < 0)
            {
                return Errno.EINVAL;
            }
            var err = t.SingleIOSequence(args[1].Pointer(), si, default, out var src);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = DoWrite(t, file, src, default, out long n);
            t.IOUsage().AccountWriteSyscall(n);
            rval = (ulong)n;
            return HandleIOError(t, n != 0, err, Errno.ERESTARTSYS, "write", file);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    /// <summary>writev(2).</summary>
    public static Errno Writev(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        rval = 0;
        var file = t.GetFile(args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            var err = t.IovecsIOSequence(args[1].Pointer(), args[2].Int(), default, out var src);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = DoWrite(t, file, src, default, out long n);
            t.IOUsage().AccountWriteSyscall(n);
            rval = (ulong)n;
            return HandleIOError(t, n != 0, err, Errno.ERESTARTSYS, "writev", file);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    // Go: write.
    private static Errno DoWrite(KTask t, FileDescription file, IOSequence src, WriteOptions opts, out long total)
    {
        var err = file.Write(t, src, opts, out long n);
        total = n;
        if (err != Errno.EAGAIN)
        {
            return err;
        }
        if (!BlockPolicy(t, file, out var deadline, out bool hasDeadline))
        {
            return err;
        }
        var w = Entry.NewChannelEntry(EventMaskWrite, out var ch);
        err = file.EventRegister(w);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        while (true)
        {
            src = src.DropFirst(n);
            err = file.Write(t, src, opts, out n);
            total += n;
            if (err != Errno.EAGAIN)
            {
                break;
            }
            err = t.BlockWithDeadline(ch, hasDeadline, deadline);
            if (err != Errno.NOERRNO)
            {
                if (err == Errno.ETIMEDOUT)
                {
                    err = Errno.EAGAIN;
                }
                break;
            }
        }
        file.EventUnregister(w);
        return err;
    }

    /// <summary>pwrite64(2).</summary>
    public static Errno Pwrite64(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        rval = 0;
        ulong size = args[2].SizeT();
        long offset = args[3].Int64();
        var file = t.GetFile(args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            if (offset < 0 || offset + (long)size < 0)
            {
                return Errno.EINVAL;
            }
            long si = (long)size;
            if (si < 0)
            {
                return Errno.EINVAL;
            }
            var err = t.SingleIOSequence(args[1].Pointer(), si, default, out var src);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = DoPwrite(t, file, src, offset, default, out long n);
            t.IOUsage().AccountWriteSyscall(n);
            rval = (ulong)n;
            return HandleIOError(t, n != 0, err, Errno.ERESTARTSYS, "pwrite64", file);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    /// <summary>pwritev(2).</summary>
    public static Errno Pwritev(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        rval = 0;
        long offset = args[3].Int64();
        var file = t.GetFile(args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            if (offset < 0)
            {
                return Errno.EINVAL;
            }
            var err = t.IovecsIOSequence(args[1].Pointer(), args[2].Int(), default, out var src);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = DoPwrite(t, file, src, offset, default, out long n);
            // Go accounts pwritev as a read.
            t.IOUsage().AccountReadSyscall(n);
            rval = (ulong)n;
            return HandleIOError(t, n != 0, err, Errno.ERESTARTSYS, "pwritev", file);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    /// <summary>pwritev2(2).</summary>
    public static Errno Pwritev2(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        rval = 0;
        long offset = args[3].Int64();
        int flags = args[5].Int();
        var file = t.GetFile(args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            if (offset < -1)
            {
                return Errno.EINVAL;
            }
            var err = t.IovecsIOSequence(args[1].Pointer(), args[2].Int(), default, out var src);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            var opts = new WriteOptions { Flags = (uint)flags };
            long n;
            err = offset == -1 ? DoWrite(t, file, src, opts, out n) : DoPwrite(t, file, src, offset, opts, out n);
            t.IOUsage().AccountWriteSyscall(n);
            rval = (ulong)n;
            return HandleIOError(t, n != 0, err, Errno.ERESTARTSYS, "pwritev2", file);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    // Go: pwrite.
    private static Errno DoPwrite(KTask t, FileDescription file, IOSequence src, long offset, WriteOptions opts, out long total)
    {
        var err = file.PWrite(t, src, offset, opts, out long n);
        total = n;
        if (err != Errno.EAGAIN)
        {
            return err;
        }
        if (!BlockPolicy(t, file, out var deadline, out bool hasDeadline))
        {
            return err;
        }
        var w = Entry.NewChannelEntry(EventMaskWrite, out var ch);
        err = file.EventRegister(w);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        while (true)
        {
            src = src.DropFirst(n);
            err = file.PWrite(t, src, offset + total, opts, out n);
            total += n;
            if (err != Errno.EAGAIN)
            {
                break;
            }
            err = t.BlockWithDeadline(ch, hasDeadline, deadline);
            if (err != Errno.NOERRNO)
            {
                if (err == Errno.ETIMEDOUT)
                {
                    err = Errno.EAGAIN;
                }
                break;
            }
        }
        file.EventUnregister(w);
        return err;
    }

    /// <summary>
    /// Whether I/O on file may block, and its deadline (Go: blockPolicy).
    /// Socket receive timeouts apply once the socket package is ported.
    /// </summary>
    private static bool BlockPolicy(KTask t, FileDescription file, out Ktime.Time deadline, out bool hasDeadline)
    {
        deadline = default;
        hasDeadline = false;
        if ((file.StatusFlags() & O_NONBLOCK) != 0)
        {
            return false;
        }
        if (file.Impl() is ISocketRecvTimeout s)
        {
            long dl = s.RecvTimeout();
            if (dl < 0)
            {
                return false;
            }
            if (dl > 0)
            {
                deadline = t.Kernel().MonotonicClock().Now().Add(dl);
                hasDeadline = true;
            }
        }
        return true;
    }

    /// <summary>lseek(2).</summary>
    public static Errno Lseek(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        rval = 0;
        var file = t.GetFile(args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            var err = file.Seek(t, args[1].Int64(), args[2].Int(), out long newoff);
            rval = (ulong)newoff;
            return err;
        }
        finally
        {
            file.DecRef(t);
        }
    }

    /// <summary>readahead(2).</summary>
    public static Errno Readahead(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        rval = 0;
        long offset = args[1].Int64();
        ulong size = args[2].SizeT();
        var file = t.GetFile(args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            if (!file.IsReadable())
            {
                return Errno.EBADF;
            }
            if ((long)size < 0)
            {
                return Errno.EINVAL;
            }
            if (offset < 0 || offset + (long)size < 0)
            {
                return Errno.EINVAL;
            }
            return Errno.EINVAL;
        }
        finally
        {
            file.DecRef(t);
        }
    }
}

/// <summary>
/// A file whose blocking reads and writes time out (Go: the RecvTimeout
/// method of socket.Socket). Socket implementations will implement it.
/// </summary>
public interface ISocketRecvTimeout
{
    /// <summary>The receive timeout in nanoseconds; negative means nonblocking, zero none.</summary>
    long RecvTimeout();
}
