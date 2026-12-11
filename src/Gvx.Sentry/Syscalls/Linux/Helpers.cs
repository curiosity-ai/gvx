// Port of pkg/sentry/syscalls/linux/path.go, error.go, timespec.go, and
// sigset.go: path operations relative to a task, partial I/O error
// handling, and timespec, timeval, and sigset copies.

using System.Buffers.Binary;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Vfs;
using Gvx.Waiter;
using static Gvx.Abi.Linux;
using FspathPath = Gvx.Fspath.Path;
using KernelPkg = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;

namespace Gvx.Sentry.Syscalls.Linux;

/// <summary>Whether an empty path is allowed (Go: shouldAllowEmptyPathType).</summary>
internal enum EmptyPath : byte
{
    Disallow,
    Allow,
    AllowWithCredsCheck,
}

/// <summary>A path operation that holds task references (Go: taskPathOperation).</summary>
internal ref struct TaskPathOperation
{
    public PathOperation Pop;
    public bool HaveStartRef;

    public void Release(KTask t)
    {
        Pop.Root.DecRef(t);
        if (HaveStartRef)
        {
            Pop.Start.DecRef(t);
            HaveStartRef = false;
        }
    }
}

public static partial class Linux
{
    private const EventMask EventMaskRead = EventMask.EventRdNorm | EventMask.EventIn | EventMask.EventHUp | EventMask.EventErr | EventMask.EventRdHUp;
    private const EventMask EventMaskWrite = EventMask.EventWrNorm | EventMask.EventOut | EventMask.EventHUp | EventMask.EventErr;

    private static Errno Ok(out ulong rval, out SyscallControl? ctrl, ulong v = 0)
    {
        rval = v;
        ctrl = null;
        return Errno.NOERRNO;
    }

    private static Errno Fail(out ulong rval, out SyscallControl? ctrl, Errno err)
    {
        rval = 0;
        ctrl = null;
        return err;
    }

    private static Errno Result(out ulong rval, out SyscallControl? ctrl, Errno err)
    {
        rval = 0;
        ctrl = null;
        return err;
    }

    // Go: copyInPath. The path borrows the bytes of s.
    internal static Errno CopyInPath(KTask t, Addr addr, out ByteString s)
    {
        return t.CopyInString(addr, PATH_MAX, out s);
    }

    // Go: getTaskPathOperation.
    internal static Errno GetTaskPathOperation(KTask t, int dirfd, FspathPath path, EmptyPath emptyPathCheck, bool followFinalSymlink, ulong resolveFlags, out TaskPathOperation tpop)
    {
        tpop = default;
        var root = t.FSContext().RootDirectory();
        var start = root;
        bool haveStartRef = false;
        if (!path.Absolute && !path.HasComponents() && emptyPathCheck == EmptyPath.Disallow)
        {
            root.DecRef(t);
            return Errno.ENOENT;
        }
        if ((resolveFlags & RESOLVE_BENEATH) != 0 && path.Absolute)
        {
            root.DecRef(t);
            return Errno.EXDEV;
        }
        if (!path.Absolute || (resolveFlags & RESOLVE_IN_ROOT) != 0)
        {
            if (dirfd == AT_FDCWD)
            {
                start = t.FSContext().WorkingDirectory();
                haveStartRef = true;
            }
            else
            {
                var dirfile = t.GetFile(dirfd);
                if (dirfile is null)
                {
                    root.DecRef(t);
                    return Errno.EBADF;
                }
                try
                {
                    if (emptyPathCheck == EmptyPath.AllowWithCredsCheck &&
                        dirfile.Credentials() != t.Credentials() &&
                        !t.HasCapabilityIn(new Capability(CAP_DAC_READ_SEARCH), dirfile.Credentials().UserNamespace))
                    {
                        root.DecRef(t);
                        return Errno.ENOENT;
                    }
                    start = dirfile.VirtualDentry();
                    start.IncRef();
                    haveStartRef = true;
                }
                finally
                {
                    dirfile.DecRef(t);
                }
            }
        }
        tpop = new TaskPathOperation
        {
            Pop = new PathOperation
            {
                Root = root,
                Start = start,
                Path = path,
                FollowFinalSymlink = followFinalSymlink,
                ResolveFlags = resolveFlags,
            },
            HaveStartRef = haveStartRef,
        };
        return Errno.NOERRNO;
    }

    private static EmptyPath ShouldAllowEmptyPath(bool allow) => allow ? EmptyPath.Allow : EmptyPath.Disallow;

    /// <summary>
    /// Consumes the errors of a partial read or write (Go: HandleIOError).
    /// The unknown-error traceback and weirdness metric are not ported.
    /// </summary>
    public static Errno HandleIOError(IContext ctx, bool partialResult, Errno ioerr, Errno intr, string op, FileDescription f)
    {
        HandleIOErrorImpl(ctx, partialResult, ioerr, intr, out var err);
        return err;
    }

    // Go: handleIOErrorImpl. Returns false if the error is unknown.
    private static bool HandleIOErrorImpl(IContext ctx, bool partialResult, Errno errOrig, Errno intr, out Errno err)
    {
        err = Errno.NOERRNO;
        if (errOrig == Errno.NOERRNO)
        {
            return true;
        }
        var translated = errOrig;
        if (translated == GoErr.EOF)
        {
            return true;
        }
        if (translated == Errno.EFBIG)
        {
            var t = KernelPkg.TaskFromContext(ctx) ?? throw new InvalidOperationException("I/O error should only occur from a context associated with a Task");
            t.SendSignal(Signals.SignalInfoNoInfo(new Signal(SIGXFSZ), t, t));
            err = Errno.EFBIG;
            return true;
        }
        if (translated == Errno.EINTR)
        {
            if (!partialResult)
            {
                err = intr;
            }
            return true;
        }
        if (!partialResult)
        {
            err = errOrig;
            return true;
        }
        switch (translated)
        {
            case Errno.EFAULT:
            case Errno.EPIPE:
            case Errno.ENOSPC:
            case Errno.ECONNRESET:
            case Errno.ECONNABORTED:
            case Errno.ETIMEDOUT:
            case Errno.EAGAIN:
                return true;
        }
        if (IsRestartError(translated))
        {
            return true;
        }
        return false;
    }

    private static bool IsRestartError(Errno e) =>
        e is Errno.ERESTARTSYS or Errno.ERESTARTNOINTR or Errno.ERESTARTNOHAND or Errno.ERESTART_RESTARTBLOCK;

    // timespec.go.

    internal static Errno CopyTimespecIn(KTask t, Addr addr, out Timespec ts)
    {
        ts = default;
        if (t.Arch().Width() != 8)
        {
            return Errno.ENOSYS;
        }
        Span<byte> b = stackalloc byte[16];
        var err = t.CopyInBytes(addr, b, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ts.Sec = BinaryPrimitives.ReadInt64LittleEndian(b);
        ts.Nsec = BinaryPrimitives.ReadInt64LittleEndian(b[8..]);
        return Errno.NOERRNO;
    }

    internal static Errno CopyTimespecOut(KTask t, Addr addr, in Timespec ts)
    {
        if (t.Arch().Width() != 8)
        {
            return Errno.ENOSYS;
        }
        Span<byte> b = stackalloc byte[16];
        BinaryPrimitives.WriteInt64LittleEndian(b, ts.Sec);
        BinaryPrimitives.WriteInt64LittleEndian(b[8..], ts.Nsec);
        return t.CopyOutBytes(addr, b, out _);
    }

    internal static Errno CopyTimevalIn(KTask t, Addr addr, out Timeval tv)
    {
        tv = default;
        if (t.Arch().Width() != 8)
        {
            return Errno.ENOSYS;
        }
        Span<byte> b = stackalloc byte[16];
        var err = t.CopyInBytes(addr, b, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        tv.Sec = BinaryPrimitives.ReadInt64LittleEndian(b);
        tv.Usec = BinaryPrimitives.ReadInt64LittleEndian(b[8..]);
        return Errno.NOERRNO;
    }

    internal static Errno CopyTimevalOut(KTask t, Addr addr, in Timeval tv)
    {
        if (t.Arch().Width() != 8)
        {
            return Errno.ENOSYS;
        }
        Span<byte> b = stackalloc byte[16];
        BinaryPrimitives.WriteInt64LittleEndian(b, tv.Sec);
        BinaryPrimitives.WriteInt64LittleEndian(b[8..], tv.Usec);
        return t.CopyOutBytes(addr, b, out _);
    }

    // Go: copyTimespecInToDuration. -1 means no timeout.
    internal static Errno CopyTimespecInToDuration(KTask t, Addr timespecAddr, out long timeout)
    {
        timeout = -1;
        if (timespecAddr.Value != 0)
        {
            var err = Marshalling.Marshaller.CopyIn(t, timespecAddr, out Timespec ts);
            if (err != Errno.NOERRNO)
            {
                timeout = 0;
                return err;
            }
            if (!ts.Valid())
            {
                timeout = 0;
                return Errno.EINVAL;
            }
            timeout = ts.ToNsecCapped();
        }
        return Errno.NOERRNO;
    }

    // sigset.go.

    internal static Errno CopyInSigSet(KTask t, Addr sigSetAddr, ulong size, out SignalSet mask)
    {
        mask = default;
        if (size != SignalSetSize)
        {
            return Errno.EINVAL;
        }
        Span<byte> b = stackalloc byte[8];
        var err = t.CopyInBytes(sigSetAddr, b, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        mask = new SignalSet(BinaryPrimitives.ReadUInt64LittleEndian(b) & ~KernelConsts.UnblockableSignals.Value);
        return Errno.NOERRNO;
    }

    internal static Errno CopyOutSigSet(KTask t, Addr sigSetAddr, SignalSet mask)
    {
        Span<byte> b = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(b, mask.Value);
        return t.CopyOutBytes(sigSetAddr, b, out _);
    }

    internal static Errno CopyInSigSetWithSize(KTask t, Addr addr, out Addr maskAddr, out ulong maskSize)
    {
        maskAddr = default;
        maskSize = 0;
        if (t.Arch().Width() != 8)
        {
            return Errno.ENOSYS;
        }
        Span<byte> b = stackalloc byte[16];
        var err = t.CopyInBytes(addr, b, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        maskAddr = new Addr(BinaryPrimitives.ReadUInt64LittleEndian(b));
        maskSize = BinaryPrimitives.ReadUInt64LittleEndian(b[8..]);
        return Errno.NOERRNO;
    }
}
