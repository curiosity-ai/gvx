// Go's context.Context as internal/gvxshim uses it (deadlines, cancel,
// WithoutCancel), and boundedFileIO of lifecycle_io_unix.go.

using System.Diagnostics;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Runsc;
using LinuxAbi = Gvx.Internal.Gvxshim.ShimAbi;

namespace Gvx.Internal.Gvxshim;

/// <summary>A context with an optional deadline and cancellation (Go: context.Context).</summary>
public sealed class ShimContext : IDisposable
{
    /// <summary>context.DeadlineExceeded.</summary>
    public static readonly RunscException DeadlineExceeded = new("context deadline exceeded");

    /// <summary>context.Canceled.</summary>
    public static readonly RunscException Canceled = new("context canceled");

    /// <summary>context.Background().</summary>
    public static readonly ShimContext Background = new(long.MaxValue, null);

    private readonly CancellationTokenSource _cts = new();
    private readonly CancellationTokenRegistration _parentReg;
    private RunscException? _err;
    private Exception? _cause;
    private readonly Exception? _deadlineCause;

    private ShimContext(long deadline, ShimContext? parent, Exception? deadlineCause = null)
    {
        _deadlineCause = deadlineCause;
        Namespace = parent?.Namespace;
        DeadlineTimestamp = deadline;
        if (parent is not null)
        {
            DeadlineTimestamp = Math.Min(deadline, parent.DeadlineTimestamp);
            if (parent.Err() is { } pe)
            {
                End(pe, parent.Cause());
            }
            else if (parent != Background)
            {
                _parentReg = parent.Token.UnsafeRegister(static (o, _) =>
                {
                    var (c, p) = ((ShimContext, ShimContext))o!;
                    c.End(p.Err() ?? Canceled, p.Cause());
                }, (this, parent));
            }
        }
        if (DeadlineTimestamp != long.MaxValue && _err is null)
        {
            TimeSpan left = Stopwatch.GetElapsedTime(Stopwatch.GetTimestamp(), DeadlineTimestamp);
            if (left <= TimeSpan.Zero)
            {
                End(DeadlineExceeded, _deadlineCause);
            }
            else
            {
                var timer = new Timer(static o => ((ShimContext)o!).End(DeadlineExceeded, ((ShimContext)o!)._deadlineCause), this, left, Timeout.InfiniteTimeSpan);
                _cts.Token.UnsafeRegister(static t => ((Timer)t!).Dispose(), timer);
            }
        }
    }

    /// <summary>The deadline as a Stopwatch timestamp, or long.MaxValue.</summary>
    public long DeadlineTimestamp { get; }

    /// <summary>Whether a deadline is set.</summary>
    public bool HasDeadline => DeadlineTimestamp != long.MaxValue;

    /// <summary>The deadline in wall-clock time.</summary>
    public DateTime Deadline => DateTime.UtcNow + Remaining;

    /// <summary>The time left before the deadline, at least zero; MaxValue without one.</summary>
    public TimeSpan Remaining
    {
        get
        {
            if (!HasDeadline)
            {
                return TimeSpan.MaxValue;
            }
            TimeSpan left = Stopwatch.GetElapsedTime(Stopwatch.GetTimestamp(), DeadlineTimestamp);
            return left < TimeSpan.Zero ? TimeSpan.Zero : left;
        }
    }

    /// <summary>A token canceled when the context ends (Done).</summary>
    public CancellationToken Token => _cts.Token;

    /// <summary>context.WithTimeout(parent, d).</summary>
    public static ShimContext WithTimeout(ShimContext parent, TimeSpan d) =>
        new(Stopwatch.GetTimestamp() + (long)(d.TotalSeconds * Stopwatch.Frequency), parent);

    /// <summary>context.WithTimeoutCause(parent, d, cause): the deadline ends it with cause.</summary>
    public static ShimContext WithTimeoutCause(ShimContext parent, TimeSpan d, Exception cause) =>
        new(Stopwatch.GetTimestamp() + (long)(d.TotalSeconds * Stopwatch.Frequency), parent, cause);

    /// <summary>context.WithDeadline(parent, deadline) for a wall-clock deadline.</summary>
    public static ShimContext WithDeadline(ShimContext parent, DateTime deadline) => WithTimeout(parent, deadline - DateTime.UtcNow);

    /// <summary>The containerd namespace the context carries (Go: namespaces.WithNamespace), or null.</summary>
    public string? Namespace { get; private set; }

    /// <summary>Go: namespaces.WithNamespace(parent, ns): a child that carries ns.</summary>
    public static ShimContext WithNamespace(ShimContext parent, string ns)
    {
        var c = new ShimContext(long.MaxValue, parent) { Namespace = ns };
        return c;
    }

    /// <summary>context.WithCancel(parent).</summary>
    public static ShimContext WithCancel(ShimContext parent) => new(long.MaxValue, parent);

    /// <summary>Ends the context with Canceled (CancelFunc).</summary>
    public void Cancel() => End(Canceled, null);

    private void End(RunscException err, Exception? cause)
    {
        lock (_cts)
        {
            if (_err is not null)
            {
                return;
            }
            _err = err;
            _cause = cause ?? err;
        }
        _cts.Cancel();
    }

    /// <summary>Err: null while running, else Canceled or DeadlineExceeded.</summary>
    public RunscException? Err()
    {
        lock (_cts)
        {
            return _err;
        }
    }

    /// <summary>context.Cause: null while running, else the cause of the end (Err() unless one was given).</summary>
    public Exception? Cause()
    {
        lock (_cts)
        {
            return _cause;
        }
    }

    /// <summary>Throws Err() if the context has ended.</summary>
    public void ThrowIfDone()
    {
        if (Err() is { } e)
        {
            throw ShimErrors.Wrap(e);
        }
    }

    /// <summary>Waits for d or the end of the context; returns true if it ended.</summary>
    public bool Wait(TimeSpan d) => _cts.Token.WaitHandle.WaitOne(d);

    public void Dispose()
    {
        Cancel();
        _parentReg.Dispose();
    }
}

/// <summary>
/// A stream over a duplicated non-blocking descriptor whose reads and writes
/// end at a deadline or when the context ends (boundedFileIO's owned file).
/// </summary>
internal sealed class BoundedStream(int fd, string name, ShimContext ctx) : Stream
{
    private int _fd = fd;

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    private Exception OpError(string op)
    {
        if (ctx.Err() == ShimContext.Canceled || _fd < 0)
        {
            return new RunscException($"{op} {name}: file already closed", ShimErrors.Closed);
        }
        return new RunscException($"{op} {name}: i/o timeout");
    }

    private void WaitReady(string op, bool write)
    {
        while (true)
        {
            if (ctx.Err() is not null)
            {
                throw OpError(op);
            }
            int ms = (int)Math.Min(ctx.Remaining.TotalMilliseconds, 50);
            Span<PollEvent> fds = [new PollEvent { FD = _fd, Events = (short)(write ? 4 : 1) }];
            int r = Posix.Poll(fds, Math.Max(ms, 1));
            if (r > 0)
            {
                return;
            }
            if (r < 0 && HostErrno.FromResult(r) != Errno.EINTR)
            {
                throw new GoPathError(op, name, HostErrno.FromResult(r));
            }
            if (ctx.HasDeadline && ctx.Remaining == TimeSpan.Zero)
            {
                throw OpError(op);
            }
        }
    }

    public override int Read(Span<byte> buffer)
    {
        while (true)
        {
            if (ctx.Err() is not null)
            {
                throw OpError("read");
            }
            long n = Posix.Read(_fd, buffer);
            if (n >= 0)
            {
                return (int)n;
            }
            Errno e = HostErrno.FromResult(n);
            if (e == Errno.EINTR)
            {
                continue;
            }
            if (e != Errno.EAGAIN)
            {
                throw new GoPathError("read", name, e);
            }
            WaitReady("read", false);
        }
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        while (!buffer.IsEmpty)
        {
            if (ctx.Err() is not null)
            {
                throw OpError("write");
            }
            long n = Posix.Write(_fd, buffer);
            if (n >= 0)
            {
                buffer = buffer[(int)n..];
                continue;
            }
            Errno e = HostErrno.FromResult(n);
            if (e == Errno.EINTR)
            {
                continue;
            }
            if (e != Errno.EAGAIN)
            {
                throw new GoPathError("write", name, e);
            }
            WaitReady("write", true);
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (_fd >= 0)
        {
            Posix.Close(_fd);
            _fd = -1;
        }
        base.Dispose(disposing);
    }

    /// <summary>
    /// Go: boundedFileIO. Runs operation on a non-blocking duplicate of fd
    /// that the deadline and the end of ctx interrupt, and restores fd's
    /// status flags afterward.
    /// </summary>
    public static void Run(ShimContext ctx, int fd, string name, Action<Stream> operation)
    {
        if (OperatingSystem.IsWindows())
        {
            WinBoundedStream.Run(ctx, fd, operation);
            return;
        }
        ctx.ThrowIfDone();
        int originalFlags = Posix.Fcntl(fd, LinuxAbi.F_GETFL, 0);
        if (originalFlags < 0)
        {
            throw new GoSyscallError(HostErrno.FromResult(originalFlags));
        }
        int duplicate = Posix.Fcntl(fd, LinuxAbi.F_DUPFD_CLOEXEC, 0);
        if (duplicate < 0)
        {
            throw new GoSyscallError(HostErrno.FromResult(duplicate));
        }
        Exception? result = null;
        var owned = new BoundedStream(duplicate, name, ctx);
        try
        {
            int r = Posix.Fcntl(duplicate, LinuxAbi.F_SETFL, originalFlags | LinuxAbi.O_NONBLOCK);
            if (r < 0)
            {
                throw new GoSyscallError(HostErrno.FromResult(r));
            }
            operation(owned);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            result = e;
        }
        owned.Dispose();
        // Duplicates share status flags, but the original descriptor stays caller-owned.
        int restore = Posix.Fcntl(fd, LinuxAbi.F_SETFL, originalFlags);
        result = ShimErrors.Join(result, restore < 0 ? new GoSyscallError(HostErrno.FromResult(restore)) : null);
        if (ctx.Err() is { } ce)
        {
            result = ShimErrors.Join(ce, result);
        }
        if (result is not null)
        {
            throw result;
        }
    }
}
