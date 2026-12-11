// Ports the Unix log of internal/gvxshim: openDiagnostics (log_common.go)
// and log_unix.go, which writes records to the containerd log FIFO in the
// bundle while a reader holds it open, and to diagnostics.log otherwise.

using System.Diagnostics;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Runsc;
using LinuxAbi = Gvx.Internal.Gvxshim.ShimAbi;

namespace Gvx.Internal.Gvxshim;

/// <summary>The log writer of a serving instance (Go: logOutput).</summary>
public sealed class LogOutput(BoundedLog log)
{
    /// <summary>The writer.</summary>
    public BoundedLog Writer { get; } = log;

    /// <summary>Go: logOutput.Close.</summary>
    public Exception? Close(ShimContext ctx) => Writer.Close(ctx.Token);
}

/// <summary>The Unix log sink (Go: unixLogSink).</summary>
public sealed class UnixLogSink : ILogSink
{
    private readonly Lock _mu = new();
    private readonly HostPaths _paths;
    private readonly GoFile _diagnostics;
    private readonly FileIdentity? _fifoID;
    private readonly TimeSpan _timeout;
    private int _fifo = -1;
    private bool _closed;

    private UnixLogSink(HostPaths paths, GoFile diagnostics, FileIdentity? fifoID, TimeSpan timeout)
    {
        _paths = paths;
        _diagnostics = diagnostics;
        _fifoID = fifoID;
        _timeout = timeout;
    }

    /// <summary>Go: openDiagnostics.</summary>
    public static GoFile OpenDiagnostics(HostPaths paths, OwnedEntry expected)
    {
        if (expected.Name != "diagnostics.log" || expected.Kind != EntryKind.Regular)
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        OwnedEntry actual = Platform.InspectEntry(paths.State, expected.Name, EntryKind.Regular);
        if (!Platform.Same(actual, expected))
        {
            throw ShimErrors.Wrap(ShimErrors.PathChanged);
        }
        GoFile file = Platform.OpenPrivateFile(paths.State, expected.Name, Platform.OWronly | Platform.OAppend, 0);
        FileIdentity? id = null;
        Exception? err = null;
        try
        {
            id = Platform.ValidateFile(file.Fd, expected.Name, EntryKind.Regular, true);
        }
        catch (Exception e) when (Defer.IsGoError(e))
        {
            err = e;
        }
        if (err is not null || !Platform.Same(id, expected.Identity))
        {
            throw ShimErrors.Join(ShimErrors.PathChanged, err, Platform.CloseFile(file))!;
        }
        return file;
    }

    /// <summary>Go: openLog.</summary>
    public static LogOutput OpenLog(CancellationToken ct, HostPaths paths, OwnedEntry diagnostics, TimeSpan writeTimeout)
    {
        if (writeTimeout <= TimeSpan.Zero)
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        GoFile file = OpenDiagnostics(paths, diagnostics);
        FileIdentity? fifoID = null;
        int r = Platform.Fstatat(paths.Bundle!.Root, "log", LinuxAbi.AT_SYMLINK_NOFOLLOW, out HostStat st);
        if (r >= 0)
        {
            try
            {
                fifoID = ValidateFIFOInfo(st);
            }
            catch (RunscException e)
            {
                throw ShimErrors.Join(e, Platform.CloseFile(file))!;
            }
        }
        else if (HostErrno.FromResult(r) != Errno.ENOENT)
        {
            throw ShimErrors.Join(new GoPathError("statat", "log", HostErrno.FromResult(r)), Platform.CloseFile(file))!;
        }
        return new LogOutput(new BoundedLog(ct, new UnixLogSink(paths, file, fifoID, writeTimeout)));
    }

    private int WriteDiagnostics(ReadOnlySpan<byte> data)
    {
        ShimState.WriteAll(_diagnostics.Fd, data, _diagnostics.Name);
        return data.Length;
    }

    public int Write(ReadOnlySpan<byte> data)
    {
        int fd;
        lock (_mu)
        {
            if (_closed)
            {
                throw ShimErrors.Wrap(ShimErrors.Closed);
            }
            if (_fifoID is null)
            {
                return WriteDiagnostics(data);
            }
            int r = Platform.Fstatat(_paths.Bundle!.Root, "log", LinuxAbi.AT_SYMLINK_NOFOLLOW, out HostStat info);
            if (r < 0)
            {
                throw new GoPathError("statat", "log", HostErrno.FromResult(r));
            }
            FileIdentity id = Platform.InfoIdentity(info);
            if (!Platform.Same(id, _fifoID) || !info.IsFifo)
            {
                throw ShimErrors.Wrap(ShimErrors.PathChanged);
            }
            fd = Posix.Openat(_paths.Bundle.Handle, GoOs.CString("log"), Platform.OWronly | Platform.ONonblock | LinuxAbi.O_CLOEXEC | LinuxAbi.O_NOFOLLOW, 0);
            if (fd < 0 && HostErrno.FromResult(fd) == Errno.ENXIO)
            {
                return WriteDiagnostics(data);
            }
            if (fd < 0)
            {
                throw new GoSyscallError(HostErrno.FromResult(fd));
            }
            Exception? verr = null;
            try
            {
                id = ValidateFIFOInfo(Platform.Fstat(fd, "containerd log FIFO"));
            }
            catch (Exception e) when (Defer.IsGoError(e))
            {
                verr = e;
            }
            if (verr is not null || !Platform.Same(id, _fifoID))
            {
                throw ShimErrors.Join(ShimErrors.PathChanged, verr, Platform.CloseFd(fd))!;
            }
            _fifo = fd;
        }
        int n = 0;
        Exception? err = null;
        try
        {
            n = WriteFIFO(fd, data);
        }
        catch (Exception e) when (Defer.IsGoError(e))
        {
            err = e;
        }
        Exception? closeErr = null;
        lock (_mu)
        {
            if (_fifo == fd)
            {
                _fifo = -1;
                closeErr = Platform.CloseFd(fd);
            }
        }
        if (Defer.Combine(err, closeErr) is { } all)
        {
            throw all;
        }
        return n;
    }

    private int WriteFIFO(int fd, ReadOnlySpan<byte> data)
    {
        long deadline = Stopwatch.GetTimestamp() + (long)(_timeout.TotalSeconds * Stopwatch.Frequency);
        int written = 0;
        while (written < data.Length)
        {
            lock (_mu)
            {
                if (_closed || _fifo != fd)
                {
                    throw ShimErrors.Wrap(ShimErrors.Closed);
                }
                TimeSpan remaining = Stopwatch.GetElapsedTime(Stopwatch.GetTimestamp(), deadline);
                if (remaining <= TimeSpan.Zero)
                {
                    throw new RunscException("i/o timeout");
                }
                long n = Posix.Write(fd, data[written..]);
                Errno err = n < 0 ? HostErrno.FromResult(n) : Errno.NOERRNO;
                if (n > 0)
                {
                    written += (int)n;
                }
                if (err == Errno.EAGAIN)
                {
                    // Bound each native poll while the lock protects against descriptor reuse.
                    TimeSpan wait = remaining < TimeSpan.FromMilliseconds(10) ? remaining : TimeSpan.FromMilliseconds(10);
                    Span<PollEvent> poll = [new PollEvent { FD = fd, Events = 4 /* POLLOUT */ }];
                    int r = Posix.Poll(poll, (int)Math.Ceiling(wait.TotalMilliseconds));
                    err = r < 0 ? HostErrno.FromResult(r) : Errno.NOERRNO;
                }
                if (err != Errno.NOERRNO && err != Errno.EINTR)
                {
                    throw new GoSyscallError(err);
                }
            }
        }
        return written;
    }

    public void Close()
    {
        lock (_mu)
        {
            if (_closed)
            {
                return;
            }
            _closed = true;
            if (_fifo >= 0)
            {
                Platform.CloseFd(_fifo);
                _fifo = -1;
            }
            _diagnostics.Dispose();
        }
    }

    /// <summary>Go: validateFIFOInfo.</summary>
    public static FileIdentity ValidateFIFOInfo(HostStat st)
    {
        if (!st.IsFifo || st.Uid != Platform.Euid || st.Nlink != 1 || (st.Perm & 0x12) != 0)
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        return Platform.InfoIdentity(st);
    }
}
