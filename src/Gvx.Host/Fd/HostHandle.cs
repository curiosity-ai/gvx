// Port of pkg/fd/fd_other_xplat.go, fd_darwin.go, fd_windows.go (HostHandle
// only), and hosthandle_guard_xplat.go.

using System.Text;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;

namespace Gvx.Fd;

/// <summary>A failed HostHandle operation, with Go's message prefix and the host errno.</summary>
public sealed class HostHandleException(string message, Errno errno) : IOException(message)
{
    /// <summary>The wrapped errno, or NOERRNO when the handle was closed.</summary>
    public Errno Errno { get; } = errno;
}

/// <summary>
/// Wraps a host file descriptor (a HANDLE on Windows) with single-owner Close
/// and Release (Go: fd.HostHandle). ReadAt, WriteAt, and Dup hold the handle
/// open for the length of the call, so Close never overlaps them.
/// </summary>
public sealed class HostHandle
{
    private const string ClosedMessage = "host handle is closed";

    private long _raw;
    private readonly HandleGuard _guard = new();

    private HostHandle(long raw) => _raw = raw;

    private static bool IsWindows => OperatingSystem.IsWindows();

    private static long Invalid => IsWindows ? Win32.InvalidHandle : -1;

    /// <summary>Wraps an open descriptor. Throws for a negative descriptor (or 0 and INVALID_HANDLE_VALUE on Windows).</summary>
    public static HostHandle NewHostHandle(long fd)
    {
        if (IsWindows ? fd == 0 || fd == Win32.InvalidHandle : fd < 0)
        {
            throw new HostHandleException(IsWindows ? ClosedMessage : $"{ClosedMessage}: fd={fd}", Errno.NOERRNO);
        }
        return new HostHandle(fd);
    }

    /// <summary>Opens a host path with O_CLOEXEC (CreateFileW on Windows).</summary>
    public static HostHandle OpenHostPath(string path, int flags, uint mode)
    {
        if (IsWindows)
        {
            WindowsFileBroker.BindThreadIfLocked();
            return OpenWindows(path, flags);
        }
        Errno err = HostIO.Openat(HostIO.AtFdcwd, Encoding.UTF8.GetBytes(path), flags | OCloexec, mode, out long fd);
        if (err != Errno.NOERRNO)
        {
            throw new HostHandleException($"open host path {path}: {err}", err);
        }
        return NewHostHandle(fd);
    }

    private static int OCloexec => OperatingSystem.IsMacOS() ? 0x1000000 : 0x80000;

    private static HostHandle OpenWindows(string path, int flags)
    {
        // Linux flag values, as Go's syscall package defines them on Windows.
        const int oWronly = 0x1, oRdwr = 0x2, oCreat = 0x40, oExcl = 0x80, oTrunc = 0x200, oAppend = 0x400;
        const uint genericRead = 0x80000000, genericWrite = 0x40000000;
        uint access = genericRead;
        if ((flags & (oWronly | oRdwr)) != 0)
        {
            access |= genericWrite;
        }
        if ((flags & oAppend) != 0)
        {
            throw new HostHandleException($"open host path {path}: O_APPEND: {Errno.EOPNOTSUPP}", Errno.EOPNOTSUPP);
        }
        if ((flags & oTrunc) != 0)
        {
            access |= genericWrite;
        }
        uint disposition = 3; // OPEN_EXISTING
        if ((flags & (oCreat | oExcl)) == (oCreat | oExcl))
        {
            disposition = 1; // CREATE_NEW
        }
        else if ((flags & (oCreat | oTrunc)) == (oCreat | oTrunc))
        {
            disposition = 2; // CREATE_ALWAYS
        }
        else if ((flags & oCreat) != 0)
        {
            disposition = 4; // OPEN_ALWAYS
        }
        else if ((flags & oTrunc) != 0)
        {
            disposition = 5; // TRUNCATE_EXISTING
        }
        int e = Win32.CreateFile(path, access, 7, disposition, 0x80, out nint h);
        if (e != 0)
        {
            Errno err = HostErrno.FromWindows(e);
            throw new HostHandleException($"CreateFile {path}: {err}", err);
        }
        return NewHostHandle(h);
    }

    /// <summary>
    /// Returns the raw descriptor, or false once Close or Release started. The
    /// caller must not use it after closing or releasing the handle.
    /// </summary>
    public bool TryRawHandle(out long raw)
    {
        if (_guard.IsClosed)
        {
            raw = 0;
            return false;
        }
        raw = Volatile.Read(ref _raw);
        return true;
    }

    /// <summary>
    /// pread(2) without moving the file offset. Returns EBADF with n = 0 after
    /// Close; a host error leaves n = -1 as Go's unix.Pread does.
    /// </summary>
    public Errno ReadAt(Span<byte> p, long off, out long n)
    {
        if (!_guard.Enter())
        {
            n = 0;
            return Errno.EBADF;
        }
        try
        {
            long raw = Volatile.Read(ref _raw);
            if (IsWindows)
            {
                int e = Win32.ReadAt((nint)raw, p, off, out int done);
                n = done;
                return e == 38 ? Errno.NOERRNO : HostErrno.FromWindows(e);
            }
            n = Posix.Pread((int)raw, p, off);
            Errno err = HostErrno.FromResult(n);
            if (n < 0)
            {
                n = -1;
            }
            return err;
        }
        finally
        {
            _guard.Exit();
        }
    }

    /// <summary>pwrite(2) without moving the file offset. Errors as for ReadAt.</summary>
    public Errno WriteAt(ReadOnlySpan<byte> p, long off, out long n)
    {
        if (!_guard.Enter())
        {
            n = 0;
            return Errno.EBADF;
        }
        try
        {
            long raw = Volatile.Read(ref _raw);
            if (IsWindows)
            {
                int e = Win32.WriteAt((nint)raw, p, off, out int done);
                n = done;
                return HostErrno.FromWindows(e);
            }
            n = Posix.Pwrite((int)raw, p, off);
            Errno err = HostErrno.FromResult(n);
            if (n < 0)
            {
                n = -1;
            }
            return err;
        }
        finally
        {
            _guard.Exit();
        }
    }

    /// <summary>Transfers ownership of the descriptor to the caller. Returns false if already closed or released.</summary>
    public bool TryRelease(out long raw)
    {
        if (!_guard.Shut())
        {
            raw = 0;
            return false;
        }
        try
        {
            raw = Interlocked.Exchange(ref _raw, Invalid);
            return true;
        }
        finally
        {
            _guard.Finish();
        }
    }

    /// <summary>Duplicates the descriptor with close-on-exec set and returns a new owned handle.</summary>
    public HostHandle Dup()
    {
        if (!_guard.Enter())
        {
            throw new HostHandleException(ClosedMessage, Errno.NOERRNO);
        }
        try
        {
            long raw = Volatile.Read(ref _raw);
            if (IsWindows)
            {
                int e = Win32.Dup((nint)raw, out nint d);
                if (e != 0)
                {
                    Errno werr = HostErrno.FromWindows(e);
                    throw new HostHandleException($"DuplicateHandle: {werr}", werr);
                }
                return NewHostHandle(d);
            }
            // F_DUPFD_CLOEXEC: Linux 1030, macOS 67. Go's Linux build uses
            // dup and CloseOnExec; the result is the same.
            int cmd = OperatingSystem.IsMacOS() ? 67 : 1030;
            int r = Posix.Fcntl((int)raw, cmd, 0);
            if (r < 0)
            {
                Errno err = HostErrno.FromResult(r);
                string what = OperatingSystem.IsMacOS() ? "fcntl(F_DUPFD_CLOEXEC) fd" : "dup fd";
                throw new HostHandleException($"{what} {raw}: {err}", err);
            }
            return NewHostHandle(r);
        }
        finally
        {
            _guard.Exit();
        }
    }

    /// <summary>Closes the descriptor. Later calls do nothing. Throws if the host close fails.</summary>
    public void Close()
    {
        if (!_guard.Shut())
        {
            return;
        }
        try
        {
            long raw = Interlocked.Exchange(ref _raw, Invalid);
            if (IsWindows)
            {
                if (raw == 0 || raw == Win32.InvalidHandle)
                {
                    return;
                }
                int e = Win32.Close((nint)raw);
                if (e != 0)
                {
                    Errno werr = HostErrno.FromWindows(e);
                    throw new HostHandleException($"CloseHandle: {werr}", werr);
                }
                return;
            }
            if (raw < 0)
            {
                return;
            }
            Errno err = HostErrno.FromResult(Posix.Close((int)raw));
            if (err != Errno.NOERRNO)
            {
                throw new HostHandleException($"close fd {raw}: {err}", err);
            }
        }
        finally
        {
            _guard.Finish();
        }
    }

    /// <summary>
    /// Keeps the handle open while a call uses it (Go: handleGuard). Shut
    /// waits for admitted calls to exit; the first Shut owns the close.
    /// </summary>
    private sealed class HandleGuard
    {
        private readonly object _mu = new();
        private int _active;
        private bool _finished;
        private volatile bool _closed;

        public bool IsClosed => _closed;

        public bool Enter()
        {
            lock (_mu)
            {
                if (_closed)
                {
                    return false;
                }
                _active++;
                return true;
            }
        }

        public void Exit()
        {
            lock (_mu)
            {
                _active--;
                if (_active == 0 && _closed)
                {
                    Monitor.PulseAll(_mu);
                }
            }
        }

        public bool Shut()
        {
            lock (_mu)
            {
                if (_closed)
                {
                    while (!_finished)
                    {
                        Monitor.Wait(_mu);
                    }
                    return false;
                }
                _closed = true;
                while (_active > 0)
                {
                    Monitor.Wait(_mu);
                }
                return true;
            }
        }

        public void Finish()
        {
            lock (_mu)
            {
                _finished = true;
                Monitor.PulseAll(_mu);
            }
        }
    }
}
