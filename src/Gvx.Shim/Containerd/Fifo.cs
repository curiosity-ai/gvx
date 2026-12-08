// Port of github.com/containerd/fifo v1.1.0 (fifo.go, handle_linux.go,
// errors.go): opens a FIFO in the background so that a blocking open does
// not hold the caller, and lets Close cancel an open that has not finished.

using Gvx.Errors;
using Gvx.Host;
using Gvx.Internal.Gvxshim;
using Gvx.Interop;
using Gvx.Runsc;

namespace Gvx.Containerd;

/// <summary>A FIFO opened in the background (Go: fifo.fifo).</summary>
public sealed class Fifo : Stream
{
    /// <summary>Go: ErrRdFrmWRONLY.</summary>
    public static readonly RunscException ErrRdFrmWRONLY = new("reading from write-only fifo");

    /// <summary>Go: ErrReadClosed.</summary>
    public static readonly RunscException ErrReadClosed = new("reading from a closed fifo");

    /// <summary>Go: ErrWrToRDONLY.</summary>
    public static readonly RunscException ErrWrToRDONLY = new("writing to read-only fifo");

    /// <summary>Go: ErrWriteClosed.</summary>
    public static readonly RunscException ErrWriteClosed = new("writing to a closed fifo");

    private const int O_WRONLY = 0x1;
    private const int O_RDWR = 0x2;
    private const int O_CREAT = 0x40;
    private const int O_NONBLOCK = 0x800;
    private const int O_PATH = 0x200000;
    private const int O_CLOEXEC = 0x80000;

    private readonly int _flag;
    private readonly Handle _handle;
    private readonly ManualResetEventSlim _opened = new();
    private readonly ManualResetEventSlim _closed = new();
    private readonly Lock _mu = new();
    private int _closing;
    private bool _closedDone;
    private Exception? _err;
    private PollFile? _file;

    private Fifo(Handle h, int flag)
    {
        _handle = h;
        _flag = flag;
    }

    /// <summary>
    /// Opens the FIFO fn (Go: OpenFifo). Without O_NONBLOCK, or with O_RDWR,
    /// waits for the open; otherwise returns at once and the open finishes in
    /// the background. O_CREAT creates the FIFO with perm. Throws on failure.
    /// </summary>
    public static Fifo OpenFifo(ShimContext ctx, string fn, int flag, uint perm)
    {
        if (GoOs.TryStat(fn, out _) is var se && se != Errno.NOERRNO)
        {
            if (se == Errno.ENOENT && (flag & O_CREAT) != 0)
            {
                int r = Posix.Mknodat(-100 /* AT_FDCWD */, GoOs.CString(fn), 0x1000 /* S_IFIFO */ | (perm & 0x1FF), 0);
                if (r < 0 && HostErrno.FromResult(r) != Errno.EEXIST)
                {
                    Errno e = HostErrno.FromResult(r);
                    throw new RunscException($"error creating fifo {fn}: {e.HostMessage()}", new GoSyscallError(e));
                }
            }
            else
            {
                throw new GoPathError("stat", fn, se);
            }
        }
        bool block = (flag & O_NONBLOCK) == 0 || (flag & O_RDWR) != 0;
        flag &= ~O_CREAT;
        flag &= ~O_NONBLOCK;
        Handle h = Handle.Get(fn);
        var f = new Fifo(h, flag);
        if (ctx.Token.CanBeCanceled)
        {
            var watch = new Thread(() =>
            {
                WaitHandle.WaitAny([ctx.Token.WaitHandle, f._opened.WaitHandle, f._closed.WaitHandle]);
                if (ctx.Err() is not null && !f._opened.IsSet)
                {
                    f.CloseCore();
                }
            })
            { IsBackground = true, Name = "fifo-ctx" };
            watch.Start();
        }
        var opener = new Thread(() => f.OpenInBackground(ctx)) { IsBackground = true, Name = "fifo-open" };
        opener.Start();
        if (block)
        {
            WaitHandle.WaitAny([f._opened.WaitHandle, f._closed.WaitHandle]);
            if (!f._opened.IsSet)
            {
                throw f._err!;
            }
        }
        return f;
    }

    private void OpenInBackground(ShimContext ctx)
    {
        PollFile? file = null;
        Exception? err = null;
        try
        {
            string path = _handle.Path();
            int fd = Posix.Open(GoOs.CString(path), _flag | O_CLOEXEC, 0);
            if (fd < 0)
            {
                err = new GoPathError("open", path, HostErrno.FromResult(fd));
            }
            else
            {
                file = new PollFile(fd, path, (_flag & O_WRONLY) == 0, (_flag & (O_WRONLY | O_RDWR)) != 0);
            }
        }
        catch (Exception e)
        {
            err = e;
        }
        if (Volatile.Read(ref _closing) != 0 && err is null)
        {
            err = ctx.Err() is { } ce ? ce : new RunscException($"fifo {_handle.Name} was closed before opening");
            file?.Dispose();
        }
        if (err is not null)
        {
            lock (_mu)
            {
                if (!_closedDone)
                {
                    _closedDone = true;
                    _err = err;
                    _closed.Set();
                }
            }
            return;
        }
        _file = file;
        _opened.Set();
    }

    public override bool CanRead => (_flag & O_WRONLY) == 0;

    public override bool CanSeek => false;

    public override bool CanWrite => (_flag & (O_WRONLY | O_RDWR)) != 0;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    /// <summary>Go: fifo.Read. Waits for the open; throws ErrReadClosed if it failed or the FIFO closed first.</summary>
    public override int Read(Span<byte> b)
    {
        if ((_flag & O_WRONLY) > 0)
        {
            throw ErrRdFrmWRONLY;
        }
        if (!_opened.IsSet)
        {
            WaitHandle.WaitAny([_opened.WaitHandle, _closed.WaitHandle]);
            if (!_opened.IsSet)
            {
                throw ErrReadClosed;
            }
        }
        return _file!.Read(b);
    }

    /// <summary>Go: fifo.Write. Waits for the open; throws ErrWriteClosed if it failed or the FIFO closed first.</summary>
    public override void Write(ReadOnlySpan<byte> b)
    {
        if ((_flag & (O_WRONLY | O_RDWR)) == 0)
        {
            throw ErrWrToRDONLY;
        }
        if (!_opened.IsSet)
        {
            WaitHandle.WaitAny([_opened.WaitHandle, _closed.WaitHandle]);
            if (!_opened.IsSet)
            {
                throw ErrWriteClosed;
            }
        }
        _file!.Write(b);
    }

    /// <summary>
    /// Closes the FIFO (Go: fifo.Close). An open still in progress is
    /// unblocked by opening the other end without blocking.
    /// </summary>
    private void CloseCore()
    {
        while (true)
        {
            if (_closed.IsSet)
            {
                _handle.Close();
                return;
            }
            if (_opened.IsSet)
            {
                lock (_mu)
                {
                    if (!_closedDone)
                    {
                        _closedDone = true;
                        _file!.Close(throwIfClosed: false);
                        _closed.Set();
                    }
                }
                continue;
            }
            if ((_flag & O_RDWR) != 0)
            {
                Thread.Yield();
                continue;
            }
            Interlocked.Exchange(ref _closing, 1);
            int reverse = (_flag & O_WRONLY) > 0 ? 0 /* O_RDONLY */ : O_WRONLY;
            string path;
            try
            {
                path = _handle.Path();
            }
            catch (Exception e)
            {
                lock (_mu)
                {
                    if (!_closedDone)
                    {
                        _closedDone = true;
                        _err = e;
                        _closed.Set();
                    }
                }
                continue;
            }
            if (!_closed.IsSet)
            {
                int fd = Posix.Open(GoOs.CString(path), reverse | O_NONBLOCK | O_CLOEXEC, 0);
                if (fd >= 0)
                {
                    Posix.Close(fd);
                }
                Thread.Yield();
            }
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            CloseCore();
        }
        base.Dispose(disposing);
    }

    // Go: handle (handle_linux.go): an O_PATH descriptor whose /proc path
    // reopens the same inode even if the name is replaced.
    private sealed class Handle
    {
        private readonly int _fd;
        private readonly ulong _dev;
        private readonly ulong _ino;
        private int _closed;

        private Handle(int fd, string name, ulong dev, ulong ino)
        {
            _fd = fd;
            Name = name;
            _dev = dev;
            _ino = ino;
        }

        public string Name { get; }

        private string ProcPath => $"/proc/self/fd/{_fd}";

        public static Handle Get(string fn)
        {
            int fd = Posix.Open(GoOs.CString(fn), O_PATH | O_CLOEXEC, 0);
            if (fd < 0)
            {
                Errno e = HostErrno.FromResult(fd);
                throw new RunscException($"failed to open {fn} with O_PATH: open {fn}: {e.HostMessage()}", new GoPathError("open", fn, e));
            }
            if (SameFileStat.DevIno($"/proc/self/fd/{fd}", out ulong dev, out ulong ino) is var se && se != Errno.NOERRNO)
            {
                Posix.Close(fd);
                throw new RunscException($"couldn't stat /proc/self/fd/{fd}: stat /proc/self/fd/{fd}: {se.HostMessage()}");
            }
            return new Handle(fd, fn, dev, ino);
        }

        public string Path()
        {
            if (SameFileStat.DevIno(ProcPath, out ulong dev, out ulong ino) is var e && e != Errno.NOERRNO)
            {
                throw new RunscException($"path {ProcPath} could not be statted: {e.HostMessage()}");
            }
            if (dev != _dev || ino != _ino)
            {
                throw new RunscException($"failed to verify handle {dev}/{_dev} {ino}/{_ino}");
            }
            return ProcPath;
        }

        public void Close()
        {
            if (Interlocked.Exchange(ref _closed, 1) == 0)
            {
                Posix.Close(_fd);
            }
        }
    }
}
