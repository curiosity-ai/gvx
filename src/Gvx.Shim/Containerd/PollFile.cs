// A Go *os.File over a pipe or FIFO descriptor, which Go registers with its
// network poller: reads and writes block on readiness, and Close wakes a
// blocked reader or writer with "file already closed" instead of leaving it
// in read(2). The shim's I/O copy loops rely on that wakeup.

using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Runsc;

namespace Gvx.Containerd;

/// <summary>A stream over a non-blocking descriptor whose Close wakes blocked calls (Go: a pollable *os.File).</summary>
public sealed class PollFile : Stream
{
    private readonly int _fd;
    private readonly int _evRead;
    private readonly int _evWrite;
    private readonly bool _canRead;
    private readonly bool _canWrite;
    private int _refs = 1;
    private int _closed;

    /// <summary>Takes ownership of fd and makes it non-blocking.</summary>
    public PollFile(int fd, string name, bool canRead, bool canWrite)
    {
        _fd = fd;
        Name = name;
        _canRead = canRead;
        _canWrite = canWrite;
        _ = UnixSocket.SetNonblock(fd);
        int e = UnixSocket.CreateEvent(out _evRead, out _evWrite);
        if (e != 0)
        {
            Posix.Close(fd);
            throw new GoSyscallError((Errno)e);
        }
        _ = Posix.Fcntl(_evRead, 2 /* F_SETFD */, 1 /* FD_CLOEXEC */);
    }

    /// <summary>The name the file was opened with (Go: File.Name).</summary>
    public string Name { get; }

    /// <summary>The descriptor (Go: File.Fd).</summary>
    public int Fd => _fd;

    /// <summary>Whether Close has run.</summary>
    public bool IsClosed => Volatile.Read(ref _closed) != 0;

    /// <summary>Creates a pipe pair of pollable files (Go: os.Pipe). Throws on failure.</summary>
    public static void Pipe(out PollFile r, out PollFile w)
    {
        int ret = Posix.Pipe2(0x80000 /* O_CLOEXEC */, out int rfd, out int wfd);
        if (ret < 0)
        {
            throw new RunscException($"pipe: {HostErrno.FromResult(ret).HostMessage()}");
        }
        r = new PollFile(rfd, "|0", true, false);
        w = new PollFile(wfd, "|1", false, true);
    }

    public override bool CanRead => _canRead;

    public override bool CanSeek => false;

    public override bool CanWrite => _canWrite;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    private RunscException ClosedError(string op) => new($"{op} {Name}: file already closed");

    private bool Acquire()
    {
        while (true)
        {
            int r = Volatile.Read(ref _refs);
            if (r == 0 || IsClosed)
            {
                return false;
            }
            if (Interlocked.CompareExchange(ref _refs, r + 1, r) == r)
            {
                return true;
            }
        }
    }

    private void Release()
    {
        if (Interlocked.Decrement(ref _refs) == 0)
        {
            Posix.Close(_fd);
            UnixSocket.CloseEvent(_evRead, _evWrite);
        }
    }

    /// <summary>Reads; 0 at end of file. Throws IOException with Go's text.</summary>
    public override int Read(Span<byte> buffer)
    {
        if (!Acquire())
        {
            throw ClosedError("read");
        }
        try
        {
            while (true)
            {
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
                    throw new GoPathError("read", Name, e);
                }
                WaitReady("read", write: false);
            }
        }
        finally
        {
            Release();
        }
    }

    /// <summary>Writes all of buffer. Throws IOException with Go's text.</summary>
    public override void Write(ReadOnlySpan<byte> buffer)
    {
        if (!Acquire())
        {
            throw ClosedError("write");
        }
        try
        {
            while (buffer.Length > 0)
            {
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
                    throw new GoPathError("write", Name, e);
                }
                WaitReady("write", write: true);
            }
        }
        finally
        {
            Release();
        }
    }

    private void WaitReady(string op, bool write)
    {
        while (true)
        {
            int e = UnixSocket.Poll(_fd, _evRead, write, out bool closing);
            if (closing || IsClosed)
            {
                throw ClosedError(op);
            }
            if (e == 0)
            {
                return;
            }
            if ((Errno)e != Errno.EINTR)
            {
                throw new GoPathError(op, Name, (Errno)e);
            }
        }
    }

    /// <summary>Closes the file and wakes blocked calls (Go: File.Close). A second close throws.</summary>
    public void Close(bool throwIfClosed)
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0)
        {
            if (throwIfClosed)
            {
                throw new RunscException($"close {Name}: file already closed");
            }
            return;
        }
        UnixSocket.NotifyEvent(_evWrite);
        Release();
    }

    protected override void Dispose(bool disposing)
    {
        Close(throwIfClosed: false);
        base.Dispose(disposing);
    }
}

/// <summary>Device and inode lookups for os.SameFile.</summary>
public static class SameFileStat
{
    /// <summary>stat(2) of path, following links: its device and inode.</summary>
    public static Errno DevIno(string path, out ulong dev, out ulong ino)
    {
        Span<byte> buf = stackalloc byte[256];
        int r = Posix.Statx(-100 /* AT_FDCWD */, GoOs.CString(path), 0, 0x100 /* STATX_INO */, buf);
        if (r < 0)
        {
            dev = ino = 0;
            return HostErrno.FromResult(r);
        }
        // struct statx: stx_ino at 32, stx_dev_major at 136, stx_dev_minor at 140.
        ino = BitConverter.ToUInt64(buf[32..]);
        dev = ((ulong)BitConverter.ToUInt32(buf[136..]) << 32) | BitConverter.ToUInt32(buf[140..]);
        return Errno.NOERRNO;
    }
}
