// A Stream over an owned fd.FD: Go passes *fd.FD as an io.ReadWriteCloser
// (pkg/fd/fd.go); .NET callers take a Stream.

using Gvx.Errors;

namespace Gvx.Fd;

/// <summary>A sequential Stream over a host descriptor that it owns and closes.</summary>
public sealed class FDStream(FD fd) : Stream
{
    /// <summary>The descriptor.</summary>
    public FD FD => fd;

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        while (true)
        {
            Errno err = fd.Read(buffer, out long n);
            if (err == Errno.EINTR && n == 0)
            {
                continue;
            }
            if (err == GoErr.EOF)
            {
                return 0;
            }
            if (err != Errno.NOERRNO && n == 0)
            {
                throw new IOException(err.Message());
            }
            return (int)n;
        }
    }

    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        Errno err = fd.Write(buffer, out _);
        if (err != Errno.NOERRNO)
        {
            throw new IOException(err.Message());
        }
    }

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    private bool _closed;

    protected override void Dispose(bool disposing)
    {
        if (disposing && !_closed)
        {
            _closed = true;
            Errno err = fd.Close();
            if (err != Errno.NOERRNO)
            {
                throw new IOException(err.Message());
            }
        }
        base.Dispose(disposing);
    }
}
