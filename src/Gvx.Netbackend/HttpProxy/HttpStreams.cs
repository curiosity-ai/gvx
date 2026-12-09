// HTTP egress proxy: stream adapters for proxied connections. This is a
// C#-only feature with no Go source; see docs/port/http-proxy.md.

using Gvx.Errors;

namespace Gvx.Netbackend.HttpProxy;

/// <summary>
/// A Stream over an INetConn. Heap buffers of gonet connections go through
/// the Memory overloads, which copy nothing.
/// </summary>
internal sealed class ConnStream(INetConn conn) : Stream
{
    private readonly GonetTcpNetConn? _gonet = conn as GonetTcpNetConn;

    public INetConn Conn => conn;

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Flush()
    {
    }

    // A byte read ahead by a zero-byte read, or -1. SslStream issues
    // zero-byte reads to wait for data before it rents a buffer; netstack
    // endpoints reject empty reads, so the stream waits for one byte.
    private int _ahead = -1;
    private readonly byte[] _one = new byte[1];

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count), buffer, offset);

    public override int Read(Span<byte> buffer) => Read(buffer, null, 0);

    private int Read(Span<byte> buffer, byte[]? array, int offset)
    {
        if (buffer.Length == 0)
        {
            if (_ahead < 0)
            {
                int m = ReadCore(_one, 0, 1, _one);
                if (m == 0)
                {
                    return 0;
                }
                _ahead = _one[0];
            }
            return 0;
        }
        if (_ahead >= 0)
        {
            buffer[0] = (byte)_ahead;
            _ahead = -1;
            return 1;
        }
        return ReadCore(buffer, offset, buffer.Length, array);
    }

    private int ReadCore(Span<byte> buffer, int offset, int count, byte[]? array)
    {
        int n;
        GoError? err = _gonet is not null && array is not null ? _gonet.Read(array.AsMemory(offset, count), out n) : conn.Read(buffer, out n);
        return Done(err, n);
    }

    private static int Done(GoError? err, int n)
    {
        if (n > 0 || err is null)
        {
            return n;
        }
        if (ReferenceEquals(err, GoError.EOF))
        {
            return 0;
        }
        throw new IOException(err.Message);
    }

    public override void Write(byte[] buffer, int offset, int count)
    {
        int n;
        GoError? err = _gonet is not null ? _gonet.Write(buffer.AsMemory(offset, count), out n) : conn.Write(buffer.AsSpan(offset, count), out n);
        Check(err, n, count);
    }

    public override void Write(ReadOnlySpan<byte> buffer) => Check(conn.Write(buffer, out int n), n, buffer.Length);

    private static void Check(GoError? err, int n, int want)
    {
        if (err is not null)
        {
            throw new IOException(err.Message);
        }
        if (n != want)
        {
            throw new IOException(GoError.ErrShortWrite.Message);
        }
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            conn.Close();
        }
        base.Dispose(disposing);
    }
}

/// <summary>A stream whose writes wait for the bandwidth shaper.</summary>
internal sealed class ShapedStream(Stream inner, BandwidthShaper shaper, BandwidthDirection dir, GoContext ctx) : Stream
{
    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Flush() => inner.Flush();

    public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);

    public override int Read(Span<byte> buffer) => inner.Read(buffer);

    public override void Write(byte[] buffer, int offset, int count)
    {
        while (count > 0)
        {
            int n = Math.Min(count, 16 << 10);
            int off = offset;
            (_, GoError? err) = shaper.Shape(ctx, dir, n, () =>
            {
                inner.Write(buffer, off, n);
                return (n, null);
            });
            if (err is not null)
            {
                throw new IOException(err.Message);
            }
            offset += n;
            count -= n;
        }
    }

    public override void Write(ReadOnlySpan<byte> buffer) => Write(buffer.ToArray(), 0, buffer.Length);

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            inner.Dispose();
        }
        base.Dispose(disposing);
    }
}
