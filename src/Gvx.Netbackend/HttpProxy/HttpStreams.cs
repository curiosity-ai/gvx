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

    public override int Read(byte[] buffer, int offset, int count)
    {
        int n;
        GoError? err = _gonet is not null ? _gonet.Read(buffer.AsMemory(offset, count), out n) : conn.Read(buffer.AsSpan(offset, count), out n);
        return Done(err, n);
    }

    public override int Read(Span<byte> buffer) => Done(conn.Read(buffer, out int n), n);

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
