// Error values of pkg/compressio (compressio.go, nocompressio.go) and the
// Go io and bufio helpers that its readers depend on.
//
// Go returns errors as values, and a read may return bytes and an error
// together. The port keeps that pairing inside the readers: errors are
// exception objects passed as values and thrown only at the Stream API.

using System.Runtime.CompilerServices;

namespace Gvx.Compressio;

/// <summary>An error of the compressio streams, with Go's error text.</summary>
public sealed class CompressioException(string message) : IOException(message)
{
}

/// <summary>Package-level values of pkg/compressio.</summary>
public static class Compressio
{
    /// <summary>ErrHashMismatch: a hash does not match.</summary>
    public const string ErrHashMismatch = "hash mismatch";

    /// <summary>ErrUnverifiedData: the reader gave data that no hash covers.</summary>
    public const string ErrUnverifiedData = "stream contains unverified data";

    /// <summary>ErrTrailingData: the stream does not end where the caller stopped.</summary>
    public const string ErrTrailingData = "unexpected trailing data in stream";

    /// <summary>io.ErrUnexpectedEOF.</summary>
    public const string ErrUnexpectedEOF = "unexpected EOF";

    /// <summary>io.EOF.</summary>
    public const string ErrEOF = "EOF";

    /// <summary>io.ErrNoProgress.</summary>
    public const string ErrNoProgress = "multiple Read calls return no data or error";

    /// <summary>io.ErrShortWrite.</summary>
    public const string ErrShortWrite = "short write";

    /// <summary>The size of an HMAC-SHA256 hash.</summary>
    internal const int HashSize = 32;
}

/// <summary>Shared error objects and Go io helpers.</summary>
internal static class GoIO
{
    /// <summary>io.EOF as an error value. Never thrown.</summary>
    public static readonly CompressioException EOF = new(Compressio.ErrEOF);

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static CompressioException New(string message) => new(message);

    /// <summary>Maps io.EOF to io.ErrUnexpectedEOF.</summary>
    public static Exception NoEOF(Exception err) => ReferenceEquals(err, EOF) ? New(Compressio.ErrUnexpectedEOF) : err;

    /// <summary>
    /// One Read of a .NET stream with Go's contract: zero bytes means io.EOF,
    /// and an IOException becomes an error value.
    /// </summary>
    public static int Read(Stream s, Span<byte> p, out Exception? err)
    {
        err = null;
        if (p.IsEmpty)
        {
            return 0;
        }
        int n;
        try
        {
            n = s.Read(p);
        }
        catch (IOException e)
        {
            err = e;
            return 0;
        }
        if (n == 0)
        {
            err = EOF;
        }
        return n;
    }

    /// <summary>io.ReadFull over a stream: io.EOF if nothing was read, io.ErrUnexpectedEOF if some was.</summary>
    public static int ReadFull(Stream s, Span<byte> p, out Exception? err)
    {
        int n = 0;
        err = null;
        while (n < p.Length && err is null)
        {
            n += Read(s, p[n..], out err);
        }
        if (n >= p.Length)
        {
            err = null;
        }
        else if (n > 0 && ReferenceEquals(err, EOF))
        {
            err = New(Compressio.ErrUnexpectedEOF);
        }
        return n;
    }

    /// <summary>Throws err, or returns if it is io.EOF.</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void ThrowUnlessEOF(Exception err)
    {
        if (!ReferenceEquals(err, EOF))
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(err);
        }
    }

    public static void ThrowIfClosedWrite(bool closed)
    {
        if (closed)
        {
            throw New(Compressio.ErrUnexpectedEOF);
        }
    }
}

/// <summary>
/// A port of Go's bufio.Reader read path (Read and io.ReadFull over it).
/// Read results match Go call for call over the same source.
/// </summary>
internal sealed class GoBufReader(Stream source, int size)
{
    private readonly byte[] _buf = new byte[size];
    private int _r;
    private int _w;
    private Exception? _err;

    public int Buffered => _w - _r;

    private Exception? ReadErr()
    {
        Exception? e = _err;
        _err = null;
        return e;
    }

    /// <summary>bufio.Reader.Read.</summary>
    public int Read(Span<byte> p, out Exception? err)
    {
        err = null;
        if (p.IsEmpty)
        {
            if (Buffered > 0)
            {
                return 0;
            }
            err = ReadErr();
            return 0;
        }
        if (_r == _w)
        {
            if (_err is not null)
            {
                err = ReadErr();
                return 0;
            }
            if (p.Length >= _buf.Length)
            {
                // Large read, empty buffer: read directly into p.
                int m = GoIO.Read(source, p, out _err);
                err = ReadErr();
                return m;
            }
            _r = 0;
            _w = 0;
            int n = GoIO.Read(source, _buf, out _err);
            if (n == 0)
            {
                err = ReadErr();
                return 0;
            }
            _w += n;
        }
        int c = Math.Min(p.Length, _w - _r);
        _buf.AsSpan(_r, c).CopyTo(p);
        _r += c;
        return c;
    }

    /// <summary>io.ReadFull over this reader.</summary>
    public int ReadFull(Span<byte> p, out Exception? err)
    {
        int n = 0;
        err = null;
        while (n < p.Length && err is null)
        {
            n += Read(p[n..], out err);
        }
        if (n >= p.Length)
        {
            err = null;
        }
        else if (n > 0 && ReferenceEquals(err, GoIO.EOF))
        {
            err = GoIO.New(Compressio.ErrUnexpectedEOF);
        }
        return n;
    }
}

/// <summary>
/// A readable stream whose data integrity can be checked after reading
/// (statefile.Reader). Verify throws if a hash does not cover all of the
/// data that Read gave, or if the stream does not end where the caller
/// stopped. It does nothing for streams without a key.
/// </summary>
public abstract class VerifiableStream : Stream
{
    /// <summary>Checks the data read so far; see the class remarks.</summary>
    public abstract void Verify();

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override void Flush()
    {
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}

/// <summary>Write-only stream plumbing shared by the two writers.</summary>
public abstract class WriteOnlyStream : Stream
{
    public override bool CanRead => false;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));
}
