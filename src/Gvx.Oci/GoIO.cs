// Go io and bufio semantics that the layer compiler depends on.
//
// The compiler pipeline (source, bufio, decompressor, bounded reader, tar
// reader) follows the Go io.Reader contract: a read returns a byte count and
// an error value, and both can be set at once. Exceptions would lose that
// pairing, so internal readers return errors as values. Errors are exception
// objects that are never thrown inside the pipeline; the public API throws an
// OciException that wraps them.

using System.Runtime.CompilerServices;

namespace Gvx.Oci;

/// <summary>A Go io.Reader: returns the bytes read and an error value (null for nil).</summary>
internal interface IGoReader
{
    int Read(Span<byte> p, out Exception? err);
}

/// <summary>An error value with a fixed Go message, such as io.EOF.</summary>
public sealed class GoError(string message) : Exception(message)
{
}

/// <summary>Sentinel errors of the Go io package.</summary>
internal static class GoIO
{
    public static readonly GoError EOF = new("EOF");
    public static readonly GoError UnexpectedEOF = new("unexpected EOF");

    /// <summary>io.ReadFull: reads exactly p.Length bytes.</summary>
    public static int ReadFull<TReader>(TReader r, Span<byte> p, out Exception? err) where TReader : IGoReader
    {
        int n = 0;
        err = null;
        while (n < p.Length && err is null)
        {
            n += r.Read(p[n..], out err);
        }
        if (n >= p.Length)
        {
            err = null;
        }
        else if (n > 0 && ReferenceEquals(err, EOF))
        {
            err = UnexpectedEOF;
        }
        return n;
    }

    /// <summary>
    /// archive/tar tryReadFull: like ReadFull, but returns io.EOF rather than
    /// io.ErrUnexpectedEOF after a partial read.
    /// </summary>
    public static int TryReadFull<TReader>(TReader r, Span<byte> p, out Exception? err) where TReader : IGoReader
    {
        int n = 0;
        err = null;
        while (p.Length > n && err is null)
        {
            n += r.Read(p[n..], out err);
        }
        if (p.Length == n && ReferenceEquals(err, EOF))
        {
            err = null;
        }
        return n;
    }

    /// <summary>Maps io.EOF to io.ErrUnexpectedEOF.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Exception? NoEOF(Exception? err) => ReferenceEquals(err, EOF) ? UnexpectedEOF : err;
}

/// <summary>Adapts a System.IO.Stream to IGoReader. Stream exceptions become error values.</summary>
internal sealed class StreamGoReader(Stream s) : IGoReader
{
    public int Read(Span<byte> p, out Exception? err)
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
            err = GoIO.EOF;
        }
        return n;
    }
}

/// <summary>
/// Port of the bufio.Reader subset that openDecompressed, compress/gzip, and
/// compress/flate use: Peek, Read, and ReadByte. Reads of at least the buffer
/// size bypass an empty buffer, as in Go.
/// </summary>
internal sealed class BufReader : IGoReader
{
    private readonly IGoReader _rd;
    private readonly byte[] _buf;
    private int _r;
    private int _w;
    private Exception? _err;

    public BufReader(IGoReader rd, int size)
    {
        _rd = rd;
        _buf = new byte[size];
    }

    public int Buffered => _w - _r;

    /// <summary>The unread buffered bytes. Valid until the next read.</summary>
    public ReadOnlySpan<byte> BufferedSpan => _buf.AsSpan(_r, _w - _r);

    /// <summary>Consumes n buffered bytes.</summary>
    public void Consume(int n) => _r += n;

    private Exception? ReadErr()
    {
        Exception? e = _err;
        _err = null;
        return e;
    }

    /// <summary>Reads a new chunk into the buffer. Gives up after 100 empty reads, as Go does.</summary>
    private void Fill()
    {
        if (_r > 0)
        {
            _buf.AsSpan(_r, _w - _r).CopyTo(_buf);
            _w -= _r;
            _r = 0;
        }
        for (int i = 100; i > 0; i--)
        {
            int n = _rd.Read(_buf.AsSpan(_w), out Exception? err);
            _w += n;
            if (err is not null)
            {
                _err = err;
                return;
            }
            if (n > 0)
            {
                return;
            }
        }
        _err = new GoError("multiple Read calls return no data or error");
    }

    /// <summary>
    /// Reads more source bytes into the buffer for a consumer of BufferedSpan.
    /// Returns the source error once the source has ended.
    /// </summary>
    public Exception? FillMore()
    {
        if (_err is not null)
        {
            return ReadErr();
        }
        Fill();
        return null;
    }

    /// <summary>bufio.Reader.Peek.</summary>
    public ReadOnlySpan<byte> Peek(int n, out Exception? err)
    {
        while (_w - _r < n && _w - _r < _buf.Length && _err is null)
        {
            Fill();
        }
        err = null;
        int avail = _w - _r;
        if (avail < n)
        {
            n = avail;
            err = ReadErr() ?? new GoError("bufio: buffer full");
        }
        return _buf.AsSpan(_r, n);
    }

    public int Read(Span<byte> p, out Exception? err)
    {
        err = null;
        int n = p.Length;
        if (n == 0)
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
                n = _rd.Read(p, out err);
                return n;
            }
            _r = 0;
            _w = 0;
            n = _rd.Read(_buf, out Exception? e);
            if (n == 0)
            {
                err = e;
                return 0;
            }
            _w += n;
            _err = e;
        }
        n = Math.Min(p.Length, _w - _r);
        _buf.AsSpan(_r, n).CopyTo(p);
        _r += n;
        return n;
    }

    /// <summary>bufio.Reader.ReadByte.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int ReadByte(out Exception? err)
    {
        if (_r != _w)
        {
            err = null;
            return _buf[_r++];
        }
        return ReadByteSlow(out err);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private int ReadByteSlow(out Exception? err)
    {
        while (_r == _w)
        {
            if (_err is not null)
            {
                err = ReadErr();
                return -1;
            }
            Fill();
        }
        err = null;
        return _buf[_r++];
    }
}
