// Port of pkg/secio/secio.go and full_reader.go.

using Gvx.Errors;

namespace Gvx.Secio;

/// <summary>Reads at an offset (Go: io.ReaderAt). n is the count read even on error.</summary>
public interface IReaderAt
{
    Errno ReadAt(Span<byte> dst, long off, out int n);
}

/// <summary>Writes at an offset (Go: io.WriterAt). n is the count written even on error.</summary>
public interface IWriterAt
{
    Errno WriteAt(ReadOnlySpan<byte> src, long off, out int n);
}

/// <summary>An <see cref="IReaderAt"/> over a byte array with bytes.Reader.ReadAt semantics.</summary>
public sealed class BytesReaderAt(byte[] bytes) : IReaderAt
{
    public Errno ReadAt(Span<byte> dst, long off, out int n)
    {
        n = 0;
        if (off < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(off), "bytes.Reader.ReadAt: negative offset");
        }
        if (off >= bytes.Length)
        {
            return GoErr.EOF;
        }
        var src = bytes.AsSpan((int)off);
        n = Math.Min(src.Length, dst.Length);
        src[..n].CopyTo(dst);
        return n < dst.Length ? GoErr.EOF : Errno.NOERRNO;
    }
}

/// <summary>
/// Reads a section of an <see cref="IReaderAt"/> (Go: secio.SectionReader).
/// Reaching the limit returns <see cref="GoErr.ReachedLimit"/>.
/// </summary>
public sealed class SectionReader
{
    private readonly IReaderAt _r;
    private long _off;
    private readonly long _limit;

    private SectionReader(IReaderAt r, long off, long limit)
    {
        _r = r;
        _off = off;
        _limit = limit;
    }

    /// <summary>Reads from off with no limit (Go: NewOffsetReader).</summary>
    public static SectionReader Offset(IReaderAt r, long off) => new(r, off, -1);

    /// <summary>Reads n bytes from off (Go: NewSectionReader).</summary>
    public static SectionReader Section(IReaderAt r, long off, long n) => new(r, off, off + n);

    public Errno Read(Span<byte> dst, out int n)
    {
        if (_limit >= 0)
        {
            long max = _limit - _off;
            if (max < dst.Length)
            {
                dst = dst[..(int)max];
            }
        }
        var err = _r.ReadAt(dst, _off, out n);
        _off += n;
        if (err == Errno.NOERRNO && _off == _limit)
        {
            err = GoErr.ReachedLimit;
        }
        return err;
    }
}

/// <summary>
/// Writes a section of an <see cref="IWriterAt"/> (Go: secio.SectionWriter).
/// Reaching the limit returns <see cref="GoErr.ReachedLimit"/>.
/// </summary>
public sealed class SectionWriter
{
    private readonly IWriterAt _w;
    private long _off;
    private readonly long _limit;

    private SectionWriter(IWriterAt w, long off, long limit)
    {
        _w = w;
        _off = off;
        _limit = limit;
    }

    /// <summary>Writes from off with no limit (Go: NewOffsetWriter).</summary>
    public static SectionWriter Offset(IWriterAt w, long off) => new(w, off, -1);

    /// <summary>Writes n bytes from off (Go: NewSectionWriter).</summary>
    public static SectionWriter Section(IWriterAt w, long off, long n) => new(w, off, off + n);

    public Errno Write(ReadOnlySpan<byte> src, out int n)
    {
        if (_limit >= 0)
        {
            long max = _limit - _off;
            if (max < src.Length)
            {
                src = src[..(int)max];
            }
        }
        var err = _w.WriteAt(src, _off, out n);
        _off += n;
        if (err == Errno.NOERRNO && _off == _limit)
        {
            err = GoErr.ReachedLimit;
        }
        return err;
    }
}

/// <summary>
/// Fills each read completely or reports EOF (Go: secio.FullReader). A partial
/// read returns its bytes with <see cref="GoErr.EOF"/>, never
/// <see cref="GoErr.UnexpectedEOF"/>.
/// </summary>
public readonly struct FullReader(Stream reader)
{
    public Errno Read(Span<byte> dst, out int n)
    {
        n = reader.ReadAtLeast(dst, dst.Length, throwOnEndOfStream: false);
        return n < dst.Length ? GoErr.EOF : Errno.NOERRNO;
    }
}
