// Port of pkg/sentry/state/stateio/pagesfile.go and bufio.go.

namespace Gvx.Sentry.State.Stateio;

/// <summary>Pages file readers and writers (Go: pagesfile.go).</summary>
public static class PagesFile
{
    private const ulong DefaultMaxReadBytes = 4 << 20;
    private const int MaxReads = 12;
    private const int MinReads = 4;
    private const ulong DefaultMaxWriteBytes = 256 << 10;
    private const int DefaultMaxWrites = 128;

    /// <summary>
    /// Returns an FDReader for a pages file that owns fd, with one range per
    /// page of maxReadBytes (Go: NewPagesFileFDReader).
    /// </summary>
    public static FDReader NewFDReader(int fd, ulong maxReadBytes, int maxParallel) =>
        new(fd, maxReadBytes, (int)(maxReadBytes >> HostArch.PageShift), maxParallel);

    /// <summary>
    /// The default number of concurrent pages file reads for a sandbox with
    /// the given CPU count (Go: pagesFileFDReads).
    /// </summary>
    internal static int Reads(int cpus) => Math.Min(MaxReads, Math.Max(MinReads, cpus));

    /// <summary>Returns an FDReader with default limits (Go: NewPagesFileFDReaderDefault).</summary>
    public static FDReader NewFDReaderDefault(int fd, int cpus) => NewFDReader(fd, DefaultMaxReadBytes, Reads(cpus));

    /// <summary>
    /// Returns an FDWriter for a pages file that owns fd, with one range per
    /// page of maxWriteBytes (Go: NewPagesFileFDWriter).
    /// </summary>
    public static FDWriter NewFDWriter(int fd, ulong maxWriteBytes, int maxParallel) =>
        new(fd, maxWriteBytes, (int)(maxWriteBytes >> HostArch.PageShift), maxParallel);

    /// <summary>Returns an FDWriter with default limits (Go: NewPagesFileFDWriterDefault).</summary>
    public static FDWriter NewFDWriterDefault(int fd) => NewFDWriter(fd, DefaultMaxWriteBytes, DefaultMaxWrites);
}

/// <summary>
/// A buffered reader that closes the stream under it (Go: BufioReadCloser).
/// The buffer has bufio's default size of 4096 bytes.
/// </summary>
public sealed class BufioReadCloser(Stream rc) : Stream
{
    private readonly BufferedStream _r = new(rc, 4096);

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override int Read(byte[] buffer, int offset, int count) => _r.Read(buffer, offset, count);

    public override int Read(Span<byte> buffer) => _r.Read(buffer);

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            rc.Dispose();
        }
        base.Dispose(disposing);
    }
}

/// <summary>
/// A buffered writer that flushes and then closes the stream under it (Go:
/// BufioWriteCloser). Close attempts both steps, as Go's errors.Join does,
/// and rethrows the first failure.
/// </summary>
public sealed class BufioWriteCloser(Stream wc) : Stream
{
    private readonly BufferedStream _w = new(wc, 4096);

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

    public override void Write(byte[] buffer, int offset, int count) => _w.Write(buffer, offset, count);

    public override void Write(ReadOnlySpan<byte> buffer) => _w.Write(buffer);

    public override void Flush() => _w.Flush();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            Exception? first = null;
            try
            {
                _w.Flush();
            }
            catch (Exception e)
            {
                first = e;
            }
            try
            {
                wc.Dispose();
            }
            catch (Exception e)
            {
                first ??= e;
            }
            base.Dispose(disposing);
            if (first is not null)
            {
                throw first;
            }
            return;
        }
        base.Dispose(disposing);
    }
}
