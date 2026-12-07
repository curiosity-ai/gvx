// Port of pkg/compressio/nocompressio.go: SimpleReader and SimpleWriter.
//
// With a key, the stream is a sequence of chunks:
//
//   data size (4 bytes, big endian) | data | HMAC-SHA256 (32 bytes)
//
// where each hash covers the data, the data size, and the previous hash.
// Without a key the stream is the raw data.

using System.Buffers.Binary;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;

namespace Gvx.Compressio;

/// <summary>
/// Reads an uncompressed stream (compressio.SimpleReader). With a key it
/// never gives data together with an error; the first error stops the
/// reader, and every later Read throws it. Callers that use the data must
/// call Verify when they stop reading.
/// </summary>
public sealed class SimpleReader : VerifiableStream
{
    /// <summary>The largest chunk that the reader holds and checks before giving its data.</summary>
    internal const int MaxVerifiedChunkSize = 1 << 20;

    private const int DefaultBufSize = 256 * 1024;

    private readonly Stream _source;
    private readonly bool _leaveOpen;
    private readonly GoBufReader _bin;
    private readonly IncrementalHash? _h;

    private uint _chunkSize;

    // Bytes of a large chunk not yet read; zero unless the chunk is too large to hold.
    private uint _streamLeft;

    // The reader gave data of the current chunk before checking its hash.
    private bool _unverified;

    // Checked data not yet given to the caller; a window of _store.
    private int _pendingOff;
    private int _pendingLen;
    private byte[] _store = [];

    private Exception? _err;
    private readonly byte[] _prevHash = new byte[Compressio.HashSize];
    private readonly byte[] _scratch = new byte[Compressio.HashSize];
    private bool _disposed;

    /// <summary>
    /// Creates a reader (compressio.NewSimpleReader). If key is not empty,
    /// the stream holds hashes; see the file comment.
    /// </summary>
    public SimpleReader(Stream source, ReadOnlySpan<byte> key, bool leaveOpen = false)
    {
        _source = source;
        _leaveOpen = leaveOpen;
        _bin = new GoBufReader(source, DefaultBufSize);
        if (!key.IsEmpty)
        {
            _h = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key);
        }
    }

    private int Fail(Exception err)
    {
        _err ??= err;
        if (ReferenceEquals(_err, GoIO.EOF))
        {
            return 0;
        }
        ExceptionDispatchInfo.Throw(_err);
        return 0;
    }

    /// <inheritdoc/>
    public override int Read(Span<byte> p)
    {
        if (_h is null)
        {
            // Without a key the stream is plain data.
            int m = _bin.Read(p, out Exception? e);
            if (e is not null && m == 0)
            {
                GoIO.ThrowUnlessEOF(e);
            }
            return m;
        }
        if (_err is not null)
        {
            return Fail(_err);
        }
        if (p.IsEmpty)
        {
            return 0;
        }

        // Give the data that the reader holds.
        if (_pendingLen > 0)
        {
            return TakePending(p);
        }

        if (_streamLeft == 0)
        {
            // Start the next chunk.
            Exception? err = NextChunk();
            if (err is not null)
            {
                return Fail(err);
            }
            if (_pendingLen > 0)
            {
                return TakePending(p);
            }
        }

        // The chunk is too large to hold. Read it directly.
        int toRead = (int)Math.Min((uint)p.Length, _streamLeft);
        int n = _bin.Read(p[..toRead], out Exception? rerr);
        if (n > 0)
        {
            _h.AppendData(p[..n]);
            _streamLeft -= (uint)n;
            _unverified = true;
        }
        if (_streamLeft == 0)
        {
            Exception? verifyErr = VerifyChunk();
            if (verifyErr is not null)
            {
                // The hashes do not agree. Give no data from this chunk.
                return Fail(verifyErr);
            }
            _unverified = false;
            return n;
        }
        if (rerr is not null)
        {
            rerr = GoIO.NoEOF(rerr);
            if (n > 0)
            {
                // Give the data now. The next read gives the error.
                _err = rerr;
                return n;
            }
            return Fail(rerr);
        }
        return n;
    }

    private int TakePending(Span<byte> p)
    {
        int n = Math.Min(p.Length, _pendingLen);
        _store.AsSpan(_pendingOff, n).CopyTo(p);
        _pendingOff += n;
        _pendingLen -= n;
        return n;
    }

    /// <summary>
    /// Reads the header of the next chunk. For a small chunk, also reads its
    /// data and checks the hash; Read gets a large chunk's data directly.
    /// </summary>
    private Exception? NextChunk()
    {
        _bin.ReadFull(_scratch.AsSpan(0, 4), out Exception? err);
        if (err is not null)
        {
            // io.EOF shows that the stream ends on a chunk boundary.
            return err;
        }
        uint chunkSize = BinaryPrimitives.ReadUInt32BigEndian(_scratch);
        if (chunkSize == 0)
        {
            return GoIO.New(Compressio.ErrNoProgress);
        }
        _chunkSize = chunkSize;
        // GetHashAndReset leaves the hash reset after every chunk.

        if (chunkSize > MaxVerifiedChunkSize)
        {
            _streamLeft = chunkSize;
            return null;
        }

        if ((uint)_store.Length < chunkSize)
        {
            _store = new byte[chunkSize];
        }
        Span<byte> b = _store.AsSpan(0, (int)chunkSize);
        _bin.ReadFull(b, out err);
        if (err is not null)
        {
            return GoIO.NoEOF(err);
        }
        _h!.AppendData(b);
        err = VerifyChunk();
        if (err is not null)
        {
            return err;
        }
        _pendingOff = 0;
        _pendingLen = (int)chunkSize;
        return null;
    }

    /// <summary>Compares the hash of the current chunk with the hash in the stream.</summary>
    private Exception? VerifyChunk()
    {
        Span<byte> size = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(size, _chunkSize);
        _h!.AppendData(size);
        _h.AppendData(_prevHash);
        _h.GetHashAndReset(_prevHash);

        _bin.ReadFull(_scratch, out Exception? err);
        if (err is not null)
        {
            return GoIO.NoEOF(err);
        }
        if (!CryptographicOperations.FixedTimeEquals(_scratch, _prevHash))
        {
            return GoIO.New(Compressio.ErrHashMismatch);
        }
        _chunkSize = 0;
        return null;
    }

    /// <inheritdoc/>
    public override void Verify()
    {
        if (_h is null)
        {
            return;
        }
        if (_err is not null && !ReferenceEquals(_err, GoIO.EOF))
        {
            ExceptionDispatchInfo.Throw(_err);
        }
        if (_unverified || _streamLeft != 0)
        {
            throw GoIO.New(Compressio.ErrUnverifiedData);
        }
        if (_pendingLen != 0)
        {
            throw GoIO.New(Compressio.ErrTrailingData);
        }
        if (_err is not null)
        {
            // The reader read all of the stream, and all hashes agree.
            return;
        }
        // The caller stopped on a chunk boundary. Make sure the stream ends here.
        Span<byte> b = stackalloc byte[1];
        if (Read(b) != 0)
        {
            throw GoIO.New(Compressio.ErrTrailingData);
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && !_disposed)
        {
            _disposed = true;
            _h?.Dispose();
            if (!_leaveOpen)
            {
                _source.Dispose();
            }
        }
        base.Dispose(disposing);
    }
}

/// <summary>
/// Writes an uncompressed stream (compressio.SimpleWriter). With a key it
/// buffers chunkSize bytes per chunk; a write larger than chunkSize that
/// starts on a chunk boundary becomes one chunk. Without a key it is a
/// buffered writer.
/// </summary>
public sealed class SimpleWriter : WriteOnlyStream
{
    private const int DefaultBufSize = 256 * 1024;

    private readonly Stream _base;
    private readonly bool _leaveOpen;

    // bufio.Writer state when there is no key.
    private readonly byte[]? _bufOut;
    private int _bufOutN;
    private Exception? _bufOutErr;

    private readonly IncrementalHash? _h;
    private readonly int _chunkSize;
    private int _done;
    private readonly byte[] _prevHash = new byte[Compressio.HashSize];

    // Size header, chunk data, and hash.
    private readonly byte[]? _buf;
    private bool _closed;

    /// <summary>
    /// Creates a writer (compressio.NewSimpleWriter). If key is not empty,
    /// hashes are written; see the file comment.
    /// </summary>
    public SimpleWriter(Stream output, ReadOnlySpan<byte> key, uint chunkSize, bool leaveOpen = false)
    {
        _base = output;
        _leaveOpen = leaveOpen;
        if (key.IsEmpty)
        {
            _bufOut = new byte[DefaultBufSize];
            return;
        }
        _h = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key);
        _chunkSize = (int)chunkSize;
        _buf = new byte[4 + (long)chunkSize + Compressio.HashSize];
    }

    /// <inheritdoc/>
    public override void Write(ReadOnlySpan<byte> p)
    {
        GoIO.ThrowIfClosedWrite(_closed);
        if (_bufOut is not null)
        {
            BufWrite(p);
            return;
        }
        while (!p.IsEmpty)
        {
            if (p.Length > _chunkSize && _done == 0)
            {
                // A large write on a chunk boundary is one chunk.
                DirectWrite(p);
                return;
            }
            int n = Math.Min(p.Length, _chunkSize - _done);
            p[..n].CopyTo(_buf.AsSpan(4 + _done));
            _done += n;
            p = p[n..];
            if (_done >= _chunkSize)
            {
                FlushChunk();
            }
        }
    }

    // Precondition: _done == 0.
    private void DirectWrite(ReadOnlySpan<byte> p)
    {
        Span<byte> size = _buf.AsSpan(0, 4);
        BinaryPrimitives.WriteUInt32BigEndian(size, (uint)p.Length);
        _base.Write(size);
        _base.Write(p);
        _h!.AppendData(p);
        _h.AppendData(size);
        _h.AppendData(_prevHash);
        _h.GetHashAndReset(_prevHash);
        _base.Write(_prevHash);
    }

    private void FlushChunk()
    {
        if (_done <= 0)
        {
            return;
        }
        byte[] buf = _buf!;
        BinaryPrimitives.WriteUInt32BigEndian(buf, (uint)_done);
        _h!.AppendData(buf.AsSpan(4, _done));
        _h.AppendData(buf.AsSpan(0, 4));
        _h.AppendData(_prevHash);
        _h.GetHashAndReset(_prevHash);
        _prevHash.CopyTo(buf.AsSpan(4 + _done));
        int total = 4 + _done + Compressio.HashSize;
        _done = 0;
        _base.Write(buf.AsSpan(0, total));
    }

    /// <summary>bufio.Writer.Write.</summary>
    private void BufWrite(ReadOnlySpan<byte> p)
    {
        byte[] buf = _bufOut!;
        while (p.Length > buf.Length - _bufOutN && _bufOutErr is null)
        {
            int n;
            if (_bufOutN == 0)
            {
                // Large write, empty buffer: write directly from p.
                n = p.Length;
                try
                {
                    _base.Write(p);
                }
                catch (IOException e)
                {
                    _bufOutErr = e;
                    n = 0;
                }
            }
            else
            {
                n = buf.Length - _bufOutN;
                p[..n].CopyTo(buf.AsSpan(_bufOutN));
                _bufOutN += n;
                BufFlush();
            }
            p = p[n..];
        }
        if (_bufOutErr is not null)
        {
            ExceptionDispatchInfo.Throw(_bufOutErr);
        }
        p.CopyTo(buf.AsSpan(_bufOutN));
        _bufOutN += p.Length;
    }

    /// <summary>bufio.Writer.Flush.</summary>
    private void BufFlush()
    {
        if (_bufOutErr is not null || _bufOutN == 0)
        {
            return;
        }
        try
        {
            _base.Write(_bufOut.AsSpan(0, _bufOutN));
            _bufOutN = 0;
        }
        catch (IOException e)
        {
            _bufOutErr = e;
        }
    }

    /// <summary>
    /// Writes buffered data and, unless leaveOpen, disposes the output
    /// (SimpleWriter.Close). Later writes throw "unexpected EOF".
    /// </summary>
    protected override void Dispose(bool disposing)
    {
        if (disposing && !_closed)
        {
            _closed = true;
            if (_bufOut is not null)
            {
                BufFlush();
                if (_bufOutErr is not null)
                {
                    ExceptionDispatchInfo.Throw(_bufOutErr);
                }
            }
            else
            {
                FlushChunk();
                _h!.Dispose();
            }
            if (!_leaveOpen)
            {
                _base.Dispose();
            }
        }
        base.Dispose(disposing);
    }

    /// <summary>Does nothing; buffered data is written by Dispose, as in Go.</summary>
    public override void Flush()
    {
    }
}
