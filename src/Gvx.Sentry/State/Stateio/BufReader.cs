// Port of pkg/sentry/state/stateio/bufreader.go.

using Gvx.Errors;
using Gvx.Interop;
using Gvx.Io;
using Gvx.Memutil;
using Gvx.Sentry.Memmap;

namespace Gvx.Sentry.State.Stateio;

/// <summary>
/// An io.ReadCloser over an <see cref="IAsyncReader"/> that reads ahead into
/// a buffering memfd (Go: BufReader). The buffer is split into chunks of
/// equal length; each chunk refills as soon as it is empty.
/// </summary>
public sealed class BufReader : IReader
{
    private readonly HostSlice _buf;
    private int _bufStart;
    private int _bufEnd;
    private Errno _bufErr;
    private Errno _waitErr;
    private int _curChunk;
    private readonly int _numChunks;
    private int _chunksRefillable;
    private readonly int _chunkLen;
    private readonly Chunk[] _chunks;
    private bool _stopReading;
    private long _refillOffset;
    private readonly IAsyncReader _ar;
    private readonly object? _df;
    private readonly List<Completion> _cs;

    private struct Chunk
    {
        public int ReadyLen;
        public Errno Err;
    }

    private BufReader(HostSlice buf, int numChunks, int chunkLen, IAsyncReader ar, object? df)
    {
        _buf = buf;
        _chunksRefillable = numChunks;
        _numChunks = numChunks;
        _chunkLen = chunkLen;
        _chunks = new Chunk[numChunks];
        _ar = ar;
        _df = df;
        _cs = new List<Completion>(numChunks);
    }

    /// <summary>
    /// Returns a BufReader that reads from ar (Go: NewBufReader). A positive
    /// size caps the buffer size in bytes. It takes ownership of ar, even
    /// when it throws <see cref="StateioException"/>.
    /// </summary>
    public static BufReader New(IAsyncReader ar, long size)
    {
        (int bytesPerChunk, int numChunks) = Params(ar.MaxReadBytes(), ar.MaxParallel(), size);
        long bufSize = (long)bytesPerChunk * numChunks;
        int memfd;
        HostSlice buf;
        try
        {
            memfd = Stateio.CreateMappedMemoryFD("stateio.BufReader", bufSize, out buf);
        }
        catch (StateioException)
        {
            ar.Close();
            throw;
        }
        try
        {
            Errno err = ar.RegisterDestinationFD(memfd, (ulong)bufSize, null, out object? df);
            if (err != Errno.NOERRNO)
            {
                Memutil.Memutil.UnmapSlice(buf);
                ar.Close();
                throw new StateioException($"failed to register memfd of size {bufSize} bytes: {err.Message()}", err);
            }
            return new BufReader(buf, numChunks, bytesPerChunk, ar, df);
        }
        finally
        {
            Posix.Close(memfd);
        }
    }

    /// <summary>
    /// Closes the reader. Go joins the errors of both steps; the port returns
    /// the first one.
    /// </summary>
    public Errno Close()
    {
        Errno e1 = _ar.Close();
        Errno e2 = Memutil.Memutil.UnmapSlice(_buf);
        return e1 != Errno.NOERRNO ? e1 : e2;
    }

    /// <summary>Implements io.Reader.Read.</summary>
    public Errno Read(Span<byte> dst, out int n)
    {
        int done = 0;
        while (true)
        {
            while (true)
            {
                if (_bufStart < _bufEnd)
                {
                    // Copy from the current chunk until it or dst is empty.
                    int c = Math.Min(dst.Length, _bufEnd - _bufStart);
                    _buf.Slice((ulong)_bufStart, c).CopyTo(dst);
                    dst = dst[c..];
                    _bufStart += c;
                    done += c;
                    if (_bufStart < _bufEnd)
                    {
                        // dst is full.
                        if (_waitErr != Errno.NOERRNO)
                        {
                            // Later reads may still consume buffered chunks.
                            n = done;
                            return Errno.NOERRNO;
                        }
                        break;
                    }
                    // Advance to the next chunk.
                    _chunksRefillable++;
                    _curChunk++;
                    if (_curChunk >= _numChunks)
                    {
                        _curChunk = 0;
                    }
                }
                // Return the error from reading the last chunk.
                if (_bufErr != Errno.NOERRNO)
                {
                    n = done;
                    return _bufErr;
                }
                ref Chunk chunk = ref _chunks[_curChunk];
                _bufStart = _chunkLen * _curChunk;
                if (chunk.ReadyLen == 0 && chunk.Err == Errno.NOERRNO)
                {
                    // Wait for this chunk. bufEnd == bufStart marks it empty.
                    _bufEnd = _bufStart;
                    if (_waitErr != Errno.NOERRNO)
                    {
                        n = done;
                        return _waitErr;
                    }
                    break;
                }
                _bufEnd = _bufStart + chunk.ReadyLen;
                _bufErr = chunk.Err;
                chunk = default;
            }
            // Invariant: _waitErr == NOERRNO. Enqueue reads to fill empty chunks.
            bool enqueuedAny = false;
            if (!_stopReading && _chunksRefillable != 0)
            {
                int chunkToRefill = _curChunk - _chunksRefillable;
                if (chunkToRefill < 0)
                {
                    chunkToRefill += _numChunks;
                }
                for (int i = 0; i < _chunksRefillable; i++)
                {
                    int chunkStart = _chunkLen * chunkToRefill;
                    int chunkEnd = chunkStart + _chunkLen;
                    _ar.AddRead(chunkToRefill, _refillOffset, _df, new FileRange((ulong)chunkStart, (ulong)chunkEnd), Stateio.Sub(_buf, chunkStart, _chunkLen));
                    chunkToRefill++;
                    if (chunkToRefill >= _numChunks)
                    {
                        chunkToRefill = 0;
                    }
                    _refillOffset += _chunkLen;
                }
                _chunksRefillable = 0;
                enqueuedAny = true;
            }
            // Submit reads, and wait for the current chunk if dst needs data.
            if (dst.IsEmpty)
            {
                if (enqueuedAny)
                {
                    Wait(0);
                }
                n = done;
                return Errno.NOERRNO;
            }
            while (true)
            {
                Wait(1);
                ref Chunk chunk = ref _chunks[_curChunk];
                if (chunk.ReadyLen != 0 || chunk.Err != Errno.NOERRNO)
                {
                    // _bufStart was set when this chunk became current.
                    _bufEnd = _bufStart + chunk.ReadyLen;
                    _bufErr = chunk.Err;
                    chunk = default;
                    break;
                }
                if (_waitErr != Errno.NOERRNO)
                {
                    n = done;
                    return _waitErr;
                }
            }
        }
    }

    private void Wait(int minCompletions)
    {
        _cs.Clear();
        Errno err = _ar.Wait(_cs, minCompletions);
        foreach (Completion c in _cs)
        {
            _chunks[c.ID] = new Chunk { ReadyLen = (int)c.N, Err = c.Err };
            if (c.Err != Errno.NOERRNO)
            {
                _stopReading = true;
            }
        }
        _waitErr = err;
    }

    /// <summary>
    /// Returns the chunk size and count for a buffer over a file with the
    /// given limits (Go: getBufReadWriterParams).
    /// </summary>
    internal static (int BytesPerChunk, int NumChunks) Params(ulong maxIOBytes64, int maxParallel, long maxSize)
    {
        // Arbitrary limits.
        const int maxChunks = 32;
        const int maxChunkBytes = 32 << 20;
        int maxIOBytes = (int)Math.Min(maxIOBytes64, maxChunkBytes);
        maxParallel = Math.Min(maxParallel, maxChunks);
        if (maxSize <= 0)
        {
            return (maxIOBytes, maxParallel);
        }
        // Prefer at least two chunks of maxIOBytes, the minimum for any
        // asynchronous prefetching or writeback.
        if ((long)maxIOBytes * 2 <= maxSize)
        {
            return (maxIOBytes, (int)Math.Min(maxSize / maxIOBytes, maxParallel));
        }
        if (maxSize > 1 && maxParallel > 1)
        {
            return ((int)(maxSize / 2), 2);
        }
        // maxSize == 1 || maxParallel == 1.
        return ((int)Math.Min(maxIOBytes, maxSize), 1);
    }
}
