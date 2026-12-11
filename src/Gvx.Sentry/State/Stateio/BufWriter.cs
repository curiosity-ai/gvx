// Port of pkg/sentry/state/stateio/bufwriter.go.

using Gvx.Errors;
using Gvx.Interop;
using Gvx.Io;
using Gvx.Memutil;
using Gvx.Sentry.Memmap;

namespace Gvx.Sentry.State.Stateio;

/// <summary>
/// An io.WriteCloser over an <see cref="IAsyncWriter"/> that writes behind
/// from a buffering memfd (Go: BufWriter). Each chunk of the buffer is
/// written to the file as soon as it is full.
/// </summary>
public sealed class BufWriter : IWriter
{
    private readonly HostSlice _buf;
    private int _bufStart;
    private int _bufEnd;
    private Errno _err;
    private int _curChunk;
    private readonly int _numChunks;
    private int _chunksFlushable;
    private int _chunksInflight;
    private readonly int _chunkLen;
    private readonly bool[] _busy;
    private readonly IAsyncWriter _aw;
    private readonly object? _sf;
    private readonly List<Completion> _cs;

    private BufWriter(HostSlice buf, int numChunks, int chunkLen, IAsyncWriter aw, object? sf)
    {
        _buf = buf;
        _bufEnd = chunkLen;
        _numChunks = numChunks;
        _chunkLen = chunkLen;
        _busy = new bool[numChunks];
        _aw = aw;
        _sf = sf;
        _cs = new List<Completion>(numChunks);
        _busy[0] = true;
    }

    /// <summary>
    /// Returns a BufWriter that writes to aw (Go: NewBufWriter). A positive
    /// size caps the buffer size in bytes. It takes ownership of aw, even
    /// when it throws <see cref="StateioException"/>.
    /// </summary>
    public static BufWriter New(IAsyncWriter aw, long size)
    {
        (int bytesPerChunk, int numChunks) = BufReader.Params(aw.MaxWriteBytes(), aw.MaxParallel(), size);
        long bufSize = (long)bytesPerChunk * numChunks;
        int memfd;
        HostSlice buf;
        try
        {
            memfd = Stateio.CreateMappedMemoryFD("stateio.BufWriter", bufSize, out buf);
        }
        catch (StateioException)
        {
            aw.Close();
            throw;
        }
        try
        {
            Errno err = aw.RegisterSourceFD(memfd, (ulong)bufSize, null, out object? sf);
            if (err != Errno.NOERRNO)
            {
                Memutil.Memutil.UnmapSlice(buf);
                aw.Close();
                throw new StateioException($"failed to register memfd of size {bufSize} bytes: {err.Message()}", err);
            }
            return new BufWriter(buf, numChunks, bytesPerChunk, aw, sf);
        }
        finally
        {
            Posix.Close(memfd);
        }
    }

    /// <summary>
    /// Flushes buffered data, waits for every write, finalizes the file, and
    /// releases resources. It returns only errors that mean a write failed.
    /// Go joins the wait and finalize errors; at most one is set.
    /// </summary>
    public Errno Close()
    {
        if (_err != Errno.NOERRNO)
        {
            // The last Write already returned _err.
            Errno e1 = _aw.Close();
            Errno e2 = Memutil.Memutil.UnmapSlice(_buf);
            return e1 != Errno.NOERRNO ? e1 : e2;
        }

        // Flush the current chunk if it is not empty.
        int chunkStart = _chunkLen * _curChunk;
        if (chunkStart != _bufStart)
        {
            _aw.AddWrite(_curChunk, _sf, new FileRange((ulong)chunkStart, (ulong)_bufStart), Stateio.Sub(_buf, chunkStart, _bufStart - chunkStart));
            _chunksInflight++;
        }

        // Wait for every chunk to finish flushing.
        Errno waitErr = Errno.NOERRNO;
        if (_chunksInflight != 0)
        {
            waitErr = Wait(_chunksInflight);
        }

        Errno finalizeErr = Errno.NOERRNO;
        if (waitErr == Errno.NOERRNO)
        {
            finalizeErr = _aw.Finalize();
        }

        // Callers treat Close errors as fatal, so log non-fatal ones.
        Errno err = _aw.Close();
        if (err != Errno.NOERRNO)
        {
            Log.Infof($"stateio.BufWriter: stateio.AsyncWriter.Close failed: {err.Message()}");
        }
        err = Memutil.Memutil.UnmapSlice(_buf);
        if (err != Errno.NOERRNO)
        {
            Log.Infof($"stateio.BufWriter: unix.Munmap failed: {err.Message()}");
        }
        return waitErr != Errno.NOERRNO ? waitErr : finalizeErr;
    }

    /// <summary>Implements io.Writer.Write.</summary>
    public Errno Write(ReadOnlySpan<byte> src, out int n)
    {
        // After an error no more chunks can be written, so fail at once.
        if (_err != Errno.NOERRNO)
        {
            n = 0;
            return _err;
        }

        int done = 0;
        while (true)
        {
            while (true)
            {
                if (_bufStart < _bufEnd)
                {
                    // Copy into the current chunk until it is full or src is empty.
                    int c = Math.Min(src.Length, _bufEnd - _bufStart);
                    src[..c].CopyTo(_buf.Slice((ulong)_bufStart, c));
                    src = src[c..];
                    _bufStart += c;
                    done += c;
                    if (_bufStart < _bufEnd)
                    {
                        // src is empty.
                        break;
                    }
                    // Advance to the next chunk.
                    _chunksFlushable++;
                    _curChunk++;
                    if (_curChunk >= _numChunks)
                    {
                        _curChunk = 0;
                    }
                }
                _bufStart = _chunkLen * _curChunk;
                if (_busy[_curChunk])
                {
                    // Wait for this chunk. bufEnd == bufStart marks it both
                    // unusable here and empty for Close.
                    _bufEnd = _bufStart;
                    break;
                }
                _bufEnd = _bufStart + _chunkLen;
                _busy[_curChunk] = true;
            }
            // Enqueue writes of full chunks.
            bool enqueuedAny = false;
            if (_chunksFlushable != 0)
            {
                int chunkToFlush = _curChunk - _chunksFlushable;
                if (chunkToFlush < 0)
                {
                    chunkToFlush += _numChunks;
                }
                for (int i = 0; i < _chunksFlushable; i++)
                {
                    int chunkStart = _chunkLen * chunkToFlush;
                    int chunkEnd = chunkStart + _chunkLen;
                    _aw.AddWrite(chunkToFlush, _sf, new FileRange((ulong)chunkStart, (ulong)chunkEnd), Stateio.Sub(_buf, chunkStart, _chunkLen));
                    _chunksInflight++;
                    chunkToFlush++;
                    if (chunkToFlush >= _numChunks)
                    {
                        chunkToFlush = 0;
                    }
                }
                _chunksFlushable = 0;
                enqueuedAny = true;
            }
            // Submit writes, and wait for the current chunk if src needs room.
            Errno err;
            if (src.IsEmpty)
            {
                if (enqueuedAny)
                {
                    err = Wait(0);
                    if (err != Errno.NOERRNO)
                    {
                        _err = err;
                        n = done;
                        return err;
                    }
                }
                n = done;
                return Errno.NOERRNO;
            }
            while (true)
            {
                err = Wait(1);
                if (err != Errno.NOERRNO)
                {
                    _err = err;
                    n = done;
                    return err;
                }
                if (!_busy[_curChunk])
                {
                    _bufEnd = _bufStart + _chunkLen;
                    _busy[_curChunk] = true;
                    break;
                }
            }
        }
    }

    /// <summary>
    /// Collects completions. Go wraps an error from Wait itself as
    /// "stateio.AsyncWriter.Wait failed: %w"; the port returns the errno.
    /// </summary>
    private Errno Wait(int minCompletions)
    {
        _cs.Clear();
        Errno err = _aw.Wait(_cs, minCompletions);
        _chunksInflight -= _cs.Count;
        foreach (Completion c in _cs)
        {
            if (c.Err != Errno.NOERRNO)
            {
                return c.Err;
            }
            _busy[c.ID] = false;
        }
        return err;
    }
}
