// Port of pkg/compressio/compressio.go: parallel compressed streams with
// optional HMAC-SHA256 hashing.
//
// The stream is:
//
//   chunk size (4 bytes) | [hash (32 bytes)]
//   { compressed size (4 bytes) | compressed data | [hash (32 bytes)] } ...
//
// all sizes big endian. The first hash covers the chunk size; each later
// hash covers the compressed data, its size, and the previous hash, so
// chunks cannot be swapped or mixed. Every chunk holds chunkSize bytes of
// data except the last.
//
// Chunks are compressed and decompressed in parallel on thread-pool work
// items and written or read in order. The DEFLATE coder is zlib through
// System.IO.Compression, not Go's compress/flate, so compressed bytes differ
// from Go's while staying interchangeable (see docs/port/divergences.md).

using System.Buffers;
using System.Collections.Concurrent;
using System.Buffers.Binary;
using System.IO.Compression;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;

namespace Gvx.Compressio;

/// <summary>One chunk of work, owned by a writer or reader and reused.</summary>
internal sealed class Chunk : IThreadPoolWorkItem, IDisposable
{
    private readonly bool _compress;
    private readonly int _level;
    private readonly IncrementalHash? _hash;
    private DeflateEncoder? _encoder;
    private DeflateDecoder? _decoder;
    private readonly ManualResetEventSlim _done = new(true);

    /// <summary>Uncompressed data and its length.</summary>
    public byte[] Plain;
    public int PlainLen;

    /// <summary>Compressed data and its length.</summary>
    public byte[] Packed = [];
    public int PackedLen;

    /// <summary>Reader: the hash before this chunk and the hash the stream gives for it.</summary>
    public readonly byte[] LastSum = new byte[Compressio.HashSize];
    public readonly byte[] Sum = new byte[Compressio.HashSize];

    /// <summary>The error of the last run, or null.</summary>
    public Exception? Error;

    public Chunk(bool compress, int level, ReadOnlySpan<byte> key, int plainSize)
    {
        _compress = compress;
        _level = level;
        if (!key.IsEmpty)
        {
            _hash = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key);
        }
        Plain = ArrayPool<byte>.Shared.Rent(Math.Max(plainSize, 1));
        if (compress)
        {
            Packed = ArrayPool<byte>.Shared.Rent((int)Math.Min(Array.MaxLength, DeflateEncoder.GetMaxCompressedLength(plainSize)));
        }
    }

    public IncrementalHash? Hash => _hash;

    /// <summary>Queues the chunk on the thread pool.</summary>
    public void Start()
    {
        Error = null;
        _done.Reset();
        ThreadPool.UnsafeQueueUserWorkItem(this, preferLocal: false);
    }

    /// <summary>Waits for the queued work to finish.</summary>
    public void Wait() => _done.Wait();

    public void Execute()
    {
        try
        {
            if (_compress)
            {
                Compress();
            }
            else
            {
                Decompress();
            }
        }
        catch (Exception e)
        {
            Error = e;
        }
        finally
        {
            _done.Set();
        }
    }

    private void Compress()
    {
        _encoder ??= CoderPool.RentEncoder(_level);
        _encoder.Reset();
        ReadOnlySpan<byte> src = Plain.AsSpan(0, PlainLen);
        PackedLen = 0;
        while (true)
        {
            OperationStatus st = _encoder.Compress(src, Packed.AsSpan(PackedLen), out int consumed, out int written, isFinalBlock: true);
            src = src[consumed..];
            PackedLen += written;
            if (st == OperationStatus.Done)
            {
                break;
            }
            if (st != OperationStatus.DestinationTooSmall)
            {
                throw new InvalidOperationException($"compressio: deflate failed: {st}");
            }
            Grow(ref Packed, PackedLen);
        }
        if (_hash is not null)
        {
            Span<byte> size = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(size, (uint)PackedLen);
            _hash.AppendData(Packed.AsSpan(0, PackedLen));
            _hash.AppendData(size);
        }
    }

    private void Decompress()
    {
        if (_hash is not null)
        {
            // Check the hash of the compressed contents.
            Span<byte> size = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(size, (uint)PackedLen);
            _hash.AppendData(Packed.AsSpan(0, PackedLen));
            _hash.AppendData(size);
            _hash.AppendData(LastSum);
            Span<byte> sum = stackalloc byte[Compressio.HashSize];
            _hash.GetHashAndReset(sum);
            if (!CryptographicOperations.FixedTimeEquals(Sum, sum))
            {
                Error = GoIO.New(Compressio.ErrHashMismatch);
                return;
            }
        }
        _decoder ??= CoderPool.RentDecoder();
        _decoder.Reset();
        ReadOnlySpan<byte> src = Packed.AsSpan(0, PackedLen);
        PlainLen = 0;
        while (true)
        {
            OperationStatus st = _decoder.Decompress(src, Plain.AsSpan(PlainLen), out int consumed, out int written);
            src = src[consumed..];
            PlainLen += written;
            switch (st)
            {
                case OperationStatus.Done:
                    return;
                case OperationStatus.DestinationTooSmall:
                    Grow(ref Plain, PlainLen);
                    break;
                case OperationStatus.NeedMoreData:
                    // compress/flate reports a truncated stream as io.ErrUnexpectedEOF.
                    Error = GoIO.New(Compressio.ErrUnexpectedEOF);
                    return;
                default:
                    Error = GoIO.New("flate: corrupt input");
                    return;
            }
        }
    }

    /// <summary>Doubles a pooled buffer, keeping its first used bytes.</summary>
    internal static void Grow(ref byte[] buf, int used)
    {
        if (buf.Length >= Array.MaxLength)
        {
            throw new NotSupportedException("compressio: chunk larger than the largest array");
        }
        byte[] bigger = ArrayPool<byte>.Shared.Rent((int)Math.Min(Array.MaxLength, Math.Max(256L, (long)buf.Length * 2)));
        buf.AsSpan(0, used).CopyTo(bigger);
        if (buf.Length != 0)
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
        buf = bigger;
    }

    public void Dispose()
    {
        if (_encoder is not null)
        {
            CoderPool.Return(_level, _encoder);
        }
        if (_decoder is not null)
        {
            CoderPool.Return(_decoder);
        }
        _encoder = null;
        _decoder = null;
        _hash?.Dispose();
        _done.Dispose();
        ArrayPool<byte>.Shared.Return(Plain);
        if (Packed.Length != 0)
        {
            ArrayPool<byte>.Shared.Return(Packed);
        }
        Plain = [];
        Packed = [];
    }
}

/// <summary>
/// Reuses zlib coders across streams. Creating one allocates and clears
/// hundreds of KiB of native state, which costs more than a small chunk.
/// </summary>
internal static class CoderPool
{
    private static readonly int s_max = 2 * Environment.ProcessorCount;
    private static readonly ConcurrentBag<DeflateEncoder>[] s_encoders = [.. Enumerable.Range(0, 12).Select(_ => new ConcurrentBag<DeflateEncoder>())];
    private static readonly ConcurrentBag<DeflateDecoder> s_decoders = [];

    /// <summary>flate.NewWriter's level check.</summary>
    private static void CheckLevel(int level)
    {
        if (level is < -2 or > 9)
        {
            throw new CompressioException($"flate: invalid compression level {level}: want value in range [-2, 9]");
        }
    }

    /// <summary>Returns a reset encoder for a compress/flate level.</summary>
    public static DeflateEncoder RentEncoder(int level)
    {
        CheckLevel(level);
        if (s_encoders[level + 2].TryTake(out DeflateEncoder? e))
        {
            return e;
        }
        return level switch
        {
            // HuffmanOnly.
            -2 => new DeflateEncoder(new ZLibCompressionOptions { CompressionLevel = 6, CompressionStrategy = ZLibCompressionStrategy.HuffmanOnly }),
            // DefaultCompression.
            -1 => new DeflateEncoder(6),
            _ => new DeflateEncoder(level),
        };
    }

    public static DeflateDecoder RentDecoder() => s_decoders.TryTake(out DeflateDecoder? d) ? d : new DeflateDecoder();

    public static void Return(int level, DeflateEncoder e)
    {
        ConcurrentBag<DeflateEncoder> bag = s_encoders[level + 2];
        if (bag.Count < s_max)
        {
            e.Reset();
            bag.Add(e);
        }
        else
        {
            e.Dispose();
        }
    }

    public static void Return(DeflateDecoder d)
    {
        if (s_decoders.Count < s_max)
        {
            d.Reset();
            s_decoders.Add(d);
        }
        else
        {
            d.Dispose();
        }
    }
}

/// <summary>A fixed ring of chunks in submission order.</summary>
internal struct ChunkRing(int capacity)
{
    private readonly Chunk?[] _items = new Chunk?[capacity];
    private int _head;

    public int Count { get; private set; }

    public readonly int Capacity => _items.Length;

    public void Push(Chunk c)
    {
        _items[(_head + Count) % _items.Length] = c;
        Count++;
    }

    public Chunk Pop()
    {
        Chunk c = _items[_head]!;
        _items[_head] = null;
        _head = (_head + 1) % _items.Length;
        Count--;
        return c;
    }
}

/// <summary>
/// A compressed writer (compressio.Writer). Data is cut into chunks of
/// chunkSize bytes, compressed in parallel, and written in order. Dispose
/// writes the last partial chunk; it rethrows the first error.
/// </summary>
public sealed class Writer : WriteOnlyStream
{
    private readonly Lock _mu = new();
    private readonly Stream _out;
    private readonly bool _leaveOpen;
    private readonly int _chunkSize;
    private readonly int _level;
    private readonly byte[] _key;

    // Chunks in flight, oldest first, and idle chunks.
    private ChunkRing _pending;
    private readonly Stack<Chunk> _idle = new();
    private int _created;

    // The chunk being filled, if any.
    private Chunk? _cur;

    private readonly byte[] _lastSum = new byte[Compressio.HashSize];
    private Exception? _err;
    private bool _closed;

    /// <summary>
    /// Creates a writer (compressio.NewWriter) and writes the stream header.
    /// If key is not empty, hashes are written. level is a compress/flate
    /// level from -2 to 9; an invalid level fails at the first chunk, as in
    /// Go. Memory use is about chunkSize times the worker count.
    /// </summary>
    public Writer(Stream output, ReadOnlySpan<byte> key, uint chunkSize, int level, bool leaveOpen = false)
        : this(output, key, chunkSize, level, leaveOpen, 1 + Environment.ProcessorCount)
    {
    }

    internal Writer(Stream output, ReadOnlySpan<byte> key, uint chunkSize, int level, bool leaveOpen, int workers)
    {
        if (chunkSize == 0 || chunkSize > Array.MaxLength)
        {
            throw new ArgumentOutOfRangeException(nameof(chunkSize));
        }
        _out = output;
        _leaveOpen = leaveOpen;
        _chunkSize = (int)chunkSize;
        _level = level;
        _key = key.ToArray();
        _pending = new ChunkRing(Math.Max(1, workers));

        Span<byte> size = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(size, chunkSize);
        _out.Write(size);
        if (_key.Length > 0)
        {
            HMACSHA256.HashData(_key, size, _lastSum);
            _out.Write(_lastSum);
        }
    }

    /// <inheritdoc/>
    public override void Write(ReadOnlySpan<byte> p)
    {
        lock (_mu)
        {
            GoIO.ThrowIfClosedWrite(_closed);
            if (_err is not null)
            {
                ExceptionDispatchInfo.Throw(_err);
            }
            try
            {
                while (!p.IsEmpty)
                {
                    Chunk c = _cur ??= TakeIdle();
                    int n = Math.Min(p.Length, _chunkSize - c.PlainLen);
                    p[..n].CopyTo(c.Plain.AsSpan(c.PlainLen));
                    c.PlainLen += n;
                    p = p[n..];
                    if (c.PlainLen == _chunkSize)
                    {
                        _cur = null;
                        Submit(c);
                    }
                }
            }
            catch (Exception e)
            {
                Stop(e);
                throw;
            }
        }
    }

    /// <summary>Returns an idle chunk, flushing the oldest chunk in flight if all are busy.</summary>
    private Chunk TakeIdle()
    {
        if (_idle.TryPop(out Chunk? c))
        {
            c.PlainLen = 0;
            return c;
        }
        // One chunk fills while the others are in flight.
        if (_created <= _pending.Capacity)
        {
            _created++;
            return new Chunk(compress: true, _level, _key, _chunkSize);
        }
        c = _pending.Pop();
        Complete(c);
        c.PlainLen = 0;
        return c;
    }

    private void Submit(Chunk c)
    {
        if (_pending.Count == _pending.Capacity)
        {
            Chunk old = _pending.Pop();
            Complete(old);
            _idle.Push(old);
        }
        _pending.Push(c);
        c.Start();
    }

    /// <summary>Waits for c and writes it out (Writer.flush).</summary>
    private void Complete(Chunk c)
    {
        c.Wait();
        if (c.Error is not null)
        {
            _idle.Push(c);
            ExceptionDispatchInfo.Throw(c.Error);
        }
        Span<byte> size = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(size, (uint)c.PackedLen);
        _out.Write(size);
        _out.Write(c.Packed.AsSpan(0, c.PackedLen));
        if (c.Hash is not null)
        {
            c.Hash.AppendData(_lastSum);
            c.Hash.GetHashAndReset(_lastSum);
            _out.Write(_lastSum);
        }
    }

    /// <summary>Records the first error and waits for all chunks in flight (pool.stop).</summary>
    private void Stop(Exception e)
    {
        _err ??= e;
        while (_pending.Count > 0)
        {
            Chunk c = _pending.Pop();
            c.Wait();
            _idle.Push(c);
        }
    }

    /// <summary>
    /// Writes the remaining data and closes the output unless leaveOpen
    /// (Writer.Close). The output is closed even when flushing fails; the
    /// first error is rethrown. Later writes throw "unexpected EOF".
    /// </summary>
    protected override void Dispose(bool disposing)
    {
        if (!disposing)
        {
            base.Dispose(disposing);
            return;
        }
        lock (_mu)
        {
            if (_closed)
            {
                return;
            }
            _closed = true;
            Exception? err = _err;
            try
            {
                if (err is null)
                {
                    try
                    {
                        if (_cur is { PlainLen: > 0 } c)
                        {
                            _cur = null;
                            Submit(c);
                        }
                        while (_pending.Count > 0)
                        {
                            Chunk p = _pending.Pop();
                            Complete(p);
                            _idle.Push(p);
                        }
                    }
                    catch (Exception e)
                    {
                        err = e;
                        Stop(e);
                    }
                }
            }
            finally
            {
                Release();
                if (!_leaveOpen)
                {
                    try
                    {
                        _out.Dispose();
                    }
                    catch (Exception e) when (err is null)
                    {
                        err = e;
                    }
                }
                base.Dispose(disposing);
            }
            if (err is not null)
            {
                ExceptionDispatchInfo.Throw(err);
            }
        }
    }

    private void Release()
    {
        if (_cur is not null)
        {
            _idle.Push(_cur);
            _cur = null;
        }
        while (_idle.TryPop(out Chunk? c))
        {
            c.Dispose();
        }
    }

    /// <summary>Does nothing; data is written as chunks fill and at Dispose, as in Go.</summary>
    public override void Flush()
    {
    }
}

/// <summary>
/// A compressed reader (compressio.Reader). It reads ahead and decompresses
/// chunks in parallel. A Read fills its whole buffer unless the stream ends.
/// It never gives data together with an error; the first error stops the
/// reader, and every later Read throws it.
/// </summary>
public sealed class Reader : VerifiableStream
{
    private readonly Lock _mu = new();
    private readonly Stream _in;
    private readonly bool _leaveOpen;
    private readonly bool _keyed;
    private readonly byte[] _key;
    private readonly int _chunkSize;

    private ChunkRing _pending;
    private readonly Stack<Chunk> _idle = new();
    private int _created;

    // The chunk being given to the caller.
    private Chunk? _cur;
    private int _curPos;

    // The source ended on a chunk boundary.
    private bool _sourceDone;

    private readonly byte[] _lastSum = new byte[Compressio.HashSize];
    private Exception? _err;
    private bool _disposed;

    /// <summary>The chunk size from the stream header.</summary>
    public uint ChunkSize => (uint)_chunkSize;

    /// <summary>
    /// Creates a reader (compressio.NewReader) and reads the stream header.
    /// If key is not empty, the stream must hold hashes, which are checked.
    /// </summary>
    public Reader(Stream input, ReadOnlySpan<byte> key, bool leaveOpen = false)
        : this(input, key, leaveOpen, 2 * Environment.ProcessorCount)
    {
    }

    internal Reader(Stream input, ReadOnlySpan<byte> key, bool leaveOpen, int workers)
    {
        _in = input;
        _leaveOpen = leaveOpen;
        _keyed = !key.IsEmpty;
        _key = key.ToArray();
        _pending = new ChunkRing(Math.Max(1, workers));

        Span<byte> size = stackalloc byte[4];
        GoIO.ReadFull(input, size, out Exception? err);
        if (err is not null)
        {
            throw ReferenceEquals(err, GoIO.EOF) ? GoIO.New(Compressio.ErrEOF) : err;
        }
        uint chunkSize = BinaryPrimitives.ReadUInt32BigEndian(size);
        _chunkSize = (int)Math.Min(chunkSize, (uint)Array.MaxLength);
        if (_keyed)
        {
            HMACSHA256.HashData(_key, size, _lastSum);
            Span<byte> sum = stackalloc byte[Compressio.HashSize];
            GoIO.ReadFull(input, sum, out err);
            if (err is not null)
            {
                throw GoIO.NoEOF(err);
            }
            if (!CryptographicOperations.FixedTimeEquals(_lastSum, sum))
            {
                throw GoIO.New(Compressio.ErrHashMismatch);
            }
        }
    }

    /// <inheritdoc/>
    public override int Read(Span<byte> p)
    {
        lock (_mu)
        {
            return ReadLocked(p);
        }
    }

    private int ReadLocked(Span<byte> p)
    {
        if (_err is not null)
        {
            GoIO.ThrowUnlessEOF(_err);
            return 0;
        }
        int done = 0;
        while (done < p.Length)
        {
            if (_cur is not null)
            {
                int n = Math.Min(p.Length - done, _cur.PlainLen - _curPos);
                _cur.Plain.AsSpan(_curPos, n).CopyTo(p[done..]);
                _curPos += n;
                done += n;
                if (_curPos == _cur.PlainLen)
                {
                    _idle.Push(_cur);
                    _cur = null;
                }
                continue;
            }
            Exception? err = ReadAhead();
            if (err is null && _pending.Count == 0)
            {
                // All chunks are done: the normal end of the stream.
                _err = GoIO.EOF;
                return done;
            }
            if (err is null)
            {
                Chunk c = _pending.Pop();
                c.Wait();
                if (c.Error is not null)
                {
                    _idle.Push(c);
                    err = c.Error;
                }
                else
                {
                    _cur = c;
                    _curPos = 0;
                    if (c.PlainLen == 0)
                    {
                        _idle.Push(c);
                        _cur = null;
                    }
                }
            }
            if (err is not null)
            {
                // Workers may still be writing; drain them first.
                Stop(err);
                ExceptionDispatchInfo.Throw(err);
            }
        }
        return done;
    }

    /// <summary>Reads and schedules chunks until the pipeline is full or the source ends.</summary>
    private Exception? ReadAhead()
    {
        Span<byte> size = stackalloc byte[4];
        while (!_sourceDone && _pending.Count < _pending.Capacity)
        {
            GoIO.ReadFull(_in, size, out Exception? err);
            if (err is not null)
            {
                if (ReferenceEquals(err, GoIO.EOF))
                {
                    _sourceDone = true;
                    return null;
                }
                // A partial header or source failure is not a clean end.
                return err;
            }
            uint l = BinaryPrimitives.ReadUInt32BigEndian(size);
            Chunk c = TakeIdle();
            err = ReadPacked(c, l);
            if (err is null && _keyed)
            {
                GoIO.ReadFull(_in, c.Sum, out err);
                if (err is not null)
                {
                    err = GoIO.NoEOF(err);
                }
            }
            if (err is not null)
            {
                _idle.Push(c);
                return err;
            }
            _lastSum.CopyTo(c.LastSum);
            c.Sum.CopyTo(_lastSum);
            _pending.Push(c);
            c.Start();
        }
        return null;
    }

    /// <summary>Reads l compressed bytes (io.CopyN), growing the buffer as data arrives.</summary>
    private Exception? ReadPacked(Chunk c, uint l)
    {
        c.PackedLen = 0;
        while ((uint)c.PackedLen < l)
        {
            if (c.PackedLen == c.Packed.Length)
            {
                Chunk.Grow(ref c.Packed, c.PackedLen);
            }
            int want = (int)Math.Min(l - (uint)c.PackedLen, (uint)(c.Packed.Length - c.PackedLen));
            int n = GoIO.Read(_in, c.Packed.AsSpan(c.PackedLen, want), out Exception? err);
            c.PackedLen += n;
            if (err is not null && (uint)c.PackedLen < l)
            {
                return GoIO.NoEOF(err);
            }
        }
        return null;
    }

    private Chunk TakeIdle()
    {
        if (_idle.TryPop(out Chunk? c))
        {
            return c;
        }
        _created++;
        // The header's chunk size is untrusted; buffers grow as data arrives.
        return new Chunk(compress: false, 0, _key, Math.Min(_chunkSize, 1 << 20));
    }

    /// <summary>Records the first error and waits for all chunks in flight.</summary>
    private void Stop(Exception e)
    {
        _err ??= e;
        while (_pending.Count > 0)
        {
            Chunk c = _pending.Pop();
            c.Wait();
            _idle.Push(c);
        }
        if (_cur is not null)
        {
            _idle.Push(_cur);
            _cur = null;
        }
    }

    /// <inheritdoc/>
    public override void Verify()
    {
        lock (_mu)
        {
            if (!_keyed)
            {
                return;
            }
            if (_err is not null)
            {
                GoIO.ThrowUnlessEOF(_err);
                return;
            }
            Span<byte> b = stackalloc byte[1];
            if (ReadLocked(b) != 0)
            {
                throw GoIO.New(Compressio.ErrTrailingData);
            }
        }
    }

    /// <summary>Closes the source unless leaveOpen and releases the chunk buffers.</summary>
    protected override void Dispose(bool disposing)
    {
        if (disposing && !_disposed)
        {
            _disposed = true;
            if (!_leaveOpen)
            {
                _in.Dispose();
            }
            lock (_mu)
            {
                _err ??= new ObjectDisposedException(nameof(Reader));
                Stop(_err);
                while (_idle.TryPop(out Chunk? c))
                {
                    c.Dispose();
                }
            }
        }
        base.Dispose(disposing);
    }
}
