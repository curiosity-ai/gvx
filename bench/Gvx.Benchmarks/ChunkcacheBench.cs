using BenchmarkDotNet.Attributes;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Fsimpl.Chunkcache;
using Gvx.Sentry.Memmap;
using CC = Gvx.Sentry.Fsimpl.Chunkcache.Chunkcache;
using CChunk = Gvx.Sentry.Fsimpl.Chunkcache.Chunk;

namespace Gvx.Benchmarks;

// Twin of oracle/bench_chunkcache_test.go.

[Config(typeof(PortConfig))]
public class ChunkcacheBench
{
    private Cache _cache = null!;
    private ulong _i;
    private readonly byte[] _src4k = new byte[4096];
    private readonly byte[] _src64k = new byte[1 << 16];
    private readonly byte[] _dst4k = new byte[4096];

    private sealed class Backend(Cache c) : ICacheBackend
    {
        public IChunkMemory? ChunkMemory() => null;

        public ulong FileSizeLocked() => 4 * CC.ChunkSize;

        public Errno CanTranslateLocked(bool write) => Errno.NOERRNO;

        public Errno PrepareAddMappingLocked() => Errno.NOERRNO;

        public Errno ReadChunkAtLocked(Span<byte> dst, long off)
        {
            dst.Fill(1);
            return Errno.NOERRNO;
        }

        public Errno FlushLocked(ulong start, ulong end) => Errno.NOERRNO;

        public void DropBackendLocked() => _ = c;

        public Errno TranslateError(Errno err) => err;
    }

    private struct SliceReader(byte[] src) : IReadAt
    {
        public readonly Errno ReadAt(Span<byte> p, long off, out int n)
        {
            ReadOnlySpan<byte> s = src.AsSpan((int)off);
            n = Math.Min(s.Length, p.Length);
            s[..n].CopyTo(p);
            return Errno.NOERRNO;
        }
    }

    [GlobalSetup]
    public void Setup()
    {
        _cache = new Cache();
        _cache.Init(new Backend(_cache));
        _cache.Chunks = [];
        _cache.Active.Store(true);
        lock (_cache.DataMu)
        {
            for (ulong i = 0; i < 4; i++)
            {
                _cache.ChunkLocked(i, out _);
            }
        }
    }

    [Benchmark(Description = "Chunkcache/ChunkLockedHit")]
    public byte ChunkLockedHit()
    {
        // Go holds DataMu across the loop; the lock is uncontended here.
        _cache.ChunkLocked(_i & 3, out CChunk? ch);
        byte b = ch!.Span[(int)(_i & 0xfff)];
        _i++;
        return b;
    }

    [Benchmark(Description = "Chunkcache/TranslateHit")]
    public ulong TranslateHit()
    {
        ulong start = (_i & 63) * 4096;
        var mr = new MappableRange(start, start + 4096);
        _cache.Translate(null!, mr, mr, AccessType.ReadOnly, out Translation[] ts, out _);
        _i++;
        return ts[0].Offset;
    }

    [Benchmark(Description = "Chunkcache/CopyThrough4K")]
    public void CopyThrough4K()
    {
        _cache.CopyThroughLocked((long)(_i & 63) * 4096, _src4k);
        _i++;
    }

    [Benchmark(Description = "Chunkcache/ReadAtToBlocks4K")]
    public ulong ReadAtToBlocks4K()
    {
        var r = new SliceReader(_src64k);
        CC.ReadAtToBlocks(BlockSeq.Of(Block.FromSafeSlice(_dst4k)), (long)(_i & 15) * 4096, ref r, out ulong done, out _);
        _i++;
        return done;
    }
}
