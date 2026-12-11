using BenchmarkDotNet.Attributes;

namespace Gvx.Benchmarks;

/// <summary>C# twins of BenchmarkBuffer in oracle/bench_buffer_test.go.</summary>
[Config(typeof(PortConfig))]
public class BufferBench
{
    private readonly byte[] _payload = Data.Pattern(1 << 16, 21);
    private readonly byte[] _p = new byte[1500];
    private readonly MemoryStream _rd;
    private Buffer _mtu;

    public BufferBench() => _rd = new MemoryStream(_payload, writable: false);

    [GlobalSetup]
    public void Setup()
    {
        // 64 KiB split into 1460-byte views, as TCP segments in a receive queue.
        for (int off = 0; off < _payload.Length; off += 1460)
        {
            Buffer part = Buffer.MakeWithData(_payload.AsSpan(off, Math.Min(1460, _payload.Length - off)));
            _mtu.Merge(ref part);
        }
    }

    [GlobalCleanup]
    public void Cleanup() => _mtu.Release();

    [Benchmark(Description = "Buffer/AppendTruncate")]
    public long AppendTruncate()
    {
        Buffer b = default;
        b.Append(View.NewWithData(_payload.AsSpan(0, 54)));
        b.Append(View.NewWithData(_payload.AsSpan(54, 1400)));
        b.Prepend(View.NewWithData(_payload.AsSpan(0, 14)));
        b.TrimFront(14);
        b.Truncate(100);
        b.Truncate(0);
        return b.Size;
    }

    [Benchmark(Description = "Buffer/Clone")]
    public long Clone()
    {
        Buffer c = _mtu.Clone();
        long n = c.Size;
        c.Release();
        return n;
    }

    [Benchmark(Description = "Buffer/PullUp/contiguous")]
    public int PullUpContiguous()
    {
        _mtu.TryPullUp(14, 20, out ArraySegment<byte> v);
        return v.Count;
    }

    [Benchmark(Description = "Buffer/PullUp/merge")]
    public int PullUpMerge()
    {
        Buffer h = Buffer.MakeWithData(_payload.AsSpan(0, 8));
        Buffer rest = Buffer.MakeWithData(_payload.AsSpan(8, 1492));
        h.Merge(ref rest);
        h.TryPullUp(0, 40, out ArraySegment<byte> v);
        h.Release();
        return v.Count;
    }

    [Benchmark(Description = "Buffer/IterateViews")]
    public long IterateViews()
    {
        long n = 0;
        for (View? v = _mtu.AsViewList().Front; v is not null; v = v.Next)
        {
            n += v.Size;
        }
        return n;
    }

    private struct SizeSum : IViewVisitor
    {
        public long N;

        public void Visit(View v) => N += v.Size;
    }

    [Benchmark(Description = "Buffer/Apply")]
    public long Apply()
    {
        var s = new SizeSum();
        _mtu.Apply(ref s);
        return s.N;
    }

    [Benchmark(Description = "Buffer/Checksum")]
    public ushort Checksum() => _mtu.Checksum(7);

    [Benchmark(Description = "Buffer/WriteRead64K")]
    public long WriteRead64K()
    {
        Buffer b = default;
        for (int off = 0; off < _payload.Length; off += 1500)
        {
            b.Append(View.NewWithData(_payload.AsSpan(off, Math.Min(1500, _payload.Length - off))));
        }
        long n = 0;
        BufferReader r = b.AsBufferReader();
        while (r.Len > 0)
        {
            n += r.Read(_p);
        }
        return n;
    }

    [Benchmark(Description = "Buffer/WriteFromReader64K")]
    public long WriteFromReader64K()
    {
        Buffer b = default;
        _rd.Position = 0;
        b.WriteFromReader(_rd, _payload.Length);
        long n = b.ReadToWriter(Stream.Null, b.Size);
        b.Release();
        return n;
    }

    [Benchmark(Description = "Buffer/DeepClone")]
    public long DeepClone()
    {
        Buffer c = _mtu.DeepClone();
        long n = c.Size;
        c.Release();
        return n;
    }
}
