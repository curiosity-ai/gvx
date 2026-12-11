// Twin of BenchmarkUsermem in oracle/bench_usermem_test.go.

using BenchmarkDotNet.Attributes;
using Gvx.Usermem;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class UsermemBench
{
    private readonly IContext _ctx = Context.Background();
    private BytesIO _io = null!;
    private AddrRangeSeq _ars;
    private readonly byte[] _src = new byte[2048];

    [GlobalSetup]
    public void Setup()
    {
        var buf = new byte[4096];
        "/usr/lib/x86_64-linux-gnu/libc.so.6\0"u8.CopyTo(buf.AsSpan(100));
        _io = new BytesIO(buf);
        _ars = AddrRangeSeq.FromSlice([
            new AddrRange(0, 256), new AddrRange(512, 1024), new AddrRange(1024, 1100), new AddrRange(2048, 4096),
        ]);
    }

    [Benchmark(Description = "Usermem/CopyStringIn")]
    public int CopyStringIn()
    {
        UsermemFuncs.CopyStringIn(_ctx, _io, 100, 4096, default, out ByteString s);
        return s.Length;
    }

    [Benchmark(Description = "Usermem/CopyOutVec")]
    public int CopyOutVec()
    {
        UsermemFuncs.CopyOutVec(_ctx, _io, _ars, _src, default, out int n);
        return n;
    }
}
