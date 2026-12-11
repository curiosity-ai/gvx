using BenchmarkDotNet.Attributes;
using Gvx.Ring0.Pagetables.Amd64;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_pagetables_test.go (amd64, 4-level). Each op runs
// 1024 times per invocation, as in Go.

[Config(typeof(PortConfig))]
public class PagetablesBench
{
    private const int Ops = 1024;

    private static readonly MapOpts s_opts = new(AccessType.ReadWrite, false, true, MemoryType.WriteBack);

    private PageTables _map = null!;
    private PageTables _lookup = null!;
    private PageTables _mapUnmap = null!;
    private RuntimeAllocator _mapUnmapAlloc = null!;

    [GlobalSetup]
    public void Setup()
    {
        Pagetables.DisableLA57();
        _map = PageTables.New(new RuntimeAllocator());
        _lookup = PageTables.New(new RuntimeAllocator());
        _lookup.Map(0x400000, (ulong)Ops << 12, s_opts, 0x10000000);
        _mapUnmapAlloc = new RuntimeAllocator();
        _mapUnmap = PageTables.New(_mapUnmapAlloc);
    }

    [Benchmark(Description = "Pagetables/MapPages")]
    public ulong MapPages()
    {
        ulong prev = 0;
        for (ulong i = 0; i < Ops; i++)
        {
            if (_map.Map(0x400000 + (i << 12), 1 << 12, s_opts, 0x10000000 + (i << 12)))
            {
                prev++;
            }
        }
        return prev;
    }

    [Benchmark(Description = "Pagetables/Lookup")]
    public ulong Lookup()
    {
        ulong acc = 0;
        for (ulong i = 0; i < Ops; i++)
        {
            acc += _lookup.Lookup(0x400000 + (i << 12) + i, false).Physical;
        }
        return acc;
    }

    [Benchmark(Description = "Pagetables/MapUnmapRange")]
    public ulong MapUnmapRange()
    {
        ulong acc = 0;
        for (ulong i = 0; i < Ops / 64; i++)
        {
            ulong va = 0x40000000 + (i << 21);
            _mapUnmap.Map(va, 64 << 12, s_opts, 0x10000000);
            if (_mapUnmap.Unmap(va, 64 << 12))
            {
                acc++;
            }
        }
        _mapUnmapAlloc.Recycle();
        return acc;
    }
}
