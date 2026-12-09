using BenchmarkDotNet.Attributes;
using Gvx.Tests;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_kvm_test.go: the kvm engine over the silent scripted
// /dev/kvm (tests/Gvx.Tests/KvmEmHost.cs), so both sides measure the engine
// logic only.

[Config(typeof(PortConfig))]
public class KvmBench
{
    private KvmEmBench _b = null!;

    [GlobalSetup]
    public void Setup() => _b = new KvmEmBench();

    [Benchmark(Description = "KvmEngine/GetPut")]
    public void GetPut() => _b.GetPut();

    [Benchmark(Description = "KvmEngine/MapUnmap")]
    public void MapUnmap() => _b.MapUnmap();
}
