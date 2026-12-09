using BenchmarkDotNet.Attributes;
using Gvx.Tests;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_slimvm_test.go: the slimvm engine over the silent
// scripted /dev/slimvm (tests/Gvx.Tests/SlimvmEmHost.cs), so both sides
// measure the engine logic only.

[Config(typeof(PortConfig))]
public class SlimvmBench
{
    private SlimvmEmBench _b = null!;

    [GlobalSetup]
    public void Setup() => _b = new SlimvmEmBench();

    [Benchmark(Description = "SlimvmEngine/GetPut")]
    public void GetPut() => _b.GetPut();

    [Benchmark(Description = "SlimvmEngine/MapUnmap")]
    public void MapUnmap() => _b.MapUnmap();
}
