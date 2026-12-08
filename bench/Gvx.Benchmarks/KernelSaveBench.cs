using BenchmarkDotNet.Attributes;
using KernelT = Gvx.Sentry.Kernel.Kernel;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_kernelsave_test.go: Kernel.SaveTo over the kernel of
// KernelBench.Setup (one created init task), with the wire and graph engines.

[Config(typeof(PortConfig))]
public class KernelSaveBench
{
    private KernelT _k = null!;
    private MemoryStream _buf = null!;

    [GlobalSetup]
    public void GlobalSetup()
    {
        (_k, _) = KernelBench.Setup();
        _k.Pause();
        _buf = new MemoryStream();
    }

    [GlobalCleanup]
    public void GlobalCleanup() => _k.Unpause();

    [Benchmark(Description = "KernelSave/Wire")]
    public void Wire()
    {
        _buf.SetLength(0);
        _k.SaveTo(_k.SupervisorContext(), _buf, graphEngine: false);
    }

    [Benchmark(Description = "KernelSave/Graph")]
    public void Graph()
    {
        _buf.SetLength(0);
        _k.SaveTo(_k.SupervisorContext(), _buf, graphEngine: true);
    }
}
