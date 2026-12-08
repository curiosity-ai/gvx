using BenchmarkDotNet.Attributes;
using Gvx.Sentry.Blockdev;
using BlockdevPkg = Gvx.Sentry.Blockdev.Blockdev;

namespace Gvx.Benchmarks;

// Twin of oracle/bench_blockdev_test.go.

[Config(typeof(PortConfig))]
public class BlockdevBench
{
    private Stats _stats = null!;
    private Stats _snapStats = null!;
    private FirstTouch _ft = null!;
    private ulong _ftOff;

    [GlobalSetup]
    public void Setup()
    {
        _stats = BlockdevPkg.NewStats(null);
        _snapStats = BlockdevPkg.NewStats(null);
        _snapStats.Add(Op.Read, 4096);
        _ft = BlockdevPkg.NewFirstTouch(1 << 26);
    }

    [Benchmark(Description = "Blockdev/Request")]
    public void Request()
    {
        Request r = _stats.Begin();
        _stats.End(Op.Read, r, 4096);
    }

    [Benchmark(Description = "Blockdev/Snapshot")]
    public ulong Snapshot() => _snapStats.Snapshot().ReadsCompleted;

    [Benchmark(Description = "Blockdev/FirstTouchClaim")]
    public ulong FirstTouchClaim()
    {
        ulong n = _ft.Claim(_ftOff, 64 << 10);
        _ftOff = (_ftOff + (64 << 10)) & ((1 << 26) - 1);
        return n;
    }
}
