using BenchmarkDotNet.Attributes;
using Gvx.Errors;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Time;
using Gvx.Sentry.Usage;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using MemutilPkg = Gvx.Memutil.Memutil;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_kernelsave_test.go: Kernel.SaveTo over the kernel of
// KernelBench.Setup (one created init task), with the wire and graph engines,
// and Kernel.LoadFrom of those checkpoints into a fresh kernel and
// MemoryFile; making and destroying them is not timed.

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

[Config(typeof(PortConfig))]
public class KernelLoadBench
{
    private KernelT _k = null!;
    private byte[] _wire = null!;
    private byte[] _graph = null!;
    private KernelT _k2 = null!;
    private MemoryFile _mf = null!;

    [GlobalSetup]
    public void GlobalSetup()
    {
        (_k, _) = KernelBench.Setup();
        _k.Pause();
        var buf = new MemoryStream();
        _k.SaveTo(_k.SupervisorContext(), buf, graphEngine: false);
        _wire = buf.ToArray();
        buf.SetLength(0);
        _k.SaveTo(_k.SupervisorContext(), buf, graphEngine: true);
        _graph = buf.ToArray();
    }

    [GlobalCleanup]
    public void GlobalCleanup() => _k.Unpause();

    // A fresh kernel and MemoryFile for each restore, outside the timing (Go:
    // b.StopTimer).
    [IterationSetup(Targets = [nameof(Wire), nameof(Graph)])]
    public void IterationSetup()
    {
        MemutilPkg.CreateMemFD("kernel-bench-load", 0, out long memfd);
        if (MemoryFile.NewMemoryFile(memfd, new MemoryFileOpts { Accounting = MemoryLocked.NewMemoryLocked() }, out var mf) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("NewMemoryFile failed");
        }
        _mf = mf!;
        _k2 = new KernelT(_k.Platform);
        _k2.SetMemoryFile(_mf);
    }

    [IterationCleanup(Targets = [nameof(Wire), nameof(Graph)])]
    public void IterationCleanup()
    {
        _k2.Timekeeper()!.Destroy();
        _mf.Destroy();
    }

    [Benchmark(Description = "KernelLoad/Wire")]
    public void Wire() => _k2.LoadFrom(_k2.SupervisorContext(), new MemoryStream(_wire), new CalibratedClocks(false));

    [Benchmark(Description = "KernelLoad/Graph")]
    public void Graph() => _k2.LoadFrom(_k2.SupervisorContext(), new MemoryStream(_graph), new CalibratedClocks(false));
}
