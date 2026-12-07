// C# twin of oracle/bench_statefile_test.go: state file metadata.
using BenchmarkDotNet.Attributes;
using Gvx.State.Statefile;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class StatefileBench
{
    private byte[] _file = [];

    [GlobalSetup]
    public void Setup()
    {
        var ms = new MemoryStream();
        var meta = new Dictionary<string, string> { ["compression"] = "none", ["container"] = "abc123", ["kernel"] = "4.4.0" };
        Statefile.NewWriter(ms, StateBenchData.Key, meta).Dispose();
        _file = ms.ToArray();
    }

    [Benchmark(Description = "StatefileMetadata")]
    public int Metadata()
    {
        Dictionary<string, string>? m = Statefile.Metadata(new MemoryStream(_file, writable: false), StateBenchData.Key);
        if (m is null || m.Count != 4)
        {
            throw new InvalidOperationException("bad metadata");
        }
        return m.Count;
    }
}
