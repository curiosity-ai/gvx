// C# twin of oracle/bench_state_test.go: save and load the "mid" golden
// graph of pkg/state (200 nodes) with the legacy wire engine.
using BenchmarkDotNet.Attributes;
using Gvx.Tests.StateFixture;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class StateBench
{
    private byte[] _stream = [];
    private Root _root = null!;
    private readonly MemoryStream _out = new(1 << 20);

    [GlobalSetup]
    public void Setup()
    {
        string line = File.ReadLines(Data.Golden("state", "graphs.txt")).Single(l => l.StartsWith("mid\t", StringComparison.Ordinal));
        _stream = Convert.FromHexString(line.Split('\t')[1]);
        _root = new Root();
        State.State.Load(new MemoryStream(_stream), _root);
    }

    [Benchmark(Description = "StateSave")]
    public void Save()
    {
        _out.Position = 0;
        State.State.Save(_out, _root);
    }

    [Benchmark(Description = "StateLoad")]
    public Root Load()
    {
        var root = new Root();
        State.State.Load(new MemoryStream(_stream, writable: false), root);
        return root;
    }
}
