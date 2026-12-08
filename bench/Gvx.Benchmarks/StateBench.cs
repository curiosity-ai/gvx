// C# twin of oracle/bench_state_test.go: save and load the "mid" golden
// graph of pkg/state (200 nodes) with the legacy wire engine (StateSave,
// StateLoad) and the graph engine (StateGraphSave, StateGraphLoad).
using BenchmarkDotNet.Attributes;
using Gvx.Tests.StateFixture;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class StateBench
{
    private byte[] _stream = [];
    private byte[] _graphStream = [];
    private Root _root = null!;
    private readonly MemoryStream _out = new(1 << 20);

    private static byte[] Mid(string file)
    {
        string line = File.ReadLines(Data.Golden("state", file)).Single(l => l.StartsWith("mid\t", StringComparison.Ordinal));
        return Convert.FromHexString(line.Split('\t')[1]);
    }

    [GlobalSetup]
    public void Setup()
    {
        _stream = Mid("graphs.txt");
        _graphStream = Mid("graph_graphs.txt");
        _root = new Root();
        State.State.Load(new MemoryStream(_stream), _root);
    }

    [Benchmark(Description = "StateSave")]
    public void Save()
    {
        _out.Position = 0;
        State.State.SaveLegacy(_out, _root);
    }

    [Benchmark(Description = "StateLoad")]
    public Root Load()
    {
        var root = new Root();
        State.State.Load(new MemoryStream(_stream, writable: false), root);
        return root;
    }

    [Benchmark(Description = "StateGraphSave")]
    public void GraphSave()
    {
        _out.Position = 0;
        State.State.SaveGraph(_out, _root);
    }

    [Benchmark(Description = "StateGraphLoad")]
    public Root GraphLoad()
    {
        var root = new Root();
        State.State.Load(new MemoryStream(_graphStream, writable: false), root);
        return root;
    }
}
