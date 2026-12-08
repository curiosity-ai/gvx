// Replays the graph-engine golden data of pkg/state (tests/golden/state/
// graph_*), which oracle/statefixture/graph_golden_test.go writes with Go's
// default Save in a binary that registers only the fixture types.
//
// C# loads each Go stream to the graph Go loaded, runs afterLoad in Go's
// order, and saves it back to Go's exact bytes; graphs built in C# save to
// Go's bytes too. The streams start with the schema fingerprint of the
// registered types, so they also prove that the generated Go layouts match.

using System.Text;
using Gvx.State;
using Gvx.State.Pretty;
using Gvx.Tests.StateFixture;

namespace Gvx.Tests;

public sealed class StateGraphGoldenTests
{
    private const string Dir = "state";

    private sealed record GraphCase(string Name, byte[] Stream, string Saved, string Loaded, string Log, bool Deterministic);

    private static List<GraphCase> Graphs() =>
    [
        .. Golden.Lines(Dir, "graph_graphs.txt").Select(line =>
        {
            string[] f = line.Split('\t');
            return new GraphCase(f[0], Convert.FromHexString(f[1]), f[2], f[3], Encoding.Latin1.GetString(Convert.FromHexString(f[4])), f[5] == "1");
        }),
    ];

    private static byte[] Save(Root root)
    {
        var ms = new MemoryStream();
        State.State.SaveGraph(ms, root);
        return ms.ToArray();
    }

    private static (Root Root, string Log) Load(byte[] stream)
    {
        var log = new List<string>();
        var root = new Root();
        State.State.Load(new MemoryStream(stream), root, log);
        return (root, string.Join(",", log));
    }

    [Fact]
    public void LoadsGoGraphsAndSavesThemBack()
    {
        int n = 0;
        foreach (GraphCase g in Graphs())
        {
            (Root root, string log) = Load(g.Stream);
            string dump = StateDump.Of(root);
            Assert.True(dump == g.Loaded, $"{g.Name}: loaded graph differs\nwant {g.Loaded}\n got {dump}");
            Assert.True(log == g.Log, $"{g.Name}: afterLoad order\nwant {g.Log}\n got {log}");
            Assert.True(g.Deterministic, $"{g.Name}: Go's stream depends on heap addresses");
            byte[] again = Save(root);
            Assert.True(again.AsSpan().SequenceEqual(g.Stream), $"{g.Name}: re-saved stream differs\nwant {Convert.ToHexStringLower(g.Stream)}\n got {Convert.ToHexStringLower(again)}");
            n++;
        }
        Assert.True(n >= 16);
    }

    [Fact]
    public void BuiltGraphsSaveToGoBytes()
    {
        Dictionary<string, GraphCase> golden = Graphs().ToDictionary(g => g.Name);
        foreach ((string name, Root root) in StateGraphs.Built())
        {
            GraphCase g = golden[name];
            Assert.True(StateDump.Of(root) == g.Saved, $"{name}: C# graph differs from Go's\nwant {g.Saved}\n got {StateDump.Of(root)}");
            byte[] got = Save(root);
            Assert.True(got.AsSpan().SequenceEqual(g.Stream), $"{name}: stream differs\nwant {Convert.ToHexStringLower(g.Stream)}\n got {Convert.ToHexStringLower(got)}");
        }
    }

    [Fact]
    public void LoadErrorsMatchGo()
    {
        int n = 0;
        foreach (string line in Golden.Lines(Dir, "graph_errors.txt"))
        {
            string[] f = line.Split('\t');
            StateException e = Assert.Throws<StateException>(() => Load(Convert.FromHexString(f[1])));
            string want = f[2].Replace("\\n", "\n", StringComparison.Ordinal);
            Assert.True(e.Root == want, $"{f[0]}: want {want}\n got {e.Root}");
            n++;
        }
        Assert.True(n >= 7);
    }

    [Fact]
    public void LegacyAndGraphStreamsLoadToTheSameGraph()
    {
        Dictionary<string, string> legacy = Golden.Lines(Dir, "graphs.txt").Select(l => l.Split('\t')).ToDictionary(f => f[0], f => f[1]);
        foreach (GraphCase g in Graphs())
        {
            (Root fromLegacy, string _) = Load(Convert.FromHexString(legacy[g.Name]));
            (Root fromGraph, string _) = Load(g.Stream);
            Assert.Equal(StateDump.Of(fromLegacy), StateDump.Of(fromGraph));
            Assert.True(Save(fromLegacy).AsSpan().SequenceEqual(g.Stream), $"{g.Name}: graph save of the legacy load differs");
        }
    }

    [Fact]
    public void GraphSaveReusesItsState()
    {
        // Like Go's pooled graphEncodeState, the encoder keeps its tables
        // between saves; a save of the 200-node graph allocates little.
        (Root root, _) = Load(Graphs().First(g => g.Name == "mid").Stream);
        var ms = new MemoryStream(1 << 20);
        for (int i = 0; i < 3; i++)
        {
            ms.Position = 0;
            State.State.SaveGraph(ms, root);
        }
        long before = GC.GetAllocatedBytesForCurrentThread();
        ms.Position = 0;
        State.State.SaveGraph(ms, root);
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.True(allocated < 2048, $"SaveGraph allocated {allocated} bytes");
    }

    [Fact]
    public void DefaultEngineIsTheGraphEngine()
    {
        Assert.True(State.State.GraphEngineEnabled);
        var ms = new MemoryStream();
        State.State.Save(ms, new Root());
        Assert.Equal(Graphs().First(g => g.Name == "zero").Stream, ms.ToArray());
    }

    private static string Print(byte[] stream, bool html)
    {
        var w = new StringWriter { NewLine = "\n" };
        using var r = new MemoryStream(stream);
        if (html)
        {
            Pretty.PrintHtml(w, r);
        }
        else
        {
            Pretty.PrintText(w, r);
        }
        return w.ToString();
    }

    private static string Want(string file) => Encoding.UTF8.GetString(Golden.Bytes(Dir, file));

    [Fact]
    public void GraphsPrintLikeGo()
    {
        foreach (GraphCase g in Graphs())
        {
            string want = Want($"graph_pretty_{g.Name}.txt");
            string got = Print(g.Stream, html: false);
            Assert.True(want == got, $"{g.Name}: printed graph differs\nwant {want}\n got {got}");
        }
    }

    [Fact]
    public void RegionsPrintLikeGo()
    {
        byte[] regions = Golden.Bytes(Dir, "graph_regions.bin");
        Assert.Equal(Want("graph_pretty_regions.txt"), Print(regions, html: false));
        Assert.Equal(Want("graph_pretty_regions.html"), Print(regions, html: true));
    }
}
