// Replays tests/golden/state/offsets.txt (legacy wire engine) and
// graph_offsets.txt (graph engine), which oracle/statefixture/
// offsets_golden_test.go writes: slices that start inside their backing
// arrays and end before them (GoSlice offsets and spare capacity).
//
// C# builds the same graphs, saves them to Go's bytes (or fails with Go's
// error), and loads Go's streams to the slices Go loaded. Loaded graphs
// save back to the same bytes.

using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Gvx.State;
using Gvx.Tests.StateFixture;

namespace Gvx.Tests;

public sealed partial class StateOffsetGoldenTests
{
    private const string Dir = "state";

    private sealed record Case(string Name, byte[]? Stream, string Saved, string Result);

    private static List<Case> Cases(string file) =>
    [
        .. Golden.Lines(Dir, file).Select(line =>
        {
            string[] f = line.Split('\t');
            return new Case(f[0], f[1].Length == 0 ? null : Convert.FromHexString(f[1]), f[2], f[3]);
        }),
    ];

    /// <summary>The C# twins of statefixture.OffsetGraphs.</summary>
    internal static Dictionary<string, Offsets> Built()
    {
        static long[] Ints() => [1, 2, 3, 4, 5, 6];
        var gs = new Dictionary<string, Offsets>();
        {
            var o = new Offsets
            {
                Bytes = new GoSlice<byte>("abcdefgh"u8.ToArray(), 3, 3),
                A = new GoSlice<long>(Ints(), 2, 2),
            };
            gs["tail"] = o;
        }
        {
            long[] s = Ints();
            gs["pair"] = new Offsets { A = new GoSlice<long>(s, 0, 4), B = new GoSlice<long>(s, 2, 4) };
        }
        {
            long[] s = Ints();
            gs["pair-rev"] = new Offsets { A = new GoSlice<long>(s, 3, 3), B = new GoSlice<long>(s, 0, 5) };
        }
        {
            long[] s = Ints();
            gs["same"] = new Offsets { A = new GoSlice<long>(s, 1, 5), C = new GoSlice<long>(s, 1, 2) };
        }
        {
            long[] s = Ints();
            gs["triple"] = new Offsets { A = new GoSlice<long>(s, 1, 5), B = new GoSlice<long>(s, 3, 2), C = new GoSlice<long>(s, 0, 2) };
        }
        {
            Meta[] m = [new() { A = 1, B = ByteString.FromString("x") }, new() { A = 2, B = ByteString.FromString("y") }, new() { A = 3, B = ByteString.FromString("z") }];
            gs["metas"] = new Offsets { Metas = new GoSlice<Meta>(m, 1, 1) };
        }
        return gs;
    }

    /// <summary>statefixture.DumpOffsets.</summary>
    internal static string Dump(Offsets o)
    {
        var ids = new Dictionary<object, int>(ReferenceEqualityComparer.Instance);
        var b = new StringBuilder();
        void Field<T>(string name, GoSlice<T> s, Action<T> elem)
        {
            if (b.Length > 0)
            {
                b.Append(' ');
            }
            b.Append(name).Append('=');
            if (s.Array is null)
            {
                b.Append("nil");
                return;
            }
            if (!ids.TryGetValue(s.Array, out int id))
            {
                id = ids.Count + 1;
                ids[s.Array] = id;
            }
            b.Append(CultureInfo.InvariantCulture, $"{s.Length}/{s.Capacity}@{id}[");
            for (int i = 0; i < s.Length; i++)
            {
                if (i > 0)
                {
                    b.Append(',');
                }
                elem(s.Span[i]);
            }
            b.Append(']');
        }
        void I(long v) => b.Append(v.ToString(CultureInfo.InvariantCulture));
        Field("A", o.A, I);
        Field("B", o.B, I);
        Field("C", o.C, I);
        Field("Bytes", o.Bytes, v => I(v));
        Field("Metas", o.Metas, m => b.Append(CultureInfo.InvariantCulture, $"{{A:{m.A},B:\"{Convert.ToHexStringLower(m.B.Span)}\"}}"));
        return b.ToString();
    }

    [GeneratedRegex("@[0-9a-f]+")]
    private static partial Regex AddrRegex();

    private static (byte[]? Stream, string? Error) Save(Offsets o, bool graph)
    {
        var ms = new MemoryStream();
        try
        {
            if (graph)
            {
                State.State.SaveGraph(ms, o);
            }
            else
            {
                State.State.SaveLegacy(ms, o);
            }
        }
        catch (StateException e)
        {
            Exception inner = e;
            while (inner.InnerException is not null)
            {
                inner = inner.InnerException;
            }
            return (null, AddrRegex().Replace(inner.Message, "@ADDR"));
        }
        return (ms.ToArray(), null);
    }

    private static Offsets Load(byte[] stream)
    {
        var o = new Offsets();
        State.State.Load(new MemoryStream(stream), o, null);
        return o;
    }

    [Theory]
    [InlineData("offsets.txt", false)]
    [InlineData("graph_offsets.txt", true)]
    public void BuiltGraphsSaveToGoBytes(string file, bool graph)
    {
        Dictionary<string, Offsets> built = Built();
        List<Case> cases = Cases(file);
        Assert.Equal(built.Count, cases.Count);
        foreach (Case c in cases)
        {
            Offsets o = built[c.Name];
            Assert.True(Dump(o) == c.Saved, $"{c.Name}: C# graph differs\nwant {c.Saved}\n got {Dump(o)}");
            (byte[]? stream, string? error) = Save(o, graph);
            if (c.Stream is null)
            {
                Assert.True(error == c.Result[1..], $"{c.Name}: want error {c.Result[1..]}\n got {error ?? "none"}");
                continue;
            }
            Assert.True(error is null, $"{c.Name}: {error}");
            Assert.True(stream.AsSpan().SequenceEqual(c.Stream), $"{c.Name}: stream differs\nwant {Convert.ToHexStringLower(c.Stream)}\n got {Convert.ToHexStringLower(stream!)}");
        }
    }

    [Theory]
    [InlineData("offsets.txt", false)]
    [InlineData("graph_offsets.txt", true)]
    public void LoadsGoStreamsAndSavesThemBack(string file, bool graph)
    {
        int n = 0;
        foreach (Case c in Cases(file))
        {
            if (c.Stream is null)
            {
                continue;
            }
            Offsets o = Load(c.Stream);
            Assert.True(Dump(o) == c.Result, $"{c.Name}: loaded graph differs\nwant {c.Result}\n got {Dump(o)}");
            (byte[]? again, string? error) = Save(o, graph);
            Assert.True(error is null, $"{c.Name}: {error}");
            Assert.True(again.AsSpan().SequenceEqual(c.Stream), $"{c.Name}: re-saved stream differs\nwant {Convert.ToHexStringLower(c.Stream)}\n got {Convert.ToHexStringLower(again!)}");
            n++;
        }
        Assert.True(n >= 3);
    }
}
