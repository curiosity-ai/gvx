// Replays tests/golden/state (pkg/state, legacy wire engine) with the C#
// twins of oracle/statefixture in StateFixture.cs.
//
// For every graph Go saved: C# loads the stream to the graph Go loaded
// (compared through the identity-aware dump of stateDump in
// oracle/golden_state.go), runs afterLoad in Go's order, and saves the
// loaded graph back to Go's exact bytes. Graphs built directly in C# also
// save to Go's bytes.

using System.Globalization;
using System.Numerics;
using System.Text;
using Gvx.State;
using Gvx.Tests.StateFixture;

namespace Gvx.Tests;

public sealed class StateGoldenTests
{
    private const string Dir = "state";

    private sealed record GraphCase(string Name, byte[] Stream, string Saved, string Loaded, string Log);

    private static List<GraphCase> Graphs() =>
    [
        .. Golden.Lines(Dir, "graphs.txt").Select(line =>
        {
            string[] f = line.Split('\t');
            return new GraphCase(f[0], Convert.FromHexString(f[1]), f[2], f[3], Encoding.Latin1.GetString(Convert.FromHexString(f[4])));
        }),
    ];

    private static byte[] Save(Root root)
    {
        var ms = new MemoryStream();
        State.State.SaveLegacy(ms, root);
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
            byte[] again = Save(root);
            Assert.True(again.AsSpan().SequenceEqual(g.Stream), $"{g.Name}: re-saved stream differs\nwant {Convert.ToHexStringLower(g.Stream)}\n got {Convert.ToHexStringLower(again)}");
            n++;
        }
        Assert.True(n >= 14);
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
        foreach (string line in Golden.Lines(Dir, "errors.txt"))
        {
            string[] f = line.Split('\t');
            StateException e = Assert.Throws<StateException>(() => Load(Convert.FromHexString(f[1])));
            string want = f[2].Replace("\\n", "\n", StringComparison.Ordinal);
            Assert.True(e.Root == want, $"{f[0]}: want {want}\n got {e.Root}");
            n++;
        }
        Assert.True(n >= 12);
    }

    [Fact]
    public void ZeroValueFieldsMustBeZero()
    {
        var root = new Root { A = new Node { Leaf = new Leaf { ZeroInt = 3 } } };
        StateException e = Assert.Throws<StateException>(() => Save(root));
        Assert.Equal("ZeroInt is 3, expected zero", e.Root);
    }

    [Fact]
    public void HeadersFollowGo()
    {
        var ms = new MemoryStream();
        var w = new State.Wire.Writer(ms);
        State.State.WriteHeader(w, 5, true);
        State.State.WriteHeader(w, 7, false);
        Assert.Throws<StateException>(() => State.State.WriteHeader(w, 1UL << 63, false));
        ms.Position = 0;
        var r = new State.Wire.Reader(ms);
        Assert.Equal(new Header(5, true, false), State.State.ReadHeaderMode(r));
        Assert.Equal((7UL, false), State.State.ReadHeader(r));
        Assert.Throws<EndOfStreamException>(() => State.State.ReadHeader(r));

        // A graph-engine header whose data is missing.
        var g = new MemoryStream();
        State.Wire.Wire.SaveUint(new State.Wire.Writer(g), 3 | 1UL << 63 | 1UL << 62);
        g.Position = 0;
        Assert.Equal(new Header(3, true, true), State.State.ReadHeaderMode(new State.Wire.Reader(g)));
        Assert.Equal("EOF", Assert.Throws<StateException>(() => Load(g.ToArray())).Root);
    }
}

/// <summary>The fixture graphs built in C#.</summary>
internal static class StateGraphs
{
    public static Leaf NewLeaf(string s) => new()
    {
        Int = -1, I8 = sbyte.MinValue, I16 = short.MaxValue, I32 = int.MinValue, I64 = long.MaxValue,
        U = ulong.MaxValue, U8 = 255, U16 = 1, U32 = uint.MaxValue, U64 = 1UL << 40, Uptr = 0xdead,
        F32 = float.NegativeInfinity, F64 = -0.0, B = true, S = ByteString.FromString(s), C128 = new Complex(1.5, -2),
    };

    public static Node NewNode(string name) => new() { Name = ByteString.FromString(name) };

    /// <summary>The C# construction of some graphs of Graphs in oracle/statefixture/graphs.go.</summary>
    public static Dictionary<string, Root> Built()
    {
        var g = new Dictionary<string, Root> { ["zero"] = new Root() };
        {
            Node a = NewNode("a"), b = NewNode("b");
            b.Next = a;
            a.Next = b;
            g["cycle"] = new Root { A = a, B = b, Nodes = [b, null, a, b] };
        }
        {
            Leaf l = NewLeaf("shared");
            Node a = NewNode("a");
            a.Leaf = l;
            a.WaitLeaf = l;
            Node b = NewNode("b");
            b.Leaf = l;
            b.Kids = [a];
            g["shared"] = new Root { A = a, B = b };
        }
        {
            Node a = NewNode("a");
            a.Inner.X = 7;
            a.Inner.Self = a.Inner;
            g["interior-first"] = new Root { First = a.Inner, A = a };
        }
        {
            Node a = NewNode("a"), b = NewNode("b");
            a.InnerPtr = b.Inner;
            b.InnerPtr = a.Inner;
            b.Inner.Self = a.Inner;
            a.Next = b;
            g["interior-later"] = new Root { A = a };
        }
        {
            Node a = NewNode("a"), b = NewNode("b");
            b.InnerPtr = a.Inner;
            b.Next = a;
            g["interior-two"] = new Root { First = b.Inner, B = b, A = a };
        }
        {
            long[] shared = [1, 2, 3];
            Node a = NewNode("a");
            a.Vals = [];
            a.Kids = [];
            Node b = NewNode("b");
            b.Vals = [0, 0];
            Leaf[] leaves = [new Leaf { S = ByteString.FromString("l0") }, new Leaf { S = ByteString.FromString("l1"), Int = 4 }];
            a.Leaf = leaves[1];
            g["slices"] = new Root
            {
                Shared = shared, Alias = shared, Bytes = "hello"u8.ToArray(), A = a, B = b, Leaves = leaves, Nodes = [],
            };
        }
        {
            Leaf l = NewLeaf("i");
            Node a = NewNode("a");
            a.Any = l;
            a.Shape = new Square { Side = 3 };
            Node b = NewNode("b");
            b.Any = a;
            b.Shape = new Circle { R = 2 };
            g["iface"] = new Root
            {
                A = a, B = b,
                Iface =
                [
                    l, new Circle { R = 5 }, new Square { Side = 6 }, new GoInt(5), ByteString.FromString("str"), null,
                    -7L, (byte)9, 1.5, true, l, new Circle(), 0u, new GoInt(0),
                ],
            };
        }
        {
            // Go's empty structs share one address, like these two instances.
            Node a = NewNode("a");
            a.Empty = new Empty();
            g["empty"] = new Root { Empty1 = new Empty(), Empty2 = new Empty(), A = a };
        }
        {
            Node a = NewNode("a");
            a.Arr = [1, 0, 3];
            a.Pts = [new Meta { A = 1 }, new Meta { B = ByteString.FromString("p") }];
            Node b = NewNode("b");
            b.Meta = new Meta { A = 9, B = ByteString.FromString("m") };
            g["arrays"] = new Root { A = a, B = b };
        }
        {
            Leaf l1 = NewLeaf("w1"), l2 = NewLeaf("w2");
            Node a = NewNode("a");
            a.WaitLeaf = l1;
            a.Leaf = l2;
            a.Items = ["x", "y"];
            Node b = NewNode("b");
            b.WaitLeaf = l2;
            b.Next = a;
            b.Items = ["z"];
            var w1 = new WaitNode { Name = ByteString.FromString("w1"), Other = new WaitNode { Name = ByteString.FromString("w2") } };
            g["hooks"] = new Root { A = b, B = a, W1 = w1 };
        }
        {
            var x = new Extra
            {
                Arr = [new Leaf { S = ByteString.FromString("e0") }, new Leaf { S = ByteString.FromString("e1"), Int = 2 }, new Leaf { S = ByteString.FromString("e2") }],
                Shapes = [new Circle { R = 1 }, new Square { Side = 2 }, null],
                ByName = new() { [ByteString.FromString("c")] = new Circle { R = 3 } },
                Grid = [new Circle { R = 4 }, new Circle { R = 0 }],
                Pods = [new Circle { R = 5 }, new Circle { R = -6 }],
                Ints = [-1, 0, 1L << 40],
                U16 = [1, 65535],
            };
            x.Sq.Side = 9;
            x.P = x.Arr[1];
            x.Q = x.Sq;
            g["extra"] = new Root { X = x };
        }
        {
            Node a = NewNode("a");
            a.Inner.X = 3;
            Node b = NewNode("b");
            b.Next = a;
            g["spliced"] = new Root { First = a.Inner, B = b };
        }
        {
            // Map keys that are arrays (wireguard's peerSet.seq), in the order of Go's smallest stream.
            var keys = new Dictionary<byte[], ulong> { [new byte[4]] = 0, [[255, 0, 0, 9]] = 1UL << 40, [[1, 2, 3, 4]] = 7 };
            g["arraykeys"] = new Root { X = new Extra { Keys = keys } };
        }
        {
            // A pointer into an array field of objects (veth's endpoints).
            var x = new Extra();
            x.Two[1].S = ByteString.FromString("t1");
            x.TwoP = x.Two[1];
            g["inlinearray"] = new Root { X = x };
        }
        return g;
    }

}

/// <summary>The dump grammar of Dump in oracle/statefixture/graphs.go, for the fixture types.</summary>
internal sealed class StateDump
{
    private readonly StringBuilder _b = new();
    private readonly Dictionary<object, int> _ids;

    private StateDump(Dictionary<object, int> ids) => _ids = ids;

    public static string Of(Root root)
    {
        var d = new StateDump(new Dictionary<object, int>(ReferenceEqualityComparer.Instance));
        d.Class(root);
        return d._b.ToString();
    }

    private bool Identity(object o)
    {
        // Go's zero-sized structs share one address per type.
        if (o is Empty)
        {
            o = typeof(Empty);
        }
        if (_ids.TryGetValue(o, out int id))
        {
            _b.Append('@').Append(id);
            return false;
        }
        id = _ids.Count + 1;
        _ids[o] = id;
        _b.Append('#').Append(id);
        return true;
    }

    private void Str(ByteString s) => _b.Append('"').Append(Convert.ToHexStringLower(s.Span)).Append('"');

    private void I(long v) => _b.Append(v.ToString(CultureInfo.InvariantCulture));

    private void U(ulong v) => _b.Append(v.ToString(CultureInfo.InvariantCulture));

    private void F32(float v) => _b.Append('f').Append(BitConverter.SingleToUInt32Bits(v).ToString("x8", CultureInfo.InvariantCulture));

    private void F64(double v) => _b.Append('d').Append(BitConverter.DoubleToUInt64Bits(v).ToString("x16", CultureInfo.InvariantCulture));

    private void Bool(bool v) => _b.Append(v ? "true" : "false");

    private void Fields(params (string Name, Action Value)[] fields)
    {
        _b.Append('{');
        for (int i = 0; i < fields.Length; i++)
        {
            if (i > 0)
            {
                _b.Append(',');
            }
            _b.Append(fields[i].Name).Append(':');
            fields[i].Value();
        }
        _b.Append('}');
    }

    private void Slice<T>(T[]? a, Action<T> elem)
    {
        if (a is null)
        {
            _b.Append("nil");
            return;
        }
        if (Identity(a))
        {
            Elems(a, elem);
        }
    }

    private void Elems<T>(T[] a, Action<T> elem)
    {
        _b.Append('[');
        for (int i = 0; i < a.Length; i++)
        {
            if (i > 0)
            {
                _b.Append(',');
            }
            elem(a[i]);
        }
        _b.Append(']');
    }

    private void Map<TK, TV>(Dictionary<TK, TV>? m, Action<StateDump, TK> key, Action<StateDump, TV> value) where TK : notnull
    {
        if (m is null)
        {
            _b.Append("nil");
            return;
        }
        if (!Identity(m))
        {
            return;
        }
        var items = new List<(string K, string V)>();
        foreach ((TK k, TV v) in m)
        {
            var sub = new StateDump(_ids);
            key(sub, k);
            string ks = sub._b.ToString();
            sub._b.Clear();
            value(sub, v);
            items.Add((ks, sub._b.ToString()));
        }
        items.Sort((x, y) => string.CompareOrdinal(x.K, y.K));
        _b.Append('{').AppendJoin(',', items.Select(e => e.K + "=" + e.V)).Append('}');
    }

    private void Meta(Meta m) => Fields(("A", () => U(m.A)), ("B", () => Str(m.B)));

    private void Any(object? o)
    {
        switch (o)
        {
            case null:
                _b.Append("nil");
                break;
            case Leaf l:
                _b.Append("(*statefixture.Leaf)");
                Class(l);
                break;
            case Node n:
                _b.Append("(*statefixture.Node)");
                Class(n);
                break;
            case Square s:
                _b.Append("(*statefixture.Square)");
                Class(s);
                break;
            case Circle c:
                _b.Append("(statefixture.Circle)");
                Fields(("R", () => I(c.R)));
                break;
            case GoInt v:
                _b.Append("(int)");
                I(v.Value);
                break;
            case long v:
                _b.Append("(int64)");
                I(v);
                break;
            case byte v:
                _b.Append("(uint8)");
                U(v);
                break;
            case uint v:
                _b.Append("(uint32)");
                U(v);
                break;
            case double v:
                _b.Append("(float64)");
                F64(v);
                break;
            case bool v:
                _b.Append("(bool)");
                Bool(v);
                break;
            case ByteString v:
                _b.Append("(string)");
                Str(v);
                break;
            default:
                throw new InvalidOperationException($"no dump for {o.GetType()}");
        }
    }

    private void Class(object? o)
    {
        if (o is null)
        {
            _b.Append("nil");
            return;
        }
        if (!Identity(o))
        {
            return;
        }
        switch (o)
        {
            case Root r:
                Fields(
                    ("First", () => Class(r.First)), ("A", () => Class(r.A)), ("B", () => Class(r.B)),
                    ("Nodes", () => Slice(r.Nodes, Class)), ("Bytes", () => Slice(r.Bytes, v => U(v))),
                    ("Leaves", () => Slice(r.Leaves, Class)), ("Shared", () => Slice(r.Shared, I)),
                    ("Alias", () => Slice(r.Alias, I)), ("Empty1", () => Class(r.Empty1)), ("Empty2", () => Class(r.Empty2)),
                    ("Maps", () => Map(r.Maps, (d, k) => d.Str(k), (d, v) => d.I(v))),
                    ("Maps2", () => Map(r.Maps2, (d, k) => d.Str(k), (d, v) => d.I(v))),
                    ("Iface", () => Slice(r.Iface, Any)), ("W1", () => Class(r.W1)), ("X", () => Class(r.X)));
                break;
            case Node n:
                Fields(
                    ("Meta", () => Meta(n.Meta)), ("Name", () => Str(n.Name)), ("Next", () => Class(n.Next)),
                    ("Leaf", () => Class(n.Leaf)), ("Kids", () => Slice(n.Kids, Class)), ("Vals", () => Slice(n.Vals, I)),
                    ("Arr", () => Elems(n.Arr, v => U(v))), ("Pts", () => Elems(n.Pts, Meta)),
                    ("Inner", () => Class(n.Inner)), ("InnerPtr", () => Class(n.InnerPtr)), ("Any", () => Any(n.Any)),
                    ("Shape", () => Any(n.Shape)), ("M", () => Map(n.M, (d, k) => d.Str(k), (d, v) => d.I(v))),
                    ("MP", () => Map(n.MP, (d, k) => d.U(k), (d, v) => d.Class(v))), ("Hidden", () => I(n.Hidden)),
                    ("WaitLeaf", () => Class(n.WaitLeaf)), ("Empty", () => Class(n.Empty)),
                    ("items", () => Slice(n.Items, s => Str(ByteString.FromString(s)))), ("Ready", () => Bool(n.Ready)));
                break;
            case Leaf l:
                Fields(
                    ("Int", () => I(l.Int)), ("I8", () => I(l.I8)), ("I16", () => I(l.I16)), ("I32", () => I(l.I32)),
                    ("I64", () => I(l.I64)), ("U", () => U(l.U)), ("U8", () => U(l.U8)), ("U16", () => U(l.U16)),
                    ("U32", () => U(l.U32)), ("U64", () => U(l.U64)), ("Uptr", () => U(l.Uptr)), ("F32", () => F32(l.F32)),
                    ("F64", () => F64(l.F64)), ("B", () => Bool(l.B)), ("S", () => Str(l.S)),
                    ("C128", () => _b.Append('c').Append(BitConverter.DoubleToUInt64Bits(l.C128.Real).ToString("x16", CultureInfo.InvariantCulture))
                        .Append(',').Append(BitConverter.DoubleToUInt64Bits(l.C128.Imaginary).ToString("x16", CultureInfo.InvariantCulture))),
                    ("Ready", () => Bool(l.Ready)), ("ZeroInt", () => I(l.ZeroInt)));
                break;
            case Inner i:
                Fields(("X", () => I(i.X)), ("Self", () => Class(i.Self)));
                break;
            case Square s:
                Fields(("Side", () => I(s.Side)));
                break;
            case Empty:
                Fields();
                break;
            case Extra x:
                Fields(
                    ("P", () => Class(x.P)), ("Arr", () => Slice(x.Arr, Class)), ("Shapes", () => Slice(x.Shapes, Any)),
                    ("ByName", () => Map(x.ByName, (d, k) => d.Str(k), (d, v) => d.Any(v))),
                    ("Grid", () => Elems(x.Grid, c => Fields(("R", () => I(c.R))))),
                    ("Pods", () => Slice(x.Pods, c => Fields(("R", () => I(c.R))))),
                    ("Ints", () => Slice(x.Ints, I)), ("U16", () => Slice(x.U16, v => U(v))),
                    ("Q", () => Class(x.Q)), ("Sq", () => Class(x.Sq)),
                    ("Keys", () => Map(x.Keys, (d, k) => d.Elems(k, v => d.U(v)), (d, v) => d.U(v))),
                    ("TwoP", () => Class(x.TwoP)), ("Two", () => Elems(x.Two, Class)));
                break;
            case WaitNode w:
                Fields(("Name", () => Str(w.Name)), ("Other", () => Class(w.Other)));
                break;
            default:
                throw new InvalidOperationException($"no dump for {o.GetType()}");
        }
    }
}
