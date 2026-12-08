// Port of pkg/state/graph_print_unsafe.go: prints a graph-engine stream by
// decoding it without callbacks and printing every object with its Go
// field names.

using System.Text;

namespace Gvx.State;

/// <summary>Prints decoded graph objects (graph_print_unsafe.go's printer).</summary>
public sealed class GraphPrinter
{
    private TextWriter _w;
    private readonly GraphDecoder _ds;
    private readonly int _graph;
    private readonly bool _html;
    private readonly Dictionary<object, int> _top = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<object, int> _maps = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<GoType, int> _zeroObjs = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<object, (object Parent, Step[] Path)> _owners = new(ReferenceEqualityComparer.Instance);

    private GraphPrinter(TextWriter w, GraphDecoder ds, int graph, bool html)
    {
        _w = w;
        _ds = ds;
        _graph = graph;
        _html = html;
    }

    /// <summary>
    /// Prints one graph-engine object graph from data, as text or HTML
    /// (state.PrintGraph). Only a binary with the saving binary's types can
    /// print it.
    /// </summary>
    public static void PrintGraph(TextWriter w, byte[] data, ulong graph, bool asHtml)
    {
        try
        {
            Print(w, data, (int)graph, asHtml);
        }
        catch (StateException)
        {
            throw;
        }
        catch (Exception ex) when (ex is not (InsufficientExecutionStackException or OutOfMemoryException))
        {
            throw new StateException(ex.Message, ex);
        }
    }

    private static void Print(TextWriter w, byte[] data, int graph, bool asHtml)
    {
        var ds = new GraphDecoder(new DecBuf(data, 0, data.Length), null) { NoCallbacks = true };
        DecBuf d = ds.In;
        ds.ReadPreamble(null, quiet: true);
        ds.ReadTypes();
        int pos = d.Pos;
        d.Count(1);
        if ((d.Byte() & ~ObjKind.Inexact) != ObjKind.Value)
        {
            State.Failf("invalid root object");
        }
        GoType rootType = ds.TypeAt(d.Uvarint());
        if (rootType.Size > 1UL << 30)
        {
            State.Failf($"root object {rootType} ({rootType.Size} bytes) exceeds limit");
        }
        d.Pos = pos;
        if (rootType.State?.RootCodec is not { } rootCodec)
        {
            State.Failf($"root object {rootType} has no C# type");
            return;
        }
        object root = rootCodec.Create(0);
        ds.ReadObjects(root, rootType);
        ds.ReadTargets();
        ds.DecodeObjects();
        if (d.Pos != d.End)
        {
            State.Failf($"{d.End - d.Pos} bytes of trailing data");
        }

        var p = new GraphPrinter(w, ds, graph, asHtml);
        p.Index(root, rootCodec);
        for (int i = 0; i < ds.NObjs; i++)
        {
            ref DecObject o = ref ds.Objs[i];
            string name = p.ObjName(i);
            if (asHtml)
            {
                w.Write($"<a name=\"{name}\"></a>");
            }
            w.Write($"{name} = ");
            if (o.Kind == ObjKind.Map && o.MapType is null)
            {
                w.Write("map(unreferenced)");
            }
            else if (o.Base is null || o.Codec is null)
            {
                w.Write("(" + (o.Exact ?? o.Ti) + ")");
            }
            else
            {
                o.Codec.Print(p, o.Base);
            }
            w.Write("\n");
        }
    }

    private void Index(object root, ObjectCodec rootCodec)
    {
        for (int i = 0; i < _ds.NObjs; i++)
        {
            ref DecObject o = ref _ds.Objs[i];
            if (o.Base is null)
            {
                continue;
            }
            if (o.Kind == ObjKind.Map)
            {
                _maps[o.Base] = i;
                continue;
            }
            if (o.Size == 0)
            {
                GoType ti = o.Exact ?? o.Ti!;
                _zeroObjs.TryAdd(ti, i);
                continue;
            }
            _top.TryAdd(o.Base, i);
        }
        new Walker(_owners).Run(root, rootCodec);
    }

    private string ObjName(int i) => $"g{_graph}r{i}";

    private string Link(int i, string s) => _html ? $"<a href=\"#{ObjName(i)}\">{HtmlEscape(s)}</a>" : s;

    private string TextOf(string s) => _html ? HtmlEscape(s) : s;

    private static string HtmlEscape(string s) =>
        s.Replace("&", "&amp;", StringComparison.Ordinal).Replace("'", "&#39;", StringComparison.Ordinal)
            .Replace("<", "&lt;", StringComparison.Ordinal).Replace(">", "&gt;", StringComparison.Ordinal)
            .Replace("\"", "&#34;", StringComparison.Ordinal);

    private static string Indent(int depth) => new('\t', depth);

    /// <summary>Writes raw output.</summary>
    internal void Write(string s) => _w.Write(s);

    /// <summary>Writes text, escaped in HTML mode.</summary>
    internal void Text(string s) => _w.Write(TextOf(s));

    /// <summary>The (object, offset) of a C# object, or (-1, 0).</summary>
    private (int Obj, ulong Off) Locate(object inst)
    {
        if (_top.TryGetValue(inst, out int i))
        {
            return (i, 0);
        }
        if (!_owners.TryGetValue(inst, out (object Parent, Step[] Path) owner))
        {
            return (-1, 0);
        }
        ulong off;
        if (owner.Parent is System.Array arr)
        {
            GoType elem = StateRegistry.ByClrType(inst.GetType())!.GoType;
            off = owner.Path[0].Order * elem.Size;
            return _top.TryGetValue(arr, out int ai) ? (ai, off) : (-1, 0);
        }
        GoType pt = StateRegistry.ByClrType(owner.Parent.GetType())!.GoType;
        off = GraphEncoder.OffsetOf(pt, owner.Path);
        (int po, ulong poff) = Locate(owner.Parent);
        return po < 0 ? (-1, 0) : (po, poff + off);
    }

    /// <summary>A reference to inst, a value of Go type t (ref).</summary>
    internal string Ref(object inst, GoType t)
    {
        (int obj, ulong off) = Locate(inst);
        if (obj < 0)
        {
            if (t.Size == 0)
            {
                return _zeroObjs.TryGetValue(t, out int z) ? Link(z, ObjName(z)) : TextOf($"&{t}{{}}");
            }
            return TextOf($"(*{t})(unknown)");
        }
        if (off == 0)
        {
            return Link(obj, ObjName(obj));
        }
        return Link(obj, $"(*{t})({ObjName(obj)}+{off})");
    }

    /// <summary>A reference to the backing array of a slice of elem.</summary>
    internal string SliceRef(System.Array arr, GoType elem)
    {
        if (arr.Length == 0 || elem.Size == 0)
        {
            return _zeroObjs.TryGetValue(elem, out int z) ? Link(z, ObjName(z)) : TextOf($"&{elem}{{}}");
        }
        return _top.TryGetValue(arr, out int i) ? Link(i, ObjName(i)) : TextOf($"(*{elem})(unknown)");
    }

    /// <summary>A reference to a map object.</summary>
    internal string MapRef(object m) => _maps.TryGetValue(m, out int i) ? Link(i, ObjName(i)) : TextOf("map(unknown)");

    /// <summary>Prints a field (called by generated code).</summary>
    public void Field<T>(int depth, string name, T value, Codec<T> codec)
    {
        _w.Write($"{Indent(depth + 1)}{name}: ");
        codec.GraphPrint(this, value, depth + 1);
        _w.Write(",\n");
    }

    /// <summary>Prints a field the port cannot print by its Go type: nil, or "(not printed)".</summary>
    public void FieldOpaque(int depth, string name, bool isNil)
    {
        _w.Write($"{Indent(depth + 1)}{name}: {(isNil ? "nil" : "(not printed)")},\n");
    }

    /// <summary>Prints a savable class value.</summary>
    internal void Struct<T>(T value, ClassStateType<T> type, int depth) where T : class, IStateClass<T>
    {
        if (type.GoType.Fields.Length == 0)
        {
            _w.Write("struct{}");
            return;
        }
        _w.Write(TextOf(type.GoType.TypeString) + "{\n");
        type.PrintFields(value, this, depth);
        _w.Write(Indent(depth) + "}");
    }

    /// <summary>Prints a savable struct value.</summary>
    internal void ValueStruct<T>(T value, StructStateType<T> type, int depth) where T : struct, IStateStruct<T>
    {
        if (type.GoType.Fields.Length == 0)
        {
            _w.Write("struct{}");
            return;
        }
        _w.Write(TextOf(type.GoType.TypeString) + "{\n");
        type.PrintFields(ref value, this, depth);
        _w.Write(Indent(depth) + "}");
    }

    /// <summary>Prints an interface value.</summary>
    internal void Interface(object? value, int depth)
    {
        if (value is null)
        {
            _w.Write("interface(nil)");
            return;
        }
        StateType st = StateRegistry.ByClrType(value.GetType())!;
        _w.Write(TextOf($"interface({st.BoxedGoType}){{"));
        st.GraphPrintBoxed(this, value, depth);
        _w.Write("}");
    }

    /// <summary>Prints an array value.</summary>
    internal void Array<T>(T[] arr, Codec<T> elem, int depth)
    {
        if (arr is byte[] bytes)
        {
            _w.Write(Convert.ToHexStringLower(bytes));
            return;
        }
        _w.Write("[");
        for (int i = 0; i < arr.Length; i++)
        {
            if (i > 0)
            {
                _w.Write(", ");
            }
            elem.GraphPrint(this, arr[i], depth);
        }
        _w.Write("]");
    }

    /// <summary>Prints a map's entries, sorted by their text (mapValue).</summary>
    internal void Map<TKey, TValue>(Dictionary<TKey, TValue> m, Codec<TKey> key, Codec<TValue> value, int depth)
        where TKey : notnull
    {
        var type = GoType.MapOf(key.GoType, value.GoType);
        _w.Write(TextOf(type.TypeString) + "{\n");
        var entries = new List<(string Key, string Val)>(m.Count);
        TextWriter saved = _w;
        foreach (KeyValuePair<TKey, TValue> kv in m)
        {
            var kb = new StringWriter();
            _w = kb;
            key.GraphPrint(this, kv.Key, depth + 1);
            var vb = new StringWriter();
            _w = vb;
            value.GraphPrint(this, kv.Value, depth + 1);
            entries.Add((kb.ToString(), vb.ToString()));
        }
        _w = saved;
        entries.Sort(static (a, b) =>
        {
            int c = CompareBytes(a.Key, b.Key);
            return c != 0 ? c : CompareBytes(a.Val, b.Val);
        });
        string indent = Indent(depth + 1);
        foreach ((string k, string v) in entries)
        {
            _w.Write($"{indent}{k}: {v},\n");
        }
        _w.Write(Indent(depth) + "}");
    }

    /// <summary>Compares strings by their UTF-8 bytes, as Go does.</summary>
    private static int CompareBytes(string a, string b) =>
        Encoding.UTF8.GetBytes(a).AsSpan().SequenceCompareTo(Encoding.UTF8.GetBytes(b));
}
