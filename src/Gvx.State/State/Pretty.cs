// Port of pkg/state/pretty/pretty.go: a pretty-printer for state streams.
//
// Legacy wire-engine graphs, graph-engine graphs (GraphPrinter), and raw
// data regions print as in Go.

using System.Globalization;
using System.Text;
using Gvx.State.Wire;
using WArray = Gvx.State.Wire.Array;
using WString = Gvx.State.Wire.String;
using WType = Gvx.State.Wire.Type;

namespace Gvx.State.Pretty;

/// <summary>Package functions of pkg/state/pretty.</summary>
public static class Pretty
{
    /// <summary>Reads the stream and prints it as text (PrintText).</summary>
    public static void PrintText(TextWriter w, Stream r) => new Printer(false).PrintStream(w, r);

    /// <summary>Reads the stream and prints it as HTML (PrintHTML).</summary>
    public static void PrintHtml(TextWriter w, Stream r) => new Printer(true).PrintStream(w, r);
}

internal sealed class Printer(bool html)
{
    private readonly Dictionary<string, WType> _typeSpecs = new(StringComparer.Ordinal);

    private string Escape(string s) => html ? HtmlEscape(s) : s;

    /// <summary>html.EscapeString.</summary>
    private static string HtmlEscape(string s) =>
        s.Replace("&", "&amp;", StringComparison.Ordinal).Replace("'", "&#39;", StringComparison.Ordinal)
            .Replace("<", "&lt;", StringComparison.Ordinal).Replace(">", "&gt;", StringComparison.Ordinal)
            .Replace("\"", "&#34;", StringComparison.Ordinal);

    private static string Str(ByteString s) => Encoding.UTF8.GetString(s.Span);

    private string FormatRef(Ref x, ulong graph)
    {
        string baseRef = $"g{graph}r{x.Root}";
        string fullRef = baseRef;
        if (x.Dots.Length > 0)
        {
            (string typ, _) = FormatType(x.Type, graph);
            var b = new StringBuilder();
            b.Append("(*").Append(typ).Append(")(").Append(baseRef).Append(')');
            foreach (IDot d in x.Dots)
            {
                switch (d)
                {
                    case FieldName f:
                        b.Append('.').Append(Escape(Str(f.Value)));
                        break;
                    case Wire.Index i:
                        b.Append('[').Append(i.Value).Append(']');
                        break;
                }
            }
            fullRef = b.ToString();
        }
        return html ? $"<a href=\"#{baseRef}\">{fullRef}</a>" : fullRef;
    }

    private (string Text, bool NonZero) FormatType(ITypeSpec? t, ulong graph)
    {
        switch (t)
        {
            case TypeID x:
            {
                string tag = $"g{graph}t{x.Value}";
                string desc = tag + (_typeSpecs.TryGetValue(tag, out WType? spec) ? "=" + Escape(Str(spec.Name)) : "!missing-type-spec");
                return (html ? $"<a href=\"#{tag}\">{desc}</a>" : desc, true);
            }
            case TypeSpecNil:
                return ("", false);
            case TypeSpecPointer x:
                return ($"(*{FormatType(x.Type, graph).Text})", true);
            case TypeSpecArray x:
                return ($"[{x.Count}]({FormatType(x.Type, graph).Text})", true);
            case TypeSpecSlice x:
                return ($"([]{FormatType(x.Type, graph).Text})", true);
            case TypeSpecMap x:
                return ($"(map[{FormatType(x.Key, graph).Text}]{FormatType(x.Value, graph).Text})", true);
            default:
                throw new InvalidOperationException($"unreachable: unknown type {t?.GetType().Name}");
        }
    }

    /// <summary>fmt's %f.</summary>
    private static string F(double v)
    {
        if (double.IsNaN(v))
        {
            return "NaN";
        }
        if (double.IsInfinity(v))
        {
            return v > 0 ? "+Inf" : "-Inf";
        }
        return v.ToString("F6", CultureInfo.InvariantCulture);
    }

    private (string Text, bool NonZero) Format(ulong graph, int depth, IObject encoded)
    {
        switch (encoded)
        {
            case Nil:
                return ("nil", false);
            case WString x:
                return (Escape(GoText.Quote(x.Value.Span)), !x.Value.IsEmpty);
            case Complex64 x:
                return ($"{F(x.Real)}+{F(x.Imag)}i", x.Real != 0 || x.Imag != 0);
            case Complex128 x:
                return ($"{F(x.Real)}+{F(x.Imag)}i", x.Real != 0 || x.Imag != 0);
            case Slice x:
                return ($"{FormatRef(x.Ref, graph)}{{len:{x.Length},cap:{x.Capacity}}}", x.Capacity != 0);
            case Ref x:
                return (FormatRef(x, graph), x.Root != 0);
            case WType x:
            {
                string tabs = "\n" + new string('\t', depth);
                var items = new List<string> { $"type {Escape(Str(x.Name))} {{" };
                for (int i = 0; i < x.Fields.Length; i++)
                {
                    items.Add($"\t{i}: {Escape(Str(x.Fields[i]))},");
                }
                items.Add("}");
                return (string.Join(tabs, items), true);
            }
            case WArray x:
            {
                if (x.Contents.Length == 0)
                {
                    return ("[]", false);
                }
                var items = new List<string> { "[" };
                var zeros = new List<string>();
                string tabs = "\n" + new string('\t', depth);
                foreach (IObject c in x.Contents)
                {
                    (string item, bool ok) = Format(graph, depth + 1, c);
                    if (!ok)
                    {
                        zeros.Add($"\t{item},");
                        continue;
                    }
                    items.AddRange(zeros);
                    zeros.Clear();
                    items.Add($"\t{item},");
                }
                if (zeros.Count > 0)
                {
                    items.Add($"\t... ({zeros.Count} zeros),");
                }
                items.Add("]");
                return (string.Join(tabs, items), zeros.Count < x.Contents.Length);
            }
            case Struct x:
            {
                string tag = $"g{graph}t{x.TypeID}";
                _typeSpecs.TryGetValue(tag, out WType? spec);
                string typ = FormatType(new TypeID(x.TypeID), graph).Text;
                int n = x.Fields();
                if (n == 0)
                {
                    return ($"struct[{typ}]{{}}", false);
                }
                var items = new List<string> { $"struct[{typ}]{{" };
                string tabs = "\n" + new string('\t', depth);
                bool allZero = true;
                for (int i = 0; i < n; i++)
                {
                    string name = spec is not null && i < spec.Fields.Length ? Escape(Str(spec.Fields[i])) : i.ToString(CultureInfo.InvariantCulture);
                    (string element, bool ok) = Format(graph, depth + 1, x.Field(i)!);
                    allZero = allZero && !ok;
                    items.Add($"\t{name}: {element},");
                }
                items.Add("}");
                return (string.Join(tabs, items), !allZero);
            }
            case Map x:
            {
                if (x.Keys.Length == 0)
                {
                    return ("map{}", false);
                }
                var items = new List<string> { "map{" };
                string tabs = "\n" + new string('\t', depth);
                for (int i = 0; i < x.Keys.Length; i++)
                {
                    items.Add($"\t{Format(graph, depth + 1, x.Keys[i]).Text}: {Format(graph, depth + 1, x.Values[i]).Text},");
                }
                items.Add("}");
                return (string.Join(tabs, items), true);
            }
            case Interface x:
            {
                (string typ, bool typOk) = FormatType(x.Type, graph);
                (string element, bool elementOk) = Format(graph, depth + 1, x.Value!);
                return ($"interface[{typ}]{{{element}}}", typOk || elementOk);
            }
            case Bool x:
                return (x.Value ? "true" : "false", true);
            case Int x:
                return (x.Value.ToString(CultureInfo.InvariantCulture), true);
            case Uint x:
                return (x.Value.ToString(CultureInfo.InvariantCulture), true);
            case Float32 x:
                return (GoText.FormatFloatV(x.Value, 32), true);
            case Float64 x:
                return (GoText.FormatFloatV(x.Value), true);
            default:
                return (Escape(encoded.GetType().Name), true);
        }
    }

    internal void PrintStream(TextWriter w, Stream r)
    {
        var wr = new Reader(r);
        ulong graph = 0;
        if (html)
        {
            w.Write("<pre>");
        }
        try
        {
            while (true)
            {
                Header hdr;
                try
                {
                    hdr = State.ReadHeaderMode(wr);
                }
                catch (EndOfStreamException)
                {
                    break;
                }
                if (!hdr.Object)
                {
                    graph++;
                    if (hdr.Length > 0)
                    {
                        w.Write($"({hdr.Length} bytes non-object data)\n");
                        Skip(r, hdr.Length);
                    }
                    continue;
                }
                if (hdr.Graph)
                {
                    if (hdr.Length > 4UL << 30)
                    {
                        throw new StateException($"invalid object graph length {hdr.Length}");
                    }
                    byte[] data = new byte[hdr.Length];
                    r.ReadExactly(data);
                    GraphPrinter.PrintGraph(w, data, graph, html);
                    graph++;
                    continue;
                }
                ulong tid = 1;
                var objects = new List<(ulong Id, IObject Obj)>();
                for (ulong i = 0; i < hdr.Length;)
                {
                    IObject encoded = Wire.Wire.Load(wr);
                    switch (encoded)
                    {
                        case WType t:
                        {
                            string str = Format(graph, 0, encoded).Text;
                            string tag = $"g{graph}t{tid}";
                            _typeSpecs[tag] = t;
                            if (html)
                            {
                                tag = $"<a name=\"{tag}\">{tag}</a><a href=\"#{tag}\">&#9875;</a>";
                            }
                            w.Write($"{tag} = {str}\n");
                            tid++;
                            break;
                        }
                        case Uint u:
                            objects.Add((u.Value, Wire.Wire.Load(wr)));
                            i++;
                            break;
                        default:
                            throw new StateException($"wanted type or object ID, got {WireText.Of(encoded)}");
                    }
                }
                foreach ((ulong id, IObject obj) in objects)
                {
                    string str = Format(graph, 0, obj).Text;
                    string tag = $"g{graph}r{id}";
                    if (html)
                    {
                        tag = $"<a name=\"{tag}\">{tag}</a><a href=\"#{tag}\">&#9875;</a>";
                    }
                    w.Write($"{tag} = {str}\n");
                }
            }
        }
        finally
        {
            if (html)
            {
                w.Write("</pre>");
            }
        }
    }

    /// <summary>Discards up to n bytes (io.Copy from an io.LimitedReader).</summary>
    private static void Skip(Stream r, ulong n)
    {
        Span<byte> buf = stackalloc byte[4096];
        while (n > 0)
        {
            int got = r.Read(buf[..(int)Math.Min(n, (ulong)buf.Length)]);
            if (got == 0)
            {
                return;
            }
            n -= (ulong)got;
        }
    }
}
