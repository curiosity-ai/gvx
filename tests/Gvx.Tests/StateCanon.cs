// Canonical text of wire-engine state streams, for comparing checkpoints
// whose object numbering and map order depend on Go map iteration.
//
// The object graph is labeled by partition refinement: every object starts
// with one label, and each round relabels it by the hash of its rendering
// with references replaced by the labels of their targets. Map entries sort
// by their rendering under the final labels. The canonical text numbers
// objects in the order a walk from the root first reaches them. Two streams
// that encode the same graph give the same text, whatever their object
// numbers and map orders.

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Gvx.State;
using Gvx.State.Wire;
using WArray = Gvx.State.Wire.Array;
using WString = Gvx.State.Wire.String;
using WType = Gvx.State.Wire.Type;

namespace Gvx.Tests;

/// <summary>Canonical forms of state streams.</summary>
internal static class StateCanon
{
    /// <summary>One wire-engine object stream.</summary>
    private sealed class Graph
    {
        public readonly List<WType> Types = [];
        public readonly Dictionary<ulong, IObject> Objects = [];
    }

    /// <summary>
    /// Reads every section of a Kernel.SaveTo stream: the feature set and
    /// kernel object streams print in canonical form, the MemoryFile
    /// metadata as its length and bytes, and page data as its length and
    /// SHA-256. mask may replace the text of struct fields: it receives the
    /// type name, field name, and field text, and returns the replacement
    /// or null.
    /// </summary>
    public static string KernelText(Stream r, Func<string, string, string, string?>? mask = null)
    {
        var sb = new StringBuilder();
        var wr = new Reader(r);
        int streams = 0;
        // The private MemoryFiles whose metadata follows the private
        // MemoryFile metadata stream (stream 3) in order.
        int privateMFs = 0;
        while (r.Position < r.Length)
        {
            if (streams == 2 || (streams > 3 && privateMFs > 0))
            {
                if (streams > 3)
                {
                    // Each private MemoryFile's data follows its metadata
                    // until the next one's; only the last may have data.
                    if (privateMFs > 1)
                    {
                        throw new InvalidOperationException("more than one private MemoryFile has no canonical form here");
                    }
                    privateMFs--;
                }
                // MemoryFile.SaveTo: the metadata length and protobuf.
                byte[] len = new byte[8];
                r.ReadExactly(len);
                ulong metaLen = System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(len);
                if (metaLen > (ulong)(r.Length - r.Position))
                {
                    sb.Append("mfmeta invalid\n");
                    break;
                }
                byte[] meta = new byte[metaLen];
                r.ReadExactly(meta);
                sb.Append(CultureInfo.InvariantCulture, $"mfmeta {meta.Length} {Convert.ToHexStringLower(meta)}\n");
                streams++;
                continue;
            }
            Header hdr = State.State.ReadHeaderMode(wr);
            if (!hdr.Object)
            {
                byte[] data = new byte[hdr.Length];
                r.ReadExactly(data);
                sb.Append(CultureInfo.InvariantCulture, $"data {hdr.Length} {Convert.ToHexStringLower(SHA256.HashData(data))}\n");
                continue;
            }
            if (hdr.Graph)
            {
                throw new InvalidOperationException("graph-engine streams have no canonical form here");
            }
            sb.Append(CultureInfo.InvariantCulture, $"stream {streams}\n");
            Graph graph = ReadGraph(wr, hdr);
            Canon(graph, sb, mask);
            if (streams == 3 && graph.Objects.TryGetValue(1, out IObject? root) && root is Struct ms && ms.Fields() > 0 && ms.Field(0) is Slice owners)
            {
                // privateMemoryFileMetadata.owners.
                privateMFs = (int)owners.Length;
            }
            streams++;
        }
        return sb.ToString();
    }

    /// <summary>The canonical text of one object stream.</summary>
    public static string StreamText(Stream r, Func<string, string, string, string?>? mask = null)
    {
        var wr = new Reader(r);
        Header hdr = State.State.ReadHeaderMode(wr);
        var sb = new StringBuilder();
        Canon(ReadGraph(wr, hdr), sb, mask);
        return sb.ToString();
    }

    private static Graph ReadGraph(Reader wr, Header hdr)
    {
        var g = new Graph();
        for (ulong i = 0; i < hdr.Length;)
        {
            IObject encoded = Wire.Load(wr);
            switch (encoded)
            {
                case WType t:
                    g.Types.Add(t);
                    break;
                case Uint u:
                    g.Objects[u.Value] = Wire.Load(wr);
                    i++;
                    break;
                default:
                    throw new InvalidOperationException($"wanted type or object ID, got {encoded.GetType().Name}");
            }
        }
        return g;
    }

    private static string TypeName(Graph g, ulong id) =>
        id == 0 ? "struct{}" : id <= (ulong)g.Types.Count ? Encoding.UTF8.GetString(g.Types[(int)id - 1].Name.Span) : $"?t{id}";

    private static string FieldName(Graph g, ulong type, int i)
    {
        if (type == 0 || type > (ulong)g.Types.Count)
        {
            return i.ToString(CultureInfo.InvariantCulture);
        }
        WType t = g.Types[(int)type - 1];
        return i < t.Fields.Length ? Encoding.UTF8.GetString(t.Fields[i].Span) : i.ToString(CultureInfo.InvariantCulture);
    }

    private static void Canon(Graph g, StringBuilder sb, Func<string, string, string, string?>? mask)
    {
        // Partition refinement.
        var labels = new Dictionary<ulong, string>();
        foreach (ulong id in g.Objects.Keys)
        {
            labels[id] = "#";
        }
        int classes = 1;
        for (int round = 0; round < 64; round++)
        {
            var next = new Dictionary<ulong, string>();
            foreach ((ulong id, IObject obj) in g.Objects)
            {
                var r = new Renderer(g, id => labels.GetValueOrDefault(id, "?"), id => labels.GetValueOrDefault(id, "?"), mask);
                r.Render(obj, "");
                next[id] = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(r.Out.ToString())))[..24];
            }
            labels = next;
            int n = labels.Values.Distinct().Count();
            if (n == classes && round > 0)
            {
                break;
            }
            classes = n;
        }

        // Number objects in the order a walk from the root reaches them.
        var order = new List<ulong>();
        var canon = new Dictionary<ulong, int>();
        void Reach(ulong id)
        {
            if (id != 0 && g.Objects.ContainsKey(id) && !canon.ContainsKey(id))
            {
                canon[id] = canon.Count + 1;
                order.Add(id);
            }
        }
        Reach(1);
        for (int i = 0; i < order.Count; i++)
        {
            var r = new Renderer(g, id =>
            {
                Reach(id);
                return "";
            }, id => labels.GetValueOrDefault(id, "?"), mask);
            r.Render(g.Objects[order[i]], "");
        }
        // Objects that no ref reaches (the arrays behind slices, which print
        // as their elements) number by their text, then by id: their ids
        // follow the encoder's walk, which Go's map order steers.
        foreach (ulong id in g.Objects.Keys.Where(x => !canon.ContainsKey(x)).OrderBy(x =>
        {
            var r = new Renderer(g, id => labels.GetValueOrDefault(id, "?"), id => labels.GetValueOrDefault(id, "?"), mask);
            r.Render(g.Objects[x], "");
            return r.Out.ToString();
        }, StringComparer.Ordinal).ThenBy(x => x))
        {
            Reach(id);
        }
        foreach (ulong id in order)
        {
            // Map entries that tie under the labels sort by their text under
            // the final numbers, so Go's map order cannot show.
            Func<ulong, string> final = x => canon.TryGetValue(x, out int c) ? "o" + c.ToString(CultureInfo.InvariantCulture) : $"?r{x}";
            var r = new Renderer(g, final, id => labels.GetValueOrDefault(id, "?"), mask, final);
            r.Render(g.Objects[id], "");
            sb.Append(CultureInfo.InvariantCulture, $"o{canon[id]} = ").Append(r.Out).Append('\n');
        }
    }

    /// <summary>Renders wire objects; refs print through name, and map entries sort by their text under sortName.</summary>
    private sealed class Renderer(Graph g, Func<ulong, string> name, Func<ulong, string> sortName, Func<string, string, string, string?>? mask, Func<ulong, string>? tieName = null)
    {
        public readonly StringBuilder Out = new();

        public void Render(IObject? o, string type)
        {
            switch (o)
            {
                case null:
                case Nil:
                    Out.Append("nil");
                    break;
                case Bool b:
                    Out.Append(b.Value ? "true" : "false");
                    break;
                case Int i:
                    Out.Append(i.Value.ToString(CultureInfo.InvariantCulture));
                    break;
                case Uint u:
                    Out.Append(u.Value.ToString(CultureInfo.InvariantCulture));
                    break;
                case Float32 f:
                    Out.Append("f32:").Append(BitConverter.SingleToUInt32Bits(f.Value).ToString("x", CultureInfo.InvariantCulture));
                    break;
                case Float64 f:
                    Out.Append("f64:").Append(BitConverter.DoubleToUInt64Bits(f.Value).ToString("x", CultureInfo.InvariantCulture));
                    break;
                case WString s:
                    Out.Append(GoText.Quote(s.Value.Span));
                    break;
                case Slice s:
                    // A slice prints as its elements: its capacity is an
                    // artifact of Go's append growth.
                    if (s.Ref.Root != 0 && s.Ref.Dots.Length == 0 && g.Objects.TryGetValue(s.Ref.Root, out IObject? backing))
                    {
                        Out.Append("slice[");
                        if (backing is WArray ba)
                        {
                            for (int i = 0; i < (int)s.Length && i < ba.Contents.Length; i++)
                            {
                                if (i > 0)
                                {
                                    Out.Append(", ");
                                }
                                Render(ba.Contents[i], "");
                            }
                        }
                        else if (backing is not Nil)
                        {
                            Render(backing, "");
                        }
                        else
                        {
                            // An all-zero array of primitives encodes as nil.
                            for (int i = 0; i < (int)s.Length; i++)
                            {
                                Out.Append(i > 0 ? ", 0" : "0");
                            }
                        }
                        Out.Append(']');
                        break;
                    }
                    RenderRef(s.Ref);
                    Out.Append(CultureInfo.InvariantCulture, $"[:{s.Length}:{s.Capacity}]");
                    break;
                case Ref r:
                    RenderRef(r);
                    break;
                case WArray a:
                    Out.Append('[');
                    for (int i = 0; i < a.Contents.Length; i++)
                    {
                        if (i > 0)
                        {
                            Out.Append(", ");
                        }
                        Render(a.Contents[i], "");
                    }
                    Out.Append(']');
                    break;
                case Struct s:
                {
                    string tn = TypeName(g, s.TypeID);
                    Out.Append(tn).Append('{');
                    int n = s.Fields();
                    for (int i = 0; i < n; i++)
                    {
                        if (i > 0)
                        {
                            Out.Append(", ");
                        }
                        string fn = FieldName(g, s.TypeID, i);
                        Out.Append(fn).Append(": ");
                        IObject? f = s.Field(i);
                        if (mask is not null)
                        {
                            var probe = new Renderer(g, name, sortName, mask, tieName);
                            probe.Render(f, "");
                            string? m = mask(tn, fn, probe.Out.ToString());
                            if (m is not null)
                            {
                                Out.Append(m);
                                continue;
                            }
                        }
                        Render(f, "");
                    }
                    Out.Append('}');
                    break;
                }
                case Map m:
                {
                    var entries = new List<(string Key, string Tie, int Index)>();
                    for (int i = 0; i < m.Keys.Length; i++)
                    {
                        var k = new Renderer(g, sortName, sortName, mask);
                        k.Render(m.Keys[i], "");
                        k.Out.Append(": ");
                        k.Render(m.Values[i], "");
                        string tie = "";
                        if (tieName is not null)
                        {
                            var t = new Renderer(g, tieName, sortName, mask, tieName);
                            t.Render(m.Keys[i], "");
                            t.Out.Append(": ");
                            t.Render(m.Values[i], "");
                            tie = t.Out.ToString();
                        }
                        entries.Add((k.Out.ToString(), tie, i));
                    }
                    // Stable, as Go's sort.SliceStable.
                    entries.Sort((a, b) =>
                    {
                        int c = string.CompareOrdinal(a.Key, b.Key);
                        if (c == 0)
                        {
                            c = string.CompareOrdinal(a.Tie, b.Tie);
                        }
                        return c != 0 ? c : a.Index.CompareTo(b.Index);
                    });
                    Out.Append("map{");
                    bool first = true;
                    foreach ((_, _, int i) in entries)
                    {
                        if (!first)
                        {
                            Out.Append(", ");
                        }
                        first = false;
                        Render(m.Keys[i], "");
                        Out.Append(": ");
                        Render(m.Values[i], "");
                    }
                    Out.Append('}');
                    break;
                }
                case Interface x:
                    Out.Append("iface(");
                    RenderType(x.Type);
                    Out.Append(")(");
                    Render(x.Value, "");
                    Out.Append(')');
                    break;
                default:
                    Out.Append(o.GetType().Name);
                    break;
            }
        }

        private void RenderRef(Ref r)
        {
            if (r.Root == 0)
            {
                Out.Append("nilref");
                return;
            }
            Out.Append('&').Append(name(r.Root));
            foreach (IDot d in r.Dots)
            {
                switch (d)
                {
                    case FieldName f:
                        Out.Append('.').Append(Encoding.UTF8.GetString(f.Value.Span));
                        break;
                    case Gvx.State.Wire.Index i:
                        Out.Append(CultureInfo.InvariantCulture, $"[{i.Value}]");
                        break;
                }
            }
        }

        private void RenderType(ITypeSpec? t)
        {
            switch (t)
            {
                case TypeID id:
                    Out.Append(TypeName(g, id.Value));
                    break;
                case TypeSpecPointer p:
                    Out.Append('*');
                    RenderType(p.Type);
                    break;
                case TypeSpecArray a:
                    Out.Append(CultureInfo.InvariantCulture, $"[{a.Count}]");
                    RenderType(a.Type);
                    break;
                case TypeSpecSlice s:
                    Out.Append("[]");
                    RenderType(s.Type);
                    break;
                case TypeSpecMap m:
                    Out.Append("map[");
                    RenderType(m.Key);
                    Out.Append(']');
                    RenderType(m.Value);
                    break;
                default:
                    Out.Append("nil");
                    break;
            }
        }
    }
}
