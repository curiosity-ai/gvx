// Port of github.com/mattbaird/jsonpatch (jsonpatch.go at 81af80346b1a), the
// JSON patch generator webhook/pkg/injector uses, with the encoding/json
// steps around it. Go's diff walks object keys in map order, which varies
// from run to run; this port walks them in sorted order, one of the orders
// Go can produce (docs/port/divergences.md). Values decode as Go's
// interface{} does: objects, arrays, strings, float64 numbers, booleans,
// and nil.

using System.Buffers;
using System.Globalization;
using System.Text;

namespace Gvx.Webhook;

/// <summary>One patch operation (Go: jsonpatch.JsonPatchOperation).</summary>
internal sealed record JsonPatchOperation(string Operation, string Path, object? Value);

/// <summary>Go: package jsonpatch.</summary>
internal static class JsonPatch
{
    /// <summary>
    /// Go: CreatePatch followed by json.Marshal of the operations, as
    /// injector.createPatch does. Returns null where Go returns an error.
    /// </summary>
    public static byte[]? CreatePatchJson(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        List<JsonPatchOperation>? ops = CreatePatch(a, b);
        if (ops is null)
        {
            return null;
        }
        var w = new ArrayBufferWriter<byte>(256);
        w.Write("["u8);
        for (int i = 0; i < ops.Count; i++)
        {
            if (i > 0)
            {
                w.Write(","u8);
            }
            // encoding/json validates and reformats the MarshalJSON output;
            // the path is written unescaped, so some keys make it invalid.
            if (!GoJsonEncode.Reformat(w, MarshalOperation(ops[i])))
            {
                return null;
            }
        }
        w.Write("]"u8);
        return w.WrittenSpan.ToArray();
    }

    /// <summary>Go: CreatePatch. Returns null for documents that are not JSON objects.</summary>
    public static List<JsonPatchOperation>? CreatePatch(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        if (!UnmarshalMap(a, out Dictionary<string, object?>? ai) || !UnmarshalMap(b, out Dictionary<string, object?>? bi))
        {
            return null;
        }
        var patch = new List<JsonPatchOperation>();
        Diff(ai, bi, "", patch);
        return patch;
    }

    // json.Unmarshal into a map[string]interface{} that starts empty.
    private static bool UnmarshalMap(ReadOnlySpan<byte> data, out Dictionary<string, object?>? m)
    {
        m = new Dictionary<string, object?>(StringComparer.Ordinal);
        if (GoJsonSyntax.Validate(data) is not null)
        {
            return false;
        }
        int pos = GoJsonSyntax.SkipSpace(data, 0);
        if (data[pos] == 'n')
        {
            m = null;
            return true;
        }
        if (data[pos] != '{')
        {
            return false;
        }
        object? v = Decode(data, ref pos, out bool ok);
        if (!ok)
        {
            return false;
        }
        m = (Dictionary<string, object?>)v!;
        return true;
    }

    // Decodes a value as interface{}; ok is false for numbers out of float64 range.
    private static object? Decode(ReadOnlySpan<byte> d, ref int pos, out bool ok)
    {
        ok = true;
        pos = GoJsonSyntax.SkipSpace(d, pos);
        byte c = d[pos];
        switch (c)
        {
            case (byte)'{':
            {
                var m = new Dictionary<string, object?>(StringComparer.Ordinal);
                pos++;
                while (true)
                {
                    pos = GoJsonSyntax.SkipSpace(d, pos);
                    if (d[pos] == '}')
                    {
                        pos++;
                        return m;
                    }
                    if (d[pos] == ',')
                    {
                        pos = GoJsonSyntax.SkipSpace(d, pos + 1);
                    }
                    int ks = pos;
                    pos = GoJsonSyntax.SkipString(d, pos);
                    string key = GoJsonSyntax.Unquote(d[ks..pos]);
                    pos = GoJsonSyntax.SkipSpace(d, pos) + 1;
                    object? v = Decode(d, ref pos, out ok);
                    if (!ok)
                    {
                        return null;
                    }
                    m[key] = v;
                }
            }
            case (byte)'[':
            {
                var l = new List<object?>();
                pos++;
                while (true)
                {
                    pos = GoJsonSyntax.SkipSpace(d, pos);
                    if (d[pos] == ']')
                    {
                        pos++;
                        return l;
                    }
                    if (d[pos] == ',')
                    {
                        pos++;
                    }
                    object? v = Decode(d, ref pos, out ok);
                    if (!ok)
                    {
                        return null;
                    }
                    l.Add(v);
                }
            }
            case (byte)'"':
            {
                int s = pos;
                pos = GoJsonSyntax.SkipString(d, pos);
                return GoJsonSyntax.Unquote(d[s..pos]);
            }
            case (byte)'t':
                pos += 4;
                return true;
            case (byte)'f':
                pos += 5;
                return false;
            case (byte)'n':
                pos += 4;
                return null;
            default:
            {
                int s = pos;
                pos = GoJsonSyntax.SkipValue(d, pos);
                ok = GoText.TryParseFloat(Encoding.ASCII.GetString(d[s..pos]), out double f, out _);
                return f;
            }
        }
    }

    // Go's reflect.TypeOf identity over decoded values.
    private static int TypeOf(object? v) => v switch
    {
        null => 0,
        Dictionary<string, object?> => 1,
        List<object?> => 2,
        string => 3,
        double => 4,
        bool => 5,
        _ => 6,
    };

    // Go: makePath.
    private static string MakePath(string path, string part)
    {
        string key = part.Replace("~", "~0", StringComparison.Ordinal).Replace("/", "~1", StringComparison.Ordinal);
        if (path.Length == 0)
        {
            return "/" + key;
        }
        if (path.EndsWith('/'))
        {
            return path + key;
        }
        return path + "/" + key;
    }

    // Go: diff, with keys in sorted order.
    private static void Diff(Dictionary<string, object?>? a, Dictionary<string, object?>? b, string path, List<JsonPatchOperation> patch)
    {
        if (b is not null)
        {
            foreach (string key in GoJsonEncode.SortedKeys(b))
            {
                object? bv = b[key];
                string p = MakePath(path, key);
                if (a is null || !a.TryGetValue(key, out object? av))
                {
                    patch.Add(new("add", p, bv));
                    continue;
                }
                if (TypeOf(av) != TypeOf(bv))
                {
                    patch.Add(new("replace", p, bv));
                    continue;
                }
                HandleValues(av, bv, p, patch);
            }
        }
        if (a is not null)
        {
            foreach (string key in GoJsonEncode.SortedKeys(a))
            {
                if (b is null || !b.ContainsKey(key))
                {
                    patch.Add(new("remove", MakePath(path, key), null));
                }
            }
        }
    }

    // Go: handleValues.
    private static void HandleValues(object? av, object? bv, string p, List<JsonPatchOperation> patch)
    {
        switch (av)
        {
            case Dictionary<string, object?> am:
                Diff(am, (Dictionary<string, object?>)bv!, p, patch);
                break;
            case string or double or bool:
                if (!MatchesValue(av, bv))
                {
                    patch.Add(new("replace", p, bv));
                }
                break;
            case List<object?> al:
            {
                var bl = (List<object?>)bv!;
                if (al.Count != bl.Count)
                {
                    patch.AddRange(CompareArray(al, bl, p));
                }
                else
                {
                    for (int i = 0; i < bl.Count; i++)
                    {
                        HandleValues(al[i], bl[i], MakePath(p, i.ToString(CultureInfo.InvariantCulture)), patch);
                    }
                }
                break;
            }
            case null:
                if (bv is not null)
                {
                    patch.Add(new("add", p, bv));
                }
                break;
        }
    }

    // Go: matchesValue.
    private static bool MatchesValue(object? av, object? bv)
    {
        if (TypeOf(av) != TypeOf(bv))
        {
            return false;
        }
        switch (av)
        {
            case string s:
                return s == (string)bv!;
            case double d:
                return d == (double)bv!;
            case bool x:
                return x == (bool)bv!;
            case Dictionary<string, object?> am:
            {
                var bm = (Dictionary<string, object?>)bv!;
                foreach (string k in am.Keys)
                {
                    if (!MatchesValue(am[k], bm.GetValueOrDefault(k)))
                    {
                        return false;
                    }
                }
                foreach (string k in bm.Keys)
                {
                    if (!MatchesValue(am.GetValueOrDefault(k), bm[k]))
                    {
                        return false;
                    }
                }
                return true;
            }
            case List<object?> al:
            {
                var bl = (List<object?>)bv!;
                if (al.Count != bl.Count)
                {
                    return false;
                }
                for (int i = 0; i < al.Count; i++)
                {
                    if (!MatchesValue(al[i], bl[i]))
                    {
                        return false;
                    }
                }
                return true;
            }
        }
        return false;
    }

    // Go: compareArray.
    private static List<JsonPatchOperation> CompareArray(List<object?> av, List<object?> bv, string p)
    {
        var ret = new List<JsonPatchOperation>();
        for (int i = 0; i < av.Count; i++)
        {
            if (!bv.Any(v2 => DeepEqual(av[i], v2)))
            {
                ret.Add(new("remove", MakePath(p, i.ToString(CultureInfo.InvariantCulture)), null));
            }
        }
        for (int i = 0; i < bv.Count; i++)
        {
            if (!av.Any(v2 => DeepEqual(bv[i], v2)))
            {
                ret.Add(new("add", MakePath(p, i.ToString(CultureInfo.InvariantCulture)), bv[i]));
            }
        }
        return ret;
    }

    // Go: reflect.DeepEqual over decoded values.
    private static bool DeepEqual(object? a, object? b)
    {
        if (TypeOf(a) != TypeOf(b))
        {
            return false;
        }
        switch (a)
        {
            case null:
                return true;
            case Dictionary<string, object?> am:
            {
                var bm = (Dictionary<string, object?>)b!;
                if (am.Count != bm.Count)
                {
                    return false;
                }
                foreach (var (k, v) in am)
                {
                    if (!bm.TryGetValue(k, out object? w) || !DeepEqual(v, w))
                    {
                        return false;
                    }
                }
                return true;
            }
            case List<object?> al:
            {
                var bl = (List<object?>)b!;
                if (al.Count != bl.Count)
                {
                    return false;
                }
                for (int i = 0; i < al.Count; i++)
                {
                    if (!DeepEqual(al[i], bl[i]))
                    {
                        return false;
                    }
                }
                return true;
            }
            default:
                return a.Equals(b);
        }
    }

    // Go: JsonPatchOperation.MarshalJSON.
    private static byte[] MarshalOperation(JsonPatchOperation op)
    {
        var w = new ArrayBufferWriter<byte>(64);
        w.Write("{\"op\":\""u8);
        w.Write(Encoding.UTF8.GetBytes(op.Operation));
        w.Write("\",\"path\":\""u8);
        w.Write(Encoding.UTF8.GetBytes(op.Path));
        w.Write("\""u8);
        if (op.Value is not null || op.Operation is "replace" or "add")
        {
            w.Write(",\"value\":"u8);
            MarshalInterface(w, op.Value);
        }
        w.Write("}"u8);
        return w.WrittenSpan.ToArray();
    }

    // json.Marshal of an interface{} value.
    private static void MarshalInterface(ArrayBufferWriter<byte> w, object? v)
    {
        switch (v)
        {
            case null:
                w.Write("null"u8);
                break;
            case bool b:
                w.Write(b ? "true"u8 : "false"u8);
                break;
            case string s:
                GoJsonEncode.WriteString(w, s);
                break;
            case double d:
                w.Write(Encoding.ASCII.GetBytes(FormatFloat(d)));
                break;
            case List<object?> l:
                w.Write("["u8);
                for (int i = 0; i < l.Count; i++)
                {
                    if (i > 0)
                    {
                        w.Write(","u8);
                    }
                    MarshalInterface(w, l[i]);
                }
                w.Write("]"u8);
                break;
            case Dictionary<string, object?> m:
            {
                w.Write("{"u8);
                bool first = true;
                foreach (string k in GoJsonEncode.SortedKeys(m))
                {
                    if (!first)
                    {
                        w.Write(","u8);
                    }
                    first = false;
                    GoJsonEncode.WriteString(w, k);
                    w.Write(":"u8);
                    MarshalInterface(w, m[k]);
                }
                w.Write("}"u8);
                break;
            }
        }
    }

    /// <summary>encoding/json's float64 text: ES6 number formatting, 'e' outside [1e-6, 1e21).</summary>
    public static string FormatFloat(double v)
    {
        double abs = Math.Abs(v);
        char fmt = 'f';
        if (abs != 0 && (abs < 1e-6 || abs >= 1e21))
        {
            fmt = 'e';
        }
        string s = GoText.FormatFloat(v, fmt, 64);
        if (fmt == 'e')
        {
            int n = s.Length;
            if (n >= 4 && s[n - 4] == 'e' && s[n - 3] == '-' && s[n - 2] == '0')
            {
                s = s[..(n - 2)] + s[n - 1];
            }
        }
        return s;
    }
}
