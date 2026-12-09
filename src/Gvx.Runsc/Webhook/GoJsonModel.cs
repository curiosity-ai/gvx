// A schema-driven twin of Go's encoding/json (Go 1.27, the v2 engine in its
// v1 legacy mode) for the Kubernetes API types that webhook/pkg/injector
// decodes and encodes. The type model comes from the Go type checker
// (oracle/webhookgen.go, Generated/K8sTypes.g.cs); values are trees of
// GoStruct, GoPtr, List, Dictionary, and scalars. Decoding follows v1
// semantics: exact then case-insensitive field names, unknown names
// skipped, null leaving non-nullable values alone, duplicate names merging
// into structs and reusing slice elements, and fresh map elements per name.
// Encoding follows v1 too: fields in declaration order with omitempty, map
// keys sorted by their UTF-8 bytes, HTML-safe string escapes, and the
// output of the types' own MarshalJSON methods reformatted with raw strings
// preserved.

using System.Buffers;
using System.Runtime.InteropServices;
using System.Text;

namespace Gvx.Webhook;

/// <summary>The kinds of the type model; the last five are types with their own JSON methods.</summary>
internal enum GoKind
{
    Bool,
    Int,
    Uint,
    String,
    Struct,
    Ptr,
    Slice,
    Map,
    Bytes,

    /// <summary>resource.Quantity.</summary>
    Quantity,

    /// <summary>metav1.Time.</summary>
    Time,

    /// <summary>intstr.IntOrString.</summary>
    IntOrString,

    /// <summary>runtime.RawExtension.</summary>
    RawExtension,

    /// <summary>metav1.FieldsV1.</summary>
    FieldsV1,
}

/// <summary>One JSON field of a struct type: its JSON name, its Go path, its type, and omitempty.</summary>
internal sealed class GoField(string name, string goName, GoType type, bool omitEmpty)
{
    public string Name { get; } = name;

    /// <summary>The Go field path, with embedded structs as prefixes ("TypeMeta.Kind").</summary>
    public string GoName { get; } = goName;

    public GoType Type { get; } = type;

    public bool OmitEmpty { get; } = omitEmpty;
}

/// <summary>A Go type of the model.</summary>
internal sealed class GoType(GoKind kind, string name, int bits = 0)
{
    private Dictionary<string, int>? _byName;
    private Dictionary<string, int>? _byGoName;

    public GoKind Kind { get; } = kind;

    /// <summary>The Go type name, for diagnostics.</summary>
    public string Name { get; } = name;

    /// <summary>The width of an integer kind.</summary>
    public int Bits { get; } = bits;

    /// <summary>The element type of a pointer, slice, or map.</summary>
    public GoType? Elem { get; set; }

    /// <summary>The JSON fields of a struct, in encoding order.</summary>
    public GoField[] Fields { get; set; } = [];

    /// <summary>
    /// The field a JSON object name selects: an exact match first, then the
    /// first field whose name matches under Unicode case folding. Returns -1
    /// for an unknown name.
    /// </summary>
    public int Lookup(string key)
    {
        _byName ??= BuildIndex(f => f.Name);
        if (_byName.TryGetValue(key, out int i))
        {
            return i;
        }
        for (int j = 0; j < Fields.Length; j++)
        {
            if (GoText.EqualFold(Fields[j].Name, key))
            {
                return j;
            }
        }
        return -1;
    }

    /// <summary>The index of the field with the given Go path.</summary>
    public int IndexOf(string goName)
    {
        _byGoName ??= BuildIndex(f => f.GoName);
        return _byGoName.TryGetValue(goName, out int i) ? i : throw new KeyNotFoundException($"{Name} has no field {goName}");
    }

    private Dictionary<string, int> BuildIndex(Func<GoField, string> key)
    {
        var d = new Dictionary<string, int>(StringComparer.Ordinal);
        for (int i = 0; i < Fields.Length; i++)
        {
            d.TryAdd(key(Fields[i]), i);
        }
        return d;
    }
}

/// <summary>A struct value; a null field is the zero value of its type.</summary>
internal sealed class GoStruct(GoType type)
{
    public GoType Type { get; } = type;

    public object?[] F { get; } = new object?[type.Fields.Length];

    /// <summary>The field with the given Go path.</summary>
    public object? this[string goName]
    {
        get => F[Type.IndexOf(goName)];
        set => F[Type.IndexOf(goName)] = value;
    }

    /// <summary>A string field, "" when zero.</summary>
    public string Str(string goName) => this[goName] as string ?? "";
}

/// <summary>A non-nil pointer; V holds the pointee, null for its zero value.</summary>
internal sealed class GoPtr(object? v = null)
{
    public object? V = v;
}

/// <summary>intstr.IntOrString.</summary>
internal sealed class IntOrString
{
    /// <summary>0 for Int, 1 for String.</summary>
    public long Type;

    public int IntVal;

    public string StrVal = "";
}

/// <summary>The model of the k8s.io types; the roots and the table come from Generated/K8sTypes.g.cs.</summary>
internal static partial class K8sTypes
{
    private static readonly GoType[] All = Build();
}

/// <summary>Go's json.Unmarshal and json.Decoder.Decode over the type model.</summary>
internal static class GoJsonDecode
{
    /// <summary>json.Unmarshal: the whole input must be one value. Returns false on any error.</summary>
    public static bool Unmarshal(ReadOnlySpan<byte> data, GoType t, ref object? v)
    {
        if (GoJsonSyntax.Validate(data) is not null)
        {
            return false;
        }
        int pos = GoJsonSyntax.SkipSpace(data, 0);
        return Value(data, ref pos, t, ref v);
    }

    /// <summary>json.NewDecoder(r).Decode: decodes the first value and ignores what follows it.</summary>
    public static bool DecodeFirst(ReadOnlySpan<byte> data, GoType t, ref object? v)
    {
        if (GoJsonSyntax.Validate(data, allowTrailing: true, out _) is not null)
        {
            return false;
        }
        int pos = GoJsonSyntax.SkipSpace(data, 0);
        return Value(data, ref pos, t, ref v);
    }

    // Decodes the value at pos into slot. The input is valid JSON.
    private static bool Value(ReadOnlySpan<byte> d, ref int pos, GoType t, ref object? slot)
    {
        pos = GoJsonSyntax.SkipSpace(d, pos);
        byte c = d[pos];
        switch (t.Kind)
        {
            case GoKind.Quantity:
            case GoKind.Time:
            case GoKind.IntOrString:
            case GoKind.RawExtension:
            case GoKind.FieldsV1:
            {
                int start = pos;
                pos = GoJsonSyntax.SkipValue(d, pos);
                return Special(d[start..pos], t.Kind, ref slot);
            }
        }
        if (c == 'n')
        {
            pos += 4;
            if (t.Kind is GoKind.Ptr or GoKind.Slice or GoKind.Map or GoKind.Bytes)
            {
                slot = null;
            }
            return true;
        }
        switch (t.Kind)
        {
            case GoKind.Ptr:
            {
                var p = slot as GoPtr ?? new GoPtr();
                slot = p;
                return Value(d, ref pos, t.Elem!, ref p.V);
            }
            case GoKind.Struct:
                if (c != '{')
                {
                    return false;
                }
                return Struct(d, ref pos, t, ref slot);
            case GoKind.Map:
                if (c != '{')
                {
                    return false;
                }
                return Map(d, ref pos, t, ref slot);
            case GoKind.Slice:
                if (c != '[')
                {
                    return false;
                }
                return Slice(d, ref pos, t, ref slot);
            case GoKind.Bytes:
                return Bytes(d, ref pos, ref slot);
            case GoKind.String:
            {
                if (c != '"')
                {
                    return false;
                }
                int start = pos;
                pos = GoJsonSyntax.SkipString(d, pos);
                slot = GoJsonSyntax.Unquote(d[start..pos]);
                return true;
            }
            case GoKind.Bool:
                if (c == 't')
                {
                    pos += 4;
                    slot = true;
                    return true;
                }
                if (c == 'f')
                {
                    pos += 5;
                    slot = false;
                    return true;
                }
                return false;
            case GoKind.Int:
            case GoKind.Uint:
            {
                if (c is not ((byte)'-' or (>= (byte)'0' and <= (byte)'9')))
                {
                    return false;
                }
                int start = pos;
                pos = GoJsonSyntax.SkipValue(d, pos);
                if (t.Kind == GoKind.Int)
                {
                    if (!GoText.TryParseInt(d[start..pos], 10, out long v) || !FitsInt(v, t.Bits))
                    {
                        return false;
                    }
                    slot = v;
                }
                else
                {
                    if (!GoText.TryParseUint(d[start..pos], 10, out ulong v) || (t.Bits < 64 && v >> t.Bits != 0))
                    {
                        return false;
                    }
                    slot = (long)v;
                }
                return true;
            }
            default:
                throw new InvalidOperationException($"kind {t.Kind}");
        }
    }

    private static bool FitsInt(long v, int bits) => bits >= 64 || (v >= -(1L << (bits - 1)) && v < 1L << (bits - 1));

    private static bool Struct(ReadOnlySpan<byte> d, ref int pos, GoType t, ref object? slot)
    {
        var s = slot as GoStruct ?? new GoStruct(t);
        slot = s;
        pos++;
        while (true)
        {
            pos = GoJsonSyntax.SkipSpace(d, pos);
            if (d[pos] == '}')
            {
                pos++;
                return true;
            }
            if (d[pos] == ',')
            {
                pos = GoJsonSyntax.SkipSpace(d, pos + 1);
            }
            int ks = pos;
            pos = GoJsonSyntax.SkipString(d, pos);
            string key = GoJsonSyntax.Unquote(d[ks..pos]);
            pos = GoJsonSyntax.SkipSpace(d, pos) + 1; // ':'
            int i = t.Lookup(key);
            if (i < 0)
            {
                pos = GoJsonSyntax.SkipValue(d, GoJsonSyntax.SkipSpace(d, pos));
                continue;
            }
            if (!Value(d, ref pos, t.Fields[i].Type, ref s.F[i]))
            {
                return false;
            }
        }
    }

    private static bool Map(ReadOnlySpan<byte> d, ref int pos, GoType t, ref object? slot)
    {
        var m = slot as Dictionary<string, object?> ?? new Dictionary<string, object?>(StringComparer.Ordinal);
        slot = m;
        pos++;
        while (true)
        {
            pos = GoJsonSyntax.SkipSpace(d, pos);
            if (d[pos] == '}')
            {
                pos++;
                return true;
            }
            if (d[pos] == ',')
            {
                pos = GoJsonSyntax.SkipSpace(d, pos + 1);
            }
            int ks = pos;
            pos = GoJsonSyntax.SkipString(d, pos);
            string key = GoJsonSyntax.Unquote(d[ks..pos]);
            pos = GoJsonSyntax.SkipSpace(d, pos) + 1;
            // Each name decodes into a fresh element.
            object? elem = null;
            if (!Value(d, ref pos, t.Elem!, ref elem))
            {
                return false;
            }
            m[key] = elem;
        }
    }

    private static bool Slice(ReadOnlySpan<byte> d, ref int pos, GoType t, ref object? slot)
    {
        // A slice decoded again reuses its elements, as v1 does.
        var l = slot as List<object?> ?? [];
        slot = l;
        pos++;
        int n = 0;
        while (true)
        {
            pos = GoJsonSyntax.SkipSpace(d, pos);
            if (d[pos] == ']')
            {
                pos++;
                break;
            }
            if (d[pos] == ',')
            {
                pos++;
            }
            if (n == l.Count)
            {
                l.Add(null);
            }
            if (!Value(d, ref pos, t.Elem!, ref CollectionsMarshal.AsSpan(l)[n]))
            {
                return false;
            }
            n++;
        }
        if (n < l.Count)
        {
            l.RemoveRange(n, l.Count - n);
        }
        return true;
    }

    private static bool Bytes(ReadOnlySpan<byte> d, ref int pos, ref object? slot)
    {
        byte c = d[pos];
        if (c == '"')
        {
            int start = pos;
            pos = GoJsonSyntax.SkipString(d, pos);
            // base64.StdEncoding ignores CR and LF; other spaces are errors.
            string s = GoJsonSyntax.Unquote(d[start..pos]).Replace("\r", "", StringComparison.Ordinal).Replace("\n", "", StringComparison.Ordinal);
            if (s.AsSpan().IndexOfAny(" \t") >= 0)
            {
                return false;
            }
            byte[] buf = new byte[(s.Length + 3) / 4 * 3];
            if (s.Length % 4 != 0 || !Convert.TryFromBase64String(s, buf, out int n))
            {
                return false;
            }
            slot = buf[..n];
            return true;
        }
        if (c == '[')
        {
            object? list = null;
            var u8 = new GoType(GoKind.Uint, "uint8", 8);
            var st = new GoType(GoKind.Slice, "[]uint8") { Elem = u8 };
            if (slot is byte[] old)
            {
                list = old.Select(b => (object?)(long)b).ToList();
            }
            if (!Slice(d, ref pos, st, ref list))
            {
                return false;
            }
            slot = ((List<object?>)list!).Select(o => (byte)(long)(o ?? 0L)).ToArray();
            return true;
        }
        return false;
    }

    private static bool Special(ReadOnlySpan<byte> raw, GoKind kind, ref object? slot)
    {
        bool isNull = raw.SequenceEqual("null"u8);
        switch (kind)
        {
            case GoKind.Quantity:
            {
                var q = slot as Quantity ?? new Quantity();
                slot = q;
                return q.UnmarshalJson(raw);
            }
            case GoKind.Time:
            {
                if (isNull)
                {
                    slot = null;
                    return true;
                }
                if (raw[0] != '"')
                {
                    return false;
                }
                if (!MetaTime.TryParseRfc3339(GoJsonSyntax.Unquote(raw), out MetaTime? t))
                {
                    return false;
                }
                slot = t;
                return true;
            }
            case GoKind.IntOrString:
            {
                var v = slot as IntOrString ?? new IntOrString();
                slot = v;
                if (raw[0] == '"')
                {
                    v.Type = 1;
                    v.StrVal = GoJsonSyntax.Unquote(raw);
                    return true;
                }
                v.Type = 0;
                if (isNull)
                {
                    return true;
                }
                if (raw[0] is not ((byte)'-' or (>= (byte)'0' and <= (byte)'9')))
                {
                    return false;
                }
                if (!GoText.TryParseInt(raw, 10, out long n) || !FitsInt(n, 32))
                {
                    return false;
                }
                v.IntVal = (int)n;
                return true;
            }
            default:
                // RawExtension and FieldsV1 keep the raw bytes; null leaves them as they were.
                if (!isNull)
                {
                    slot = raw.ToArray();
                }
                return true;
        }
    }
}

/// <summary>Go's json.Marshal over the type model.</summary>
internal static class GoJsonEncode
{
    /// <summary>Encodes v of type t. Returns null on a marshal error.</summary>
    public static byte[]? Marshal(object? v, GoType t)
    {
        var w = new ArrayBufferWriter<byte>(1024);
        return Value(w, v, t) ? w.WrittenSpan.ToArray() : null;
    }

    private static bool Value(ArrayBufferWriter<byte> w, object? v, GoType t)
    {
        switch (t.Kind)
        {
            case GoKind.Bool:
                w.Write(v is true ? "true"u8 : "false"u8);
                return true;
            case GoKind.Int:
            case GoKind.Uint:
                WriteAscii(w, ((long)(v ?? 0L)).ToString(System.Globalization.CultureInfo.InvariantCulture));
                return true;
            case GoKind.String:
                WriteString(w, v as string ?? "");
                return true;
            case GoKind.Ptr:
                if (v is not GoPtr p)
                {
                    w.Write("null"u8);
                    return true;
                }
                return Value(w, p.V, t.Elem!);
            case GoKind.Slice:
            {
                if (v is not List<object?> l)
                {
                    w.Write("null"u8);
                    return true;
                }
                w.Write("["u8);
                for (int i = 0; i < l.Count; i++)
                {
                    if (i > 0)
                    {
                        w.Write(","u8);
                    }
                    if (!Value(w, l[i], t.Elem!))
                    {
                        return false;
                    }
                }
                w.Write("]"u8);
                return true;
            }
            case GoKind.Map:
            {
                if (v is not Dictionary<string, object?> m)
                {
                    w.Write("null"u8);
                    return true;
                }
                w.Write("{"u8);
                bool first = true;
                foreach (string k in SortedKeys(m))
                {
                    if (!first)
                    {
                        w.Write(","u8);
                    }
                    first = false;
                    WriteString(w, k);
                    w.Write(":"u8);
                    if (!Value(w, m[k], t.Elem!))
                    {
                        return false;
                    }
                }
                w.Write("}"u8);
                return true;
            }
            case GoKind.Bytes:
                if (v is not byte[] b)
                {
                    w.Write("null"u8);
                    return true;
                }
                w.Write("\""u8);
                WriteAscii(w, Convert.ToBase64String(b));
                w.Write("\""u8);
                return true;
            case GoKind.Struct:
            {
                var s = v as GoStruct;
                w.Write("{"u8);
                bool first = true;
                for (int i = 0; i < t.Fields.Length; i++)
                {
                    GoField f = t.Fields[i];
                    object? fv = s?.F[i];
                    if (f.OmitEmpty && IsEmpty(fv, f.Type))
                    {
                        continue;
                    }
                    if (!first)
                    {
                        w.Write(","u8);
                    }
                    first = false;
                    WriteString(w, f.Name);
                    w.Write(":"u8);
                    if (!Value(w, fv, f.Type))
                    {
                        return false;
                    }
                }
                w.Write("}"u8);
                return true;
            }
            case GoKind.Quantity:
                WriteAscii(w, (v as Quantity ?? new Quantity()).MarshalJson());
                return true;
            case GoKind.Time:
                if (v is not MetaTime mt || mt.IsZero)
                {
                    w.Write("null"u8);
                }
                else
                {
                    w.Write("\""u8);
                    WriteAscii(w, mt.FormatRfc3339Utc());
                    w.Write("\""u8);
                }
                return true;
            case GoKind.IntOrString:
            {
                var ios = v as IntOrString ?? new IntOrString();
                switch (ios.Type)
                {
                    case 0:
                        WriteAscii(w, ios.IntVal.ToString(System.Globalization.CultureInfo.InvariantCulture));
                        return true;
                    case 1:
                        WriteString(w, ios.StrVal);
                        return true;
                    default:
                        return false;
                }
            }
            default:
                if (v is not byte[] raw)
                {
                    w.Write("null"u8);
                    return true;
                }
                return Reformat(w, raw);
        }
    }

    private static bool IsEmpty(object? v, GoType t) => t.Kind switch
    {
        GoKind.Bool => v is not true,
        GoKind.Int or GoKind.Uint => (long)(v ?? 0L) == 0,
        GoKind.String => string.IsNullOrEmpty(v as string),
        GoKind.Ptr => v is null,
        GoKind.Slice => v is not List<object?> { Count: > 0 },
        GoKind.Map => v is not Dictionary<string, object?> { Count: > 0 },
        GoKind.Bytes => v is not byte[] { Length: > 0 },
        _ => false,
    };

    /// <summary>The keys of m in the order of their UTF-8 bytes, as Go sorts map keys.</summary>
    public static List<string> SortedKeys<T>(Dictionary<string, T> m)
    {
        var keys = m.Keys.ToList();
        keys.Sort(GoText.CompareUtf8);
        return keys;
    }

    /// <summary>Writes s as a JSON string with Go's HTML-safe escapes.</summary>
    public static void WriteString(IBufferWriter<byte> w, string s)
    {
        w.Write("\""u8);
        GoText.JsonEscape(w, s);
        w.Write("\""u8);
    }

    private static void WriteAscii(IBufferWriter<byte> w, string s)
    {
        Span<byte> span = w.GetSpan(s.Length);
        for (int i = 0; i < s.Length; i++)
        {
            span[i] = (byte)s[i];
        }
        w.Advance(s.Length);
    }

    /// <summary>
    /// Appends the output of a MarshalJSON method as encoding/json does:
    /// the value must be valid JSON; whitespace goes, strings keep their
    /// escapes and bytes but escape &lt;, &gt;, &amp;, U+2028, and U+2029.
    /// Returns false for invalid JSON.
    /// </summary>
    public static bool Reformat(IBufferWriter<byte> w, ReadOnlySpan<byte> raw)
    {
        if (GoJsonSyntax.Validate(raw) is not null)
        {
            return false;
        }
        int i = 0;
        while (i < raw.Length)
        {
            byte c = raw[i];
            if (GoJsonSyntax.IsSpace(c))
            {
                i++;
                continue;
            }
            if (c != '"')
            {
                w.Write(raw.Slice(i, 1));
                i++;
                continue;
            }
            int end = GoJsonSyntax.SkipString(raw, i);
            ReadOnlySpan<byte> s = raw[i..end];
            int last = 0;
            int j = 0;
            while (j < s.Length)
            {
                byte b = s[j];
                if (b < 0x80)
                {
                    if (b is (byte)'<' or (byte)'>' or (byte)'&')
                    {
                        w.Write(s[last..j]);
                        w.Write(b == '<' ? "\\u003c"u8 : b == '>' ? "\\u003e"u8 : "\\u0026"u8);
                        last = j + 1;
                    }
                    j++;
                    continue;
                }
                (int r, int n) = GoText.DecodeRune(s[j..]);
                if (r is 0x2028 or 0x2029)
                {
                    w.Write(s[last..j]);
                    w.Write(r == 0x2028 ? "\\u2028"u8 : "\\u2029"u8);
                    last = j + n;
                }
                j += n;
            }
            w.Write(s[last..]);
            i = end;
        }
        return true;
    }
}

/// <summary>Helpers that build Go strings as UTF-8 text.</summary>
internal static class GoStrings
{
    /// <summary>The UTF-8 bytes of s.</summary>
    public static byte[] Utf8(string s) => Encoding.UTF8.GetBytes(s);
}
