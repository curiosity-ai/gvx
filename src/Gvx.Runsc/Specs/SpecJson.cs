// Go encoding/json (Go 1.27, legacy mode) for the spec types: Marshal,
// MarshalIndent, Unmarshal, and Decoder.Decode with DisallowUnknownFields,
// with Go's output bytes and error text.
//
// Unmarshal follows Go: object names match a field's JSON name exactly, or
// else case-insensitively; a JSON null leaves non-nil-able values alone;
// duplicate names decode again into the same value (maps and struct pointers
// merge); a type mismatch stores nothing, decoding goes on, and the first
// mismatch is the error. Error paths spell object names as the input does.

using System.Buffers;
using System.Collections;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using Gvx;

namespace Gvx.Specs;

/// <summary>Go encoding/json for spec types.</summary>
public static class SpecJson
{
    /// <summary>json.Marshal of a struct, or null for a nil pointer.</summary>
    public static byte[] Marshal(GoStruct? v)
    {
        var w = new ArrayBufferWriter<byte>();
        if (v is null)
        {
            w.Write("null"u8);
        }
        else
        {
            WriteValue(w, v, GoTypes.StructOf(v.GetType()));
        }
        return w.WrittenSpan.ToArray();
    }

    /// <summary>json.Marshal of a map[string]*T.</summary>
    public static byte[] MarshalMap<[DynamicallyAccessedMembers(GoStruct.Members)] T>(Dictionary<string, T?>? m)
        where T : GoStruct
    {
        var w = new ArrayBufferWriter<byte>();
        WriteValue(w, m, new GoMap(new GoPtr(GoTypes.StructOf(typeof(T))), typeof(Dictionary<string, T?>)));
        return w.WrittenSpan.ToArray();
    }

    /// <summary>json.Marshal of a []T of structs.</summary>
    public static byte[] MarshalList<[DynamicallyAccessedMembers(GoStruct.Members)] T>(List<T>? l)
        where T : GoStruct
    {
        var w = new ArrayBufferWriter<byte>();
        WriteValue(w, l, new GoSlice(GoTypes.StructOf(typeof(T)), typeof(List<T>)));
        return w.WrittenSpan.ToArray();
    }

    /// <summary>json.MarshalIndent(v, prefix, indent).</summary>
    public static byte[] MarshalIndent(GoStruct? v, string prefix, string indent) => Indent(Marshal(v), prefix, indent);

    /// <summary>
    /// json.Unmarshal into target, a struct. Returns Go's error text, or
    /// null. On a type error target holds what decoded.
    /// </summary>
    public static string? Unmarshal(ReadOnlySpan<byte> data, GoStruct target) =>
        Decode(data, target, disallowUnknown: false, decoder: false);

    /// <summary>
    /// json.NewDecoder(r) with DisallowUnknownFields, then Decode(target).
    /// Bytes after the first value are not read.
    /// </summary>
    public static string? DecodeStrict(ReadOnlySpan<byte> data, GoStruct target) =>
        Decode(data, target, disallowUnknown: true, decoder: true);

    /// <summary>
    /// json.NewDecoder(r).Decode(target) without DisallowUnknownFields.
    /// Bytes after the first value are not read.
    /// </summary>
    public static string? DecodeStrictLoose(ReadOnlySpan<byte> data, GoStruct target) =>
        Decode(data, target, disallowUnknown: false, decoder: true);

    /// <summary>
    /// Registers the factory of a list or map type that fields of struct
    /// classes outside this assembly use.
    /// </summary>
    public static void RegisterCollection<T>(Func<T> make)
        where T : class => GoTypes.RegisterCollection(typeof(T), make);

    /// <summary>json.Unmarshal into a map[string]*T. Returns Go's error text, or null.</summary>
    public static string? UnmarshalMap<[DynamicallyAccessedMembers(GoStruct.Members)] T>(ReadOnlySpan<byte> data, out Dictionary<string, T?>? m)
        where T : GoStruct
    {
        m = null;
        GoTypes.RegisterCollection(typeof(Dictionary<string, T?>), static () => new Dictionary<string, T?>(StringComparer.Ordinal));
        string? err = GoJsonSyntax.Validate(data);
        if (err is not null)
        {
            return err;
        }
        var d = new Decoder(GoTypes.StructOf(typeof(T)).Name, "", disallowUnknown: false);
        int pos = GoJsonSyntax.SkipSpace(data, 0);
        m = (Dictionary<string, T?>?)d.Value(data, ref pos, new GoMap(new GoPtr(GoTypes.StructOf(typeof(T))), typeof(Dictionary<string, T?>)), null);
        return d.Error;
    }

    /// <summary>json.Unmarshal into a []T of structs. Returns Go's error text, or null.</summary>
    public static string? UnmarshalList<[DynamicallyAccessedMembers(GoStruct.Members)] T>(ReadOnlySpan<byte> data, out List<T>? l)
        where T : GoStruct
    {
        l = null;
        GoTypes.RegisterCollection(typeof(List<T>), static () => new List<T>());
        string? err = GoJsonSyntax.Validate(data);
        if (err is not null)
        {
            return err;
        }
        var d = new Decoder("", "", disallowUnknown: false);
        int pos = GoJsonSyntax.SkipSpace(data, 0);
        l = (List<T>?)d.Value(data, ref pos, new GoSlice(GoTypes.StructOf(typeof(T)), typeof(List<T>)), null);
        return d.Error;
    }

    /// <summary>json.Unmarshal into an interface{} value; err is Go's error text, or null.</summary>
    internal static object? UnmarshalAny(ReadOnlySpan<byte> data, out string? err)
    {
        err = GoJsonSyntax.Validate(data);
        if (err is not null)
        {
            return null;
        }
        var d = new Decoder("", "", disallowUnknown: false);
        int pos = GoJsonSyntax.SkipSpace(data, 0);
        object? v = d.Value(data, ref pos, GoAnyType.Instance, null);
        err = d.Error;
        return v;
    }

    private static string? Decode(ReadOnlySpan<byte> data, GoStruct target, bool disallowUnknown, bool decoder)
    {
        int start = GoJsonSyntax.SkipSpace(data, 0);
        if (decoder && start == data.Length)
        {
            return "EOF";
        }
        string? err = GoJsonSyntax.Validate(data, decoder, out _);
        if (err is not null)
        {
            return decoder && err == GoJsonSyntax.UnexpectedEnd ? "unexpected EOF" : err;
        }
        GoStructType st = GoTypes.StructOf(target.GetType());
        var d = new Decoder(st.Name, st.ShortName, disallowUnknown);
        int pos = start;
        if (data[pos] == '{')
        {
            d.StructInto(data, ref pos, st, target);
        }
        else
        {
            d.Value(data, ref pos, st, target);
        }
        return d.Error;
    }

    // ------------------------------------------------------------ Marshal

    internal static void WriteValue(ArrayBufferWriter<byte> w, object? v, GoType t)
    {
        switch (t.Kind)
        {
            case GoKind.String:
                GoText.AppendJsonString(w, Encoding.UTF8.GetBytes((string?)v ?? ""));
                return;
            case GoKind.Bool:
                w.Write((bool)v! ? "true"u8 : "false"u8);
                return;
            case GoKind.Int:
                WriteAscii(w, GoScalar.ToInt(v!).ToString(System.Globalization.CultureInfo.InvariantCulture));
                return;
            case GoKind.Uint:
                WriteAscii(w, GoScalar.ToUint(v!).ToString(System.Globalization.CultureInfo.InvariantCulture));
                return;
            case GoKind.Ptr:
                if (v is null)
                {
                    w.Write("null"u8);
                    return;
                }
                WriteValue(w, v, ((GoPtr)t).Elem);
                return;
            case GoKind.Slice:
            {
                if (v is null)
                {
                    w.Write("null"u8);
                    return;
                }
                var l = (IList)v;
                GoType elem = ((GoSlice)t).Elem;
                w.Write("["u8);
                for (int i = 0; i < l.Count; i++)
                {
                    if (i > 0)
                    {
                        w.Write(","u8);
                    }
                    WriteValue(w, l[i], elem);
                }
                w.Write("]"u8);
                return;
            }
            case GoKind.Map:
            {
                if (v is null)
                {
                    w.Write("null"u8);
                    return;
                }
                GoType elem = ((GoMap)t).Elem;
                w.Write("{"u8);
                bool first = true;
                foreach ((byte[] key, object? value) in SortedEntries((IDictionary)v))
                {
                    if (!first)
                    {
                        w.Write(","u8);
                    }
                    first = false;
                    GoText.AppendJsonString(w, key);
                    w.Write(":"u8);
                    WriteValue(w, value, elem);
                }
                w.Write("}"u8);
                return;
            }
            case GoKind.Struct:
            {
                w.Write("{"u8);
                bool first = true;
                WriteFields(w, v!, (GoStructType)t, ref first);
                w.Write("}"u8);
                return;
            }
            case GoKind.Bytes:
                if (v is null)
                {
                    w.Write("null"u8);
                    return;
                }
                w.Write("\""u8);
                WriteAscii(w, Convert.ToBase64String((byte[])v));
                w.Write("\""u8);
                return;
            case GoKind.Raw:
                if (v is null)
                {
                    w.Write("null"u8);
                    return;
                }
                if (!CompactRaw(w, (byte[])v))
                {
                    throw new InvalidOperationException("json: error calling MarshalJSON for type json.RawMessage");
                }
                return;
            case GoKind.ByteArray:
            {
                byte[] a = (byte[]?)v ?? new byte[16];
                w.Write("["u8);
                for (int i = 0; i < a.Length; i++)
                {
                    if (i > 0)
                    {
                        w.Write(","u8);
                    }
                    WriteAscii(w, a[i].ToString(System.Globalization.CultureInfo.InvariantCulture));
                }
                w.Write("]"u8);
                return;
            }
            case GoKind.Time:
                w.Write("\""u8);
                WriteAscii(w, ((Gvx.Time.GoTime)v!).FormatRfc3339Nano());
                w.Write("\""u8);
                return;
            default:
                WriteAny(w, v);
                return;
        }
    }

    /// <summary>
    /// json.Compact with HTML escaping, as the encoder applies it to a
    /// MarshalJSON result. Returns false when src is not one valid JSON value.
    /// </summary>
    internal static bool CompactRaw(IBufferWriter<byte> w, ReadOnlySpan<byte> src)
    {
        int start = GoJsonSyntax.SkipSpace(src, 0);
        if (start == src.Length || GoJsonSyntax.Validate(src) is not null)
        {
            return false;
        }
        ReadOnlySpan<byte> hex = "0123456789abcdef"u8;
        bool inString = false;
        for (int i = 0; i < src.Length; i++)
        {
            byte c = src[i];
            if (inString)
            {
                if (c == '\\')
                {
                    w.Write(src.Slice(i, 2));
                    i++;
                    continue;
                }
                if (c == '"')
                {
                    inString = false;
                }
            }
            else if (c is (byte)' ' or (byte)'\t' or (byte)'\n' or (byte)'\r')
            {
                continue;
            }
            else if (c == '"')
            {
                inString = true;
            }
            if (c is (byte)'<' or (byte)'>' or (byte)'&')
            {
                w.Write([(byte)'\\', (byte)'u', (byte)'0', (byte)'0', hex[c >> 4], hex[c & 0xF]]);
                continue;
            }
            if (c == 0xE2 && i + 2 < src.Length && src[i + 1] == 0x80 && (src[i + 2] & ~1) == 0xA8)
            {
                w.Write([(byte)'\\', (byte)'u', (byte)'2', (byte)'0', (byte)'2', hex[src[i + 2] & 0xF]]);
                i += 2;
                continue;
            }
            w.Write([c]);
        }
        return true;
    }

    private static void WriteFields(ArrayBufferWriter<byte> w, object v, GoStructType st, ref bool first)
    {
        foreach (GoField f in st.Fields)
        {
            object? fv = f.Get(v);
            if (f.Embedded)
            {
                WriteFields(w, fv!, (GoStructType)f.Type, ref first);
                continue;
            }
            if (f.OmitEmpty && IsEmpty(fv, f.Type))
            {
                continue;
            }
            if (!first)
            {
                w.Write(","u8);
            }
            first = false;
            GoText.AppendJsonString(w, Encoding.UTF8.GetBytes(f.JsonName));
            w.Write(":"u8);
            WriteValue(w, fv, f.Type);
        }
    }

    private static bool IsEmpty(object? v, GoType t) => t.Kind switch
    {
        GoKind.String => string.IsNullOrEmpty((string?)v),
        GoKind.Bool => !(bool)v!,
        GoKind.Int => GoScalar.ToInt(v!) == 0,
        GoKind.Uint => GoScalar.ToUint(v!) == 0,
        GoKind.Ptr or GoKind.Any => v is null,
        GoKind.Bytes or GoKind.Raw => v is null || ((byte[])v).Length == 0,
        GoKind.Slice => v is null || ((IList)v).Count == 0,
        GoKind.Map => v is null || ((IDictionary)v).Count == 0,
        _ => false,
    };

    private static List<(byte[] Key, object? Value)> SortedEntries(IDictionary d)
    {
        var entries = new List<(byte[] Key, object? Value)>(d.Count);
        foreach (DictionaryEntry e in d)
        {
            entries.Add((Encoding.UTF8.GetBytes((string)e.Key), e.Value));
        }
        entries.Sort((a, b) => a.Key.AsSpan().SequenceCompareTo(b.Key));
        return entries;
    }

    private static void WriteAny(ArrayBufferWriter<byte> w, object? v)
    {
        switch (v)
        {
            case null:
                w.Write("null"u8);
                return;
            case string s:
                GoText.AppendJsonString(w, Encoding.UTF8.GetBytes(s));
                return;
            case bool b:
                w.Write(b ? "true"u8 : "false"u8);
                return;
            case double d:
                WriteAscii(w, FormatFloat(d));
                return;
            case List<object?> l:
                w.Write("["u8);
                for (int i = 0; i < l.Count; i++)
                {
                    if (i > 0)
                    {
                        w.Write(","u8);
                    }
                    WriteAny(w, l[i]);
                }
                w.Write("]"u8);
                return;
            case Dictionary<string, object?> m:
            {
                w.Write("{"u8);
                bool first = true;
                foreach ((byte[] key, object? value) in SortedEntries(m))
                {
                    if (!first)
                    {
                        w.Write(","u8);
                    }
                    first = false;
                    GoText.AppendJsonString(w, key);
                    w.Write(":"u8);
                    WriteAny(w, value);
                }
                w.Write("}"u8);
                return;
            }
            case Dictionary<string, string> ms:
            {
                // A Go map[string]string: keys sort as Go's encoding/json sorts them.
                var m = new Dictionary<string, object?>(ms.Count, ms.Comparer);
                foreach ((string key, string value) in ms)
                {
                    m[key] = value;
                }
                WriteAny(w, m);
                return;
            }
            default:
                throw new InvalidOperationException($"cannot marshal {v.GetType()}");
        }
    }

    /// <summary>encoding/json's float64 form: 'f' between 1e-6 and 1e21, else 'e' with a short exponent.</summary>
    private static string FormatFloat(double d)
    {
        double abs = Math.Abs(d);
        char fmt = abs != 0 && (abs < 1e-6 || abs >= 1e21) ? 'e' : 'f';
        string s = GoText.FormatFloat(d, fmt, 64);
        if (fmt == 'e' && s.Length >= 4 && s[^4] == 'e' && s[^3] == '-' && s[^2] == '0')
        {
            s = s[..^2] + s[^1];
        }
        return s;
    }

    private static void WriteAscii(ArrayBufferWriter<byte> w, string s)
    {
        Span<byte> span = w.GetSpan(s.Length);
        for (int i = 0; i < s.Length; i++)
        {
            span[i] = (byte)s[i];
        }
        w.Advance(s.Length);
    }

    /// <summary>json.Indent of valid compact JSON.</summary>
    public static byte[] Indent(ReadOnlySpan<byte> src, string prefix, string indent)
    {
        var w = new ArrayBufferWriter<byte>(src.Length * 2);
        byte[] pre = Encoding.UTF8.GetBytes(prefix);
        byte[] ind = Encoding.UTF8.GetBytes(indent);
        int depth = 0;
        bool needIndent = false;
        void Newline(ArrayBufferWriter<byte> w, int depth)
        {
            w.Write("\n"u8);
            w.Write(pre);
            for (int i = 0; i < depth; i++)
            {
                w.Write(ind);
            }
        }
        for (int i = 0; i < src.Length; i++)
        {
            byte c = src[i];
            if (GoJsonSyntax.IsSpace(c))
            {
                continue;
            }
            if (needIndent && c != '}' && c != ']')
            {
                needIndent = false;
                depth++;
                Newline(w, depth);
            }
            switch (c)
            {
                case (byte)'"':
                {
                    int end = GoJsonSyntax.SkipString(src, i);
                    w.Write(src[i..end]);
                    i = end - 1;
                    break;
                }
                case (byte)'{':
                case (byte)'[':
                    w.Write([c]);
                    needIndent = true;
                    break;
                case (byte)',':
                    w.Write([c]);
                    Newline(w, depth);
                    break;
                case (byte)':':
                    w.Write(": "u8);
                    break;
                case (byte)'}':
                case (byte)']':
                    if (needIndent)
                    {
                        needIndent = false;
                    }
                    else
                    {
                        depth--;
                        Newline(w, depth);
                    }
                    w.Write([c]);
                    break;
                default:
                    w.Write([c]);
                    break;
            }
        }
        return w.WrittenSpan.ToArray();
    }

    // ----------------------------------------------------------- Unmarshal

    private sealed class Decoder(string rootType, string rootName, bool disallowUnknown)
    {
        // The path of the value being decoded, for error text: an object
        // key, or an array index when Key is null. Index strings are only
        // built when an error is reported.
        private readonly List<(string? Key, int Index)> _path = [];

        // Value returns this when the slot keeps its current value, so the
        // caller skips the setter (and need not box the current value).
        private static readonly object s_unchanged = new();

        private static readonly object s_true = true;
        private static readonly object s_false = false;

        public string? Error { get; private set; }

        private void Fail(string kind, GoType t) => Fail(kind, t, "");

        private void Fail(string kind, GoType t, string suffix)
        {
            if (Error is not null)
            {
                return;
            }
            if (_path.Count == 0)
            {
                Error = $"json: cannot unmarshal {kind} into Go value of type {(t is GoStructType && rootType.Length > 0 ? rootType : t.Name)}{suffix}";
                return;
            }
            var sb = new StringBuilder();
            foreach ((string? key, int index) in _path)
            {
                string p = key ?? index.ToString(System.Globalization.CultureInfo.InvariantCulture);
                sb.Append('.').Append(p.Replace("~", "~0", StringComparison.Ordinal).Replace("/", "~1", StringComparison.Ordinal));
            }
            (string? lastKey, int lastIndex) = _path[^1];
            string last = lastKey ?? lastIndex.ToString(System.Globalization.CultureInfo.InvariantCulture);
            string into = last.Length > 0 && last.AsSpan().TrimEnd("0123456789").IsEmpty ? "" : "Go struct field ";
            Error = $"json: cannot unmarshal {kind} into {into}{rootName}{sb} of type {t.Name}{suffix}";
        }

        private static string Kind(ReadOnlySpan<byte> b, int pos, int end) => b[pos] switch
        {
            (byte)'"' => "string",
            (byte)'{' => "object",
            (byte)'[' => "array",
            (byte)'t' or (byte)'f' => "bool",
            _ => "number",
        };

        /// <summary>Decodes the value at pos into a slot of type t holding cur; returns the new slot value.</summary>
        public object? Value(ReadOnlySpan<byte> b, ref int pos, GoType t, object? cur)
        {
            byte c = b[pos];
            if (c == 'n')
            {
                if (t.Kind == GoKind.Raw)
                {
                    pos += 4;
                    return "null"u8.ToArray();
                }
                pos += 4;
                return t.Kind is GoKind.Ptr or GoKind.Slice or GoKind.Map or GoKind.Any or GoKind.Bytes ? null : cur;
            }
            int end;
            switch (t)
            {
                case GoPtr p:
                    return Value(b, ref pos, p.Elem, cur ?? GoTypes.Zero(p.Elem));
                case GoLeaf leaf:
                    return Leaf(b, ref pos, leaf, cur);
                case GoScalar s:
                    end = GoJsonSyntax.SkipValue(b, pos);
                    object? r = Scalar(b, pos, end, s, cur);
                    pos = end;
                    return r;
                case GoSlice sl:
                {
                    if (c != '[')
                    {
                        end = GoJsonSyntax.SkipValue(b, pos);
                        Fail(Kind(b, pos, end), t);
                        pos = end;
                        return cur;
                    }
                    IList list = sl.New();
                    pos = GoJsonSyntax.SkipSpace(b, pos + 1);
                    if (b[pos] == ']')
                    {
                        pos++;
                        return list;
                    }
                    for (int i = 0; ; i++)
                    {
                        _path.Add((null, i));
                        list.Add(Value(b, ref pos, sl.Elem, GoTypes.Zero(sl.Elem)));
                        _path.RemoveAt(_path.Count - 1);
                        pos = GoJsonSyntax.SkipSpace(b, pos);
                        if (b[pos++] == ']')
                        {
                            return list;
                        }
                        pos = GoJsonSyntax.SkipSpace(b, pos);
                    }
                }
                case GoMap m:
                {
                    if (c != '{')
                    {
                        end = GoJsonSyntax.SkipValue(b, pos);
                        Fail(Kind(b, pos, end), t);
                        pos = end;
                        return cur;
                    }
                    IDictionary dict = (IDictionary?)cur ?? m.New();
                    if (BeginObject(b, ref pos))
                    {
                        do
                        {
                            string key = ReadKey(b, ref pos);
                            _path.Add((key, 0));
                            dict[key] = Value(b, ref pos, m.Elem, GoTypes.Zero(m.Elem));
                            _path.RemoveAt(_path.Count - 1);
                        }
                        while (NextEntry(b, ref pos));
                    }
                    return dict;
                }
                case GoStructType st:
                    if (c != '{')
                    {
                        end = GoJsonSyntax.SkipValue(b, pos);
                        Fail(Kind(b, pos, end), t);
                        pos = end;
                        return cur;
                    }
                    cur ??= st.New();
                    StructInto(b, ref pos, st, cur);
                    return cur;
                default:
                    return AnyValue(b, ref pos);
            }
        }

        public void StructInto(ReadOnlySpan<byte> b, ref int pos, GoStructType st, object target)
        {
            if (!BeginObject(b, ref pos))
            {
                return;
            }
            do
            {
                int end = GoJsonSyntax.SkipString(b, pos);
                ReadOnlySpan<byte> raw = b[(pos + 1)..(end - 1)];
                GoField? f;
                object? holder;
                string key;
                // A key without escapes matches a field name byte for byte
                // and needs no string; others decode as Go does.
                if (raw.IndexOf((byte)'\\') < 0 && FindExact(st, target, raw, out f, out holder))
                {
                    key = f!.JsonName;
                }
                else
                {
                    key = GoJsonSyntax.Unquote(b[pos..end]);
                    FindField(st, target, key, out f, out holder);
                }
                pos = GoJsonSyntax.SkipSpace(b, end);
                pos = GoJsonSyntax.SkipSpace(b, pos + 1); // ':'
                if (f is null)
                {
                    if (disallowUnknown && Error is null)
                    {
                        Error = $"json: unknown field {GoText.Quote(key)}";
                    }
                    pos = GoJsonSyntax.SkipValue(b, pos);
                    continue;
                }
                _path.Add((key, 0));
                // Only pointers, structs, and maps decode into the current
                // value; other kinds replace it or keep it on failure.
                object? cur = f.Type.Kind is GoKind.Ptr or GoKind.Struct or GoKind.Map ? f.Get(holder!) : s_unchanged;
                object? v = Value(b, ref pos, f.Type, cur);
                if (!ReferenceEquals(v, s_unchanged))
                {
                    f.Set(holder!, v);
                }
                _path.RemoveAt(_path.Count - 1);
            }
            while (NextEntry(b, ref pos));
        }

        // Skips the '{' at pos; returns false (past the '}') for an empty object.
        private static bool BeginObject(ReadOnlySpan<byte> b, ref int pos)
        {
            pos = GoJsonSyntax.SkipSpace(b, pos + 1);
            if (b[pos] == '}')
            {
                pos++;
                return false;
            }
            return true;
        }

        // Reads a key and its ':'; pos ends at the value.
        private static string ReadKey(ReadOnlySpan<byte> b, ref int pos)
        {
            int end = GoJsonSyntax.SkipString(b, pos);
            string key = GoJsonSyntax.Unquote(b[pos..end]);
            pos = GoJsonSyntax.SkipSpace(b, end);
            pos = GoJsonSyntax.SkipSpace(b, pos + 1); // ':'
            return key;
        }

        // Moves past ',' to the next key, or past '}' and returns false.
        private static bool NextEntry(ReadOnlySpan<byte> b, ref int pos)
        {
            pos = GoJsonSyntax.SkipSpace(b, pos);
            if (b[pos++] == '}')
            {
                return false;
            }
            pos = GoJsonSyntax.SkipSpace(b, pos);
            return true;
        }

        private static bool FindExact(GoStructType st, object target, ReadOnlySpan<byte> key, out GoField? field, out object? holder)
        {
            foreach (GoField f in st.Fields)
            {
                if (f.Embedded)
                {
                    if (FindExact((GoStructType)f.Type, f.Get(target)!, key, out field, out holder))
                    {
                        return true;
                    }
                    continue;
                }
                if (key.SequenceEqual(f.JsonNameUtf8))
                {
                    field = f;
                    holder = target;
                    return true;
                }
            }
            field = null;
            holder = null;
            return false;
        }

        private static bool FindField(GoStructType st, object target, string key, out GoField? field, out object? holder)
        {
            // An exact match wins over a case-insensitive one.
            foreach (bool exact in (ReadOnlySpan<bool>)[true, false])
            {
                if (Find(st, target, key, exact, out field, out holder))
                {
                    return true;
                }
            }
            field = null;
            holder = null;
            return false;
        }

        private static bool Find(GoStructType st, object target, string key, bool exact, out GoField? field, out object? holder)
        {
            foreach (GoField f in st.Fields)
            {
                if (f.Embedded)
                {
                    if (Find((GoStructType)f.Type, f.Get(target)!, key, exact, out field, out holder))
                    {
                        return true;
                    }
                    continue;
                }
                if (exact ? f.JsonName == key : string.Equals(f.JsonName, key, StringComparison.OrdinalIgnoreCase))
                {
                    field = f;
                    holder = target;
                    return true;
                }
            }
            field = null;
            holder = null;
            return false;
        }

        private object? Scalar(ReadOnlySpan<byte> b, int pos, int end, GoScalar s, object? cur)
        {
            byte c = b[pos];
            switch (s.Kind)
            {
                case GoKind.String:
                    if (c == '"')
                    {
                        return GoJsonSyntax.Unquote(b[pos..end]);
                    }
                    break;
                case GoKind.Bool:
                    if (c is (byte)'t' or (byte)'f')
                    {
                        return c == 't' ? s_true : s_false;
                    }
                    break;
                case GoKind.Int:
                    if (c is (byte)'-' or (>= (byte)'0' and <= (byte)'9'))
                    {
                        if (GoText.TryParseInt(b[pos..end], 10, out long v, s.Bits))
                        {
                            return s.FromInt(v);
                        }
                        Fail("number " + Encoding.UTF8.GetString(b[pos..end]), s);
                        return cur;
                    }
                    break;
                case GoKind.Uint:
                    if (c is (byte)'-' or (>= (byte)'0' and <= (byte)'9'))
                    {
                        if (GoText.TryParseUint(b[pos..end], 10, out ulong v, s.Bits))
                        {
                            return s.FromInt((long)v);
                        }
                        Fail("number " + Encoding.UTF8.GetString(b[pos..end]), s);
                        return cur;
                    }
                    break;
            }
            Fail(Kind(b, pos, end), s);
            return cur;
        }

        // []byte takes a base64 string or an array of numbers; RawMessage
        // keeps the value's bytes; time.Time parses an RFC 3339 string.
        private object? Leaf(ReadOnlySpan<byte> b, ref int pos, GoLeaf t, object? cur)
        {
            int start = pos;
            int end = GoJsonSyntax.SkipValue(b, pos);
            pos = end;
            switch (t.Kind)
            {
                case GoKind.Raw:
                    return b[start..end].ToArray();
                case GoKind.ByteArray:
                {
                    if (b[start] != '[')
                    {
                        Fail(Kind(b, start, end), t);
                        return cur;
                    }
                    // Go fills the array from the JSON array, zeroes the
                    // rest, and ignores extra elements.
                    int p = start;
                    var u8 = new GoScalar(GoKind.Uint, "uint8", typeof(byte), 8);
                    var sl = (List<byte>)Value(b, ref p, new GoSlice(u8, typeof(List<byte>)), null)!;
                    byte[] arr = new byte[16];
                    for (int i = 0; i < Math.Min(16, sl.Count); i++)
                    {
                        arr[i] = sl[i];
                    }
                    return arr;
                }
                case GoKind.Time:
                {
                    if (b[start] == '"' && Gvx.Time.GoTime.TryParseRfc3339(GoJsonSyntax.Unquote(b[start..end]), out Gvx.Time.GoTime tm))
                    {
                        return tm;
                    }
                    if (b[start] == 'n')
                    {
                        // Go: Time.UnmarshalJSON ignores null.
                        return cur;
                    }
                    if (b[start] != '"')
                    {
                        // Go: encoding/json reports a type error for a non-string time.
                        Fail(Kind(b, start, end), t);
                        return cur;
                    }
                    Error ??= GoTimeParse.Rfc3339Error(GoJsonSyntax.Unquote(b[start..end]))
                        ?? $"parsing time {GoText.Quote(Encoding.UTF8.GetString(b[start..end]))} as \"\\\"2006-01-02T15:04:05Z07:00\\\"\": cannot parse";
                    return cur;
                }
                default:
                    if (b[start] == '"')
                    {
                        string s = GoJsonSyntax.Unquote(b[start..end]);
                        if (TryBase64(s, out byte[]? data, out int bad))
                        {
                            return data;
                        }
                        Fail("string", t, ": illegal base64 data at input byte " + bad.ToString(System.Globalization.CultureInfo.InvariantCulture));
                        return cur;
                    }
                    if (b[start] == '[')
                    {
                        int p = start;
                        var u8 = new GoScalar(GoKind.Uint, "uint8", typeof(byte), 8);
                        var sl = (List<byte>)Value(b, ref p, new GoSlice(u8, typeof(List<byte>)), null)!;
                        return sl.ToArray();
                    }
                    Fail(Kind(b, start, end), t);
                    return cur;
            }
        }

        // base64.StdEncoding.Decode (decodeQuantum): skips \r and \n and
        // reports the offset of Go's CorruptInputError.
        private static bool TryBase64(string str, out byte[]? data, out int bad)
        {
            byte[] src = Encoding.UTF8.GetBytes(str);
            var dst = new List<byte>(src.Length);
            data = null;
            bad = 0;
            int si = 0;
            Span<int> dbuf = stackalloc int[4];
            while (true)
            {
                dbuf.Clear();
                int dlen = 4;
                bool end = false;
                for (int j = 0; j < 4; j++)
                {
                    if (src.Length == si)
                    {
                        if (j == 0)
                        {
                            data = [.. dst];
                            return true;
                        }
                        bad = si - j;
                        return false;
                    }
                    byte inb = src[si++];
                    int v = Base64Value(inb);
                    if (v >= 0)
                    {
                        dbuf[j] = v;
                        continue;
                    }
                    if (inb is (byte)'\n' or (byte)'\r')
                    {
                        j--;
                        continue;
                    }
                    if (inb != '=' || j < 2)
                    {
                        bad = si - 1;
                        return false;
                    }
                    if (j == 2)
                    {
                        while (si < src.Length && src[si] is (byte)'\n' or (byte)'\r')
                        {
                            si++;
                        }
                        if (si == src.Length)
                        {
                            bad = src.Length;
                            return false;
                        }
                        if (src[si] != '=')
                        {
                            bad = si - 1;
                            return false;
                        }
                        si++;
                    }
                    while (si < src.Length && src[si] is (byte)'\n' or (byte)'\r')
                    {
                        si++;
                    }
                    if (si < src.Length)
                    {
                        bad = si;
                        return false;
                    }
                    dlen = j;
                    end = true;
                    break;
                }
                int val = dbuf[0] << 18 | dbuf[1] << 12 | dbuf[2] << 6 | dbuf[3];
                for (int k = 0; k < dlen - 1; k++)
                {
                    dst.Add((byte)(val >> (16 - 8 * k)));
                }
                if (end)
                {
                    data = [.. dst];
                    return true;
                }
            }
        }

        private static int Base64Value(byte c) => c switch
        {
            >= (byte)'A' and <= (byte)'Z' => c - 'A',
            >= (byte)'a' and <= (byte)'z' => c - 'a' + 26,
            >= (byte)'0' and <= (byte)'9' => c - '0' + 52,
            (byte)'+' => 62,
            (byte)'/' => 63,
            _ => -1,
        };

        private object? AnyValue(ReadOnlySpan<byte> b, ref int pos)
        {
            byte c = b[pos];
            int end;
            switch (c)
            {
                case (byte)'"':
                    end = GoJsonSyntax.SkipString(b, pos);
                    string s = GoJsonSyntax.Unquote(b[pos..end]);
                    pos = end;
                    return s;
                case (byte)'n':
                    pos += 4;
                    return null;
                case (byte)'t':
                    pos += 4;
                    return s_true;
                case (byte)'f':
                    pos += 5;
                    return s_false;
                case (byte)'[':
                {
                    var list = new List<object?>();
                    pos = GoJsonSyntax.SkipSpace(b, pos + 1);
                    if (b[pos] == ']')
                    {
                        pos++;
                        return list;
                    }
                    while (true)
                    {
                        _path.Add((null, list.Count));
                        list.Add(AnyValue(b, ref pos));
                        _path.RemoveAt(_path.Count - 1);
                        pos = GoJsonSyntax.SkipSpace(b, pos);
                        if (b[pos++] == ']')
                        {
                            return list;
                        }
                        pos = GoJsonSyntax.SkipSpace(b, pos);
                    }
                }
                case (byte)'{':
                {
                    var dict = new Dictionary<string, object?>(StringComparer.Ordinal);
                    if (BeginObject(b, ref pos))
                    {
                        do
                        {
                            string key = ReadKey(b, ref pos);
                            _path.Add((key, 0));
                            dict[key] = AnyValue(b, ref pos);
                            _path.RemoveAt(_path.Count - 1);
                        }
                        while (NextEntry(b, ref pos));
                    }
                    return dict;
                }
                default:
                {
                    end = GoJsonSyntax.SkipValue(b, pos);
                    string lit = Encoding.UTF8.GetString(b[pos..end]);
                    pos = end;
                    if (!GoText.TryParseFloat(lit, out double d, out _) || double.IsInfinity(d))
                    {
                        Fail("number " + lit, new GoScalar(GoKind.Int, "float64", typeof(long), 64));
                        return null;
                    }
                    return d;
                }
            }
        }
    }
}
