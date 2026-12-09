// Go encoding/json behavior for the structures of pkg/oci: a small DOM that
// json.Unmarshal binds the way Go does (exact field names first, then
// case-insensitive ones, later duplicates win, null leaves a field alone, a
// type mismatch is reported after the rest decodes), and a writer that
// produces json.Marshal's bytes (struct fields in declaration order, sorted
// map keys, HTML escaping, base64 byte slices).

using System.Buffers;
using System.Globalization;
using System.Text;

namespace Gvx.Oci;

/// <summary>A JSON decode error with Go's message.</summary>
public sealed class GoJsonException(string message) : OciException(message)
{
}

/// <summary>A parsed JSON value.</summary>
internal sealed class JVal
{
    public enum K : byte
    {
        Null,
        Bool,
        Number,
        String,
        Array,
        Object,
    }

    public K Kind;
    public bool Bool;
    public string Text = "";
    public List<JVal>? Items;
    public List<KeyValuePair<string, JVal>>? Members;

    /// <summary>The raw bytes of the value in its source.</summary>
    public ReadOnlyMemory<byte> Raw;

    /// <summary>The JSON kind name in Go's type errors.</summary>
    public string KindName => Kind switch
    {
        K.Bool => "bool",
        K.Number => "number",
        K.String => "string",
        K.Array => "array",
        K.Object => "object",
        _ => "null",
    };

    /// <summary>json.Unmarshal syntax: throws GoJsonException with Go's text.</summary>
    public static JVal Parse(ReadOnlyMemory<byte> data)
    {
        string? err = GoJsonSyntax.Validate(data.Span);
        if (err is not null)
        {
            throw new GoJsonException(err);
        }
        int pos = 0;
        return ParseValue(data, ref pos);
    }

    private static JVal ParseValue(ReadOnlyMemory<byte> data, ref int pos)
    {
        ReadOnlySpan<byte> b = data.Span;
        pos = GoJsonSyntax.SkipSpace(b, pos);
        int start = pos;
        var v = new JVal();
        switch (b[pos])
        {
            case (byte)'{':
                v.Kind = K.Object;
                v.Members = [];
                pos++;
                pos = GoJsonSyntax.SkipSpace(b, pos);
                if (b[pos] == '}')
                {
                    pos++;
                    break;
                }
                while (true)
                {
                    pos = GoJsonSyntax.SkipSpace(b, pos);
                    int ks = pos;
                    pos = GoJsonSyntax.SkipString(b, pos);
                    string key = GoJsonSyntax.Unquote(b[ks..pos]);
                    pos = GoJsonSyntax.SkipSpace(b, pos);
                    pos++; // ':'
                    JVal item = ParseValue(data, ref pos);
                    v.Members.Add(new KeyValuePair<string, JVal>(key, item));
                    pos = GoJsonSyntax.SkipSpace(b, pos);
                    if (b[pos++] == '}')
                    {
                        break;
                    }
                }
                break;
            case (byte)'[':
                v.Kind = K.Array;
                v.Items = [];
                pos++;
                pos = GoJsonSyntax.SkipSpace(b, pos);
                if (b[pos] == ']')
                {
                    pos++;
                    break;
                }
                while (true)
                {
                    v.Items.Add(ParseValue(data, ref pos));
                    pos = GoJsonSyntax.SkipSpace(b, pos);
                    if (b[pos++] == ']')
                    {
                        break;
                    }
                }
                break;
            case (byte)'"':
                v.Kind = K.String;
                pos = GoJsonSyntax.SkipString(b, pos);
                v.Text = GoJsonSyntax.Unquote(b[start..pos]);
                break;
            case (byte)'t':
                v.Kind = K.Bool;
                v.Bool = true;
                pos += 4;
                break;
            case (byte)'f':
                v.Kind = K.Bool;
                pos += 5;
                break;
            case (byte)'n':
                v.Kind = K.Null;
                pos += 4;
                break;
            default:
                v.Kind = K.Number;
                pos = GoJsonSyntax.SkipValue(b, pos);
                v.Text = Encoding.ASCII.GetString(b[start..pos]);
                break;
        }
        v.Raw = data[start..pos];
        return v;
    }
}

/// <summary>
/// Binds a JVal object into Go struct fields. The first type error is kept
/// and thrown by Finish, as json.Unmarshal reports it after decoding the rest.
/// </summary>
internal sealed class JBind(string rootType)
{
    private string? _err;

    /// <summary>Records a type error for field path of Go type goType.</summary>
    public void TypeError(JVal v, string path, string goType)
    {
        if (_err is not null)
        {
            return;
        }
        string what = v.KindName;
        _err = path == ""
            ? $"json: cannot unmarshal {what} into Go value of type {goType}"
            : $"json: cannot unmarshal {what} into Go struct field {rootType}.{path} of type {goType}";
    }

    /// <summary>A map key as a path element: JSON pointer escaping, as Go 1.27's errors print it.</summary>
    public static string KeyPath(string path, string key) => path + "." + key.Replace("~", "~0", StringComparison.Ordinal).Replace("/", "~1", StringComparison.Ordinal);

    /// <summary>Records an error with fixed text.</summary>
    public void Error(string text) => _err ??= text;

    /// <summary>Throws the first error.</summary>
    public void Finish()
    {
        if (_err is not null)
        {
            throw new GoJsonException(_err);
        }
    }

    /// <summary>
    /// Visits the members of an object that name one of the fields. Exact
    /// names match first; otherwise the first case-insensitive field.
    /// </summary>
    public static void Fields(JVal obj, ReadOnlySpan<string> fields, Action<int, JVal> set)
    {
        foreach (KeyValuePair<string, JVal> kv in obj.Members!)
        {
            int idx = -1;
            for (int i = 0; i < fields.Length; i++)
            {
                if (fields[i] == kv.Key)
                {
                    idx = i;
                    break;
                }
            }
            if (idx < 0)
            {
                for (int i = 0; i < fields.Length; i++)
                {
                    if (GoText.EqualFold(fields[i], kv.Key))
                    {
                        idx = i;
                        break;
                    }
                }
            }
            if (idx >= 0)
            {
                set(idx, kv.Value);
            }
        }
    }

    public string Str(JVal v, string path, string cur, string goType = "string")
    {
        switch (v.Kind)
        {
            case JVal.K.Null:
                return cur;
            case JVal.K.String:
                return v.Text;
            default:
                TypeError(v, path, goType);
                return cur;
        }
    }

    public long Int(JVal v, string path, long cur, string goType)
    {
        switch (v.Kind)
        {
            case JVal.K.Null:
                return cur;
            case JVal.K.Number:
                if (long.TryParse(v.Text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out long n) &&
                    (goType != "int32" || n == (int)n))
                {
                    return n;
                }
                TypeError(v, path, goType);
                return cur;
            default:
                TypeError(v, path, goType);
                return cur;
        }
    }

    public bool Bool(JVal v, string path, bool cur)
    {
        switch (v.Kind)
        {
            case JVal.K.Null:
                return cur;
            case JVal.K.Bool:
                return v.Bool;
            default:
                TypeError(v, path, "bool");
                return cur;
        }
    }

    public List<string>? StrList(JVal v, string path, List<string>? cur, string elemType = "string")
    {
        switch (v.Kind)
        {
            case JVal.K.Null:
                return null;
            case JVal.K.Array:
                var list = new List<string>(v.Items!.Count);
                foreach (JVal item in v.Items)
                {
                    list.Add(Str(item, path, "", elemType));
                }
                return list;
            default:
                TypeError(v, path, "[]" + elemType);
                return cur;
        }
    }

    public Dictionary<string, string>? StrMap(JVal v, string path, Dictionary<string, string>? cur)
    {
        switch (v.Kind)
        {
            case JVal.K.Null:
                return null;
            case JVal.K.Object:
                cur ??= new Dictionary<string, string>(StringComparer.Ordinal);
                foreach (KeyValuePair<string, JVal> kv in v.Members!)
                {
                    cur[kv.Key] = Str(kv.Value, KeyPath(path, kv.Key), cur.TryGetValue(kv.Key, out string? old) ? old : "");
                }
                return cur;
            default:
                TypeError(v, path, "map[string]string");
                return cur;
        }
    }

    /// <summary>A map[string]struct{}: the keys of an object.</summary>
    public HashSet<string>? KeySet(JVal v, string path, HashSet<string>? cur)
    {
        switch (v.Kind)
        {
            case JVal.K.Null:
                return null;
            case JVal.K.Object:
                cur ??= new HashSet<string>(StringComparer.Ordinal);
                foreach (KeyValuePair<string, JVal> kv in v.Members!)
                {
                    if (kv.Value.Kind is JVal.K.Object or JVal.K.Null)
                    {
                        cur.Add(kv.Key);
                    }
                    else
                    {
                        TypeError(kv.Value, KeyPath(path, kv.Key), "struct {}");
                    }
                }
                return cur;
            default:
                TypeError(v, path, "map[string]struct {}");
                return cur;
        }
    }

    /// <summary>A []byte: base64 text.</summary>
    public byte[]? Bytes(JVal v, string path, byte[]? cur)
    {
        switch (v.Kind)
        {
            case JVal.K.Null:
                return null;
            case JVal.K.String:
                try
                {
                    return Convert.FromBase64String(v.Text);
                }
                catch (FormatException)
                {
                    Error("illegal base64 data at input byte 0");
                    return cur;
                }
            default:
                TypeError(v, path, "[]uint8");
                return cur;
        }
    }
}

/// <summary>Writes JSON the way Go's json.Marshal does.</summary>
internal sealed class GoJsonWriter
{
    private readonly ArrayBufferWriter<byte> _w = new();
    private readonly Stack<bool> _first = new();

    public byte[] ToArray() => _w.WrittenSpan.ToArray();

    public ReadOnlySpan<byte> Written => _w.WrittenSpan;

    public GoJsonWriter BeginObject()
    {
        Comma();
        _w.Write("{"u8);
        _first.Push(true);
        return this;
    }

    public GoJsonWriter EndObject()
    {
        _first.Pop();
        _w.Write("}"u8);
        return this;
    }

    public GoJsonWriter BeginArray()
    {
        Comma();
        _w.Write("["u8);
        _first.Push(true);
        return this;
    }

    public GoJsonWriter EndArray()
    {
        _first.Pop();
        _w.Write("]"u8);
        return this;
    }

    private bool _afterKey;

    private void Comma()
    {
        if (_afterKey)
        {
            _afterKey = false;
            return;
        }
        if (_first.Count > 0)
        {
            if (!_first.Peek())
            {
                _w.Write(","u8);
            }
            _first.Pop();
            _first.Push(false);
        }
    }

    public GoJsonWriter Key(string k)
    {
        Comma();
        GoText.AppendJsonString(_w, Encoding.UTF8.GetBytes(k));
        _w.Write(":"u8);
        _afterKey = true;
        return this;
    }

    public GoJsonWriter String(string s)
    {
        Comma();
        GoText.AppendJsonString(_w, Encoding.UTF8.GetBytes(s));
        return this;
    }

    public GoJsonWriter Int(long n)
    {
        Comma();
        _w.Write(Encoding.ASCII.GetBytes(n.ToString(CultureInfo.InvariantCulture)));
        return this;
    }

    public GoJsonWriter Bool(bool b)
    {
        Comma();
        _w.Write(b ? "true"u8 : "false"u8);
        return this;
    }

    public GoJsonWriter Null()
    {
        Comma();
        _w.Write("null"u8);
        return this;
    }

    /// <summary>A []byte as base64, or null for a nil slice.</summary>
    public GoJsonWriter Bytes(byte[]? b) => b is null ? Null() : String(Convert.ToBase64String(b));

    /// <summary>Writes already-valid JSON compacted, with HTML escaping (json.RawMessage).</summary>
    public GoJsonWriter Raw(ReadOnlySpan<byte> raw)
    {
        Comma();
        Compact(_w, raw);
        return this;
    }

    public GoJsonWriter StrList(IReadOnlyList<string>? list)
    {
        if (list is null)
        {
            return Null();
        }
        BeginArray();
        foreach (string s in list)
        {
            String(s);
        }
        return EndArray();
    }

    /// <summary>json.Compact with HTML escaping, as Marshal applies to a RawMessage.</summary>
    public static void Compact(IBufferWriter<byte> w, ReadOnlySpan<byte> src)
    {
        int i = 0;
        while (i < src.Length)
        {
            byte c = src[i];
            if (GoJsonSyntax.IsSpace(c))
            {
                i++;
                continue;
            }
            if (c == '"')
            {
                int end = GoJsonSyntax.SkipString(src, i);
                // Re-escape HTML characters and U+2028/U+2029 inside the literal.
                ReadOnlySpan<byte> lit = src[i..end];
                int start = 0;
                for (int j = 0; j < lit.Length; j++)
                {
                    byte d = lit[j];
                    if (d is (byte)'<' or (byte)'>' or (byte)'&')
                    {
                        w.Write(lit[start..j]);
                        w.Write(d == '<' ? "\\u003c"u8 : d == '>' ? "\\u003e"u8 : "\\u0026"u8);
                        start = j + 1;
                    }
                    else if (d == 0xE2 && j + 2 < lit.Length && lit[j + 1] == 0x80 && (lit[j + 2] == 0xA8 || lit[j + 2] == 0xA9))
                    {
                        w.Write(lit[start..j]);
                        w.Write(lit[j + 2] == 0xA8 ? "\\u2028"u8 : "\\u2029"u8);
                        j += 2;
                        start = j + 1;
                    }
                    else if (d == '\\')
                    {
                        j++;
                    }
                }
                w.Write(lit[start..]);
                i = end;
                continue;
            }
            w.Write(src.Slice(i, 1));
            i++;
        }
    }

    /// <summary>json.Indent of compact JSON with prefix "" and the given indent.</summary>
    public static byte[] Indent(ReadOnlySpan<byte> src, string indent)
    {
        var w = new ArrayBufferWriter<byte>();
        byte[] ind = Encoding.ASCII.GetBytes(indent);
        int depth = 0;
        bool needIndent = false;
        void Newline(int d)
        {
            w.Write("\n"u8);
            for (int k = 0; k < d; k++)
            {
                w.Write(ind);
            }
        }
        for (int i = 0; i < src.Length; i++)
        {
            byte c = src[i];
            if (c == '"')
            {
                if (needIndent)
                {
                    needIndent = false;
                    depth++;
                    Newline(depth);
                }
                int end = GoJsonSyntax.SkipString(src, i);
                w.Write(src[i..end]);
                i = end - 1;
                continue;
            }
            if (needIndent && c != ']' && c != '}')
            {
                needIndent = false;
                depth++;
                Newline(depth);
            }
            switch (c)
            {
                case (byte)'{' or (byte)'[':
                    needIndent = true;
                    w.Write(src.Slice(i, 1));
                    break;
                case (byte)',':
                    w.Write(","u8);
                    Newline(depth);
                    break;
                case (byte)':':
                    w.Write(": "u8);
                    break;
                case (byte)'}' or (byte)']':
                    if (needIndent)
                    {
                        needIndent = false;
                    }
                    else
                    {
                        depth--;
                        Newline(depth);
                    }
                    w.Write(src.Slice(i, 1));
                    break;
                default:
                    w.Write(src.Slice(i, 1));
                    break;
            }
        }
        return w.WrittenSpan.ToArray();
    }
}
