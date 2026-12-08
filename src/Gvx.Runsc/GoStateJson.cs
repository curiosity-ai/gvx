// Go encoding/json for runsc's hand-written state types (the container and
// sandbox state files): a writer that emits Go's bytes, and an object reader
// that matches names exactly or else case-insensitively, as json.Unmarshal
// does.

using System.Buffers;
using System.Globalization;
using System.Text;

namespace Gvx.Runsc;

/// <summary>Writes a JSON object field by field with Go's formatting.</summary>
public sealed class GoJsonWriter
{
    private readonly ArrayBufferWriter<byte> _w = new();
    private readonly Stack<bool> _first = new();

    /// <summary>The bytes written so far.</summary>
    public ReadOnlySpan<byte> Written => _w.WrittenSpan;

    /// <summary>Starts an object.</summary>
    public GoJsonWriter Begin()
    {
        _w.Write("{"u8);
        _first.Push(true);
        return this;
    }

    /// <summary>Ends an object.</summary>
    public GoJsonWriter End()
    {
        _w.Write("}"u8);
        _first.Pop();
        return this;
    }

    /// <summary>Writes a field name and its colon.</summary>
    public GoJsonWriter Key(string name)
    {
        if (!_first.Pop())
        {
            _w.Write(","u8);
        }
        _first.Push(false);
        GoText.AppendJsonString(_w, Encoding.UTF8.GetBytes(name));
        _w.Write(":"u8);
        return this;
    }

    /// <summary>Writes a string value.</summary>
    public GoJsonWriter Str(string v)
    {
        GoText.AppendJsonString(_w, Encoding.UTF8.GetBytes(v));
        return this;
    }

    /// <summary>Writes a signed integer value.</summary>
    public GoJsonWriter Int(long v)
    {
        _w.Write(Encoding.ASCII.GetBytes(v.ToString(CultureInfo.InvariantCulture)));
        return this;
    }

    /// <summary>Writes an unsigned integer value.</summary>
    public GoJsonWriter Uint(ulong v)
    {
        _w.Write(Encoding.ASCII.GetBytes(v.ToString(CultureInfo.InvariantCulture)));
        return this;
    }

    /// <summary>Writes a boolean value.</summary>
    public GoJsonWriter Bool(bool v)
    {
        _w.Write(v ? "true"u8 : "false"u8);
        return this;
    }

    /// <summary>Writes null.</summary>
    public GoJsonWriter Null()
    {
        _w.Write("null"u8);
        return this;
    }

    /// <summary>Writes an encoded value as it is.</summary>
    public GoJsonWriter Raw(ReadOnlySpan<byte> v)
    {
        _w.Write(v);
        return this;
    }

    /// <summary>Writes a map[string]string with sorted keys, or null.</summary>
    public GoJsonWriter StringMap(IReadOnlyDictionary<string, string>? m)
    {
        if (m is null)
        {
            return Null();
        }
        Begin();
        foreach (string k in m.Keys.Order(StringComparer.Ordinal))
        {
            Key(k).Str(m[k]);
        }
        return End();
    }

    /// <summary>Writes a []string, or null.</summary>
    public GoJsonWriter StringList(IEnumerable<string>? l)
    {
        if (l is null)
        {
            return Null();
        }
        _w.Write("["u8);
        bool first = true;
        foreach (string s in l)
        {
            if (!first)
            {
                _w.Write(","u8);
            }
            first = false;
            Str(s);
        }
        _w.Write("]"u8);
        return this;
    }

    /// <summary>Returns the bytes written.</summary>
    public byte[] ToArray() => _w.WrittenSpan.ToArray();
}

/// <summary>Reads Go JSON objects into hand-written state types.</summary>
public static class GoJsonReader
{
    /// <summary>A JSON syntax or type error, with Go's text where it matters.</summary>
    public sealed class JsonException(string message) : RunscException(message);

    /// <summary>
    /// Visits the fields of the object in data. Names match fields exactly,
    /// or else case-insensitively; set picks the field for a name and
    /// returns false for unknown names, which are skipped.
    /// </summary>
    public static void Object(ReadOnlySpan<byte> data, string[] fields, ObjectVisitor visit)
    {
        if (GoJsonSyntax.Validate(data) is { } err)
        {
            throw new JsonException(err);
        }
        int pos = GoJsonSyntax.SkipSpace(data, 0);
        if (data[pos] == 'n')
        {
            return;
        }
        if (data[pos] != '{')
        {
            throw new JsonException($"json: cannot unmarshal {GoJsonSyntax.KindOf(data[pos])} into Go value of type struct");
        }
        pos = GoJsonSyntax.SkipSpace(data, pos + 1);
        while (data[pos] != '}')
        {
            int end = GoJsonSyntax.SkipString(data, pos);
            string key = GoJsonSyntax.Unquote(data[pos..end]);
            pos = GoJsonSyntax.SkipSpace(data, GoJsonSyntax.SkipSpace(data, end) + 1);
            int vend = GoJsonSyntax.SkipValue(data, pos);
            string? field = Match(fields, key);
            if (field is not null)
            {
                visit(field, data[pos..vend]);
            }
            pos = GoJsonSyntax.SkipSpace(data, vend);
            if (data[pos] == ',')
            {
                pos = GoJsonSyntax.SkipSpace(data, pos + 1);
            }
        }
    }

    /// <summary>Called for each known field with its encoded value.</summary>
    public delegate void ObjectVisitor(string field, ReadOnlySpan<byte> value);

    private static string? Match(string[] fields, string key)
    {
        foreach (string f in fields)
        {
            if (f == key)
            {
                return f;
            }
        }
        foreach (string f in fields)
        {
            if (string.Equals(f, key, StringComparison.OrdinalIgnoreCase))
            {
                return f;
            }
        }
        return null;
    }

    /// <summary>Reports whether v is null.</summary>
    public static bool IsNull(ReadOnlySpan<byte> v) => v.Length > 0 && v[0] == 'n';

    /// <summary>Decodes a string; null keeps cur.</summary>
    public static string String(ReadOnlySpan<byte> v, string cur) =>
        IsNull(v) ? cur : v[0] == '"' ? GoJsonSyntax.Unquote(v) : throw Mismatch(v, "string");

    /// <summary>Decodes an integer; null keeps cur.</summary>
    public static long Int(ReadOnlySpan<byte> v, long cur)
    {
        if (IsNull(v))
        {
            return cur;
        }
        if (long.TryParse(v, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out long r))
        {
            return r;
        }
        throw Mismatch(v, "int");
    }

    /// <summary>Decodes an unsigned integer; null keeps cur.</summary>
    public static ulong Uint(ReadOnlySpan<byte> v, ulong cur)
    {
        if (IsNull(v))
        {
            return cur;
        }
        if (ulong.TryParse(v, NumberStyles.None, CultureInfo.InvariantCulture, out ulong r))
        {
            return r;
        }
        throw Mismatch(v, "uint64");
    }

    /// <summary>Decodes a boolean; null keeps cur.</summary>
    public static bool Bool(ReadOnlySpan<byte> v, bool cur) =>
        IsNull(v) ? cur : v[0] == 't' ? true : v[0] == 'f' ? false : throw Mismatch(v, "bool");

    /// <summary>Decodes a map[string]string; null yields null.</summary>
    public static Dictionary<string, string>? StringMap(ReadOnlySpan<byte> v)
    {
        if (IsNull(v))
        {
            return null;
        }
        if (v[0] != '{')
        {
            throw Mismatch(v, "map[string]string");
        }
        var m = new Dictionary<string, string>();
        int pos = GoJsonSyntax.SkipSpace(v, 1);
        while (v[pos] != '}')
        {
            int end = GoJsonSyntax.SkipString(v, pos);
            string key = GoJsonSyntax.Unquote(v[pos..end]);
            pos = GoJsonSyntax.SkipSpace(v, GoJsonSyntax.SkipSpace(v, end) + 1);
            int vend = GoJsonSyntax.SkipValue(v, pos);
            m[key] = String(v[pos..vend], "");
            pos = GoJsonSyntax.SkipSpace(v, vend);
            if (v[pos] == ',')
            {
                pos = GoJsonSyntax.SkipSpace(v, pos + 1);
            }
        }
        return m;
    }

    /// <summary>Decodes a []string; null yields null.</summary>
    public static List<string>? StringList(ReadOnlySpan<byte> v)
    {
        var l = new List<string>();
        foreach ((int s, int e) in Elements(v))
        {
            l.Add(String(v[s..e], ""));
        }
        return IsNull(v) ? null : l;
    }

    /// <summary>The element ranges of an array; none for null.</summary>
    public static List<(int Start, int End)> Elements(ReadOnlySpan<byte> v)
    {
        var r = new List<(int, int)>();
        if (IsNull(v))
        {
            return r;
        }
        if (v[0] != '[')
        {
            throw Mismatch(v, "slice");
        }
        int pos = GoJsonSyntax.SkipSpace(v, 1);
        while (v[pos] != ']')
        {
            int end = GoJsonSyntax.SkipValue(v, pos);
            r.Add((pos, end));
            pos = GoJsonSyntax.SkipSpace(v, end);
            if (v[pos] == ',')
            {
                pos = GoJsonSyntax.SkipSpace(v, pos + 1);
            }
        }
        return r;
    }

    private static JsonException Mismatch(ReadOnlySpan<byte> v, string type) =>
        new($"json: cannot unmarshal {GoJsonSyntax.KindOf(v[0])} into Go value of type {type}");
}
