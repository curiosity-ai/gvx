// The parts of Go's encoding/json (Go 1.27, backed by encoding/json/v2 in
// legacy mode) that statefile uses: json.Marshal and json.Unmarshal of a
// map[string]string, including Go's error text.
//
// Unmarshal first validates the whole input like jsontext (invalid UTF-8
// allowed, duplicate names allowed, nesting limited to 10000), then decodes.
// Invalid UTF-8 bytes and unpaired surrogate escapes decode to U+FFFD, one
// per byte or escape, as in Go.

using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.Unicode;

namespace Gvx.State.Statefile;

/// <summary>Go encoding/json for map[string]string.</summary>
internal static class GoJson
{
    // ---------------------------------------------------------------- Marshal

    /// <summary>
    /// json.Marshal of a map[string]string: keys sorted by their UTF-8
    /// bytes, HTML characters and U+2028/U+2029 escaped, unpaired surrogates
    /// written as U+FFFD.
    /// </summary>
    public static byte[] MarshalStringMap(IEnumerable<KeyValuePair<string, string>> map)
    {
        var entries = new List<(byte[] Key, string Value)>();
        foreach (KeyValuePair<string, string> kv in map)
        {
            entries.Add((ToUtf8(kv.Key), kv.Value ?? throw new ArgumentException("metadata value is null")));
        }
        entries.Sort((a, b) => a.Key.AsSpan().SequenceCompareTo(b.Key));
        var w = new ArrayBufferWriter<byte>();
        w.Write("{"u8);
        for (int i = 0; i < entries.Count; i++)
        {
            if (i > 0)
            {
                w.Write(","u8);
            }
            GoText.AppendJsonString(w, entries[i].Key);
            w.Write(":"u8);
            GoText.AppendJsonString(w, ToUtf8(entries[i].Value));
        }
        w.Write("}"u8);
        return w.WrittenSpan.ToArray();
    }

    /// <summary>Encodes s as UTF-8, replacing unpaired surrogates with U+FFFD.</summary>
    private static byte[] ToUtf8(string s) => Encoding.UTF8.GetBytes(s);

    // -------------------------------------------------------------- Unmarshal

    /// <summary>
    /// json.Unmarshal into a map[string]string. Returns null for a JSON null.
    /// On error returns null and sets error to Go's text.
    /// </summary>
    public static Dictionary<string, string>? UnmarshalStringMap(ReadOnlySpan<byte> b, out string? error)
    {
        error = GoJsonSyntax.Validate(b);
        if (error is not null)
        {
            return null;
        }
        int pos = GoJsonSyntax.SkipSpace(b, 0);
        switch (b[pos])
        {
            case (byte)'n':
                return null;
            case (byte)'{':
                break;
            default:
                error = $"json: cannot unmarshal {GoJsonSyntax.KindOf(b[pos])} into Go value of type map[string]string";
                return null;
        }
        var m = new Dictionary<string, string>(StringComparer.Ordinal);
        pos = GoJsonSyntax.SkipSpace(b, pos + 1);
        if (b[pos] == '}')
        {
            return m;
        }
        while (true)
        {
            int end = GoJsonSyntax.SkipString(b, pos);
            string key = GoJsonSyntax.Unquote(b[pos..end]);
            pos = GoJsonSyntax.SkipSpace(b, end);
            pos = GoJsonSyntax.SkipSpace(b, pos + 1); // ':'
            byte c = b[pos];
            if (c == '"')
            {
                end = GoJsonSyntax.SkipString(b, pos);
                m[key] = GoJsonSyntax.Unquote(b[pos..end]);
            }
            else
            {
                end = GoJsonSyntax.SkipValue(b, pos);
                // Go stores the zero value for null and for a mismatched kind.
                m[key] = "";
                if (c != 'n')
                {
                    error ??= TypeError(GoJsonSyntax.KindOf(c), key);
                }
            }
            pos = GoJsonSyntax.SkipSpace(b, end);
            if (b[pos] == '}')
            {
                break;
            }
            pos = GoJsonSyntax.SkipSpace(b, pos + 1); // ','
        }
        return error is null ? m : null;
    }

    /// <summary>The UnmarshalTypeError text for a map element, whose path is the JSON pointer of key.</summary>
    private static string TypeError(string kind, string key)
    {
        string field = key.Replace("~", "~0", StringComparison.Ordinal).Replace("/", "~1", StringComparison.Ordinal);
        if (field.Length == 0)
        {
            return $"json: cannot unmarshal {kind} into Go value of type string";
        }
        // A last path token of digits looks like an array index to Go.
        string last = field[(field.LastIndexOf('.') + 1)..];
        string into = last.Length > 0 && last.AsSpan().TrimEnd("0123456789").IsEmpty ? "" : "Go struct field ";
        return $"json: cannot unmarshal {kind} into {into}.{field} of type string";
    }

}
