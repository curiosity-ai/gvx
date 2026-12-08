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
    private const int MaxNestingDepth = 10000;

    private const string UnexpectedEnd = "unexpected end of JSON input";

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
        error = Validate(b);
        if (error is not null)
        {
            return null;
        }
        int pos = SkipSpace(b, 0);
        switch (b[pos])
        {
            case (byte)'n':
                return null;
            case (byte)'{':
                break;
            default:
                error = $"json: cannot unmarshal {KindOf(b[pos])} into Go value of type map[string]string";
                return null;
        }
        var m = new Dictionary<string, string>(StringComparer.Ordinal);
        pos = SkipSpace(b, pos + 1);
        if (b[pos] == '}')
        {
            return m;
        }
        while (true)
        {
            int end = SkipString(b, pos);
            string key = Unquote(b[pos..end]);
            pos = SkipSpace(b, end);
            pos = SkipSpace(b, pos + 1); // ':'
            byte c = b[pos];
            if (c == '"')
            {
                end = SkipString(b, pos);
                m[key] = Unquote(b[pos..end]);
            }
            else
            {
                end = SkipValue(b, pos);
                // Go stores the zero value for null and for a mismatched kind.
                m[key] = "";
                if (c != 'n')
                {
                    error ??= TypeError(KindOf(c), key);
                }
            }
            pos = SkipSpace(b, end);
            if (b[pos] == '}')
            {
                break;
            }
            pos = SkipSpace(b, pos + 1); // ','
        }
        return error is null ? m : null;
    }

    private static string KindOf(byte c) => c switch
    {
        (byte)'"' => "string",
        (byte)'{' => "object",
        (byte)'[' => "array",
        (byte)'t' or (byte)'f' => "bool",
        (byte)'n' => "null",
        _ => "number",
    };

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

    private static bool IsSpace(byte c) => c is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n';

    private static int SkipSpace(ReadOnlySpan<byte> b, int pos)
    {
        while (pos < b.Length && IsSpace(b[pos]))
        {
            pos++;
        }
        return pos;
    }

    /// <summary>Skips a string token of valid input.</summary>
    private static int SkipString(ReadOnlySpan<byte> b, int pos)
    {
        pos++;
        while (b[pos] != '"')
        {
            pos += b[pos] == '\\' ? 2 : 1;
        }
        return pos + 1;
    }

    /// <summary>Skips any value of valid input.</summary>
    private static int SkipValue(ReadOnlySpan<byte> b, int pos)
    {
        int depth = 0;
        do
        {
            byte c = b[pos];
            if (c == '"')
            {
                pos = SkipString(b, pos);
                continue;
            }
            if (c is (byte)'{' or (byte)'[')
            {
                depth++;
            }
            else if (c is (byte)'}' or (byte)']')
            {
                depth--;
            }
            else if (depth == 0)
            {
                // A scalar: runs to the next delimiter.
                while (pos < b.Length && !IsSpace(b[pos]) && b[pos] is not ((byte)',' or (byte)'}' or (byte)']'))
                {
                    pos++;
                }
                return pos;
            }
            pos++;
        }
        while (depth > 0);
        return pos;
    }

    /// <summary>Decodes a string token, replacing invalid UTF-8 and unpaired surrogates with U+FFFD.</summary>
    private static string Unquote(ReadOnlySpan<byte> s)
    {
        s = s[1..^1];
        if (s.IndexOf((byte)'\\') < 0 && Utf8.IsValid(s))
        {
            return Encoding.UTF8.GetString(s);
        }
        var sb = new StringBuilder(s.Length);
        int n = 0;
        while (n < s.Length)
        {
            byte c = s[n];
            if (c == '\\')
            {
                byte e = s[n + 1];
                switch (e)
                {
                    case (byte)'"' or (byte)'\\' or (byte)'/':
                        sb.Append((char)e);
                        n += 2;
                        continue;
                    case (byte)'b':
                        sb.Append('\b');
                        n += 2;
                        continue;
                    case (byte)'f':
                        sb.Append('\f');
                        n += 2;
                        continue;
                    case (byte)'n':
                        sb.Append('\n');
                        n += 2;
                        continue;
                    case (byte)'r':
                        sb.Append('\r');
                        n += 2;
                        continue;
                    case (byte)'t':
                        sb.Append('\t');
                        n += 2;
                        continue;
                }
                // \uXXXX, valid after Validate.
                int v1 = ParseHex16(s.Slice(n + 2, 4));
                n += 6;
                int r = v1;
                if (char.IsSurrogate((char)v1))
                {
                    r = 0xFFFD;
                    if (v1 <= 0xDBFF && n + 6 <= s.Length && s[n] == '\\' && s[n + 1] == 'u')
                    {
                        int v2 = ParseHex16(s.Slice(n + 2, 4));
                        if (v2 is >= 0xDC00 and <= 0xDFFF)
                        {
                            r = char.ConvertToUtf32((char)v1, (char)v2);
                            n += 6;
                        }
                    }
                }
                sb.Append(new Rune(r).ToString());
                continue;
            }
            if (c < 0x80)
            {
                sb.Append((char)c);
                n++;
                continue;
            }
            (int rune, int size) = GoText.DecodeRune(s[n..]);
            sb.Append(new Rune(rune).ToString());
            n += size;
        }
        return sb.ToString();
    }

    private static int ParseHex16(ReadOnlySpan<byte> h)
    {
        int v = 0;
        foreach (byte c in h)
        {
            int d = c switch
            {
                >= (byte)'0' and <= (byte)'9' => c - '0',
                >= (byte)'a' and <= (byte)'f' => c - 'a' + 10,
                >= (byte)'A' and <= (byte)'F' => c - 'A' + 10,
                _ => -1,
            };
            if (d < 0)
            {
                return -1;
            }
            v = v << 4 | d;
        }
        return v;
    }

    // ------------------------------------------------------------- Validation

    private enum After : byte
    {
        TopLevel,
        ObjectValue,
        ArrayElement,
    }

    /// <summary>Checks the syntax of a whole input. Returns Go's error text, or null.</summary>
    private static string? Validate(ReadOnlySpan<byte> b)
    {
        // Open containers: '{' or '['. Shallow inputs stay on the stack.
        var stack = new ContainerStack(stackalloc byte[64]);
        int pos = SkipSpace(b, 0);
        while (true)
        {
            // Expect a value at pos.
            if (pos >= b.Length)
            {
                return UnexpectedEnd;
            }
            byte c = b[pos];
            string? err;
            switch (c)
            {
                case (byte)'{':
                case (byte)'[':
                    if (stack.Count == MaxNestingDepth)
                    {
                        return "exceeded max depth";
                    }
                    stack.Push(c);
                    pos = SkipSpace(b, pos + 1);
                    if (pos >= b.Length)
                    {
                        return UnexpectedEnd;
                    }
                    if (b[pos] == (c == '{' ? '}' : ']'))
                    {
                        stack.Pop();
                        pos++;
                        break;
                    }
                    if (c == '{')
                    {
                        err = ObjectName(b, ref pos);
                        if (err is not null)
                        {
                            return err;
                        }
                    }
                    continue;
                case (byte)'"':
                    err = ConsumeString(b, ref pos);
                    if (err is not null)
                    {
                        return err;
                    }
                    break;
                case (byte)'t':
                    err = ConsumeLiteral(b, ref pos, "true");
                    if (err is not null)
                    {
                        return err;
                    }
                    break;
                case (byte)'f':
                    err = ConsumeLiteral(b, ref pos, "false");
                    if (err is not null)
                    {
                        return err;
                    }
                    break;
                case (byte)'n':
                    err = ConsumeLiteral(b, ref pos, "null");
                    if (err is not null)
                    {
                        return err;
                    }
                    break;
                case (byte)'-':
                case >= (byte)'0' and <= (byte)'9':
                    err = ConsumeNumber(b, ref pos);
                    if (err is not null)
                    {
                        return err;
                    }
                    break;
                default:
                    return InvalidCharacter(b[pos..], "looking for beginning of value");
            }

            // After a complete value: close containers or find the next value.
            while (true)
            {
                pos = SkipSpace(b, pos);
                if (stack.Count == 0)
                {
                    return pos < b.Length ? InvalidCharacter(b[pos..], "after top-level value") : null;
                }
                if (pos >= b.Length)
                {
                    return UnexpectedEnd;
                }
                byte top = stack.Top;
                byte d = b[pos];
                if (d == ',')
                {
                    pos = SkipSpace(b, pos + 1);
                    if (top == '{')
                    {
                        err = ObjectName(b, ref pos);
                        if (err is not null)
                        {
                            return err;
                        }
                    }
                    break;
                }
                if (d == (top == '{' ? '}' : ']'))
                {
                    stack.Pop();
                    pos++;
                    continue;
                }
                return InvalidCharacter(b[pos..], top == '{' ? "after object key:value pair" : "after array element");
            }
        }
    }

    /// <summary>A stack of open containers that spills to the heap past its first span.</summary>
    private ref struct ContainerStack(Span<byte> initial)
    {
        private Span<byte> _items = initial;

        public int Count { get; private set; }

        public readonly byte Top => _items[Count - 1];

        public void Push(byte c)
        {
            if (Count == _items.Length)
            {
                byte[] bigger = new byte[MaxNestingDepth];
                _items.CopyTo(bigger);
                _items = bigger;
            }
            _items[Count++] = c;
        }

        public void Pop() => Count--;
    }

    /// <summary>Consumes an object name and its colon; pos ends at the value.</summary>
    private static string? ObjectName(ReadOnlySpan<byte> b, ref int pos)
    {
        if (pos >= b.Length)
        {
            return UnexpectedEnd;
        }
        if (b[pos] != '"')
        {
            return InvalidCharacter(b[pos..], "looking for beginning of object key string");
        }
        string? err = ConsumeString(b, ref pos);
        if (err is not null)
        {
            return err;
        }
        pos = SkipSpace(b, pos);
        if (pos >= b.Length)
        {
            return UnexpectedEnd;
        }
        if (b[pos] != ':')
        {
            return InvalidCharacter(b[pos..], "after object key");
        }
        pos = SkipSpace(b, pos + 1);
        return null;
    }

    private static string? ConsumeLiteral(ReadOnlySpan<byte> b, ref int pos, string lit)
    {
        ReadOnlySpan<byte> rest = b[pos..];
        for (int i = 0; i < rest.Length && i < lit.Length; i++)
        {
            if (rest[i] != lit[i])
            {
                return InvalidCharacter(rest[i..], $"in literal {lit} (expecting {GoText.QuoteRune(lit[i])})");
            }
        }
        if (rest.Length < lit.Length)
        {
            return UnexpectedEnd;
        }
        pos += lit.Length;
        return null;
    }

    private static bool IsDigit(byte c) => c is >= (byte)'0' and <= (byte)'9';

    private static string? ConsumeNumber(ReadOnlySpan<byte> b, ref int pos)
    {
        const string Where = "in numeric literal";
        int n = pos;
        if (b[n] == '-')
        {
            n++;
        }
        if (n >= b.Length)
        {
            return UnexpectedEnd;
        }
        if (b[n] == '0')
        {
            n++;
        }
        else if (b[n] is >= (byte)'1' and <= (byte)'9')
        {
            n++;
            while (n < b.Length && IsDigit(b[n]))
            {
                n++;
            }
        }
        else
        {
            return InvalidCharacter(b[n..], Where);
        }
        if (n < b.Length && b[n] == '.')
        {
            n++;
            if (n >= b.Length)
            {
                return UnexpectedEnd;
            }
            if (!IsDigit(b[n]))
            {
                return InvalidCharacter(b[n..], Where);
            }
            while (n < b.Length && IsDigit(b[n]))
            {
                n++;
            }
        }
        if (n < b.Length && (b[n] == 'e' || b[n] == 'E'))
        {
            n++;
            if (n < b.Length && (b[n] == '-' || b[n] == '+'))
            {
                n++;
            }
            if (n >= b.Length)
            {
                return UnexpectedEnd;
            }
            if (!IsDigit(b[n]))
            {
                return InvalidCharacter(b[n..], Where);
            }
            while (n < b.Length && IsDigit(b[n]))
            {
                n++;
            }
        }
        pos = n;
        return null;
    }

    /// <summary>jsonwire.ConsumeStringResumable without UTF-8 validation.</summary>
    private static string? ConsumeString(ReadOnlySpan<byte> b, ref int pos)
    {
        int n = pos + 1;
        while (n < b.Length)
        {
            byte c = b[n];
            if (c < 0x80 && c >= ' ' && c != '\\' && c != '"')
            {
                n++;
                continue;
            }
            if (c == '"')
            {
                pos = n + 1;
                return null;
            }
            (int r, int rn) = GoText.DecodeRune(b[n..]);
            if (rn > 1)
            {
                n += rn;
            }
            else if (r == '\\')
            {
                if (b.Length < n + 2)
                {
                    return UnexpectedEnd;
                }
                switch (b[n + 1])
                {
                    case (byte)'/' or (byte)'"' or (byte)'\\' or (byte)'b' or (byte)'f' or (byte)'n' or (byte)'r' or (byte)'t':
                        n += 2;
                        break;
                    case (byte)'u':
                        if (b.Length < n + 6)
                        {
                            return HasEscapedUtf16Prefix(b[n..]) ? UnexpectedEnd : InvalidEscape(b[n..]);
                        }
                        if (ParseHex16(b.Slice(n + 2, 4)) < 0)
                        {
                            return InvalidEscape(b.Slice(n, 6));
                        }
                        n += 6;
                        break;
                    default:
                        return InvalidEscape(b.Slice(n, 2));
                }
            }
            else if (r == GoText.RuneError)
            {
                if (!GoText.FullRune(b[n..]))
                {
                    return UnexpectedEnd;
                }
                n++;
            }
            else
            {
                // A control character.
                return InvalidCharacter(b[n..], "in string");
            }
        }
        return UnexpectedEnd;
    }

    private static bool HasEscapedUtf16Prefix(ReadOnlySpan<byte> b)
    {
        for (int i = 0; i < b.Length; i++)
        {
            byte c = b[i];
            if ((i == 0 && c != '\\') || (i == 1 && c != 'u'))
            {
                return false;
            }
            if (i is >= 2 and < 6 && !(IsDigit(c) || c is >= (byte)'a' and <= (byte)'f' || c is >= (byte)'A' and <= (byte)'F'))
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>jsonwire.NewInvalidCharacterError: names the first rune of prefix.</summary>
    private static string InvalidCharacter(ReadOnlySpan<byte> prefix, string where) =>
        $"invalid character {GoText.QuoteRuneBytes(prefix)} {where}";

    /// <summary>jsonwire.NewInvalidEscapeSequenceError and InvalidTextError.Error.</summary>
    private static string InvalidEscape(ReadOnlySpan<byte> what)
    {
        string text;
        if (GoText.RuneCount(what) == 1)
        {
            text = GoText.QuoteRuneBytes(what);
        }
        else if (GoText.NeedsEscape(what))
        {
            text = GoText.Quote(what);
        }
        else
        {
            text = "`" + Encoding.UTF8.GetString(what) + "`";
        }
        return $"invalid escape sequence {text} in string";
    }
}

