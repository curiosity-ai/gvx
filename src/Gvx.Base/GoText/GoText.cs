// Go text formatting and parsing shared by every port that reproduces Go
// output: fmt verbs (%q, %v, %#x, %.Nf), strconv quoting and parsing
// (strconv/quote.go, atoi.go, atof.go), unicode.IsPrint and IsSpace,
// unicode/utf8 decoding, and encoding/json string escaping
// (encoding/json/encode.go appendString with HTML escaping).

using System.Buffers;
using System.Globalization;
using System.Numerics;
using System.Text;

namespace Gvx;

/// <summary>Go text helpers: fmt verbs, strconv, unicode, utf8, and JSON string escaping.</summary>
public static partial class GoText
{
    private const string Hex = "0123456789abcdef";

    // ------------------------------------------------------------- utf8

    /// <summary>utf8.RuneError.</summary>
    public const int RuneError = 0xFFFD;

    /// <summary>utf8.DecodeRune: returns (RuneError, 1) for an invalid or short encoding, (RuneError, 0) for empty input.</summary>
    public static (int Rune, int Size) DecodeRune(ReadOnlySpan<byte> p)
    {
        if (p.IsEmpty)
        {
            return (RuneError, 0);
        }
        OperationStatus st = Rune.DecodeFromUtf8(p, out Rune r, out int n);
        return st == OperationStatus.Done ? (r.Value, n) : (RuneError, 1);
    }

    /// <summary>utf8.FullRune: false only for a valid but truncated prefix.</summary>
    public static bool FullRune(ReadOnlySpan<byte> p)
    {
        if (p.IsEmpty)
        {
            return false;
        }
        OperationStatus st = Rune.DecodeFromUtf8(p, out _, out _);
        return st != OperationStatus.NeedMoreData;
    }

    /// <summary>utf8.RuneCount.</summary>
    public static int RuneCount(ReadOnlySpan<byte> p)
    {
        int count = 0;
        while (!p.IsEmpty)
        {
            p = p[DecodeRune(p).Size..];
            count++;
        }
        return count;
    }

    /// <summary>utf8.RuneCountInString of the UTF-8 encoding of s.</summary>
    public static int RuneCount(string s)
    {
        int n = 0;
        foreach (Rune _ in s.EnumerateRunes())
        {
            n++;
        }
        return n;
    }

    // ---------------------------------------------------------- unicode

    /// <summary>unicode.IsPrint (and strconv.IsPrint): letters, marks, numbers, punctuation, symbols, and ASCII space.</summary>
    public static bool IsPrint(int r)
    {
        if (r < 0x80)
        {
            return r is >= 0x20 and < 0x7f;
        }
        if (r is >= 0xD800 and <= 0xDFFF or > 0x10FFFF)
        {
            return false;
        }
        return Rune.GetUnicodeCategory(new Rune(r)) switch
        {
            UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.Surrogate
                or UnicodeCategory.PrivateUse or UnicodeCategory.OtherNotAssigned
                or UnicodeCategory.SpaceSeparator or UnicodeCategory.LineSeparator
                or UnicodeCategory.ParagraphSeparator => false,
            _ => true,
        };
    }

    /// <summary>unicode.IsPrint of r.</summary>
    public static bool IsPrint(Rune r) => IsPrint(r.Value);

    /// <summary>unicode.IsSpace.</summary>
    public static bool IsSpace(int r) =>
        r is '\t' or '\n' or '\v' or '\f' or '\r' or ' ' or 0x85 or 0xA0 || (r > 0xff && r <= 0x10FFFF && !(r is >= 0xD800 and <= 0xDFFF) && Rune.IsWhiteSpace(new Rune(r)));

    /// <summary>The needEscape test of encoding/json/internal/jsonwire.InvalidTextError.</summary>
    public static bool NeedsEscape(ReadOnlySpan<byte> s)
    {
        while (!s.IsEmpty)
        {
            (int r, int n) = DecodeRune(s);
            if (r == '`' || r == RuneError || IsSpace(r) || !IsPrint(r))
            {
                return true;
            }
            s = s[n..];
        }
        return false;
    }

    // ------------------------------------------------------- strconv quote

    /// <summary>
    /// strconv.Quote (fmt %q) of a byte string. Invalid UTF-8 bytes print as
    /// \xNN. A non-negative precision first truncates to that many runes (%.Nq).
    /// </summary>
    public static string Quote(ReadOnlySpan<byte> s, int precision = -1)
    {
        var sb = new StringBuilder(s.Length + 2);
        sb.Append('"');
        int runes = 0;
        while (!s.IsEmpty)
        {
            if (precision >= 0 && runes >= precision)
            {
                break;
            }
            runes++;
            (int r, int n) = DecodeRune(s);
            if (n == 1 && r == RuneError)
            {
                sb.Append("\\x").Append(Hex[s[0] >> 4]).Append(Hex[s[0] & 0xf]);
            }
            else
            {
                AppendEscapedRune(sb, r, '"');
            }
            s = s[n..];
        }
        return sb.Append('"').ToString();
    }

    /// <summary>strconv.Quote (fmt %q) of the UTF-8 encoding of s; unpaired surrogates become U+FFFD.</summary>
    public static string Quote(string s)
    {
        var sb = new StringBuilder(s.Length + 2);
        sb.Append('"');
        foreach (Rune r in s.EnumerateRunes())
        {
            AppendEscapedRune(sb, r.Value, '"');
        }
        return sb.Append('"').ToString();
    }

    /// <summary>Appends strconv.Quote(s) to sb.</summary>
    public static void AppendQuote(StringBuilder sb, string s)
    {
        sb.Append('"');
        foreach (Rune r in s.EnumerateRunes())
        {
            AppendEscapedRune(sb, r.Value, '"');
        }
        sb.Append('"');
    }

    /// <summary>strconv.QuoteRune (fmt %q of a rune).</summary>
    public static string QuoteRune(int r)
    {
        var sb = new StringBuilder("'");
        AppendEscapedRune(sb, r, '\'');
        return sb.Append('\'').ToString();
    }

    /// <summary>jsonwire.QuoteRune: quotes the first rune of b, or '\xNN' for an invalid byte.</summary>
    public static string QuoteRuneBytes(ReadOnlySpan<byte> b)
    {
        (int r, int n) = DecodeRune(b);
        if (r == RuneError && n == 1)
        {
            return "'\\x" + b[0].ToString("x", CultureInfo.InvariantCulture) + "'";
        }
        return QuoteRune(r);
    }

    private static void AppendEscapedRune(StringBuilder sb, int r, char quote)
    {
        if (r is >= 0xD800 and <= 0xDFFF or > 0x10FFFF or < 0)
        {
            r = RuneError;
        }
        if (r == quote || r == '\\')
        {
            sb.Append('\\').Append((char)r);
            return;
        }
        if (IsPrint(r))
        {
            sb.Append(new Rune(r).ToString());
            return;
        }
        switch (r)
        {
            case '\a': sb.Append("\\a"); return;
            case '\b': sb.Append("\\b"); return;
            case '\f': sb.Append("\\f"); return;
            case '\n': sb.Append("\\n"); return;
            case '\r': sb.Append("\\r"); return;
            case '\t': sb.Append("\\t"); return;
            case '\v': sb.Append("\\v"); return;
        }
        if (r < ' ' || r == 0x7f)
        {
            sb.Append("\\x").Append(r.ToString("x2", CultureInfo.InvariantCulture));
        }
        else if (r < 0x10000)
        {
            sb.Append("\\u").Append(r.ToString("x4", CultureInfo.InvariantCulture));
        }
        else
        {
            sb.Append("\\U").Append(r.ToString("x8", CultureInfo.InvariantCulture));
        }
    }

    // ------------------------------------------------------------ strings

    /// <summary>
    /// strings.Fields: splits s around runs of unicode.IsSpace runes. Writes up
    /// to fields.Length ranges and returns the total field count.
    /// </summary>
    public static int Fields(ReadOnlySpan<byte> s, Span<Range> fields)
    {
        int count = 0;
        int start = -1;
        int i = 0;
        while (i < s.Length)
        {
            (int r, int n) = DecodeRune(s[i..]);
            bool space = !(r == RuneError && n == 1) && IsSpace(r);
            if (space)
            {
                if (start >= 0)
                {
                    if (count < fields.Length)
                    {
                        fields[count] = start..i;
                    }
                    count++;
                    start = -1;
                }
            }
            else if (start < 0)
            {
                start = i;
            }
            i += n;
        }
        if (start >= 0)
        {
            if (count < fields.Length)
            {
                fields[count] = start..s.Length;
            }
            count++;
        }
        return count;
    }

    // ---------------------------------------------------------------- fmt

    /// <summary>fmt %v of a []string: "[a b c]".</summary>
    public static string List(IEnumerable<string> items) => "[" + string.Join(" ", items) + "]";

    /// <summary>fmt %#x of an unsigned integer.</summary>
    public static string Hx(ulong v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);

    // --------------------------------------------------------------- json

    /// <summary>
    /// Writes s as a quoted JSON string the way Go 1.27's encoding/json does
    /// with HTML escaping on. Each invalid UTF-8 byte becomes a raw U+FFFD.
    /// </summary>
    public static void AppendJsonString(IBufferWriter<byte> w, ReadOnlySpan<byte> s)
    {
        w.Write("\""u8);
        while (!s.IsEmpty)
        {
            (int r, int n) = DecodeRune(s);
            if (r == RuneError && n == 1)
            {
                // Go 1.27's encoding/json (the v2 engine) writes U+FFFD raw.
                ReadOnlySpan<byte> replacement = [0xEF, 0xBF, 0xBD];
                w.Write(replacement);
            }
            else if (r < 0x80)
            {
                WriteJsonAscii(w, (byte)r);
            }
            else if (r == 0x2028 || r == 0x2029)
            {
                w.Write(r == 0x2028 ? "\\u2028"u8 : "\\u2029"u8);
            }
            else
            {
                w.Write(s[..n]);
            }
            s = s[n..];
        }
        w.Write("\""u8);
    }

    /// <summary>
    /// Writes the escaped body of s (without quotes) the way encoding/json
    /// does with HTML escaping on. Unpaired surrogates, which Go strings
    /// cannot hold, become the six-character escape for U+FFFD.
    /// </summary>
    public static void JsonEscape(IBufferWriter<byte> w, ReadOnlySpan<char> s)
    {
        while (!s.IsEmpty)
        {
            OperationStatus status = Rune.DecodeFromUtf16(s, out Rune r, out int used);
            s = s[used..];
            if (status != OperationStatus.Done)
            {
                w.Write("\\ufffd"u8);
                continue;
            }
            int v = r.Value;
            if (v < 0x80)
            {
                WriteJsonAscii(w, (byte)v);
            }
            else if (v == 0x2028 || v == 0x2029)
            {
                w.Write(v == 0x2028 ? "\\u2028"u8 : "\\u2029"u8);
            }
            else
            {
                Span<byte> span = w.GetSpan(4);
                w.Advance(r.EncodeToUtf8(span));
            }
        }
    }

    /// <summary>Appends s as a quoted JSON string the way encoding/json does with HTML escaping on.</summary>
    public static void AppendJsonString(StringBuilder sb, string s)
    {
        var w = new ArrayBufferWriter<byte>(s.Length + 2);
        w.Write("\""u8);
        JsonEscape(w, s);
        w.Write("\""u8);
        sb.Append(Encoding.UTF8.GetString(w.WrittenSpan));
    }

    /// <summary>Appends the quoted JSON form of the UTF-8 string s, as the IBufferWriter overload writes it.</summary>
    public static void AppendJsonString(StringBuilder sb, ReadOnlySpan<byte> s)
    {
        var w = new ArrayBufferWriter<byte>(s.Length + 2);
        AppendJsonString(w, s);
        sb.Append(Encoding.UTF8.GetString(w.WrittenSpan));
    }

    private static void WriteJsonAscii(IBufferWriter<byte> w, byte c)
    {
        if (c >= 0x20 && c != '"' && c != '\\' && c != '<' && c != '>' && c != '&')
        {
            w.Write([c]);
            return;
        }
        switch (c)
        {
            case (byte)'\\': w.Write("\\\\"u8); return;
            case (byte)'"': w.Write("\\\""u8); return;
            case (byte)'\b': w.Write("\\b"u8); return;
            case (byte)'\f': w.Write("\\f"u8); return;
            case (byte)'\n': w.Write("\\n"u8); return;
            case (byte)'\r': w.Write("\\r"u8); return;
            case (byte)'\t': w.Write("\\t"u8); return;
        }
        Span<byte> esc = [(byte)'\\', (byte)'u', (byte)'0', (byte)'0', (byte)Hex[c >> 4], (byte)Hex[c & 0xf]];
        w.Write(esc);
    }
}
