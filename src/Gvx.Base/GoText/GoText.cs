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
public static class GoText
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

    // ---------------------------------------------------------------- fmt

    /// <summary>fmt %v of a []string: "[a b c]".</summary>
    public static string List(IEnumerable<string> items) => "[" + string.Join(" ", items) + "]";

    /// <summary>fmt %#x of an unsigned integer.</summary>
    public static string Hx(ulong v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);

    /// <summary>fmt %v of a float64, or of a float32 when bits is 32 (strconv 'g', shortest digits, exponent below -4 or from 21).</summary>
    public static string FormatFloat(double f, int bits = 64)
    {
        if (double.IsNaN(f))
        {
            return "NaN";
        }
        if (double.IsInfinity(f))
        {
            return f > 0 ? "+Inf" : "-Inf";
        }
        if (f == 0)
        {
            return BitConverter.DoubleToUInt64Bits(f) >> 63 != 0 ? "-0" : "0";
        }
        // "R" gives the shortest digits that round-trip, like strconv.
        string r = bits == 32
            ? ((float)f).ToString("R", CultureInfo.InvariantCulture)
            : f.ToString("R", CultureInfo.InvariantCulture);
        bool neg = r[0] == '-';
        if (neg)
        {
            r = r[1..];
        }
        int exp = 0;
        int e = r.IndexOfAny(['E', 'e']);
        if (e >= 0)
        {
            exp = int.Parse(r[(e + 1)..], CultureInfo.InvariantCulture);
            r = r[..e];
        }
        int dot = r.IndexOf('.');
        string digits = dot < 0 ? r : r[..dot] + r[(dot + 1)..];
        int pointPos = (dot < 0 ? r.Length : dot) + exp;
        int lead = 0;
        while (lead < digits.Length - 1 && digits[lead] == '0')
        {
            lead++;
            pointPos--;
        }
        digits = digits[lead..].TrimEnd('0');
        if (digits.Length == 0)
        {
            digits = "0";
        }
        int x = pointPos - 1;
        string s;
        if (x < -4 || x >= 21)
        {
            s = digits[..1] + (digits.Length > 1 ? "." + digits[1..] : "") + "e" + (x < 0 ? "-" : "+") + Math.Abs(x).ToString("D2", CultureInfo.InvariantCulture);
        }
        else if (pointPos <= 0)
        {
            s = "0." + new string('0', -pointPos) + digits;
        }
        else if (pointPos >= digits.Length)
        {
            s = digits + new string('0', pointPos - digits.Length);
        }
        else
        {
            s = digits[..pointPos] + "." + digits[pointPos..];
        }
        return neg ? "-" + s : s;
    }

    /// <summary>fmt %v of a complex128 (or complex64 when bits is 32): (re+imi).</summary>
    public static string FormatComplex(Complex c, int bits = 64)
    {
        string im = FormatFloat(c.Imaginary, bits);
        if (!im.StartsWith('-') && !im.StartsWith('+'))
        {
            im = "+" + im;
        }
        return "(" + FormatFloat(c.Real, bits) + im + "i)";
    }

    // --------------------------------------------------------------- json

    /// <summary>
    /// Writes s as a quoted JSON string the way encoding/json does with HTML
    /// escaping on. Invalid UTF-8 bytes become �.
    /// </summary>
    public static void AppendJsonString(IBufferWriter<byte> w, ReadOnlySpan<byte> s)
    {
        w.Write("\""u8);
        while (!s.IsEmpty)
        {
            (int r, int n) = DecodeRune(s);
            if (r == RuneError && n == 1)
            {
                w.Write("\\ufffd"u8);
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
    /// does with HTML escaping on. Unpaired surrogates become �.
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

    // --------------------------------------------- fmt and strconv numbers

    /// <summary>Go <c>fmt</c> verb <c>%.{prec}f</c> of a float64.</summary>
    public static string FormatFixed(double v, int prec)
    {
        if (double.IsNaN(v))
        {
            return "NaN";
        }
        if (double.IsInfinity(v))
        {
            return v > 0 ? "+Inf" : "-Inf";
        }
        // .NET formats the exact binary value and rounds half to even, as Go does.
        return v.ToString("F" + prec.ToString(CultureInfo.InvariantCulture), CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// Go <c>strconv.ParseUint(s, 0, 64)</c>. On failure returns false and the
    /// Go error text; v then holds the value Go returns with the error.
    /// </summary>
    public static bool TryParseUint(string s, out ulong v, out string? err)
    {
        v = 0;
        if (s.Length == 0)
        {
            err = SyntaxError("ParseUint", s);
            return false;
        }
        string s0 = s;
        ulong b = 10;
        if (s[0] == '0')
        {
            if (s.Length >= 3 && Lower(s[1]) == 'b')
            {
                b = 2;
                s = s[2..];
            }
            else if (s.Length >= 3 && Lower(s[1]) == 'o')
            {
                b = 8;
                s = s[2..];
            }
            else if (s.Length >= 3 && Lower(s[1]) == 'x')
            {
                b = 16;
                s = s[2..];
            }
            else
            {
                b = 8;
                s = s[1..];
            }
        }
        ulong cutoff = ulong.MaxValue / b + 1;
        bool underscores = false;
        ulong n = 0;
        foreach (char c in s)
        {
            ulong d;
            if (c == '_')
            {
                underscores = true;
                continue;
            }
            else if (c >= '0' && c <= '9')
            {
                d = (ulong)(c - '0');
            }
            else if (Lower(c) >= 'a' && Lower(c) <= 'z')
            {
                d = (ulong)(Lower(c) - 'a' + 10);
            }
            else
            {
                err = SyntaxError("ParseUint", s0);
                return false;
            }
            if (d >= b)
            {
                err = SyntaxError("ParseUint", s0);
                return false;
            }
            if (n >= cutoff)
            {
                v = ulong.MaxValue;
                err = RangeError("ParseUint", s0);
                return false;
            }
            n *= b;
            ulong n1 = n + d;
            if (n1 < n)
            {
                v = ulong.MaxValue;
                err = RangeError("ParseUint", s0);
                return false;
            }
            n = n1;
        }
        if (underscores && !UnderscoreOK(s0))
        {
            err = SyntaxError("ParseUint", s0);
            return false;
        }
        v = n;
        err = null;
        return true;
    }

    /// <summary>
    /// Go <c>strconv.ParseFloat(s, 64)</c>. On failure returns false and the Go
    /// error text; v then holds the value Go returns with the error (0 for a
    /// syntax error, an infinity for a range error).
    /// </summary>
    public static bool TryParseFloat(string s, out double v, out string? err)
    {
        v = 0;
        int n;
        if (Special(s, out double sv, out n))
        {
            if (n != s.Length)
            {
                err = SyntaxError("ParseFloat", s);
                return false;
            }
            v = sv;
            err = null;
            return true;
        }
        if (!ReadFloat(s, out ulong mantissa, out int exp, out bool neg, out bool trunc, out bool hex, out n) || n != s.Length)
        {
            err = SyntaxError("ParseFloat", s);
            return false;
        }
        bool range;
        if (hex)
        {
            v = AtofHex(mantissa, exp, neg, trunc, out range);
        }
        else
        {
            // ReadFloat validated the Go syntax. .NET parses the same decimal
            // digits with correct rounding; overflow yields an infinity.
            string digits = s.Replace("_", "", StringComparison.Ordinal);
            v = double.Parse(digits, NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint | NumberStyles.AllowExponent, CultureInfo.InvariantCulture);
            range = double.IsInfinity(v);
        }
        if (range)
        {
            err = RangeError("ParseFloat", s);
            return false;
        }
        err = null;
        return true;
    }

    private static string SyntaxError(string fn, string s) => $"strconv.{fn}: parsing {Quote(s)}: invalid syntax";

    private static string RangeError(string fn, string s) => $"strconv.{fn}: parsing {Quote(s)}: value out of range";

    private static char Lower(char c) => (char)(c | 0x20);

    private static bool UnderscoreOK(string s)
    {
        char saw = '^';
        int i = 0;
        if (s.Length >= 1 && (s[0] == '-' || s[0] == '+'))
        {
            s = s[1..];
        }
        bool hex = false;
        if (s.Length >= 2 && s[0] == '0' && (Lower(s[1]) == 'b' || Lower(s[1]) == 'o' || Lower(s[1]) == 'x'))
        {
            i = 2;
            saw = '0';
            hex = Lower(s[1]) == 'x';
        }
        for (; i < s.Length; i++)
        {
            if ((s[i] >= '0' && s[i] <= '9') || (hex && Lower(s[i]) >= 'a' && Lower(s[i]) <= 'f'))
            {
                saw = '0';
                continue;
            }
            if (s[i] == '_')
            {
                if (saw != '0')
                {
                    return false;
                }
                saw = '_';
                continue;
            }
            if (saw == '_')
            {
                return false;
            }
            saw = '!';
        }
        return saw != '_';
    }

    private static int CommonPrefixLenIgnoreCase(ReadOnlySpan<char> s, string prefix)
    {
        int n = Math.Min(prefix.Length, s.Length);
        for (int i = 0; i < n; i++)
        {
            char c = s[i];
            if (c >= 'A' && c <= 'Z')
            {
                c = (char)(c + 'a' - 'A');
            }
            if (c != prefix[i])
            {
                return i;
            }
        }
        return n;
    }

    private static bool Special(string str, out double f, out int n)
    {
        f = 0;
        n = 0;
        ReadOnlySpan<char> s = str;
        if (s.IsEmpty)
        {
            return false;
        }
        int sign = 1;
        int nsign = 0;
        char c0 = s[0];
        if (c0 == '+' || c0 == '-' || c0 == 'i' || c0 == 'I')
        {
            if (c0 == '+' || c0 == '-')
            {
                if (c0 == '-')
                {
                    sign = -1;
                }
                nsign = 1;
                s = s[1..];
            }
            int m = CommonPrefixLenIgnoreCase(s, "infinity");
            if (m > 3 && m < 8)
            {
                m = 3;
            }
            if (m == 3 || m == 8)
            {
                f = sign > 0 ? double.PositiveInfinity : double.NegativeInfinity;
                n = nsign + m;
                return true;
            }
        }
        else if (c0 == 'n' || c0 == 'N')
        {
            if (CommonPrefixLenIgnoreCase(s, "nan") == 3)
            {
                f = double.NaN;
                n = 3;
                return true;
            }
        }
        return false;
    }

    private static bool ReadFloat(string s, out ulong mantissa, out int exp, out bool neg, out bool trunc, out bool hex, out int i)
    {
        mantissa = 0;
        exp = 0;
        neg = trunc = hex = false;
        i = 0;
        bool underscores = false;
        if (i >= s.Length)
        {
            return false;
        }
        if (s[i] == '+')
        {
            i++;
        }
        else if (s[i] == '-')
        {
            i++;
            neg = true;
        }
        ulong b = 10;
        int maxMantDigits = 19;
        char expChar = 'e';
        if (i + 2 < s.Length && s[i] == '0' && Lower(s[i + 1]) == 'x')
        {
            b = 16;
            maxMantDigits = 16;
            i += 2;
            expChar = 'p';
            hex = true;
        }
        bool sawdot = false, sawdigits = false;
        int nd = 0, ndMant = 0, dp = 0;
        for (; i < s.Length; i++)
        {
            char c = s[i];
            if (c == '_')
            {
                underscores = true;
                continue;
            }
            if (c == '.')
            {
                if (sawdot)
                {
                    break;
                }
                sawdot = true;
                dp = nd;
                continue;
            }
            if (c >= '0' && c <= '9')
            {
                sawdigits = true;
                if (c == '0' && nd == 0)
                {
                    dp--;
                    continue;
                }
                nd++;
                if (ndMant < maxMantDigits)
                {
                    mantissa = mantissa * b + (ulong)(c - '0');
                    ndMant++;
                }
                else if (c != '0')
                {
                    trunc = true;
                }
                continue;
            }
            if (b == 16 && Lower(c) >= 'a' && Lower(c) <= 'f')
            {
                sawdigits = true;
                nd++;
                if (ndMant < maxMantDigits)
                {
                    mantissa = mantissa * 16 + (ulong)(Lower(c) - 'a' + 10);
                    ndMant++;
                }
                else
                {
                    trunc = true;
                }
                continue;
            }
            break;
        }
        if (!sawdigits)
        {
            return false;
        }
        if (!sawdot)
        {
            dp = nd;
        }
        if (b == 16)
        {
            dp *= 4;
            ndMant *= 4;
        }
        if (i < s.Length && Lower(s[i]) == expChar)
        {
            i++;
            if (i >= s.Length)
            {
                return false;
            }
            int esign = 1;
            if (s[i] == '+')
            {
                i++;
            }
            else if (s[i] == '-')
            {
                i++;
                esign = -1;
            }
            if (i >= s.Length || s[i] < '0' || s[i] > '9')
            {
                return false;
            }
            int e = 0;
            for (; i < s.Length && ((s[i] >= '0' && s[i] <= '9') || s[i] == '_'); i++)
            {
                if (s[i] == '_')
                {
                    underscores = true;
                    continue;
                }
                if (e < 10000)
                {
                    e = e * 10 + s[i] - '0';
                }
            }
            dp += e * esign;
        }
        else if (b == 16)
        {
            return false;
        }
        if (mantissa != 0)
        {
            exp = dp - ndMant;
        }
        if (underscores && !UnderscoreOK(s[..i]))
        {
            return false;
        }
        return true;
    }

    private static double AtofHex(ulong mantissa, int exp, bool neg, bool trunc, out bool range)
    {
        const int mantbits = 52, expbits = 11, bias = -1023;
        const int maxExp = (1 << expbits) + bias - 2;
        const int minExp = bias + 1;
        exp += mantbits;
        while (mantissa != 0 && mantissa >> (mantbits + 2) == 0)
        {
            mantissa <<= 1;
            exp--;
        }
        if (trunc)
        {
            mantissa |= 1;
        }
        while (mantissa >> (1 + mantbits + 2) != 0)
        {
            mantissa = (mantissa >> 1) | (mantissa & 1);
            exp++;
        }
        while (mantissa > 1 && exp < minExp - 2)
        {
            mantissa = (mantissa >> 1) | (mantissa & 1);
            exp++;
        }
        ulong round = mantissa & 3;
        mantissa >>= 2;
        round |= mantissa & 1;
        exp += 2;
        if (round == 3)
        {
            mantissa++;
            if (mantissa == 1UL << (1 + mantbits))
            {
                mantissa >>= 1;
                exp++;
            }
        }
        if (mantissa >> mantbits == 0)
        {
            exp = bias;
        }
        range = false;
        if (exp > maxExp)
        {
            mantissa = 1UL << mantbits;
            exp = maxExp + 1;
            range = true;
        }
        ulong bits = mantissa & ((1UL << mantbits) - 1);
        bits |= (ulong)((exp - bias) & ((1 << expbits) - 1)) << mantbits;
        if (neg)
        {
            bits |= 1UL << mantbits << expbits;
        }
        return BitConverter.UInt64BitsToDouble(bits);
    }
}
