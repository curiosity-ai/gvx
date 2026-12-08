// Parts of Go's fmt and strconv that ported error messages use: %q of a
// string (strconv.Quote), %v of a float64 (strconv.FormatFloat 'g', -1),
// %f, and %v/%q of decoded JSON values (encoding/json any).
//
// Go strings are bytes; System.String holds UTF-16. Unpaired surrogates
// format as U+FFFD, which is what Go shows for invalid UTF-8 input that
// decoded to U+FFFD.

using System.Globalization;
using System.Text;

namespace Gvx.Fmt;

/// <summary>Go fmt formatting helpers for error text.</summary>
public static class GoFormat
{
    /// <summary>strconv.Quote (fmt %q of a string).</summary>
    public static string Quote(string s)
    {
        var sb = new StringBuilder(s.Length + 2);
        AppendQuote(sb, s);
        return sb.ToString();
    }

    /// <summary>Appends strconv.Quote(s).</summary>
    public static void AppendQuote(StringBuilder sb, string s)
    {
        sb.Append('"');
        int i = 0;
        while (i < s.Length)
        {
            Rune r;
            if (Rune.DecodeFromUtf16(s.AsSpan(i), out r, out int n) != System.Buffers.OperationStatus.Done)
            {
                r = Rune.ReplacementChar;
                n = 1;
            }
            i += n;
            AppendQuotedRune(sb, r, '"');
        }
        sb.Append('"');
    }

    private static void AppendQuotedRune(StringBuilder sb, Rune r, char quote)
    {
        int v = r.Value;
        if (v == quote || v == '\\')
        {
            sb.Append('\\').Append((char)v);
            return;
        }
        if (IsPrint(r))
        {
            sb.Append(r.ToString());
            return;
        }
        switch (v)
        {
            case '\a': sb.Append("\\a"); return;
            case '\b': sb.Append("\\b"); return;
            case '\f': sb.Append("\\f"); return;
            case '\n': sb.Append("\\n"); return;
            case '\r': sb.Append("\\r"); return;
            case '\t': sb.Append("\\t"); return;
            case '\v': sb.Append("\\v"); return;
        }
        if (v < ' ' || v == 0x7f)
        {
            sb.Append(CultureInfo.InvariantCulture, $"\\x{v:x2}");
        }
        else if (v < 0x10000)
        {
            sb.Append(CultureInfo.InvariantCulture, $"\\u{v:x4}");
        }
        else
        {
            sb.Append(CultureInfo.InvariantCulture, $"\\U{v:x8}");
        }
    }

    /// <summary>unicode.IsPrint: letters, marks, numbers, punctuation, symbols, and ASCII space.</summary>
    public static bool IsPrint(Rune r)
    {
        if (r.Value == ' ')
        {
            return true;
        }
        switch (Rune.GetUnicodeCategory(r))
        {
            case UnicodeCategory.UppercaseLetter:
            case UnicodeCategory.LowercaseLetter:
            case UnicodeCategory.TitlecaseLetter:
            case UnicodeCategory.ModifierLetter:
            case UnicodeCategory.OtherLetter:
            case UnicodeCategory.NonSpacingMark:
            case UnicodeCategory.SpacingCombiningMark:
            case UnicodeCategory.EnclosingMark:
            case UnicodeCategory.DecimalDigitNumber:
            case UnicodeCategory.LetterNumber:
            case UnicodeCategory.OtherNumber:
            case UnicodeCategory.ConnectorPunctuation:
            case UnicodeCategory.DashPunctuation:
            case UnicodeCategory.OpenPunctuation:
            case UnicodeCategory.ClosePunctuation:
            case UnicodeCategory.InitialQuotePunctuation:
            case UnicodeCategory.FinalQuotePunctuation:
            case UnicodeCategory.OtherPunctuation:
            case UnicodeCategory.MathSymbol:
            case UnicodeCategory.CurrencySymbol:
            case UnicodeCategory.ModifierSymbol:
            case UnicodeCategory.OtherSymbol:
                return true;
            default:
                return false;
        }
    }

    /// <summary>fmt %v of a float64: strconv.FormatFloat(f, 'g', -1, 64).</summary>
    public static string FormatFloat(double f)
    {
        if (double.IsNaN(f))
        {
            return "NaN";
        }
        if (double.IsPositiveInfinity(f))
        {
            return "+Inf";
        }
        if (double.IsNegativeInfinity(f))
        {
            return "-Inf";
        }
        // .NET's round-trip format gives the shortest digits that parse back,
        // as Go's shortest formatting does. Reformat them with Go's rules.
        string r = Math.Abs(f).ToString("R", CultureInfo.InvariantCulture);
        var digits = new StringBuilder();
        int exp10 = 0;
        int dot = -1;
        int e = r.IndexOfAny(['E', 'e']);
        string mant = e >= 0 ? r[..e] : r;
        if (e >= 0)
        {
            exp10 = int.Parse(r.AsSpan(e + 1), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture);
        }
        foreach (char c in mant)
        {
            if (c == '.')
            {
                dot = digits.Length;
            }
            else
            {
                digits.Append(c);
            }
        }
        if (dot < 0)
        {
            dot = digits.Length;
        }
        // Strip leading zeros, adjusting the decimal point.
        int lead = 0;
        while (lead < digits.Length - 1 && digits[lead] == '0')
        {
            lead++;
        }
        string d = digits.ToString(lead, digits.Length - lead).TrimEnd('0');
        int dp = dot - lead + exp10;
        var sb = new StringBuilder();
        if (double.IsNegative(f))
        {
            sb.Append('-');
        }
        if (d.Length == 0)
        {
            sb.Append('0');
            return sb.ToString();
        }
        int x = dp - 1;
        // strconv 'g' with shortest digits uses %e when the exponent is below -4
        // or at least 6 (eprec is 6 for shortest output).
        if (x < -4 || x >= 6)
        {
            sb.Append(d[0]);
            if (d.Length > 1)
            {
                sb.Append('.').Append(d, 1, d.Length - 1);
            }
            sb.Append('e').Append(x < 0 ? '-' : '+');
            int ax = Math.Abs(x);
            if (ax < 10)
            {
                sb.Append('0');
            }
            sb.Append(ax.ToString(CultureInfo.InvariantCulture));
            return sb.ToString();
        }
        if (dp <= 0)
        {
            sb.Append("0.").Append('0', -dp).Append(d);
        }
        else if (dp >= d.Length)
        {
            sb.Append(d).Append('0', dp - d.Length);
        }
        else
        {
            sb.Append(d, 0, dp).Append('.').Append(d, dp, d.Length - dp);
        }
        return sb.ToString();
    }

    /// <summary>fmt %v of a value decoded from JSON into any.</summary>
    public static string FormatJsonValue(object? v)
    {
        var sb = new StringBuilder();
        AppendJsonValue(sb, v, quote: false, top: true);
        return sb.ToString();
    }

    /// <summary>fmt %q of a value decoded from JSON into any.</summary>
    public static string QuoteJsonValue(object? v)
    {
        var sb = new StringBuilder();
        AppendJsonValue(sb, v, quote: true, top: true);
        return sb.ToString();
    }

    private static void AppendJsonValue(StringBuilder sb, object? v, bool quote, bool top)
    {
        switch (v)
        {
            case null:
                sb.Append(quote && top ? "%!q(<nil>)" : "<nil>");
                return;
            case string s:
                if (quote)
                {
                    AppendQuote(sb, s);
                }
                else
                {
                    sb.Append(s);
                }
                return;
            case bool b:
                sb.Append(quote ? (b ? "%!q(bool=true)" : "%!q(bool=false)") : (b ? "true" : "false"));
                return;
            case double d:
                sb.Append(quote ? "%!q(float64=" + FormatFloat(d) + ")" : FormatFloat(d));
                return;
            case IList<object?> list:
                sb.Append('[');
                for (int i = 0; i < list.Count; i++)
                {
                    if (i > 0)
                    {
                        sb.Append(' ');
                    }
                    AppendJsonValue(sb, list[i], quote, top: false);
                }
                sb.Append(']');
                return;
            case IDictionary<string, object?> map:
                var keys = new List<string>(map.Keys);
                keys.Sort(CompareUtf8);
                sb.Append("map[");
                for (int i = 0; i < keys.Count; i++)
                {
                    if (i > 0)
                    {
                        sb.Append(' ');
                    }
                    AppendJsonValue(sb, keys[i], quote, top: false);
                    sb.Append(':');
                    AppendJsonValue(sb, map[keys[i]], quote, top: false);
                }
                sb.Append(']');
                return;
            default:
                throw new ArgumentException($"not a JSON value: {v.GetType()}", nameof(v));
        }
    }

    /// <summary>Compares strings in Go order: by UTF-8 bytes, which is code point order.</summary>
    public static int CompareUtf8(string? a, string? b)
    {
        if (a is null || b is null)
        {
            return a is null ? (b is null ? 0 : -1) : 1;
        }
        int n = Math.Min(a.Length, b.Length);
        for (int i = 0; i < n; i++)
        {
            char x = a[i], y = b[i];
            if (x != y)
            {
                // UTF-16 order differs from code point order only when
                // surrogates meet U+E000..U+FFFF; shift surrogates past them.
                return Fix(x) - Fix(y);
            }
        }
        return a.Length - b.Length;
    }

    private static int Fix(char c) => c >= 0xD800 ? (c >= 0xE000 ? c - 0x800 : c + 0x2000) : c;
}
