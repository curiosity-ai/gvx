// fmt %v and %q of values that encoding/json decodes into any, and Go's
// string ordering. Moved from Gvx.Fmt.GoFormat.

using System.Text;

namespace Gvx;

public static partial class GoText
{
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
                sb.Append(quote ? "%!q(float64=" + FormatFloatV(d) + ")" : FormatFloatV(d));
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
