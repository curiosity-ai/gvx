// Go text helpers that pkg/timing output depends on: strconv.Quote (fmt %q),
// encoding/json string escaping, %v of a []string, and utf8.RuneCountInString.

using System.Globalization;
using System.Text;

namespace Gvx.Timing;

internal static class GoFormat
{
    /// <summary>Go strconv.Quote of the UTF-8 encoding of s.</summary>
    public static string Quote(string s)
    {
        var sb = new StringBuilder(s.Length + 2);
        sb.Append('"');
        foreach (Rune r in s.EnumerateRunes())
        {
            int c = r.Value;
            switch (c)
            {
                case '\a': sb.Append("\\a"); continue;
                case '\b': sb.Append("\\b"); continue;
                case '\f': sb.Append("\\f"); continue;
                case '\n': sb.Append("\\n"); continue;
                case '\r': sb.Append("\\r"); continue;
                case '\t': sb.Append("\\t"); continue;
                case '\v': sb.Append("\\v"); continue;
                case '"': sb.Append("\\\""); continue;
                case '\\': sb.Append("\\\\"); continue;
            }
            if (c < 0x80)
            {
                if (c >= 0x20 && c < 0x7f)
                {
                    sb.Append((char)c);
                }
                else
                {
                    sb.Append("\\x").Append(c.ToString("x2", CultureInfo.InvariantCulture));
                }
                continue;
            }
            if (IsPrint(r))
            {
                sb.Append(r.ToString());
            }
            else if (c < 0x10000)
            {
                sb.Append("\\u").Append(c.ToString("x4", CultureInfo.InvariantCulture));
            }
            else
            {
                sb.Append("\\U").Append(c.ToString("x8", CultureInfo.InvariantCulture));
            }
        }
        return sb.Append('"').ToString();
    }

    private static bool IsPrint(Rune r) => Rune.GetUnicodeCategory(r) switch
    {
        UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.Surrogate or
        UnicodeCategory.PrivateUse or UnicodeCategory.OtherNotAssigned or UnicodeCategory.SpaceSeparator or
        UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator => false,
        _ => true,
    };

    /// <summary>Appends s as a JSON string the way encoding/json does (HTML-safe escaping).</summary>
    public static void AppendJsonString(StringBuilder sb, string s)
    {
        const string Hex = "0123456789abcdef";
        sb.Append('"');
        foreach (Rune r in s.EnumerateRunes())
        {
            int c = r.Value;
            switch (c)
            {
                case '"': sb.Append("\\\""); continue;
                case '\\': sb.Append("\\\\"); continue;
                case '\b': sb.Append("\\b"); continue;
                case '\f': sb.Append("\\f"); continue;
                case '\n': sb.Append("\\n"); continue;
                case '\r': sb.Append("\\r"); continue;
                case '\t': sb.Append("\\t"); continue;
            }
            if (c < 0x20 || c == '<' || c == '>' || c == '&')
            {
                sb.Append("\\u00").Append(Hex[c >> 4]).Append(Hex[c & 0xf]);
            }
            else if (c == 0x2028 || c == 0x2029)
            {
                sb.Append("\\u202").Append(Hex[c & 0xf]);
            }
            else
            {
                // EnumerateRunes yields U+FFFD for unpaired surrogates, as Go
                // does for invalid UTF-8.
                sb.Append(r.ToString());
            }
        }
        sb.Append('"');
    }

    /// <summary>Go's %v of a []string: "[a b c]".</summary>
    public static string StringSlice(IEnumerable<string> v) => "[" + string.Join(' ', v) + "]";

    /// <summary>utf8.RuneCountInString.</summary>
    public static int RuneCount(string s)
    {
        int n = 0;
        foreach (Rune _ in s.EnumerateRunes())
        {
            n++;
        }
        return n;
    }
}
