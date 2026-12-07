// Go fmt %q formatting for error messages (strconv.Quote, strconv.QuoteRune).

using System.Globalization;
using System.Text;

namespace Gvx.Oci;

internal static class GoFmt
{
    /// <summary>fmt %q of a string held as bytes. A non-negative precision truncates to that many runes first (%.Nq).</summary>
    public static string Quote(ReadOnlySpan<byte> s, int precision = -1)
    {
        var sb = new StringBuilder(s.Length + 2);
        sb.Append('"');
        int runes = 0;
        while (s.Length > 0)
        {
            if (precision >= 0 && runes >= precision)
            {
                break;
            }
            runes++;
            var st = Rune.DecodeFromUtf8(s, out Rune r, out int width);
            if (st != System.Buffers.OperationStatus.Done)
            {
                sb.Append(CultureInfo.InvariantCulture, $"\\x{s[0]:x2}");
                s = s[1..];
                continue;
            }
            AppendRune(sb, r, '"');
            s = s[width..];
        }
        sb.Append('"');
        return sb.ToString();
    }

    /// <summary>fmt %q of a byte value (strconv.QuoteRune).</summary>
    public static string QuoteRune(int c)
    {
        var sb = new StringBuilder();
        sb.Append('\'');
        if (!Rune.IsValid(c))
        {
            c = 0xFFFD;
        }
        AppendRune(sb, new Rune(c), '\'');
        sb.Append('\'');
        return sb.ToString();
    }

    private static void AppendRune(StringBuilder sb, Rune r, char quote)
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
    private static bool IsPrint(Rune r)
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
}
